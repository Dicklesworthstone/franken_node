//! Syntax-aware module specifier migration for JavaScript, TypeScript and TSX.
//! No module-format conversion, type erasure or declaration hoisting: only
//! recognized specifier literal contents may change. The exact allowlist
//! excludes prefix-only builtins and arbitrary package subpaths.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::Path;
use std::time::{Duration, Instant};
use tree_sitter::Node;

// Reuse the native capture decoder without depending on its Unix filesystem
// host. This same pure module also serves the focused migration build hosts.
use crate::supply_chain::module_resolution_graph::string_literals::append_cooked_segment;

#[path = "source_syntax.rs"]
mod source_syntax;
use source_syntax::Syntax;

const MAX_SOURCE_BYTES: usize = 10 * 1024 * 1024;
const MAX_NODES: usize = 1_000_000;
const MAX_EDITS: usize = 65_536;
const MAX_LOADER_PROBE_DEPTH: usize = 64;
const MAX_RESOLVE_PATHS: usize = 64;
const MAX_SPECIFIER_BYTES: usize = 4096;
const MAX_LITERAL_BYTES: usize = 16 * MAX_SPECIFIER_BYTES;
const REWRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub(super) struct Rewrite {
    pub rewritten_content: String,
    pub rewrite_count: usize,
    pub manual_findings: Vec<String>,
}

/// Public, unprefixed builtins in the Node 20/22 migration baseline. This is
/// intentionally not a prefix test: `fs/custom` may be a third-party package
/// export. New prefix-only APIs (`test`, `sqlite`, `sea`, etc.) are NOT aliases
/// for packages with those names. Unknown names are left untouched.
pub(super) fn normalize_import_specifier(specifier: &str) -> String {
    if is_unprefixed_builtin(specifier) {
        format!("node:{specifier}")
    } else {
        specifier.to_owned()
    }
}

fn is_unprefixed_builtin(specifier: &str) -> bool {
    matches!(
        specifier,
        "assert"
            | "assert/strict"
            | "async_hooks"
            | "buffer"
            | "child_process"
            | "cluster"
            | "console"
            | "constants"
            | "crypto"
            | "dgram"
            | "diagnostics_channel"
            | "dns"
            | "dns/promises"
            | "domain"
            | "events"
            | "fs"
            | "fs/promises"
            | "http"
            | "http2"
            | "https"
            | "inspector"
            | "inspector/promises"
            | "module"
            | "net"
            | "os"
            | "path"
            | "path/posix"
            | "path/win32"
            | "perf_hooks"
            | "process"
            | "punycode"
            | "querystring"
            | "readline"
            | "readline/promises"
            | "repl"
            | "stream"
            | "stream/consumers"
            | "stream/promises"
            | "stream/web"
            | "string_decoder"
            | "sys"
            | "timers"
            | "timers/promises"
            | "tls"
            | "tty"
            | "url"
            | "util"
            | "util/types"
            | "v8"
            | "vm"
            | "wasi"
            | "worker_threads"
            | "zlib"
    )
}

/// Preserve CommonJS wrapper semantics and load sites. Syntax establishes safe
/// literal-edit locations; runtime comparison is still needed to detect loader
/// changes elsewhere in a project, including builtin require.cache injection.
pub(super) fn rewrite_commonjs(source: &str, deadline: Instant) -> Result<(String, usize), String> {
    if source.len() > MAX_SOURCE_BYTES || Instant::now() >= deadline {
        return Err(
            "CommonJS source size or planning budget exceeded; manual migration required".into(),
        );
    }
    let tree = source_syntax::parse(source, Syntax::JavaScript, deadline)?;
    rewrite_commonjs_tree(source, &tree, deadline)
}

/// Select the planner without reparsing a typeless package's .js source.
/// Static declarations and import.meta require ESM. Dynamic import is also
/// legal in CommonJS. Ambiguous await expressions and wrapper bindings need
/// a real Node parse to decide, so preserve the entire file in those cases.
pub(super) fn rewrite_typeless_js(
    source: &str,
    deadline: Instant,
) -> Result<(bool, Rewrite), String> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err("JavaScript source exceeds the migration planning limit".into());
    }
    let tree = source_syntax::parse(source, Syntax::JavaScript, deadline)?;
    if typeless_source_requires_esm(source, &tree, deadline)? {
        let edits = plan_tree(source, &tree, deadline)?;
        return Ok((true, render_edits(source, &edits)));
    }
    let (rewritten_content, rewrite_count) = rewrite_commonjs_tree(source, &tree, deadline)?;
    Ok((
        false,
        Rewrite {
            rewritten_content,
            rewrite_count,
            manual_findings: Vec::new(),
        },
    ))
}

fn typeless_source_requires_esm(
    source: &str,
    tree: &tree_sitter::Tree,
    deadline: Instant,
) -> Result<bool, String> {
    struct AncestorFrame {
        kind: &'static str,
        function_body_id: Option<usize>,
        entered_function_body: bool,
    }

    if Instant::now() >= deadline {
        return Err("JavaScript module-format detection exceeded the planning budget".into());
    }
    let mut cursor = tree.walk();
    let mut ancestors: Vec<AncestorFrame> = Vec::with_capacity(64);
    let mut visited = 0_usize;
    let mut function_depth = 0_usize;
    let mut lexical_name = 0..0;
    let mut ambiguous = false;
    loop {
        visited += 1;
        if visited > MAX_NODES || ((visited & 0xFF) == 0 && Instant::now() >= deadline) {
            return Err("JavaScript module-format detection exceeded the planning budget".into());
        }
        let node = cursor.node();
        let parent = ancestors.last();
        let parent_kind = parent.map(|frame| frame.kind);
        let grandparent_kind = ancestors
            .len()
            .checked_sub(2)
            .map(|idx| ancestors[idx].kind);
        let is_function_body =
            parent.is_some_and(|frame| frame.function_body_id == Some(node.id()));
        if is_function_body {
            function_depth += 1;
        }
        let node_kind = node.kind();
        match node_kind {
            "import_statement" | "export_statement" if parent_kind == Some("program") => {
                return Ok(true);
            }
            "meta_property" if text(source, node).starts_with("import") => return Ok(true),
            "await_expression" if function_depth == 0 => ambiguous = true,
            "await" if function_depth == 0 && parent_kind == Some("for_in_statement") => {
                ambiguous = true;
            }
            // Redeclaring Node's wrapper parameters lexically is another
            // format discriminator. Limit this check to top-level bindings.
            "class_declaration" | "variable_declarator" => {
                let at_top = parent_kind == Some("program")
                    || (parent_kind == Some("lexical_declaration")
                        && grandparent_kind == Some("program"));
                if at_top && let Some(name) = node.child_by_field_name("name") {
                    lexical_name = name.byte_range();
                }
            }
            "identifier" | "shorthand_property_identifier_pattern"
                if lexical_name.contains(&node.start_byte())
                    && matches!(
                        text(source, node),
                        "require" | "module" | "exports" | "__dirname" | "__filename"
                    ) =>
            {
                ambiguous = true;
            }
            _ => {}
        }
        if cursor.goto_first_child() {
            let function_body_id = if matches!(
                node_kind,
                "function_declaration"
                    | "function_expression"
                    | "generator_function_declaration"
                    | "generator_function"
                    | "arrow_function"
                    | "method_definition"
            ) {
                node.child_by_field_name("body").map(|body| body.id())
            } else {
                None
            };
            ancestors.push(AncestorFrame {
                kind: node_kind,
                function_body_id,
                entered_function_body: is_function_body,
            });
            continue;
        }
        if is_function_body {
            function_depth -= 1;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return if ambiguous {
                    Err("top-level await or a lexical CommonJS wrapper binding requires manual module-format review".into())
                } else {
                    Ok(false)
                };
            }
            if let Some(finished) = ancestors.pop()
                && finished.entered_function_body
            {
                function_depth -= 1;
            }
        }
    }
}

fn rewrite_commonjs_tree(
    source: &str,
    tree: &tree_sitter::Tree,
    deadline: Instant,
) -> Result<(String, usize), String> {
    if Instant::now() >= deadline {
        return Err("CommonJS traversal budget exhausted; manual migration required".into());
    }
    let mut cursor = tree.walk();
    let mut visited = 0_usize;
    let mut edits: Vec<(Range<usize>, String)> = Vec::new();
    loop {
        visited += 1;
        if visited > MAX_NODES || ((visited & 0xFF) == 0 && Instant::now() >= deadline) {
            return Err("CommonJS traversal budget exhausted; manual migration required".into());
        }
        let node = cursor.node();
        match node.kind() {
            "import_statement" | "export_statement" | "with_statement" => {
                return Err("mixed module syntax or dynamic lexical scope requires manual CommonJS migration".into());
            }
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => {
                let name = text(source, node);
                if name.contains('\\') {
                    return Err("escaped identifier prevents proving the CommonJS loader binding; manual migration required".into());
                }
                if name == "require" {
                    let direct_call = node.parent().is_some_and(|parent| {
                        parent.kind() == "call_expression"
                            && parent
                                .child_by_field_name("function")
                                .is_some_and(|function| function.id() == node.id())
                    });
                    if !direct_call
                        && !passive_commonjs_loader_use(source, node)
                        && !commonjs_resolution_use(source, node)
                    {
                        return Err("require rebinding, aliasing or property/cache access requires manual migration; no partial source rewrite applied".into());
                    }
                }
            }
            "call_expression" => {
                if let Some(function) = node.child_by_field_name("function") {
                    if function.kind() == "import" {
                        // Dynamic import is valid inside CommonJS. Keep its
                        // asynchronous load site and options exactly where
                        // they were; normalize only a proved literal request.
                        // The ordinary walk still checks every option subtree
                        // for loader rebinding, aliases and dynamic scope.
                        let arguments = node
                            .child_by_field_name("arguments")
                            .ok_or_else(|| "dynamic import arguments missing".to_owned())?;
                        let mut argument_cursor = arguments.walk();
                        let mut actual = arguments
                            .named_children(&mut argument_cursor)
                            .filter(|child| child.kind() != "comment");
                        let literal = actual.next().ok_or_else(|| {
                            "empty import call requires manual migration".to_owned()
                        })?;
                        let options = actual.next();
                        if actual.next().is_some()
                            || options.is_some_and(|value| value.kind() == "spread_element")
                        {
                            return Err("unsupported dynamic import arguments require manual migration; no partial source rewrite applied".into());
                        }
                        let mut findings = BTreeSet::new();
                        add_literal(source, literal, &mut edits, &mut findings)?;
                        if !findings.is_empty() {
                            return Err(findings.into_iter().collect::<Vec<_>>().join("; "));
                        }
                    }
                    let name = text(source, function);
                    if (function.kind() == "identifier" && name == "eval")
                        || name == "createRequire"
                        || name.ends_with(".createRequire")
                    {
                        return Err("dynamic loader construction or eval requires manual CommonJS migration".into());
                    }
                    if function.kind() == "identifier" && name == "require" {
                        let arguments = node
                            .child_by_field_name("arguments")
                            .ok_or_else(|| "CommonJS require arguments missing".to_owned())?;
                        let mut argument_cursor = arguments.walk();
                        let mut actual = arguments
                            .named_children(&mut argument_cursor)
                            .filter(|child| child.kind() != "comment");
                        let literal = actual.next().ok_or_else(|| {
                            "empty require call requires manual migration".to_owned()
                        })?;
                        if actual.next().is_some()
                            || !matches!(literal.kind(), "string" | "template_string")
                        {
                            return Err("computed or unsupported require call requires manual migration; no partial source rewrite applied".into());
                        }
                        let name = static_literal(source, literal).ok_or_else(|| {
                            "unsupported or interpolated require literal requires manual migration; no partial source rewrite applied".to_owned()
                        })?;
                        let normalized = normalize_import_specifier(&name);
                        if normalized != name {
                            if edits.len() == MAX_EDITS {
                                return Err("CommonJS edit limit exceeded".into());
                            }
                            // Retain a nonempty edit range so duplicate source
                            // sites still trigger the existing overlap guard.
                            let start = literal.start_byte();
                            let quote = &source[start..start + 1];
                            edits.push((start..start + 1, format!("{quote}node:")));
                        }
                    }
                }
            }
            _ => {}
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                edits.sort_by_key(|(range, _)| range.start);
                let mut output = String::with_capacity(source.len());
                let mut previous = 0;
                for (range, replacement) in &edits {
                    if range.start < previous {
                        return Err("overlapping CommonJS specifier edits refused".into());
                    }
                    output.push_str(&source[previous..range.start]);
                    output.push_str(replacement);
                    previous = range.end;
                }
                output.push_str(&source[previous..]);
                return Ok((output, edits.len()));
            }
        }
    }
}

/// Read-only CommonJS feature probes must not turn an otherwise rewritable
/// CLI into a manual migration. Only `typeof require` and strict identity
/// comparisons of `require.main` with `module` qualify. Neither exposes the
/// loader or entry module to another call. Loose equality can invoke coercion
/// hooks, so it retains the same review barrier as escaping/property access.
/// Binding declarations and mutations elsewhere still visit the main walker.
fn passive_commonjs_loader_use(source: &str, mut node: Node<'_>) -> bool {
    let mut main_found = false;
    for _ in 0..MAX_LOADER_PROBE_DEPTH {
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.kind() == "parenthesized_expression"
            && parenthesized_operand(parent).is_some_and(|operand| operand.id() == node.id())
        {
            node = parent;
            continue;
        }
        if !main_found {
            if parent.kind() == "unary_expression" {
                return parent
                    .child_by_field_name("operator")
                    .is_some_and(|operator| text(source, operator) == "typeof")
                    && parent
                        .child_by_field_name("argument")
                        .is_some_and(|argument| argument.id() == node.id());
            }
            let main_property = match parent.kind() {
                "member_expression" => parent
                    .child_by_field_name("property")
                    .is_some_and(|property| text(source, property) == "main"),
                "subscript_expression" => {
                    parent.child_by_field_name("index").is_some_and(|index| {
                        matches!(text(source, index), "'main'" | "\"main\"" | "`main`")
                    })
                }
                _ => false,
            };
            let mut children = parent.walk();
            if !main_property
                || !parent
                    .child_by_field_name("object")
                    .is_some_and(|object| object.id() == node.id())
                || parent
                    .children(&mut children)
                    .any(|child| child.kind() == "optional_chain")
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
                .is_some_and(|operator| matches!(text(source, operator), "===" | "!=="))
        {
            return false;
        }
        let (Some(left), Some(right)) = (
            parent.child_by_field_name("left"),
            parent.child_by_field_name("right"),
        ) else {
            return false;
        };
        let mut other = if left.id() == node.id() {
            right
        } else if right.id() == node.id() {
            left
        } else {
            return false;
        };
        for _ in 0..MAX_LOADER_PROBE_DEPTH {
            if other.kind() != "parenthesized_expression" {
                return other.kind() == "identifier" && text(source, other) == "module";
            }
            let Some(operand) = parenthesized_operand(other) else {
                return false;
            };
            other = operand;
        }
        return false;
    }
    false
}

fn parenthesized_operand(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment");
    let operand = children.next()?;
    children.next().is_none().then_some(operand)
}

/// Metadata lookup is not a module load. Preserve the complete call, including
/// its request spelling: `require.resolve('path')` returns `path`, whereas
/// `require.resolve('node:path')` returns `node:path`. Normalizing that string
/// would change observable results even though both actual loads use a builtin.
/// Only direct literal requests qualify; aliases, mutations and custom option
/// evaluation retain the whole-file review barrier.
fn commonjs_resolution_use(source: &str, node: Node<'_>) -> bool {
    let mut remaining = MAX_LOADER_PROBE_DEPTH;
    let Some(loader) = parenthesized_parents(node, &mut remaining) else {
        return false;
    };
    let Some(resolve) = loader.parent() else {
        return false;
    };
    if !literal_member(source, resolve, loader, "resolve") {
        return false;
    }
    let Some(mut callee) = parenthesized_parents(resolve, &mut remaining) else {
        return false;
    };
    let paths_query = callee
        .parent()
        .is_some_and(|parent| literal_member(source, parent, callee, "paths"));
    if paths_query {
        let Some(parent) = callee.parent() else {
            return false;
        };
        let Some(paths) = parenthesized_parents(parent, &mut remaining) else {
            return false;
        };
        callee = paths;
    }
    let Some(call) = callee.parent() else {
        return false;
    };
    if call.kind() != "call_expression"
        || !call
            .child_by_field_name("function")
            .is_some_and(|function| function.id() == callee.id())
        || has_optional_chain(call)
    {
        return false;
    }
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    let mut actual = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment");
    if !actual
        .next()
        .is_some_and(|request| static_literal(source, request).is_some())
    {
        return false;
    }
    let options = actual.next();
    actual.next().is_none()
        && if paths_query {
            options.is_none()
        } else {
            options.is_none_or(|options| literal_resolution_options(source, options))
        }
}

fn parenthesized_parents<'tree>(
    mut node: Node<'tree>,
    remaining: &mut usize,
) -> Option<Node<'tree>> {
    while let Some(parent) = node.parent() {
        if parent.kind() != "parenthesized_expression" {
            break;
        }
        if *remaining == 0
            || !parenthesized_operand(parent).is_some_and(|operand| operand.id() == node.id())
        {
            return None;
        }
        *remaining -= 1;
        node = parent;
    }
    Some(node)
}

fn has_optional_chain(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| child.kind() == "optional_chain")
}

fn literal_member(source: &str, member: Node<'_>, object: Node<'_>, name: &str) -> bool {
    if !member
        .child_by_field_name("object")
        .is_some_and(|parent| parent.id() == object.id())
        || has_optional_chain(member)
    {
        return false;
    }
    match member.kind() {
        "member_expression" => member
            .child_by_field_name("property")
            .is_some_and(|property| text(source, property) == name),
        "subscript_expression" => member
            .child_by_field_name("index")
            .is_some_and(|index| static_literal(source, index).as_deref() == Some(name)),
        _ => false,
    }
}

/// Decode only a parsed, bounded string or substitution-free template. Native
/// source capture shares the cooked-string decoder; syntax establishes that no
/// guest expression, tagged-template hook or coercion can run here. Keep the
/// original bytes for edits: only a literal `node:` prefix is ever inserted.
pub(crate) fn static_literal(source: &str, node: Node<'_>) -> Option<String> {
    if !matches!(node.kind(), "string" | "template_string") {
        return None;
    }
    let raw = text(source, node);
    if !(2..=MAX_LITERAL_BYTES + 2).contains(&raw.len()) {
        return None;
    }
    let template = node.kind() == "template_string";
    if template {
        let mut cursor = node.walk();
        if node
            .named_children(&mut cursor)
            .any(|child| child.kind() == "template_substitution")
        {
            return None;
        }
    }
    let mut units = Vec::new();
    append_cooked_segment(
        &raw[1..raw.len() - 1],
        template,
        &mut units,
        MAX_SPECIFIER_BYTES,
    )?;
    let value = String::from_utf16(&units).ok()?;
    (value.len() <= MAX_SPECIFIER_BYTES).then_some(value)
}

fn literal_resolution_options(source: &str, options: Node<'_>) -> bool {
    if options.kind() != "object" {
        return false;
    }
    let mut cursor = options.walk();
    let mut properties = options
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment");
    let Some(property) = properties.next() else {
        return true;
    };
    if properties.next().is_some()
        || property.kind() != "pair"
        || !property
            .child_by_field_name("key")
            .is_some_and(|key| matches!(text(source, key), "paths" | "'paths'" | "\"paths\""))
    {
        return false;
    }
    let Some(paths) = property.child_by_field_name("value") else {
        return false;
    };
    if paths.kind() != "array" {
        return false;
    }
    let mut cursor = paths.walk();
    let mut count = 0;
    let mut expect_value = true;
    for (inspected, child) in paths.children(&mut cursor).enumerate() {
        if inspected > MAX_RESOLVE_PATHS * 4 + 2 {
            return false;
        }
        match child.kind() {
            "[" | "]" | "comment" => {}
            "," if !expect_value => expect_value = true,
            "string" | "template_string"
                if expect_value && static_literal(source, child).is_some() =>
            {
                count += 1;
                if count > MAX_RESOLVE_PATHS {
                    return false;
                }
                expect_value = false;
            }
            _ => return false,
        }
    }
    true
}

pub(super) fn rewrite_esm(source: &str) -> Rewrite {
    rewrite(source, Syntax::JavaScript)
}

/// Select the typed grammar explicitly; a JavaScript parse failure must not
/// reinterpret the source or change the package's module format.
pub(super) fn rewrite_typescript(source: &str, tsx: bool) -> Rewrite {
    rewrite(source, if tsx { Syntax::Tsx } else { Syntax::TypeScript })
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum RelativeLoad {
    Import(String),
    Require(String),
}

/// Discover literal relative load sites using the same complete-program
/// grammar as rewriting. This is a source inventory, not proof that a branch
/// executes or that a local `require` binding is Node's loader. Type-only
/// imports, declarations, comments and string/JSX contents are not load sites.
pub(super) fn relative_module_specifiers(
    source: &str,
    path: &Path,
    deadline: Instant,
) -> Result<Vec<RelativeLoad>, String> {
    let mut specifiers = BTreeSet::new();
    visit_module_requests(source, path, deadline, |value, require| {
        if let Some(specifier) = value
            && (specifier.starts_with("./") || specifier.starts_with("../"))
        {
            specifiers.insert(if require {
                RelativeLoad::Require(specifier)
            } else {
                RelativeLoad::Import(specifier)
            });
            if specifiers.len() > MAX_EDITS {
                return Err("module graph request count limit exceeded".into());
            }
        }
        Ok(())
    })?;
    Ok(specifiers.into_iter().collect())
}

/// File-level lexical inventory for migration planning. A direct require
/// identifier may be shadowed; these are source references, not runtime traces.
pub(super) fn builtin_requests(
    source: &str,
    path: &Path,
    deadline: Instant,
) -> Result<(BTreeSet<String>, usize), String> {
    let mut builtins = BTreeSet::new();
    let mut unresolved_sites = 0;
    visit_module_requests(source, path, deadline, |value, _| {
        if let Some(specifier) = value {
            let name = specifier.strip_prefix("node:").unwrap_or(&specifier);
            if is_unprefixed_builtin(name)
                || matches!(
                    specifier.as_str(),
                    "node:test" | "node:test/reporters" | "node:sqlite" | "node:sea"
                )
            {
                builtins.insert(format!("node:{name}"));
            } else if specifier.starts_with("node:") {
                unresolved_sites += 1;
            }
        } else {
            unresolved_sites += 1;
        }
        Ok(())
    })?;
    Ok((builtins, unresolved_sites))
}

fn module_syntax(path: &Path) -> Syntax {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("tsx") => Syntax::Tsx,
        Some(extension)
            if ["ts", "mts", "cts"]
                .iter()
                .any(|candidate| extension.eq_ignore_ascii_case(candidate)) =>
        {
            Syntax::TypeScript
        }
        _ => Syntax::JavaScript,
    }
}

pub(crate) fn parse_module(
    source: &str,
    path: &Path,
    deadline: Instant,
) -> Result<tree_sitter::Tree, String> {
    source_syntax::parse(source, module_syntax(path), deadline)
}

fn visit_module_requests(
    source: &str,
    path: &Path,
    deadline: Instant,
    mut visit: impl FnMut(Option<String>, bool) -> Result<(), String>,
) -> Result<(), String> {
    let syntax = module_syntax(path);
    let tree = source_syntax::parse(source, syntax, deadline)?;
    let mut cursor = tree.walk();
    let mut visited = 0;
    loop {
        visited += 1;
        if visited > MAX_NODES || Instant::now() >= deadline {
            return Err("module graph syntax traversal budget exhausted".into());
        }
        let node = cursor.node();
        let skip_children = pure_type_context(node)
            || matches!(node.kind(), "import_statement" | "export_statement")
                && type_only_module_statement(node);
        if !skip_children
            && !matches!(syntax, Syntax::JavaScript)
            && node.kind() == "call_expression"
            && node
                .child_by_field_name("function")
                .is_some_and(|function| function.kind() == "import")
            && ambiguous_import_type_argument(source, node, deadline, &mut visited)?
        {
            return Err("TypeScript import-type argument is ambiguous to the migration grammar; no partial module graph reported".into());
        }
        let literal = if skip_children {
            None
        } else {
            match node.kind() {
                "import_statement" | "export_statement" | "import_require_clause" => {
                    node.child_by_field_name("source")
                }
                "call_expression" => node
                    .child_by_field_name("function")
                    .filter(|function| {
                        function.kind() == "import"
                            || function.kind() == "identifier"
                                && text(source, *function) == "require"
                    })
                    .and_then(|_| node.child_by_field_name("arguments"))
                    .and_then(|arguments| {
                        let mut argument_cursor = arguments.walk();
                        arguments
                            .named_children(&mut argument_cursor)
                            .find(|argument| argument.kind() != "comment")
                    }),
                _ => None,
            }
        };
        if let Some(literal) = literal {
            let require = node.kind() == "import_require_clause"
                || node
                    .child_by_field_name("function")
                    .is_some_and(|f| f.kind() == "identifier" && text(source, f) == "require");
            visit(static_literal(source, literal), require)?;
        }
        if !skip_children && cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(());
            }
        }
    }
}

fn ambiguous_import_type_argument(
    source: &str,
    mut node: Node<'_>,
    deadline: Instant,
    visited: &mut usize,
) -> Result<bool, String> {
    // This grammar can parse `fn<import('./types').T>(value)` as two
    // comparisons. Do not turn its erased type into a runtime dependency, or
    // guess that an actual comparison should erase its import. Refuse this
    // informational graph when the syntax cannot establish that distinction.
    while let Some(parent) = node.parent() {
        *visited += 1;
        if *visited > MAX_NODES || Instant::now() >= deadline {
            return Err("module graph syntax traversal budget exhausted".into());
        }
        if parent.kind() == "binary_expression"
            && parent
                .child_by_field_name("right")
                .is_some_and(|right| right.id() == node.id())
            && parent
                .child_by_field_name("operator")
                .is_some_and(|operator| text(source, operator) == "<")
            && parent.parent().is_some_and(|outer| {
                outer.kind() == "binary_expression"
                    && outer
                        .child_by_field_name("left")
                        .is_some_and(|left| left.id() == parent.id())
                    && outer
                        .child_by_field_name("operator")
                        .is_some_and(|operator| text(source, operator) == ">")
            })
        {
            return Ok(true);
        }
        node = parent;
    }
    Ok(false)
}

fn type_only_module_statement(statement: Node<'_>) -> bool {
    // Only a statement-level modifier always removes the load. Inline-only
    // clauses such as `import { type Shape }` may retain an empty side-effect
    // import under verbatimModuleSyntax; keep those potential graph edges.
    let mut cursor = statement.walk();
    statement
        .children(&mut cursor)
        .any(|child| child.kind() == "type")
}

fn pure_type_context(node: Node<'_>) -> bool {
    if matches!(
        node.kind(),
        "type_alias_declaration"
            | "interface_declaration"
            | "ambient_declaration"
            | "type_annotation"
            | "type_arguments"
            | "type_parameters"
            | "type_query"
            | "implements_clause"
    ) {
        return true;
    }
    // The assertion/satisfies wrappers contain both a live expression and a
    // type subtree. Inspect only the former; blanket-skipping the wrapper
    // would lose real import() calls in the expression being annotated.
    let Some(parent) = node.parent() else {
        return false;
    };
    if !matches!(parent.kind(), "as_expression" | "satisfies_expression") {
        return false;
    }
    let mut cursor = parent.walk();
    parent
        .named_children(&mut cursor)
        .find(|child| child.kind() != "comment")
        .is_some_and(|expression| expression.id() != node.id())
}

fn rewrite(source: &str, syntax: Syntax) -> Rewrite {
    match plan(source, syntax, Instant::now() + REWRITE_TIMEOUT) {
        Ok(edits) => render_edits(source, &edits),
        Err(reason) => Rewrite {
            rewritten_content: source.to_owned(),
            rewrite_count: 0,
            manual_findings: vec![reason],
        },
    }
}

fn render_edits(source: &str, edits: &[(Range<usize>, String)]) -> Rewrite {
    // All edits were validated before constructing the result in one pass.
    let mut rewritten_content = String::with_capacity(source.len());
    let mut previous = 0;
    for (range, replacement) in edits {
        rewritten_content.push_str(&source[previous..range.start]);
        rewritten_content.push_str(replacement);
        previous = range.end;
    }
    rewritten_content.push_str(&source[previous..]);
    Rewrite {
        rewritten_content,
        rewrite_count: edits.len(),
        manual_findings: Vec::new(),
    }
}

fn plan(
    source: &str,
    syntax: Syntax,
    deadline: Instant,
) -> Result<Vec<(Range<usize>, String)>, String> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(
            "ESM rewrite source exceeds the 10 MiB limit; manual migration required".into(),
        );
    }
    let tree = source_syntax::parse(source, syntax, deadline)?;
    plan_tree(source, &tree, deadline)
}

fn plan_tree(
    source: &str,
    tree: &tree_sitter::Tree,
    deadline: Instant,
) -> Result<Vec<(Range<usize>, String)>, String> {
    if Instant::now() >= deadline {
        return Err("ESM rewrite traversal budget exhausted; manual migration required".into());
    }
    let mut cursor = tree.walk();
    let mut count = 0_usize;
    let mut edits = Vec::new();
    let mut findings = BTreeSet::new();
    loop {
        count += 1;
        if count > MAX_NODES || ((count & 0xFF) == 0 && Instant::now() >= deadline) {
            return Err("ESM rewrite traversal budget exhausted; manual migration required".into());
        }
        let node = cursor.node();
        match node.kind() {
            "import_statement" | "export_statement" => {
                // TypeScript's `export = value` is CommonJS interop, not an
                // ESM export to normalize. Never hide it behind a clean parse.
                let mut tokens = node.walk();
                if node.kind() == "export_statement"
                    && node.children(&mut tokens).any(|child| child.kind() == "=")
                {
                    findings.insert(
                        "TypeScript export assignment requires manual module-format migration"
                            .into(),
                    );
                }
                if let Some(literal) = node.child_by_field_name("source") {
                    add_literal(source, literal, &mut edits, &mut findings)?;
                }
            }
            "import_require_clause" => {
                findings.insert(
                    "TypeScript import-equals require requires manual module-format migration"
                        .into(),
                );
            }
            "internal_module" | "module" => {
                // `declare module 'fs'` can define or augment a different type
                // surface from node:fs. Name resolution is not proved by a
                // syntax tree; preserve the whole source for manual review.
                if node
                    .child_by_field_name("name")
                    .is_some_and(|name| name.kind() == "string")
                {
                    findings.insert("TypeScript ambient module declaration or augmentation requires manual migration".into());
                }
            }
            "call_expression" => {
                if let Some(function) = node.child_by_field_name("function") {
                    if function.kind() == "import" {
                        if let Some(arguments) = node.child_by_field_name("arguments") {
                            let mut arguments_cursor = arguments.walk();
                            let argument = arguments
                                .named_children(&mut arguments_cursor)
                                .find(|child| child.kind() != "comment");
                            if let Some(argument) = argument {
                                add_literal(source, argument, &mut edits, &mut findings)?;
                            }
                        }
                    } else if function.kind() == "identifier" && text(source, function) == "require"
                    {
                        findings.insert(
                            "ESM/CJS module mixing detected; automatic import rewrite skipped"
                                .to_owned(),
                        );
                    }
                }
            }
            "assignment_expression" | "augmented_assignment_expression" | "update_expression" => {
                if let Some(target) = node
                    .child_by_field_name("left")
                    .or_else(|| node.child_by_field_name("argument"))
                    && commonjs_target(source, target)
                {
                    findings.insert("ESM/CJS module mixing detected; CommonJS export assignment requires manual migration".to_owned());
                }
            }
            _ => {}
        }
        // Cursor traversal is iterative and bounded; guest nesting never
        // recurses through the Rust call stack or allocates a child-node list.
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                if !findings.is_empty() {
                    return Err(findings.into_iter().collect::<Vec<_>>().join("; "));
                }
                edits.sort_by_key(|(range, _)| range.start);
                for pair in edits.windows(2) {
                    if pair[0].0.end > pair[1].0.start {
                        return Err("overlapping ESM specifier edits refused".into());
                    }
                }
                return Ok(edits);
            }
        }
    }
}

fn text<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    &source[node.byte_range()]
}

fn commonjs_target(source: &str, mut target: Node<'_>) -> bool {
    // Whitespace and comments around dots/brackets do not change the target.
    while matches!(target.kind(), "member_expression" | "subscript_expression") {
        let Some(object) = target.child_by_field_name("object") else {
            return false;
        };
        if text(source, object) == "module" {
            if let Some(property) = target.child_by_field_name("property") {
                return text(source, property) == "exports";
            }
            if let Some(index) = target.child_by_field_name("index") {
                return matches!(text(source, index), "'exports'" | "\"exports\"");
            }
        }
        target = object;
    }
    target.kind() == "identifier" && text(source, target) == "exports"
}

fn add_literal(
    source: &str,
    literal: Node<'_>,
    edits: &mut Vec<(Range<usize>, String)>,
    findings: &mut BTreeSet<String>,
) -> Result<(), String> {
    if literal.kind() != "string" && literal.kind() != "template_string" {
        findings.insert("computed import() specifier requires manual migration; no partial source rewrite applied".into());
        return Ok(());
    }
    let Some(specifier) = static_literal(source, literal) else {
        findings.insert("unsupported or interpolated module literal requires manual migration; no partial source rewrite applied".into());
        return Ok(());
    };
    let normalized = normalize_import_specifier(&specifier);
    if normalized != specifier {
        if edits.len() == MAX_EDITS {
            return Err(
                "ESM rewrite edit limit exceeded; no partial source rewrite applied".into(),
            );
        }
        // Keep the original quote and raw spelling, and preserve nonempty
        // ranges for the all-or-none overlap check in plan().
        let start = literal.start_byte();
        let quote = &source[start..start + 1];
        edits.push((start..start + 1, format!("{quote}node:")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use RelativeLoad::{Import, Require};
    use std::fs;
    use std::process::{Command, Output};

    #[test]
    fn typeless_js_distinguishes_module_syntax_from_commonjs_and_ambiguous_await() {
        let rewrite = |s| rewrite_typeless_js(s, Instant::now() + REWRITE_TIMEOUT);
        let source = "/* import 'fs' */ const s = \"export {}\"; module.exports = import('path');";
        let (esm, result) = rewrite(source).unwrap();
        assert!(!esm);
        assert_eq!(
            result.rewritten_content,
            source.replace("'path'", "'node:path'")
        );
        let (esm, result) = rewrite("export { sep } from 'path';").unwrap();
        assert!(esm);
        assert_eq!(result.rewritten_content, "export { sep } from 'node:path';");
        assert!(rewrite("import 'path'; module.exports = 1;").is_err());
        assert!(rewrite("import 'path'; import(target);").is_err());
        assert!(
            rewrite("function url() { return import.meta.url } import('fs');")
                .unwrap()
                .0
        );
        assert!(rewrite("{ await job(); } import('path');").is_err());
        assert!(rewrite("for await (const item of items) {} import('path');").is_err());
        assert!(rewrite("const { __dirname } = paths; import('path');").is_err());
        let (esm, result) = rewrite("async function f() { await g() } require('fs');").unwrap();
        assert!(!esm);
        assert_eq!(result.rewrite_count, 1);
        let (esm, _) = rewrite("const f = async () => await g(); require('fs');").unwrap();
        assert!(!esm);
    }

    #[test]
    fn typed_graph_extracts_multiline_loads_without_type_or_text_decoys() {
        let source = r#"
            import type { Shape } from './types.ts';
            import { type Other } from './inline-types.ts';
            export type { Shape } from './export-types.ts';
            export { type Other } from './inline-exports.ts';
            type Lazy = import('./type-query.ts').Lazy;
            interface Model { value: import('./interface-type.ts').Value }
            declare module 'ambient' { import value from './ambient.ts'; }
            import {
                type Shape as MixedShape,
                value
            } from './value.mts';
            export { value } from './reexport.ts';
            import './effect.ts';
            import {} from './empty-import.ts';
            const dynamic = import(
                './dynamic.mts'
            );
            const common = require /* comment */ ('./common.cts');
            const decoy = "require('./string.ts')";
            // import './comment.ts';
        "#;
        let found = relative_module_specifiers(
            source,
            Path::new("entry.ts"),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            found,
            [
                Import("./dynamic.mts".into()),
                Import("./effect.ts".into()),
                Import("./empty-import.ts".into()),
                Import("./inline-exports.ts".into()),
                Import("./inline-types.ts".into()),
                Import("./reexport.ts".into()),
                Import("./value.mts".into()),
                Require("./common.cts".into()),
            ]
        );
    }

    #[test]
    fn tsx_graph_uses_the_tsx_grammar_and_preserves_runtime_imports() {
        let source = r#"
            import { View } from './view.tsx';
            type Props = { name: string };
            const element = <View title="require('./attribute.ts')">
                import './text.ts';{import('./inside-expression.ts')}
            </View>;
        "#;
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            relative_module_specifiers(source, Path::new("view.tsx"), deadline).unwrap(),
            [
                Import("./inside-expression.ts".into()),
                Import("./view.tsx".into())
            ]
        );
        assert!(relative_module_specifiers(source, Path::new("view.ts"), deadline).is_err());
    }

    #[test]
    fn graph_import_equals_preserves_runtime_and_ignores_type_only_requests() {
        let source =
            "import value = require('./value.cts'); import type Shape = require('./shape.cts');";
        assert_eq!(
            relative_module_specifiers(
                source,
                Path::new("entry.cts"),
                Instant::now() + Duration::from_secs(5)
            )
            .unwrap(),
            [Require("./value.cts".into())]
        );
    }

    #[test]
    fn graph_ignores_import_types_in_annotations_assertions_and_generic_arguments() {
        let source = r#"
            let value: import('./annotation-types.ts').Value;
            const identity = <T extends import('./constraint-types.ts').Constraint>(
                input: import('./parameter-types.ts').Value
            ): import('./return-types.ts').Value => input;
            const cast = import('./cast-live.ts') as import('./cast-types.ts').Value;
            const checked = import('./satisfies-live.ts') satisfies import('./satisfies-types.ts').Value;
            const asserted = <import('./assertion-types.ts').Value>import('./assertion-live.ts');
            type Imported = import('./generic-types.ts').Value;
            const generic = identity<Imported>(import('./generic-live.ts'));
        "#;
        assert_eq!(
            relative_module_specifiers(
                source,
                Path::new("entry.ts"),
                Instant::now() + Duration::from_secs(5)
            )
            .unwrap(),
            [
                Import("./assertion-live.ts".into()),
                Import("./cast-live.ts".into()),
                Import("./generic-live.ts".into()),
                Import("./satisfies-live.ts".into()),
            ]
        );
    }

    #[test]
    fn graph_refuses_ambiguous_typed_import_arguments_without_erasing_js_loads() {
        for source in [
            "const value = identity<import('./types.ts').Value>(import('./live.ts'));",
            "const value = identity<typeof import('./types.ts')>(import('./live.ts'));",
        ] {
            for extension in ["ts", "tsx"] {
                let error = relative_module_specifiers(
                    source,
                    &Path::new("entry").with_extension(extension),
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap_err();
                assert!(error.contains("ambiguous"), "{extension}: {error}");
            }
            assert_eq!(
                relative_module_specifiers(
                    source,
                    Path::new("entry.js"),
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap(),
                [Import("./live.ts".into()), Import("./types.ts".into())]
            );
        }
    }

    #[test]
    fn graph_parse_errors_and_expired_budgets_never_report_partial_requests() {
        for (source, path) in [
            ("import './first.ts'; const value: = ;", "entry.ts"),
            ("import './first.ts'; const value: number = 42;", "entry.js"),
        ] {
            assert!(
                relative_module_specifiers(
                    source,
                    Path::new(path),
                    Instant::now() + Duration::from_secs(5)
                )
                .is_err()
            );
        }
        assert!(
            relative_module_specifiers(
                "import './first.ts';",
                Path::new("entry.ts"),
                Instant::now()
            )
            .is_err()
        );
    }

    fn changed(source: &str, expected: &str, count: usize) {
        changed_with(source, expected, count, Syntax::JavaScript);
    }

    fn changed_with(source: &str, expected: &str, count: usize, syntax: Syntax) {
        let result = rewrite(source, syntax);
        assert!(result.manual_findings.is_empty(), "{result:?}");
        assert_eq!(result.rewrite_count, count);
        assert_eq!(result.rewritten_content, expected);
        let repeated = rewrite(&result.rewritten_content, syntax);
        assert_eq!(repeated.rewrite_count, 0);
        assert_eq!(repeated.rewritten_content, expected);
    }

    #[test]
    fn commonjs_main_guards_and_typeof_probes_preserve_their_exact_source() {
        for guard in [
            "typeof require === 'function'",
            "typeof (/* probe */ (require)) !== 'undefined'",
            "require.main === module",
            "module !== require.main",
            "(require /* entry */ . main) === (module)",
            "((require)['main']) !== ((module))",
            "module === require[\"main\"]",
            "require[`main`] === module",
            "typeof require === 'function' && require.main === module",
        ] {
            let source = format!(
                "const path=require('path');if ({guard}) {{module.exports=path.basename('/a/b');}}"
            );
            let expected = source.replacen("'path'", "'node:path'", 1);
            let (actual, count) =
                rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).unwrap();
            assert_eq!((actual.as_str(), count), (expected.as_str(), 1), "{guard}");
            assert_eq!(
                rewrite_commonjs(&actual, Instant::now() + REWRITE_TIMEOUT).unwrap(),
                (actual, 0)
            );
        }
    }

    #[test]
    fn commonjs_literal_imports_preserve_lazy_calls_options_and_module_format() {
        let source = "#!/usr/bin/env node\r\nconst fs=require('fs');\r\nmodule.exports=async function load(on) {\r\n if (!on) return;\r\n const path=await import(/* deferred */ 'path', options());\r\n const local=await import(`./lazy.mjs`);\r\n return [path,local,import(`fs/promises`)];\r\n};\r\n";
        let expected = "#!/usr/bin/env node\r\nconst fs=require('node:fs');\r\nmodule.exports=async function load(on) {\r\n if (!on) return;\r\n const path=await import(/* deferred */ 'node:path', options());\r\n const local=await import(`./lazy.mjs`);\r\n return [path,local,import(`node:fs/promises`)];\r\n};\r\n";
        let (actual, count) = rewrite_commonjs(source, Instant::now() + REWRITE_TIMEOUT).unwrap();
        assert_eq!((actual.as_str(), count), (expected, 3));
        assert_eq!(
            rewrite_commonjs(&actual, Instant::now() + REWRITE_TIMEOUT).unwrap(),
            (actual, 0)
        );
    }

    #[test]
    fn commonjs_metadata_lookups_keep_requests_options_and_return_spellings_exact() {
        for lookup in [
            "require.resolve('path');",
            "require.resolve('node:path');",
            r"require.resolve('p\x61th');",
            r"require['res\u006flve']('p\x61th');",
            r"require.resolve.paths('\u0070ath');",
            r"require.resolve('package', {paths: ['./on\u0065']});",
            "require.resolve('./asset.cjs');",
            "require['resolve'](`./asset.json`);",
            "((require) /* loader */ . resolve)(/* request */ 'package',);",
            "require.resolve('package', {});",
            "require.resolve('package', {paths: []});",
            "require.resolve('package', {'paths': ['./one','./two'],});",
            "require.resolve('package', {\"paths\": [/* first */ `./one`, /* last */ './two',]});",
            "require.resolve.paths('path');",
            "(require.resolve).paths('package');",
            "((require)['resolve'])[\"paths\"](/* request */ './asset.cjs');",
        ] {
            let source = format!("const path=require('path');\n{lookup}\n");
            let expected = source.replacen("'path'", "'node:path'", 1);
            let (actual, count) =
                rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).unwrap();
            assert_eq!((actual.as_str(), count), (expected.as_str(), 1), "{lookup}");
            assert!(actual.contains(lookup));
            assert_eq!(
                rewrite_commonjs(&actual, Instant::now() + REWRITE_TIMEOUT).unwrap(),
                (actual, 0)
            );
        }
    }

    #[test]
    fn commonjs_metadata_lookups_reject_dynamic_aliased_or_modified_loaders() {
        for lookup in [
            "require.resolve(name);",
            "require.resolve('pa' + 'th');",
            "require.resolve(`./${name}.js`);",
            r"require.resolve('p\uD800th');",
            "require.resolve();",
            "require.resolve(...['path']);",
            "require.resolve('path', {}, extra);",
            "require.resolve('path', options);",
            "require.resolve('path', undefined);",
            "require.resolve('path', {paths: roots});",
            "require.resolve('path', {paths: [__dirname]});",
            "require.resolve('path', {paths: ['./one', ...roots]});",
            "require.resolve('path', {paths: [,'./one']});",
            "require.resolve('path', {paths: ['./one',,'./two']});",
            "require.resolve('path', {paths: ['./one'], paths: ['./two']});",
            "require.resolve('path', {['paths']: ['./one']});",
            "require.resolve('path', {get paths() {return ['./one'];}});",
            "require.resolve('path', {paths() {return ['./one'];}});",
            "require.resolve('path', {...options});",
            "require.resolve('path', {other: ['./one']});",
            "require.resolve.paths(name);",
            "require.resolve.paths('path', {});",
            "const lookup=require.resolve; lookup('path');",
            "const {resolve}=require; resolve('path');",
            "const lookup=require.resolve.paths; lookup('path');",
            "require.resolve.call(null,'path');",
            "require.resolve.apply(null,['path']);",
            "require.resolve.bind(require)('path');",
            "(0,require.resolve)('path');",
            "new require.resolve('path');",
            "require?.resolve('path');",
            "require.resolve?.('path');",
            "require.resolve?.paths('path');",
            "require.resolve.paths?.('path');",
            "require['res'+'olve']('path');",
            r"require['ca\u0063he'];",
            "require.resolve=custom; require.resolve('path');",
            "require.resolve.paths=custom; require.resolve.paths('path');",
            "delete require.resolve;",
            "function check(require){return require.resolve('path');}",
            "const require=custom; require.resolve('path');",
            "Object.assign(require,{resolve:custom});",
        ] {
            let source = format!("const path=require('path');\n{lookup}\n");
            assert!(
                rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).is_err(),
                "{lookup}"
            );
        }
    }

    #[test]
    fn commonjs_metadata_lookups_bound_lookup_paths_and_transparent_parentheses() {
        let roots = vec!["'./plugins'"; MAX_RESOLVE_PATHS];
        let source = format!(
            "const path=require('path');require.resolve('plugin',{{paths:[{}]}});",
            roots.join(",")
        );
        assert_eq!(
            rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT)
                .unwrap()
                .1,
            1
        );
        let too_many = source.replace("'./plugins']", "'./plugins','./extra']");
        assert!(rewrite_commonjs(&too_many, Instant::now() + REWRITE_TIMEOUT).is_err());
        for operand in ["require", "require.resolve", "require.resolve.paths"] {
            let nested = format!(
                "{}{}{}",
                "(".repeat(MAX_LOADER_PROBE_DEPTH + 1),
                operand,
                ")".repeat(MAX_LOADER_PROBE_DEPTH + 1)
            );
            let request = if operand == "require" {
                format!("{nested}.resolve('path')")
            } else {
                format!("{nested}('path')")
            };
            let source = format!("const path=require('path');{request};");
            assert!(
                rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).is_err(),
                "{operand}"
            );
        }
    }

    #[test]
    fn commonjs_probe_exceptions_never_admit_mutated_or_escaping_loaders() {
        for suffix in [
            "require = custom;",
            "function load(require) { return typeof require; }",
            "const {require} = object;",
            "const load = require;",
            "const load = (0, require);",
            "inspect(require);",
            "const main = require.main;",
            "inspect(require.main);",
            "require.main.exports = {};",
            "require.main === module.exports;",
            "require.main == module;",
            "module != require.main;",
            "require?.main === module;",
            "require['ma' + 'in'] === module;",
            r"require['ma\x69n'] === module;",
            "require.main = module;",
            "delete require.main;",
            "require.cache.path = {exports:{}};",
            "typeof (require = custom);",
            "typeof (consume(require));",
            "typeof (require, 0);",
            "import('path', {with: (require = custom)});",
        ] {
            let source = format!(
                "const path=require('path');if(typeof require==='function' && require.main===module){{}};{suffix}"
            );
            assert!(
                rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).is_err(),
                "{suffix}"
            );
        }
    }

    #[test]
    fn commonjs_nonliteral_imports_and_excessive_probe_depth_refuse_every_edit() {
        for suffix in [
            "import(runtimeName);",
            "import(`fs/${part}`);",
            "import('pa' + 'th');",
            r"import('p\uD800th');",
            "import(...['path']);",
            "import('path', ...options);",
            "import('path', {}, extra);",
            "import path from 'path';",
            "export const value=1;",
        ] {
            let source = format!("const path=require('path');{suffix}");
            assert!(
                rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).is_err(),
                "{suffix}"
            );
        }
        for operand in ["require", "module"] {
            let nested = format!(
                "{}{}{}",
                "(".repeat(MAX_LOADER_PROBE_DEPTH + 1),
                operand,
                ")".repeat(MAX_LOADER_PROBE_DEPTH + 1)
            );
            let guard = if operand == "require" {
                format!("typeof {nested}")
            } else {
                format!("require.main === {nested}")
            };
            let source = format!("const path=require('path');if({guard}){{}}");
            assert!(
                rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).is_err(),
                "deep {operand} probe exceeded its bound"
            );
        }
    }

    #[test]
    fn multiline_imports_reexports_and_multiple_declarations_keep_exact_trivia() {
        changed(
            "import {\r\n readFile\r\n} /* before from */ from /* spec */ 'fs/promises'; import p from 'path';\r\nexport {\n readFile as read\n} from 'fs/promises';\n",
            "import {\r\n readFile\r\n} /* before from */ from /* spec */ 'node:fs/promises'; import p from 'node:path';\r\nexport {\n readFile as read\n} from 'node:fs/promises';\n",
            3,
        );
    }

    #[test]
    fn side_effect_star_namespace_and_compact_declarations() {
        changed(
            "import'fs';export*from'path';export * as os from 'os';import{Buffer}from'buffer';",
            "import'node:fs';export*from'node:path';export * as os from 'node:os';import{Buffer}from'node:buffer';",
            4,
        );
    }

    #[test]
    fn literal_dynamic_imports_keep_timing_comments_and_options() {
        changed(
            "const a = () => import( /* reason */ 'fs', { with: { type: 'json' } });\nconst b=import(`path`);",
            "const a = () => import( /* reason */ 'node:fs', { with: { type: 'json' } });\nconst b=import(`node:path`);",
            2,
        );
    }

    #[test]
    fn hashbang_unicode_crlf_and_no_final_newline_are_preserved() {
        changed(
            "#!/usr/bin/env node\r\n// π\r\nimport fs from 'fs';\r\nconsole.log('🦀');",
            "#!/usr/bin/env node\r\n// π\r\nimport fs from 'node:fs';\r\nconsole.log('🦀');",
            1,
        );
    }

    #[test]
    fn comments_strings_regexes_and_template_raw_text_are_never_rewritten() {
        let source = "/*\nimport fs from 'fs';\n*/\nconst s=\"import p from 'path'\";\nconst r=/import os from 'os'/;\nconst t=`first\nimport c from 'crypto';\nlast`;\nimport fs from 'fs';\n";
        let expected = source
            .strip_suffix("import fs from 'fs';\n")
            .unwrap()
            .to_owned()
            + "import fs from 'node:fs';\n";
        changed(source, &expected, 1);
    }

    #[test]
    fn executable_dynamic_import_inside_template_substitution_is_rewritten() {
        changed(
            "const t = `raw import('path') ${typeof (await import('fs')).readFile}`;",
            "const t = `raw import('path') ${typeof (await import('node:fs')).readFile}`;",
            1,
        );
    }

    #[test]
    fn builtin_subpaths_are_exact_not_package_prefixes() {
        for name in [
            "fs/custom",
            "fs/promises/custom",
            "path/custom",
            "stream/unknown",
            "test",
            "test/reporters",
            "sqlite",
            "sea",
            "ffi",
            "@org/fs",
            "./fs",
            "https://x/fs",
            "node:fs",
            "fs?query",
        ] {
            assert_eq!(normalize_import_specifier(name), name, "{name}");
        }
        for name in [
            "fs",
            "fs/promises",
            "path/posix",
            "stream/web",
            "util/types",
            "assert/strict",
            "timers/promises",
            "dns/promises",
        ] {
            assert_eq!(normalize_import_specifier(name), format!("node:{name}"));
        }
    }

    #[test]
    fn builtin_named_package_subpaths_and_prefix_only_names_are_preserved() {
        changed(
            "import custom from 'fs/custom';import tests from 'test';export * from 'stream/adapter';",
            "import custom from 'fs/custom';import tests from 'test';export * from 'stream/adapter';",
            0,
        );
    }

    #[test]
    fn import_attributes_and_import_like_property_names_are_preserved() {
        changed(
            "import fs from 'fs' with { type: 'json' }; const o={import(x){return x;}};o.import('path');",
            "import fs from 'node:fs' with { type: 'json' }; const o={import(x){return x;}};o.import('path');",
            1,
        );
    }

    #[test]
    fn commonjs_spelling_inside_literals_does_not_block_real_esm() {
        changed(
            "import fs from 'fs';const text=`require('path')\nmodule.exports = 1;`;/* require('fs') */",
            "import fs from 'node:fs';const text=`require('path')\nmodule.exports = 1;`;/* require('fs') */",
            1,
        );
    }

    #[test]
    fn actual_mixed_module_forms_refuse_all_edits() {
        for suffix in [
            "const x=require('path');",
            "module /*a*/ . exports = {};",
            "module['exports'].x=1;",
            "exports.x += 1;",
            "exports.x++;",
        ] {
            let source = format!("import fs from 'fs';{suffix}");
            let result = rewrite_esm(&source);
            assert_eq!(result.rewrite_count, 0, "{suffix}");
            assert_eq!(result.rewritten_content, source);
            assert!(
                result
                    .manual_findings
                    .iter()
                    .any(|m| m.contains("ESM/CJS module mixing")),
                "{result:?}"
            );
        }
    }

    #[test]
    fn malformed_or_typed_source_is_not_partially_rewritten_as_javascript() {
        for source in [
            "import fs from 'fs'; const x = ;",
            "import fs from 'fs'; const x: number=1;",
        ] {
            let result = rewrite_esm(source);
            assert_eq!(result.rewritten_content, source);
            assert_eq!(result.rewrite_count, 0);
            assert!(!result.manual_findings.is_empty());
        }
    }

    #[test]
    fn computed_and_escaped_specifiers_require_review_without_partial_edits() {
        for suffix in [
            "import(name);",
            "import(`fs/${part}`);",
            r"import('f\uD800');",
        ] {
            let source = format!("import fs from 'fs';{suffix}");
            let result = rewrite_esm(&source);
            assert_eq!(result.rewritten_content, source);
            assert_eq!(result.rewrite_count, 0);
            assert!(!result.manual_findings.is_empty());
        }
    }

    #[test]
    fn traversal_deadline_and_source_size_limits_refuse_without_partial_plan() {
        for syntax in [Syntax::JavaScript, Syntax::TypeScript, Syntax::Tsx] {
            assert!(plan("import fs from 'fs';", syntax, Instant::now()).is_err());
            let source = " ".repeat(MAX_SOURCE_BYTES + 1);
            assert!(
                plan(&source, syntax, Instant::now() + REWRITE_TIMEOUT)
                    .unwrap_err()
                    .contains("10 MiB")
            );
        }
    }

    fn execute(root: &std::path::Path, source: &str) -> Output {
        fs::write(root.join("case.mjs"), source).unwrap();
        Command::new("node")
            .arg("case.mjs")
            .env_remove("FORCE_COLOR")
            .env("NO_COLOR", "1")
            .current_dir(root)
            .output()
            .expect("real Node required")
    }

    #[test]
    fn escaped_literals_add_only_builtin_prefixes_without_reserializing_source() {
        let source = r#"const path=require('p\x61th');const fs=require(`\u0066s`);const later=import('o\u{73}');const found=require['res\u006flve']('p\x61th');module.exports={path,fs,later,found};"#;
        let expected = r#"const path=require('node:p\x61th');const fs=require(`node:\u0066s`);const later=import('node:o\u{73}');const found=require['res\u006flve']('p\x61th');module.exports={path,fs,later,found};"#;
        let (actual, count) = rewrite_commonjs(source, Instant::now() + REWRITE_TIMEOUT).unwrap();
        assert_eq!((actual.as_str(), count), (expected, 3));
        assert_eq!(
            rewrite_commonjs(&actual, Instant::now() + REWRITE_TIMEOUT).unwrap(),
            (actual, 0)
        );
        changed_with(
            r#"import {basename} from 'p\u0061th';export {sep} from "\x70ath";const later=import(`f\u0073/promises`);const existing=import("node:\x66s");"#,
            r#"import {basename} from 'node:p\u0061th';export {sep} from "node:\x70ath";const later=import(`node:f\u0073/promises`);const existing=import("node:\x66s");"#,
            3,
            Syntax::JavaScript,
        );
        changed_with(
            r#"import type {Stats} from '\x66s';type A=import('f\u0073').Stats;export type {PlatformPath} from 'pa\u0074h';"#,
            r#"import type {Stats} from 'node:\x66s';type A=import('node:f\u0073').Stats;export type {PlatformPath} from 'node:pa\u0074h';"#,
            3,
            Syntax::TypeScript,
        );
        let opaque = r#"const a=require('\x74est');const b=require('fs\u002fcustom');const c=require('./quoted\'s.cjs');const d=import(`./\${name}.mjs`);const e=require('fs\0');"#;
        assert_eq!(
            rewrite_commonjs(opaque, Instant::now() + REWRITE_TIMEOUT).unwrap(),
            (opaque.to_owned(), 0)
        );
    }

    #[test]
    fn escaped_relative_graph_edges_preserve_utf16_and_literal_template_dollars() {
        let source = r#"
            import type {T} from './types\u002ets';
            import './\u0061/\x62.mjs';
            export {value} from './unicode-\uD83D\uDE00.mjs';
            const common=require('./l\u{00000069}b.cjs');
            const literal=import(`./\${name}.mjs`);
            const dynamic=import(`./${name}.mjs`);
            const decoy="import('./not-an-edge.mjs')";
        "#;
        assert_eq!(
            relative_module_specifiers(
                source,
                Path::new("case.mts"),
                Instant::now() + REWRITE_TIMEOUT,
            )
            .unwrap(),
            vec![
                Import("./${name}.mjs".into()),
                Import("./a/b.mjs".into()),
                Import("./unicode-😀.mjs".into()),
                Require("./lib.cjs".into()),
            ]
        );
        let source = "import './dir/\\\r\nsub.mjs';const path=require('p\\\nath');const fs=require('f\\\u{2028}s');";
        let expected = "import './dir/\\\r\nsub.mjs';const path=require('node:p\\\nath');const fs=require('node:f\\\u{2028}s');";
        // Keep ESM and CJS independent while checking physical line escapes.
        let common = source.split_once(';').unwrap().1;
        let common_expected = expected.split_once(';').unwrap().1;
        assert_eq!(
            rewrite_commonjs(common, Instant::now() + REWRITE_TIMEOUT).unwrap(),
            (common_expected.to_owned(), 2)
        );
        assert_eq!(
            relative_module_specifiers(
                source,
                Path::new("case.js"),
                Instant::now() + REWRITE_TIMEOUT,
            )
            .unwrap(),
            vec![Import("./dir/sub.mjs".into())]
        );
    }

    #[test]
    fn ambiguous_legacy_or_malformed_literals_still_refuse_complete_rewrites() {
        for request in [
            r"'\141'",
            r"'\08'",
            r"'\9'",
            r"'\uD800'",
            r"'\uDE00'",
            r"'\u{110000}'",
            r"'\xGG'",
            r"'\u{}'",
            "`f${'s'}`",
            r"`f\\${part}`",
            "String.raw`fs`",
        ] {
            let common = format!("const path=require('path');require({request});");
            assert!(
                rewrite_commonjs(&common, Instant::now() + REWRITE_TIMEOUT).is_err(),
                "{request}"
            );
            for syntax in [Syntax::JavaScript, Syntax::TypeScript, Syntax::Tsx] {
                let source = format!("import path from 'path';import({request});");
                let result = rewrite(&source, syntax);
                assert_eq!(result.rewritten_content, source, "{request}");
                assert_eq!(result.rewrite_count, 0, "{request}");
                assert!(!result.manual_findings.is_empty(), "{request}");
            }
        }
        for request in [
            format!("'{}'", "a".repeat(MAX_SPECIFIER_BYTES + 1)),
            format!("'{}'", "é".repeat(MAX_SPECIFIER_BYTES / 2 + 1)),
            format!("'{}'", "\\\n".repeat(MAX_LITERAL_BYTES / 2 + 1)),
        ] {
            let source = format!("const path=require('path');require({request});");
            assert!(rewrite_commonjs(&source, Instant::now() + REWRITE_TIMEOUT).is_err());
        }
    }

    #[test]
    fn real_node_escaped_requests_preserve_targets_lookup_identity_and_load_order() {
        let root = tempfile::tempdir().unwrap();
        for (name, contents) in [
            ("dep.cjs", "console.log('dep');module.exports=41;"),
            ("unicode-😀.cjs", "module.exports=43;"),
            ("quoted's.cjs", "module.exports=47;"),
            ("${name}.mjs", "export const value=7;"),
        ] {
            fs::write(root.path().join(name), contents).unwrap();
        }
        let source = r#"console.log('start');
const path=require('p\x61th');
console.log('resolved',require['res\u006flve']('p\x61th'));
if(false) require('./n\u006f-such.cjs');
const first=require('./d\u0065p.cjs');
const unicode=require('./unicode-\uD83D\uDE00.cjs');
const quoted=require('./quoted\'s.cjs');
console.log('sync',path.basename('/tmp/42'),first,unicode,quoted);
async function later(){
 const mod=await import(`./\${name}.mjs`);
 const fs=await import('f\u0073/promises');
 console.log('async',mod.value,typeof fs.readFile);
}
later();console.log('end');
"#;
        let (rewritten, count) =
            rewrite_commonjs(source, Instant::now() + REWRITE_TIMEOUT).unwrap();
        assert_eq!(count, 2);
        let run = |text: &str| {
            fs::write(root.path().join("case.cjs"), text).unwrap();
            Command::new("node")
                .arg("case.cjs")
                .env_remove("FORCE_COLOR")
                .env("NO_COLOR", "1")
                .current_dir(root.path())
                .output()
                .expect("real Node required")
        };
        let before = run(source);
        let after = run(&rewritten);
        assert!(before.status.success(), "{:?}", before.stderr);
        assert!(after.status.success(), "{:?}", after.stderr);
        assert_eq!(
            before.stdout,
            b"start\nresolved path\ndep\nsync 42 41 43 47\nend\nasync 7 function\n"
        );
        assert_eq!(before.stdout, after.stdout);
        assert_eq!(before.stderr, after.stderr);

        let source = r#"import {basename} from 'p\u0061th';import value from './unicode-\uD83D\uDE00.cjs';export {basename} from 'p\x61th';console.log(basename('/a/42'),value);const later=await import('f\u0073/promises');console.log(typeof later.readFile);"#;
        let rewritten = rewrite_esm(source);
        assert_eq!(rewritten.rewrite_count, 3, "{rewritten:?}");
        let before = execute(root.path(), source);
        let after = execute(root.path(), &rewritten.rewritten_content);
        assert!(before.status.success(), "{:?}", before.stderr);
        assert!(after.status.success(), "{:?}", after.stderr);
        assert_eq!(before.stdout, b"42 43\nfunction\n");
        assert_eq!(before.stdout, after.stdout);
        assert_eq!(before.stderr, after.stderr);
    }

    #[test]
    fn real_node_commonjs_entry_guards_and_lazy_import_order_remain_equal() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("lazy.mjs"),
            "console.log('esm-loaded');export const value=7;",
        )
        .unwrap();
        fs::write(
            root.path().join("driver.cjs"),
            "const app=require('./case.cjs');console.log('driver');app.load().then(()=>console.log('driver-done'));",
        )
        .unwrap();
        let source = "const path=require('path');\nconsole.log('start',this===module.exports);\nasync function load() {\n console.log('load');\n const options=()=>{console.log('options');return {};};\n const builtin=await import('path',options());\n const local=await import('./lazy.mjs');\n console.log(builtin.basename('/a/b'),local.value,path===builtin.default);\n}\nmodule.exports={load};\nif(typeof (require)==='function' && (require.main)===(module)) {\n console.log('main');load().then(()=>console.log('done'));\n} else {console.log('required');}\nconsole.log('sync-end');\n";
        let (rewritten, count) =
            rewrite_commonjs(source, Instant::now() + REWRITE_TIMEOUT).unwrap();
        assert_eq!(count, 2);
        for (entry, expected) in [
            (
                "case.cjs",
                "start true\nmain\nload\noptions\nsync-end\nesm-loaded\nb 7 true\ndone\n",
            ),
            (
                "driver.cjs",
                "start true\nrequired\nsync-end\ndriver\nload\noptions\nesm-loaded\nb 7 true\ndriver-done\n",
            ),
        ] {
            let run = |program: &str| {
                fs::write(root.path().join("case.cjs"), program).unwrap();
                Command::new("node")
                    .arg(entry)
                    .env_remove("FORCE_COLOR")
                    .env("NO_COLOR", "1")
                    .current_dir(root.path())
                    .output()
                    .expect("real Node required")
            };
            let before = run(source);
            let after = run(&rewritten);
            assert!(before.status.success(), "{entry}: {:?}", before.stderr);
            assert!(after.status.success(), "{entry}: {:?}", after.stderr);
            assert_eq!(before.stdout, expected.as_bytes(), "{entry}");
            assert_eq!(before.stdout, after.stdout, "{entry}");
            assert_eq!(before.stderr, after.stderr, "{entry}");
        }
    }

    #[test]
    fn real_node_commonjs_metadata_resolution_preserves_lookup_results_and_load_order() {
        let root = tempfile::tempdir().unwrap();
        for (name, contents) in [
            (
                "node_modules/choice/package.json",
                r#"{"name":"choice","exports":{"import":"./wrong.mjs","require":"./right.cjs"}}"#,
            ),
            (
                "node_modules/choice/right.cjs",
                "console.log('loaded default');module.exports='default';",
            ),
            (
                "node_modules/choice/wrong.mjs",
                "throw new Error('require resolution must not select import condition');",
            ),
            (
                "alternates/node_modules/choice/package.json",
                r#"{"name":"choice","main":"alternate.cjs"}"#,
            ),
            (
                "alternates/node_modules/choice/alternate.cjs",
                "throw new Error('alternate lookup must not evaluate its target');",
            ),
            (
                "never.cjs",
                "throw new Error('metadata lookup must not evaluate JavaScript');",
            ),
            ("broken.json", "{not valid JSON"),
            ("addon.node", "not a native addon"),
        ] {
            let path = root.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }
        let source = "const path=require('path');\nconsole.log('start');\nconsole.log('builtin',require.resolve('path'),require.resolve('node:path'));\nconsole.log('lookup',require.resolve.paths('path')===null);\nconsole.log('default',path.basename(require.resolve('choice')));\nconsole.log('alternate',path.basename(require.resolve('choice',{paths:['./alternates']})));\nconsole.log('asset',path.basename(require.resolve('./never.cjs')),path.basename(require.resolve('./broken.json')),path.basename(require.resolve('./addon.node')));\ntry {require.resolve('./missing.cjs');} catch(error) {console.log('missing',error.code);}\nconsole.log('before-load');\nconsole.log(require('choice'));\nconsole.log('after-load');\n";
        let expected = "start\nbuiltin path node:path\nlookup true\ndefault right.cjs\nalternate alternate.cjs\nasset never.cjs broken.json addon.node\nmissing MODULE_NOT_FOUND\nbefore-load\nloaded default\ndefault\nafter-load\n";
        let (rewritten, count) =
            rewrite_commonjs(source, Instant::now() + REWRITE_TIMEOUT).unwrap();
        assert_eq!(count, 1);
        assert_eq!(rewritten, source.replacen("'path'", "'node:path'", 1));
        let run = |program: &str| {
            fs::write(root.path().join("case.cjs"), program).unwrap();
            Command::new("node")
                .arg("case.cjs")
                .env_remove("FORCE_COLOR")
                .env("NO_COLOR", "1")
                .current_dir(root.path())
                .output()
                .expect("real Node required")
        };
        let before = run(source);
        let after = run(&rewritten);
        assert!(before.status.success(), "{:?}", before.stderr);
        assert!(after.status.success(), "{:?}", after.stderr);
        assert_eq!(before.stdout, expected.as_bytes());
        assert_eq!(before.stdout, after.stdout);
        assert_eq!(before.stderr, after.stderr);
    }

    #[test]
    fn real_node_multiline_static_dynamic_and_reexport_outputs_remain_equal() {
        let root = tempfile::tempdir().unwrap();
        let source = "import {\n basename\n} from 'path';\nexport {\n sep\n} from 'path';\nconst os=await import(\n'os'\n);\nconsole.log(basename('/a/b'), typeof os.platform);\n";
        let before = execute(root.path(), source);
        let rewritten = rewrite_esm(source);
        assert_eq!(rewritten.rewrite_count, 3, "{rewritten:?}");
        let after = execute(root.path(), &rewritten.rewritten_content);
        assert!(before.status.success(), "{:?}", before.stderr);
        assert!(after.status.success(), "{:?}", after.stderr);
        assert_eq!(before.stdout, after.stdout);
        assert_eq!(before.stderr, after.stderr);
    }

    #[test]
    fn real_node_preserves_import_text_in_multiline_template_output() {
        let root = tempfile::tempdir().unwrap();
        let source = "import fs from 'fs';\nconsole.log(`literal\nimport path from 'path';\nend`,typeof fs.readFile);";
        let before = execute(root.path(), source);
        let rewritten = rewrite_esm(source);
        assert_eq!(rewritten.rewrite_count, 1);
        let after = execute(root.path(), &rewritten.rewritten_content);
        assert!(before.status.success() && after.status.success());
        assert_eq!(before.stdout, after.stdout);
        assert_eq!(before.stderr, after.stderr);
    }

    #[test]
    fn real_node_still_resolves_user_package_with_builtin_named_subpath() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("node_modules/fs")).unwrap();
        fs::write(
            root.path().join("node_modules/fs/package.json"),
            r#"{"name":"fs","type":"module","exports":{"./custom":"./custom.mjs"}}"#,
        )
        .unwrap();
        fs::write(
            root.path().join("node_modules/fs/custom.mjs"),
            "export default 'user-package';",
        )
        .unwrap();
        let source = "import custom from 'fs/custom';import {basename} from 'path';console.log(custom,basename('/a/b'));";
        let rewritten = rewrite_esm(source);
        assert_eq!(rewritten.rewrite_count, 1);
        let before = execute(root.path(), source);
        let after = execute(root.path(), &rewritten.rewritten_content);
        assert!(before.status.success(), "{:?}", before.stderr);
        assert!(after.status.success(), "{:?}", after.stderr);
        assert_eq!(before.stdout, after.stdout);
        assert_eq!(before.stderr, after.stderr);
    }

    #[test]
    fn type_only_imports_inline_types_and_reexports_keep_annotations() {
        changed_with(
            "import type { Stats } from 'fs';\nimport { basename, type PlatformPath } from 'path';\nexport type { Stats as FileStats } from 'fs';\ninterface Request {path:string; stat?:Stats}\nconst choose = <T extends Request>(x:T):string => basename(x.path);\n",
            "import type { Stats } from 'node:fs';\nimport { basename, type PlatformPath } from 'node:path';\nexport type { Stats as FileStats } from 'node:fs';\ninterface Request {path:string; stat?:Stats}\nconst choose = <T extends Request>(x:T):string => basename(x.path);\n",
            3,
            Syntax::TypeScript,
        );
    }

    #[test]
    fn type_import_expressions_and_typed_dynamic_imports_are_normalized() {
        changed_with(
            "type Stat = import('fs').Stats;\nconst load = async ():Promise<typeof import('path')> => import('path');",
            "type Stat = import('node:fs').Stats;\nconst load = async ():Promise<typeof import('node:path')> => import('node:path');",
            3,
            Syntax::TypeScript,
        );
    }

    #[test]
    fn tsx_preserves_jsx_text_attributes_satisfies_and_type_parameters() {
        changed_with(
            "import {sep} from 'path';type Props={name:string};const props={name:'fs'} satisfies Props;const view=<span title='path'>{sep} fs</span>;const id=<T,>(x:T):T=>x;",
            "import {sep} from 'node:path';type Props={name:string};const props={name:'fs'} satisfies Props;const view=<span title='path'>{sep} fs</span>;const id=<T,>(x:T):T=>x;",
            1,
            Syntax::Tsx,
        );
    }

    #[test]
    fn typed_sources_keep_hashbang_unicode_crlf_and_literal_types() {
        changed_with(
            "#!/usr/bin/env node\r\n// π\r\nimport type {Stats} from 'fs';\r\ntype Name='fs'|'path';const n:number=42;const t=`import('fs')`;",
            "#!/usr/bin/env node\r\n// π\r\nimport type {Stats} from 'node:fs';\r\ntype Name='fs'|'path';const n:number=42;const t=`import('fs')`;",
            1,
            Syntax::TypeScript,
        );
    }

    #[test]
    fn typescript_interop_and_ambient_modules_cannot_hide_partial_rewrites() {
        for suffix in [
            "import os = require('os');",
            "export = fs;",
            "declare module 'fs' { export const replacement:number; }",
            "const x:number=1;const os=require('os');",
            "const x:number=1;module.exports=x;",
        ] {
            let source = format!("import fs from 'fs';{suffix}");
            let result = rewrite_typescript(&source, false);
            assert_eq!(result.rewritten_content, source, "{result:?}");
            assert_eq!(result.rewrite_count, 0, "{result:?}");
            assert!(!result.manual_findings.is_empty(), "{result:?}");
        }
    }

    #[test]
    fn typed_computed_escaped_and_malformed_imports_keep_the_entire_original() {
        for suffix in [
            "const x:string='fs';import(x);",
            "type T=import('f\\uD800').Stats;",
            "const x:string='fs';import(`${x}`);",
            "interface X {value:}",
        ] {
            let source = format!("import path from 'path';{suffix}");
            let result = rewrite_typescript(&source, false);
            assert_eq!(result.rewrite_count, 0, "{result:?}");
            assert_eq!(result.rewritten_content, source);
            assert!(!result.manual_findings.is_empty());
        }
    }

    #[test]
    fn typed_package_subpaths_and_prefix_only_names_are_not_builtin_aliases() {
        changed_with(
            "import type {T} from 'fs/custom';import type {Test} from 'test';type Item={t:T};export type {Sql} from 'sqlite';",
            "import type {T} from 'fs/custom';import type {Test} from 'test';type Item={t:T};export type {Sql} from 'sqlite';",
            0,
            Syntax::TypeScript,
        );
    }

    #[test]
    fn real_node_executes_original_and_rewritten_typescript_without_transpiler_rewrites() {
        let root = tempfile::tempdir().unwrap();
        let source = "import type {Stats} from 'fs';import {basename} from 'path';interface Request{path:string;stat?:Stats}const request:Request={path:'/tmp/42'};console.log(basename(request.path));";
        let rewrite = rewrite_typescript(source, false);
        assert_eq!(rewrite.rewrite_count, 2, "{rewrite:?}");
        let execute = |text: &str| {
            fs::write(root.path().join("case.mts"), text).unwrap();
            let output = Command::new("node")
                .args(["--experimental-strip-types", "case.mts"])
                .env("NODE_NO_WARNINGS", "1")
                .env_remove("FORCE_COLOR")
                .env("NO_COLOR", "1")
                .current_dir(root.path())
                .output()
                .unwrap();
            if !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("ERR_NO_TYPESCRIPT")
            {
                return Command::new("bun")
                    .arg("case.mts")
                    .env_remove("FORCE_COLOR")
                    .env("NO_COLOR", "1")
                    .current_dir(root.path())
                    .output()
                    .unwrap();
            }
            output
        };
        let before = execute(source);
        let after = execute(&rewrite.rewritten_content);
        assert!(before.status.success(), "{:?}", before.stderr);
        assert!(after.status.success(), "{:?}", after.stderr);
        assert_eq!(before.stdout, b"42\n");
        assert_eq!(before.stdout, after.stdout);
        assert_eq!(before.stderr, after.stderr);
    }

    #[test]
    fn typeless_ancestor_stack_matches_esm_and_ambiguity_rules() {
        let dl = Instant::now() + REWRITE_TIMEOUT;
        // Nested async arrow expression body & async function body: await is NOT top-level!
        let (is_esm, rw) = rewrite_typeless_js(
            "const fs = require('fs'); const f = async () => await Promise.resolve(1); async function g() { for await (const x of []) {} } module.exports = { fs, f, g };",
            dl,
        )
        .unwrap();
        assert!(!is_esm);
        assert_eq!(rw.rewrite_count, 1);
        assert!(rw.rewritten_content.contains("require('node:fs')"));

        // Nested lexical `require` inside a function is NOT top-level lexical wrapper shadowing
        let nested_src = "const h = () => { const require = 1; return require; };";
        let nested_tree = source_syntax::parse(nested_src, Syntax::JavaScript, dl).unwrap();
        assert_eq!(
            typeless_source_requires_esm(nested_src, &nested_tree, dl),
            Ok(false)
        );

        // Top-level await & top-level for-await must remain ambiguous (manual review)
        assert!(rewrite_typeless_js("await Promise.resolve(1);", dl).is_err());
        assert!(rewrite_typeless_js("for await (const x of []) {}", dl).is_err());

        // Top-level lexical redeclaration of CJS wrapper bindings must remain ambiguous
        assert!(rewrite_typeless_js("const require = () => {};", dl).is_err());
        assert!(rewrite_typeless_js("const { exports } = obj;", dl).is_err());
        assert!(rewrite_typeless_js("class module {}", dl).is_err());

        // import.meta inside nested function & top-level import/export must select ESM
        let (is_esm_meta, _) =
            rewrite_typeless_js("function u() { return import.meta.url; }", dl).unwrap();
        assert!(is_esm_meta);
        let (is_esm_imp, rw_imp) =
            rewrite_typeless_js("import fs from 'fs'; export default fs;", dl).unwrap();
        assert!(is_esm_imp);
        assert_eq!(rw_imp.rewrite_count, 1);

        // Already-expired deadline must still fail closed immediately
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        assert!(rewrite_typeless_js("const x = 1;", expired).is_err());
    }
}
