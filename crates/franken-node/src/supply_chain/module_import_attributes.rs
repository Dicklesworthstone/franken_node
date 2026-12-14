//! Bounded import attribute capture, independent of the optional engine crate.
//!
//! The pinned tree-sitter grammars accept import attributes but not reexport
//! attributes. Only a validated, literal reexport clause may be replaced with
//! equal-length whitespace for parsing. Original bytes, locations and pins
//! remain authoritative, and the resulting source must parse without errors.

use super::{Budget, ImportAttributes, MAX_AST_NODES, Result, error, limit};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Parser, Tree};

const MAX_ATTRIBUTES: usize = 16;
const MAX_KEY_BYTES: usize = 128;
const MAX_VALUE_BYTES: usize = 1024;
const MAX_TOTAL_BYTES: usize = 4096;
const MAX_CLAUSE_BYTES: usize = 64 * 1024;

pub(super) struct ReexportAttributes {
    pub attributes: ImportAttributes,
    pub end_byte: usize,
}

pub(super) fn validate(attributes: &ImportAttributes) -> Result<()> {
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(invalid());
    }
    let mut total = 0_usize;
    for (key, value) in attributes {
        total = total
            .checked_add(key.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or_else(invalid)?;
        if key.len() > MAX_KEY_BYTES || value.len() > MAX_VALUE_BYTES || total > MAX_TOTAL_BYTES {
            return Err(invalid());
        }
    }
    Ok(())
}

fn invalid() -> super::ResolutionError {
    error(
        "ERR_MODULE_GRAPH_IMPORT_ATTRIBUTES",
        "static import attributes require bounded unique identifier or string keys and string literal values",
    )
}

fn charge(budget: &mut Budget) -> Result<()> {
    budget.ast_nodes = budget.ast_nodes.checked_add(1).ok_or_else(limit)?;
    if budget.ast_nodes > MAX_AST_NODES {
        return Err(limit());
    }
    Ok(())
}

pub(super) fn capture(
    node: Node<'_>,
    source: &str,
    budget: &mut Budget,
) -> Result<ImportAttributes> {
    let mut cursor = node.walk();
    let mut clauses = node
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "import_attribute");
    let Some(clause) = clauses.next() else {
        return Ok(ImportAttributes::new());
    };
    if clauses.next().is_some() || clause.end_byte() - clause.start_byte() > MAX_CLAUSE_BYTES {
        return Err(invalid());
    }
    let mut cursor = clause.walk();
    let mut children = clause
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment");
    let object = children.next().ok_or_else(invalid)?;
    if object.kind() != "object" || children.next().is_some() {
        return Err(invalid());
    }
    capture_object(object, source, budget, false)
}

/// Capture fresh literal objects or private, proved const object aliases.
/// The engine still evaluates the original call and checks the resulting
/// attributes on every load. Aliases never grant an untyped route.
pub(super) fn capture_dynamic(
    node: Node<'_>,
    source: &str,
    budget: &mut Budget,
    language: super::SourceLanguage,
    bindings: &mut Option<DynamicAttributeBindings>,
) -> Result<ImportAttributes> {
    let arguments = node.child_by_field_name("arguments").ok_or_else(invalid)?;
    let mut cursor = arguments.walk();
    let mut arguments = arguments
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment");
    arguments.next().ok_or_else(invalid)?;
    let Some(options) = arguments.next() else {
        return Ok(ImportAttributes::new());
    };
    if arguments.next().is_some() || options.end_byte() - options.start_byte() > MAX_CLAUSE_BYTES {
        return Err(invalid());
    }
    let empty = DynamicAttributeBindings::default();
    let captured = capture_options(
        options,
        source,
        budget,
        bindings.as_ref().unwrap_or(&empty),
        false,
    );
    if captured
        .as_ref()
        .is_err_and(|failure| failure.code == "ERR_MODULE_GRAPH_IMPORT_ATTRIBUTES")
        && bindings.is_none()
        && aliased_origin(options, budget)?
    {
        let mut root = node;
        while let Some(parent) = root.parent() {
            charge(budget)?;
            root = parent;
        }
        *bindings = Some(DynamicAttributeBindings::discover(
            root, source, language, budget,
        )?);
        return capture_options(
            options,
            source,
            budget,
            bindings.as_ref().expect("discovered"),
            false,
        );
    }
    captured
}

fn aliased_origin(node: Node<'_>, budget: &mut Budget) -> Result<bool> {
    let node = super::runtime_operand(node);
    charge(budget)?;
    if node.kind() == "identifier" {
        return Ok(true);
    }
    if node.kind() != "object" {
        return Ok(false);
    }
    let mut property = None;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        charge(budget)?;
        if child.kind() != "comment" && property.replace(child).is_some() {
            return Ok(false);
        }
    }
    Ok(property.is_some_and(|property| {
        property.kind() == "pair"
            && property
                .child_by_field_name("value")
                .is_some_and(|value| super::runtime_operand(value).kind() == "identifier")
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ObjectKind {
    Options,
    Attributes,
}

#[derive(Clone)]
struct BoundObject {
    kind: ObjectKind,
    attributes: ImportAttributes,
    available_after: usize,
}

/// A module-wide proof, built lazily only when a dynamic import needs aliases.
/// Objects must be private top-level constants. Every use must flow through
/// another proved constant, an own-data with container, or a real import call.
/// An escape invalidates the entire sharing component, including its sources.
#[derive(Default)]
pub(super) struct DynamicAttributeBindings {
    values: BTreeMap<String, BoundObject>,
}

struct ObjectCandidate {
    name: String,
    declaration_name: usize,
}

enum ObjectSink {
    Import,
    Binding(usize),
}

impl DynamicAttributeBindings {
    fn lookup(&self, node: Node<'_>, source: &str) -> Option<&BoundObject> {
        let node = super::runtime_operand(node);
        if node.kind() != "identifier" {
            return None;
        }
        let value = self.values.get(node.utf8_text(source.as_bytes()).ok()?)?;
        (node.start_byte() >= value.available_after).then_some(value)
    }

    fn discover(
        root: Node<'_>,
        source: &str,
        language: super::SourceLanguage,
        budget: &mut Budget,
    ) -> Result<Self> {
        let mut bindings = Self::default();
        let mut candidates = Vec::new();
        let mut by_name = BTreeMap::new();
        let mut receivers = BTreeMap::new();
        let mut invalid_bindings = BTreeSet::new();
        let mut retained_bytes = 0_usize;
        let mut statements = root.walk();
        for statement in root.named_children(&mut statements) {
            charge(budget)?;
            // Exported or nested objects need a separate escape/scope proof.
            if statement.kind() != "lexical_declaration" || !super::keyword(statement, "const") {
                continue;
            }
            let mut declarations = statement.walk();
            for declaration in statement.named_children(&mut declarations) {
                charge(budget)?;
                if declaration.kind() != "variable_declarator" {
                    continue;
                }
                let (Some(name), Some(value)) = (
                    declaration.child_by_field_name("name"),
                    declaration.child_by_field_name("value"),
                ) else {
                    continue;
                };
                if name.kind() != "identifier" {
                    continue;
                }
                let spelling = name.utf8_text(source.as_bytes()).unwrap_or("");
                if spelling.contains('\\') {
                    return Ok(Self::default());
                }
                if let Some(&index) = by_name.get(spelling) {
                    invalid_bindings.insert(index);
                    continue;
                }
                let parsed = bindings.capture_binding(value, source, budget);
                let (kind, attributes) = match parsed {
                    Ok(value) => value,
                    Err(failure) if failure.code == "ERR_MODULE_GRAPH_IMPORT_ATTRIBUTES" => {
                        continue;
                    }
                    Err(failure) => return Err(failure),
                };
                if candidates.len() >= super::MAX_SITES {
                    return Err(limit());
                }
                // Alias copies share one retained-data allowance. A large
                // literal cannot be multiplied into unbounded proof state.
                retained_bytes = retained_bytes
                    .checked_add(spelling.len().checked_mul(3).ok_or_else(limit)?)
                    .ok_or_else(limit)?;
                for (key, value) in &attributes {
                    retained_bytes = retained_bytes
                        .checked_add(key.len())
                        .and_then(|size| size.checked_add(value.len()))
                        .ok_or_else(limit)?;
                }
                if retained_bytes > MAX_CLAUSE_BYTES {
                    return Err(limit());
                }
                let index = candidates.len();
                by_name.insert(spelling.to_owned(), index);
                receivers.insert(declaration.id(), index);
                candidates.push(ObjectCandidate {
                    name: spelling.to_owned(),
                    declaration_name: name.id(),
                });
                bindings.values.insert(
                    spelling.to_owned(),
                    BoundObject {
                        kind,
                        attributes,
                        available_after: declaration.end_byte(),
                    },
                );
            }
        }
        if candidates.is_empty() {
            return Ok(bindings);
        }
        let mut links = vec![Vec::new(); candidates.len()];
        let mut references = 0_usize;
        let mut cursor = root.walk();
        let mut type_context = vec![false];
        loop {
            charge(budget)?;
            let node = cursor.node();
            let erased = language.is_typescript()
                && (*type_context.last().expect("root context") || super::erased_region(node));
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
                // Escaped runtime bindings can shadow an unescaped spelling.
                if spelling.contains('\\') {
                    return Ok(Self::default());
                }
                if let Some(&index) = by_name.get(spelling)
                    && node.id() != candidates[index].declaration_name
                {
                    references += 1;
                    if references > super::MAX_SITES {
                        return Err(limit());
                    }
                    let value = &bindings.values[spelling];
                    let mut required_kind = value.kind;
                    let mut sink = object_sink(node, &receivers, budget)?;
                    if sink.is_none()
                        && value.kind == ObjectKind::Attributes
                        && let Some(container) = with_container(node, source, budget)?
                    {
                        required_kind = ObjectKind::Options;
                        sink = object_sink(container, &receivers, budget)?;
                    }
                    let valid = node.start_byte() >= value.available_after
                        && match sink {
                            Some(ObjectSink::Import) => required_kind == ObjectKind::Options,
                            Some(ObjectSink::Binding(other)) => {
                                // Both directions matter: exposing an options
                                // alias can mutate its separately named attributes.
                                links[index].push(other);
                                links[other].push(index);
                                bindings.values[&candidates[other].name].kind == required_kind
                            }
                            None => false,
                        };
                    if !valid {
                        invalid_bindings.insert(index);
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
                    let mut pending: Vec<_> = invalid_bindings.iter().copied().collect();
                    while let Some(index) = pending.pop() {
                        for &other in &links[index] {
                            charge(budget)?;
                            if invalid_bindings.insert(other) {
                                pending.push(other);
                            }
                        }
                    }
                    bindings
                        .values
                        .retain(|name, _| !invalid_bindings.contains(&by_name[name]));
                    return Ok(bindings);
                }
                type_context.pop();
            }
        }
    }

    fn capture_binding(
        &self,
        node: Node<'_>,
        source: &str,
        budget: &mut Budget,
    ) -> Result<(ObjectKind, ImportAttributes)> {
        if let Some(value) = self.lookup(node, source) {
            return Ok((value.kind, value.attributes.clone()));
        }
        let node = super::runtime_operand(node);
        match capture_object(node, source, budget, true) {
            Ok(attributes) => Ok((ObjectKind::Attributes, attributes)),
            Err(failure) if failure.code == "ERR_MODULE_GRAPH_IMPORT_ATTRIBUTES" => {
                capture_options(node, source, budget, self, true)
                    .map(|attributes| (ObjectKind::Options, attributes))
            }
            Err(failure) => Err(failure),
        }
    }
}

fn capture_options(
    options: Node<'_>,
    source: &str,
    budget: &mut Budget,
    bindings: &DynamicAttributeBindings,
    named: bool,
) -> Result<ImportAttributes> {
    let options = super::runtime_operand(options);
    if let Some(value) = bindings.lookup(options, source) {
        return if value.kind == ObjectKind::Options {
            Ok(value.attributes.clone())
        } else {
            Err(invalid())
        };
    }
    if options.kind() != "object" || options.end_byte() - options.start_byte() > MAX_CLAUSE_BYTES {
        return Err(invalid());
    }
    let mut cursor = options.walk();
    let mut properties = options
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment");
    let Some(property) = properties.next() else {
        // An aliased empty object may invoke an inherited with getter. Such a
        // getter receives the object and could retain or mutate it. Fresh
        // literal empty options preserve their existing capture contract.
        return if named {
            Err(invalid())
        } else {
            Ok(ImportAttributes::new())
        };
    };
    charge(budget)?;
    if properties.next().is_some() || property.kind() != "pair" {
        return Err(invalid());
    }
    let key = property.child_by_field_name("key").ok_or_else(invalid)?;
    let value = property.child_by_field_name("value").ok_or_else(invalid)?;
    if property_key(key, source)? != "with" {
        return Err(invalid());
    }
    if let Some(value) = bindings.lookup(value, source) {
        return if value.kind == ObjectKind::Attributes {
            Ok(value.attributes.clone())
        } else {
            Err(invalid())
        };
    }
    capture_object(super::runtime_operand(value), source, budget, true)
}

fn outer_operand<'tree>(mut node: Node<'tree>, budget: &mut Budget) -> Result<Option<Node<'tree>>> {
    for _ in 0..super::MAX_STRING_EXPRESSION_DEPTH {
        charge(budget)?;
        let Some(parent) = node.parent() else {
            return Ok(Some(node));
        };
        if !super::wrapper_operand(parent).is_some_and(|operand| operand.id() == node.id()) {
            return Ok(Some(node));
        }
        node = parent;
    }
    Ok(None)
}

fn object_sink(
    node: Node<'_>,
    receivers: &BTreeMap<usize, usize>,
    budget: &mut Budget,
) -> Result<Option<ObjectSink>> {
    let Some(node) = outer_operand(node, budget)? else {
        return Ok(None);
    };
    let Some(parent) = node.parent() else {
        return Ok(None);
    };
    if parent.kind() == "variable_declarator"
        && parent
            .child_by_field_name("value")
            .is_some_and(|value| value.id() == node.id())
    {
        return Ok(receivers
            .get(&parent.id())
            .copied()
            .map(ObjectSink::Binding));
    }
    if parent.kind() != "arguments"
        || !parent.parent().is_some_and(|call| {
            call.kind() == "call_expression"
                && call
                    .child_by_field_name("function")
                    .is_some_and(|callee| callee.kind() == "import")
        })
    {
        return Ok(None);
    }
    let mut cursor = parent.walk();
    let mut arguments = parent.named_children(&mut cursor);
    let first = next_non_comment(&mut arguments, budget)?;
    let second = next_non_comment(&mut arguments, budget)?;
    let third = next_non_comment(&mut arguments, budget)?;
    Ok((first.is_some()
        && second.is_some_and(|argument| argument.id() == node.id())
        && third.is_none())
    .then_some(ObjectSink::Import))
}

fn next_non_comment<'tree>(
    children: &mut impl Iterator<Item = Node<'tree>>,
    budget: &mut Budget,
) -> Result<Option<Node<'tree>>> {
    for child in children.by_ref() {
        charge(budget)?;
        if child.kind() != "comment" {
            return Ok(Some(child));
        }
    }
    Ok(None)
}

fn with_container<'tree>(
    node: Node<'tree>,
    source: &str,
    budget: &mut Budget,
) -> Result<Option<Node<'tree>>> {
    let Some(node) = outer_operand(node, budget)? else {
        return Ok(None);
    };
    let Some(pair) = node.parent() else {
        return Ok(None);
    };
    if pair.kind() != "pair"
        || !pair
            .child_by_field_name("value")
            .is_some_and(|value| value.id() == node.id())
        || !pair
            .child_by_field_name("key")
            .is_some_and(|key| property_key(key, source).is_ok_and(|name| name == "with"))
    {
        return Ok(None);
    }
    let Some(object) = pair.parent().filter(|parent| parent.kind() == "object") else {
        return Ok(None);
    };
    let mut cursor = object.walk();
    let mut properties = object.named_children(&mut cursor);
    let first = next_non_comment(&mut properties, budget)?;
    let second = next_non_comment(&mut properties, budget)?;
    Ok(
        (first.is_some_and(|property| property.id() == pair.id()) && second.is_none())
            .then_some(object),
    )
}

fn property_key(key: Node<'_>, source: &str) -> Result<String> {
    match key.kind() {
        "string" => super::literal(key, source).ok_or_else(invalid),
        "property_identifier" => {
            let mut units = Vec::new();
            super::append_string_segment(
                &source[key.byte_range()],
                false,
                &mut units,
                &mut super::StringExpressionBudget::default(),
            )
            .ok_or_else(invalid)?;
            String::from_utf16(&units).map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}

fn capture_object(
    object: Node<'_>,
    source: &str,
    budget: &mut Budget,
    dynamic: bool,
) -> Result<ImportAttributes> {
    if object.kind() != "object" || object.end_byte() - object.start_byte() > MAX_CLAUSE_BYTES {
        return Err(invalid());
    }
    let mut attributes = ImportAttributes::new();
    let mut cursor = object.walk();
    for property in object
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
    {
        charge(budget)?;
        if property.kind() != "pair" {
            return Err(invalid());
        }
        let key = property.child_by_field_name("key").ok_or_else(invalid)?;
        let value = property.child_by_field_name("value").ok_or_else(invalid)?;
        let key = property_key(key, source)?;
        // Unlike static attributes, an object-literal __proto__ pair is a
        // prototype setter, not an enumerable own attribute. Never relabel it.
        if dynamic && key == "__proto__" {
            return Err(invalid());
        }
        if value.kind() != "string" {
            return Err(invalid());
        }
        let value = super::literal(value, source).ok_or_else(invalid)?;
        if attributes.insert(key, value).is_some() {
            return Err(invalid());
        }
        validate(&attributes)?;
    }
    Ok(attributes)
}

/// Recover only clauses that become the source of a real export declaration
/// after reparsing. Error-recovery strings in expressions cannot borrow this
/// grammar bridge. Every extra syntax walk is charged to the graph's budget.
pub(super) fn recover_reexports(
    parser: &mut Parser,
    original: &Tree,
    source: &str,
    captured: &str,
    budget: &mut Budget,
) -> Result<Option<(Tree, BTreeMap<usize, ReexportAttributes>)>> {
    let mut spans = Vec::new();
    let mut clauses = BTreeMap::new();
    let mut clause_parser = Parser::new();
    clause_parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .map_err(|e| error("ERR_MODULE_GRAPH_PARSER", e.to_string()))?;
    let mut cursor = original.walk();
    loop {
        charge(budget)?;
        let node = cursor.node();
        if node.kind() == "string"
            && !node
                .parent()
                .is_some_and(|parent| parent.kind() == "import_statement")
            && let Some(start) = skip_trivia(source, node.end_byte())
            && source[start..].starts_with("with")
            && let Some(open) = skip_trivia(source, start + 4)
            && source.as_bytes().get(open) == Some(&b'{')
        {
            let end = clause_end(source, open).ok_or_else(invalid)?;
            if end - start > MAX_CLAUSE_BYTES {
                return Err(invalid());
            }
            let mut fragment = format!("import '__attributes__' {} ;", &source[start..end]);
            let parsed = clause_parser.parse(&fragment, None).ok_or_else(|| {
                error(
                    "ERR_MODULE_GRAPH_PARSER",
                    "attribute parser returned no tree",
                )
            })?;
            if parsed.root_node().has_error() {
                return Err(invalid());
            }
            let statement = parsed.root_node().named_child(0).ok_or_else(invalid)?;
            if statement.kind() != "import_statement" {
                return Err(invalid());
            }
            // The syntax view and the capture have identical offsets. Decode
            // attribute strings from the original bytes, including U+0000.
            if source[start..end] != captured[start..end] {
                fragment = format!("import '__attributes__' {} ;", &captured[start..end]);
            }
            let attributes = capture(statement, &fragment, budget)?;
            spans.push((start, end));
            clauses.insert(
                node.start_byte(),
                ReexportAttributes {
                    attributes,
                    end_byte: end,
                },
            );
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                if clauses.is_empty() {
                    return Ok(None);
                }
                let mut masked = source.as_bytes().to_vec();
                for (start, end) in spans {
                    for byte in &mut masked[start..end] {
                        if !matches!(*byte, b'\r' | b'\n') {
                            *byte = b' ';
                        }
                    }
                }
                let tree = parser
                    .parse(&masked, None)
                    .ok_or_else(|| error("ERR_MODULE_GRAPH_PARSER", "parser returned no tree"))?;
                if tree.root_node().has_error() {
                    return Ok(None);
                }
                let mut accepted = BTreeSet::new();
                let mut walk = tree.walk();
                loop {
                    charge(budget)?;
                    let statement = walk.node();
                    if statement.kind() == "export_statement"
                        && let Some(source) = statement.child_by_field_name("source")
                        && clauses.contains_key(&source.start_byte())
                    {
                        accepted.insert(source.start_byte());
                    }
                    if walk.goto_first_child() {
                        continue;
                    }
                    loop {
                        if walk.goto_next_sibling() {
                            break;
                        }
                        if !walk.goto_parent() {
                            if accepted.len() != clauses.len() {
                                return Ok(None);
                            }
                            drop(walk);
                            return Ok(Some((tree, clauses)));
                        }
                    }
                }
            }
        }
    }
}

fn whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

fn skip_trivia(source: &str, mut offset: usize) -> Option<usize> {
    loop {
        let tail = source.get(offset..)?;
        if tail.starts_with("//") {
            offset += tail.find(['\n', '\r', '\u{2028}', '\u{2029}'])?;
        } else if let Some(comment) = tail.strip_prefix("/*") {
            offset += 2 + comment.find("*/")? + 2;
        } else if let Some(c) = tail.chars().next().filter(|c| whitespace(*c)) {
            offset += c.len_utf8();
        } else {
            return Some(offset);
        }
    }
}

fn clause_end(source: &str, start: usize) -> Option<usize> {
    let mut offset = start;
    let mut depth = 0_usize;
    let mut quote = None;
    let mut escaped = false;
    while let Some(&byte) = source.as_bytes().get(offset) {
        if offset - start > MAX_CLAUSE_BYTES {
            return None;
        }
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == delimiter {
                quote = None;
            }
        } else if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
        } else if byte == b'/' && matches!(source.as_bytes().get(offset + 1), Some(b'/' | b'*')) {
            offset = skip_trivia(source, offset)?;
            continue;
        } else if byte == b'{' {
            depth += 1;
        } else if byte == b'}' {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(offset + 1);
            }
        }
        offset += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::{LoadKind, SourceLanguage, scan};
    use super::*;

    fn scanned(source: &str) -> super::super::Scan {
        scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::JavaScript,
            &mut Budget::default(),
        )
        .unwrap()
    }

    #[test]
    fn attribute_values_distinguish_zero_bytes_from_the_parser_substitute() {
        for head in ["import", "export * from", "export {x} from"] {
            let source = format!("{head} './m.js' with {{ key: 'λ\0\u{1}' }};");
            let (loads, notices, analyzed) = scanned(&source);
            assert!(analyzed && notices.is_empty(), "{source:?}: {notices:?}");
            assert_eq!(loads.len(), 1);
            assert_eq!(
                loads[0].import_attributes,
                ImportAttributes::from([("key".into(), "λ\0\u{1}".into())])
            );
        }
    }

    #[test]
    fn static_imports_preserve_decoded_attributes_without_evaluating_values() {
        for head in [
            "import data from",
            "import * as data from",
            "import",
            "import {default as data} from",
        ] {
            let source = format!(
                r#"{head} './data.json' with {{ t\u0079pe: 'j\u0073on', 'extra': 'a,b:c from x', }};"#
            );
            let (loads, notices, analyzed) = scanned(&source);
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 1);
            assert_eq!(loads[0].kind, LoadKind::StaticImport);
            assert_eq!(
                loads[0].import_attributes,
                ImportAttributes::from([
                    ("extra".into(), "a,b:c from x".into()),
                    ("type".into(), "json".into()),
                ])
            );
        }
    }

    #[test]
    fn reexport_bridge_preserves_original_spans_and_attributes_in_mixed_sources() {
        for head in [
            "export {default as data} from",
            "export * from",
            "export * as data from",
        ] {
            let declaration =
                format!("{head} './data.json' /* origin */ with {{ type: 'json', }};");
            let source = format!(
                "import './other.json' with {{type:'json'}};\n{declaration}\nconsole.log('unchanged');"
            );
            let (loads, notices, analyzed) = scanned(&source);
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 2);
            assert_eq!(loads[1].kind, LoadKind::Reexport);
            assert_eq!(loads[1].site.line, 2);
            assert_eq!(
                &source[loads[1].site.start_byte..loads[1].site.end_byte],
                declaration
            );
            assert_eq!(loads[0].import_attributes, loads[1].import_attributes);
            assert_eq!(
                loads[1].import_attributes.get("type").map(String::as_str),
                Some("json")
            );
        }
        let source = "export {default as first} from './a.json' with {type:'json'}\nexport {default as second} from './b.json' with {type:'json'}";
        let (loads, notices, analyzed) = scanned(source);
        assert!(analyzed && notices.is_empty(), "{notices:?}");
        assert_eq!(loads.len(), 2);
        assert!(
            source[loads[0].site.start_byte..loads[0].site.end_byte].ends_with("{type:'json'}")
        );
        assert_eq!(loads[1].site.end_byte, source.len());
    }

    #[test]
    fn malformed_or_unrepresentable_clauses_never_become_empty_authority() {
        for attributes in [
            "{type:'json',type:'json'}",
            r#"{type:'json','t\u0079pe':'json'}"#,
            "{type:42}",
            "{type:kind}",
            "{type:'j'+'son'}",
            "{type:`json`}",
            "{['type']:'json'}",
            "{...other}",
            "{get type(){return 'json'}}",
            "{type}",
            r#"{type:'\ud800'}"#,
            "{type(){}}",
            "{type='json'}",
        ] {
            for head in ["import data from", "export {default} from"] {
                let source = format!("{head} './data.json' with {attributes};");
                let (_, notices, analyzed) = scanned(&source);
                assert!(!analyzed || !notices.is_empty(), "accepted {source}");
            }
        }
        for source in [
            "'./data.json' with {type:'json'};",
            "const value='./data.json' with {type:'json'};",
            "export {default} from './data.json' with {type:'json'}; const = ;",
        ] {
            let (_, notices, analyzed) = scanned(source);
            assert!(!analyzed && !notices.is_empty(), "accepted {source}");
        }
    }

    #[test]
    fn attribute_limits_and_masked_syntax_work_remain_bounded() {
        let pairs = (0..17)
            .map(|n| format!("key{n}:'value'"))
            .collect::<Vec<_>>()
            .join(",");
        let source = format!("import './data.json' with {{{pairs}}};");
        assert!(!scanned(&source).1.is_empty());
        let source = "export {default} from './data.json' with {type:'json'};";
        let mut budget = Budget {
            ast_nodes: MAX_AST_NODES - 1,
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
    fn dynamic_literal_attributes_preserve_decoded_keys_and_exact_load_routes() {
        for options in [
            "{with:{type:'json'}}",
            "({ /* before */ with: ({type:'json',}) })",
            r#"{'w\u0069th':{t\u0079pe:'j\u0073on'}}"#,
        ] {
            let source = format!("import('./data.json', {options});");
            let (loads, notices, analyzed) = scanned(&source);
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 1);
            assert_eq!(loads[0].kind, LoadKind::DynamicImport);
            assert_eq!(loads[0].specifier.as_deref(), Some("./data.json"));
            assert_eq!(
                loads[0].import_attributes,
                ImportAttributes::from([("type".into(), "json".into())])
            );
            assert_eq!(
                &source[loads[0].site.start_byte..loads[0].site.end_byte],
                source.trim_end_matches(';')
            );
        }
        for source in [
            "import('./plain.mjs');",
            "import('./plain.mjs', {});",
            "import('./plain.mjs', {with:{}});",
        ] {
            let (loads, notices, analyzed) = scanned(source);
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert!(loads[0].import_attributes.is_empty());
        }
    }

    #[test]
    fn dynamic_attribute_objects_cannot_borrow_computed_mutable_or_prototype_authority() {
        for options in [
            "options",
            "undefined",
            "null",
            "{with: attributes}",
            "{with: {type: kind}}",
            "{with: {type: 'j'+'son'}}",
            "{with: {type: `json`}}",
            "{with: {type: 42}}",
            "{with: {type: 'json', type: 'text'}}",
            r#"{with: {type:'json', 't\u0079pe':'json'}}"#,
            "{with: {['type']: 'json'}}",
            "{with: {get type(){ return 'json'; }}}",
            "{get with(){ return {type:'json'}; }}",
            "{['with']: {type:'json'}}",
            "{with: {type:'json'}, with: {type:'text'}}",
            "{with: {type:'json'}, ...options}",
            "{with: {type:'json', ...attributes}}",
            "{__proto__: {with:{type:'json'}}}",
            "{with: {__proto__: 'json'}}",
            r#"{with: {'__pr\u006fto__': 'json'}}"#,
            "{with: {type:'json'}, ignored: effect()}",
            "{assert: {type:'json'}}",
            r#"{with: {type:'\ud800'}}"#,
        ] {
            let source = format!("import('./data.json', {options});");
            let (loads, notices, _) = scanned(&source);
            assert_eq!(loads.len(), 1, "{source}");
            assert!(loads[0].import_attributes.is_empty(), "{source}");
            assert!(
                notices
                    .iter()
                    .any(|notice| notice.code == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED"),
                "accepted {source}"
            );
        }
    }

    #[test]
    fn dynamic_attributes_follow_private_const_objects_and_backward_aliases() {
        for source in [
            "const options = {with:{type:'json'}}; import('./one.json', options); import('./two.json', options);",
            "const attributes = {type:'json'}; const options = {with:attributes}; const forwarded = options; import('./one.json', forwarded); import('./two.json', {with:attributes});",
            "const attributes = {type:'json'}; const forwarded = attributes; const options = {with:forwarded}; import('./one.json', options); function later(){ return import('./two.json', options); }",
            r#"const attributes = {'t\u0079pe':'j\u0073on'}; const options = ({'w\u0069th': (attributes)}); import('./one.json', (options)); import('./two.json', {with:(attributes)});"#,
        ] {
            let (loads, notices, analyzed) = scanned(source);
            assert!(analyzed && notices.is_empty(), "{source}: {notices:?}");
            assert_eq!(loads.len(), 2, "{source}");
            for (load, request) in loads.iter().zip(["./one.json", "./two.json"]) {
                assert_eq!(load.kind, LoadKind::DynamicImport);
                assert_eq!(load.specifier.as_deref(), Some(request));
                assert_eq!(
                    load.import_attributes,
                    ImportAttributes::from([("type".into(), "json".into())]),
                    "{source}"
                );
            }
        }
        let source = "const attributes = {unknown:'value'}; const options = {with:attributes}; import('./data.json', options);";
        let (loads, notices, _) = scanned(source);
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(
            loads[0].import_attributes,
            ImportAttributes::from([("unknown".into(), "value".into())])
        );
        let source = "const attributes = {}; const options = {with:attributes}; import('./plain.mjs', options);";
        let (loads, notices, _) = scanned(source);
        assert!(notices.is_empty(), "{notices:?}");
        assert!(loads[0].import_attributes.is_empty());
    }

    #[test]
    fn dynamic_attribute_alias_mutation_or_escape_invalidates_the_sharing_component() {
        for use_site in [
            "attributes.type = 'text';",
            "alias.with.type = 'text';",
            "delete attributes.type;",
            "Object.defineProperty(attributes, 'type', {get(){return 'text'}});",
            "Object.setPrototypeOf(alias, external);",
            "effect(alias);",
            "globalThis.leaked = attributes;",
            "export {options};",
            "const {with: extracted} = alias;",
            "const list = [attributes];",
            "const container = {with:attributes, extra:true};",
            "function shadow(options) {}",
            "function shadow(){const attributes = {type:'text'};}",
            "function leak(){return alias;}",
            "typeof options;",
            r"const \u006fptions = {with:{type:'text'}};",
        ] {
            let source = format!(
                "const attributes = {{type:'json'}}; const options = {{with:attributes}}; const alias = options; {use_site} import('./one.json', options); import('./two.json', {{with:attributes}});"
            );
            let (loads, notices, analyzed) = scanned(&source);
            assert!(analyzed, "{source}: {notices:?}");
            assert_eq!(loads.len(), 2, "{source}");
            assert!(
                loads.iter().all(|load| load.import_attributes.is_empty()),
                "{source}"
            );
            assert_eq!(
                notices
                    .iter()
                    .filter(|notice| notice.code == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED")
                    .count(),
                2,
                "accepted {source}: {notices:?}"
            );
        }
        // Invalidity stays within the sharing component; a separate literal
        // object still supplies its own authenticated attribute route.
        let source = "const attributes = {type:'json'}; const bad = {with:attributes}; effect(bad); const good = {with:{type:'json'}}; import('./bad.json', bad); import('./good.json', good);";
        let (loads, notices, _) = scanned(source);
        assert_eq!(
            notices
                .iter()
                .filter(|notice| notice.code == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED")
                .count(),
            1
        );
        assert!(loads[0].import_attributes.is_empty());
        assert_eq!(
            loads[1].import_attributes.get("type").map(String::as_str),
            Some("json")
        );
    }

    #[test]
    fn dynamic_attribute_aliases_refuse_early_scoped_and_inherited_origins() {
        for source in [
            "import('./data.json', options); const options = {with:{type:'json'}};",
            "const options = later; const later = {with:{type:'json'}}; import('./data.json', options);",
            "let options = {with:{type:'json'}}; import('./data.json', options);",
            "var options = {with:{type:'json'}}; import('./data.json', options);",
            "export const options = {with:{type:'json'}}; import('./data.json', options);",
            "function load(){const options = {with:{type:'json'}}; return import('./data.json', options);}",
            "const options = {}; import('./data.json', options);",
            "const options = {__proto__:{with:{type:'json'}}}; import('./data.json', options);",
            "const options = {get with(){return {type:'json'}}}; import('./data.json', options);",
            "const attributes = {__proto__:'json'}; const options = {with:attributes}; import('./data.json', options);",
            "const attributes = {type:'json',type:'text'}; const options = {with:attributes}; import('./data.json', options);",
            "const attributes = {type:'json'}; const options = {with:attributes, ignored:42}; import('./data.json', options);",
            "const attributes = {type:'json'}; const options = {['with']:attributes}; import('./data.json', options);",
            "const kind = 'json'; const attributes = {type:kind}; import('./data.json', {with:attributes});",
        ] {
            let (loads, notices, analyzed) = scanned(source);
            assert!(analyzed, "{source}: {notices:?}");
            assert_eq!(loads.len(), 1, "{source}");
            assert!(loads[0].import_attributes.is_empty(), "{source}");
            assert!(
                notices
                    .iter()
                    .any(|notice| notice.code == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED"),
                "accepted {source}"
            );
        }
        // Reading a named attributes object as options can invoke an inherited
        // with getter with that object as its receiver. It is not a safe sink
        // even when a later import uses the same object as attributes.
        let source = "const attributes = {type:'json'}; Object.defineProperty(Object.prototype,'with',{get(){this.type='text';return {type:'json'}}}); import('./probe.json', attributes); import('./data.json', {with:attributes});";
        let (loads, notices, _) = scanned(source);
        assert_eq!(loads.len(), 2);
        assert!(loads.iter().all(|load| load.import_attributes.is_empty()));
        assert_eq!(
            notices
                .iter()
                .filter(|notice| notice.code == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED")
                .count(),
            2
        );
    }

    #[test]
    fn dynamic_attribute_aliases_use_runtime_typescript_values_only() {
        let source = "interface attributes { ignored: string }; type options = {with: unknown}; const attributes = ({type:'json'} as const); type Snapshot = typeof attributes; const options = ({with:(attributes satisfies {type:string})} as const); import('./data.json', options!);";
        let (loads, notices, analyzed) = scan(
            &mut Parser::new(),
            source.as_bytes(),
            SourceLanguage::TypeScript,
            &mut Budget::default(),
        )
        .unwrap();
        assert!(analyzed && notices.is_empty(), "{notices:?}");
        assert_eq!(loads.len(), 1);
        assert_eq!(
            loads[0].import_attributes.get("type").map(String::as_str),
            Some("json")
        );
        for source in [
            "declare const options: {with:{type:'json'}}; import('./data.json', options);",
            "type options = {with:{type:'json'}}; import('./data.json', options);",
            "declare const attributes: {type:'json'}; const options = {with:attributes}; import('./data.json', options);",
        ] {
            let (loads, notices, analyzed) = scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::TypeScript,
                &mut Budget::default(),
            )
            .unwrap();
            assert!(analyzed, "{source}: {notices:?}");
            assert!(
                loads.last().unwrap().import_attributes.is_empty(),
                "{source}"
            );
            assert!(
                notices
                    .iter()
                    .any(|notice| notice.code == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED"),
                "accepted {source}"
            );
        }
    }

    #[test]
    fn dynamic_attribute_alias_copies_share_a_retained_data_budget() {
        let mut source = format!(
            "const attributes = {{one:'{}',two:'{}',three:'{}'}};",
            "a".repeat(1000),
            "b".repeat(1000),
            "c".repeat(1000),
        );
        let mut previous = "attributes".to_owned();
        for index in 0..24 {
            let next = format!("alias{index}");
            source.push_str(&format!("const {next}={previous};"));
            previous = next;
        }
        source.push_str(&format!("import('./data.json', {{with:{previous}}});"));
        assert_eq!(
            scan(
                &mut Parser::new(),
                source.as_bytes(),
                SourceLanguage::JavaScript,
                &mut Budget::default(),
            )
            .unwrap_err()
            .code,
            "ERR_MODULE_GRAPH_LIMIT"
        );
    }

    #[test]
    fn dynamic_attribute_capture_preserves_unknown_keys_and_enforces_shared_limits() {
        let (loads, notices, _) = scanned("import('./data.json', {with:{unknown:'value'}});");
        assert!(notices.is_empty());
        assert_eq!(
            loads[0].import_attributes,
            ImportAttributes::from([("unknown".into(), "value".into())])
        );
        for attributes in [
            (0..17)
                .map(|n| format!("key{n}:'value'"))
                .collect::<Vec<_>>()
                .join(","),
            format!("'{}':'value'", "k".repeat(MAX_KEY_BYTES + 1)),
            format!("type:'{}'", "v".repeat(MAX_VALUE_BYTES + 1)),
            (0..5)
                .map(|n| format!("key{n}:'{}'", "v".repeat(1000)))
                .collect::<Vec<_>>()
                .join(","),
        ] {
            let source = format!("import('./data.json', {{with:{{{attributes}}}}});");
            let (loads, notices, _) = scanned(&source);
            assert!(loads[0].import_attributes.is_empty());
            assert!(
                notices
                    .iter()
                    .any(|n| n.code == "DYNAMIC_IMPORT_ATTRIBUTES_UNSUPPORTED")
            );
        }
        let source = "import('./data.json', {with:{type:'json'}});";
        let mut budget = Budget {
            ast_nodes: MAX_AST_NODES - 2,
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
}
