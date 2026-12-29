//! RFC 5261 XML Patch (moxml/canon#410).
//!
//! `generate` emits an XML diff document: a `<diff>` element whose
//! children are `<add>`, `<replace>` and `<remove>` operations. The
//! `sel` attribute of each operation is an XPath selector rooted at
//! the document root, built from child steps with positional
//! predicates (`name[2]`), attribute steps (`@name`), and the
//! `text()`, `comment()` and `processing-instruction()` node tests.
//! Namespaced names in selectors use prefixes declared on the `<diff>`
//! element.
//!
//! `apply` parses a private copy of the target document and applies the
//! operations in document order, returning the patched document in
//! canon's canonical XML form (C14N 1.1). The input string is never
//! mutated.
//!
//! The round-trip guarantee: `apply(a, generate(a, b))` is
//! canon-equivalent to `b` for every well-formed pair, and
//! `generate(a, a)` is an empty `<diff/>`.
//!
//! Example:
//! ```
//! use canon_rs::patch;
//!
//! let diff = patch::xml::generate("<doc><a>1</a></doc>", "<doc><a>2</a></doc>")?;
//! assert_eq!(diff, "<diff>\n  <replace sel=\"doc/a/text()[1]\">2</replace>\n</diff>");
//! let patched = patch::xml::apply("<doc><a>1</a></doc>", &diff)?;
//! assert_eq!(patched, "<doc><a>2</a></doc>");
//! # Ok::<(), canon_rs::Error>(())
//! ```

use std::collections::BTreeMap;

use leptris::{Document, Element as LeptrisElement, Node as LeptrisNode, NodeKind, ParseOptions};

use super::{patch_error, Result};
use crate::error::Error;

const DIFF_NAME: &str = "diff";
const OPERATIONS: [&str; 3] = ["add", "replace", "remove"];
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const FRAGMENT_WRAPPER: &str = "__canon_patch_fragment__";

type NodeId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Element,
    Text,
    CData,
    Comment,
    Pi,
}

#[derive(Debug, Clone)]
struct Attribute {
    /// Qualified name as spelled (`x:k` or `k`; `set_attribute` uses
    /// the qualified spelling).
    name: String,
    /// Local name.
    local: String,
    /// Prefix as spelled (`None` when unprefixed).
    prefix: Option<String>,
    /// Resolved namespace URI (`None` when no namespace).
    namespace: Option<String>,
    value: String,
}

#[derive(Debug, Clone)]
struct NsDecl {
    /// `None` for the default namespace (`xmlns="..."`).
    prefix: Option<String>,
    uri: String,
}

#[derive(Debug, Clone)]
struct XNode {
    kind: Kind,
    /// Element local name; PI target for processing instructions.
    name: String,
    prefix: Option<String>,
    namespace: Option<String>,
    declarations: Vec<NsDecl>,
    attributes: Vec<Attribute>,
    /// Text/CData/Comment content; PI data.
    content: String,
    children: Vec<NodeId>,
    parent: Option<NodeId>,
}

/// A private DOM built from a leptris parse. Nodes live in an arena so
/// identity is the node id — selectors and sibling walks compare ids,
/// and every mutation is an ordinary Vec splice.
#[derive(Debug, Default)]
struct Arena {
    nodes: Vec<XNode>,
    /// Document-level children in document order (prolog comments and
    /// processing instructions, the root element, epilog nodes).
    doc_children: Vec<NodeId>,
}

impl Arena {
    fn root(&self) -> Option<NodeId> {
        self.doc_children
            .iter()
            .copied()
            .find(|&id| self.nodes[id].kind == Kind::Element)
    }

    fn push_leaf(&mut self, kind: Kind, content: String) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(XNode {
            kind,
            name: String::new(),
            prefix: None,
            namespace: None,
            declarations: Vec::new(),
            attributes: Vec::new(),
            content,
            children: Vec::new(),
            parent: None,
        });
        id
    }

    fn extract_node(&mut self, node: &LeptrisNode<'_>) -> Result<Option<NodeId>> {
        match node.kind() {
            NodeKind::Element => {
                let Some(element) = node.element() else {
                    return Ok(None);
                };
                Ok(Some(self.extract_element(&element)?))
            }
            NodeKind::Text => Ok(Some(
                self.push_leaf(Kind::Text, node.text().unwrap_or("").to_string()),
            )),
            NodeKind::CData => Ok(Some(
                self.push_leaf(Kind::CData, node.text().unwrap_or("").to_string()),
            )),
            NodeKind::Comment => Ok(Some(
                self.push_leaf(Kind::Comment, node.text().unwrap_or("").to_string()),
            )),
            NodeKind::Pi => {
                let target = node.pi_target().unwrap_or("").to_string();
                let data = node.text().unwrap_or("").to_string();
                let id = self.push_leaf(Kind::Pi, data);
                self.nodes[id].name = target;
                Ok(Some(id))
            }
            _ => Ok(None),
        }
    }

    fn extract_element(&mut self, element: &LeptrisElement<'_>) -> Result<NodeId> {
        let declarations = element
            .namespace_declarations()
            .into_iter()
            .map(|declaration| NsDecl {
                prefix: normalize_name(declaration.prefix),
                uri: declaration.uri.to_string(),
            })
            .collect();
        let attributes = element
            .attribute_rows()
            .map_err(|error| Error::XmlParse(error.to_string()))?
            .into_iter()
            .map(|row| {
                let prefix = row.prefix.filter(|prefix| !prefix.is_empty());
                let namespace = row.namespace.filter(|uri| !uri.is_empty());
                let local = match &prefix {
                    Some(prefix) => row
                        .name
                        .strip_prefix(&format!("{prefix}:"))
                        .map_or_else(|| local_name_from(&row.name), str::to_string),
                    None => local_name_from(&row.name),
                };
                Attribute {
                    name: row.name,
                    local,
                    prefix,
                    namespace,
                    value: row.value,
                }
            })
            .collect();
        let id = self.nodes.len();
        self.nodes.push(XNode {
            kind: Kind::Element,
            name: element.name().to_string(),
            prefix: normalize_name(element.prefix()),
            namespace: normalize_name(element.namespace_uri()),
            declarations,
            attributes,
            content: String::new(),
            children: Vec::new(),
            parent: None,
        });
        let mut children = Vec::new();
        for child in element.child_nodes() {
            if let Some(child_id) = self.extract_node(&child)? {
                self.nodes[child_id].parent = Some(id);
                children.push(child_id);
            }
        }
        self.nodes[id].children = children;
        Ok(id)
    }

    fn detach(&mut self, id: NodeId) {
        if let Some(parent) = self.nodes[id].parent {
            if let Some(position) = self.nodes[parent]
                .children
                .iter()
                .position(|&child| child == id)
            {
                self.nodes[parent].children.remove(position);
            }
            self.nodes[id].parent = None;
        } else if let Some(position) = self.doc_children.iter().position(|&child| child == id) {
            self.doc_children.remove(position);
        }
    }

    fn insert_before(&mut self, anchor: NodeId, node: NodeId) {
        self.detach(node);
        let parent = self.nodes[anchor].parent;
        let position = self
            .siblings(anchor)
            .iter()
            .position(|&child| child == anchor)
            .expect("anchor is attached");
        match parent {
            Some(parent) => {
                self.nodes[parent].children.insert(position, node);
                self.nodes[node].parent = Some(parent);
            }
            None => {
                self.doc_children.insert(position, node);
                self.nodes[node].parent = None;
            }
        }
    }

    fn insert_after(&mut self, anchor: NodeId, node: NodeId) {
        self.detach(node);
        let parent = self.nodes[anchor].parent;
        let position = self
            .siblings(anchor)
            .iter()
            .position(|&child| child == anchor)
            .expect("anchor is attached")
            + 1;
        match parent {
            Some(parent) => {
                self.nodes[parent].children.insert(position, node);
                self.nodes[node].parent = Some(parent);
            }
            None => {
                self.doc_children.insert(position, node);
                self.nodes[node].parent = None;
            }
        }
    }

    fn append_child(&mut self, parent: NodeId, node: NodeId) {
        self.detach(node);
        self.nodes[parent].children.push(node);
        self.nodes[node].parent = Some(parent);
    }

    fn siblings(&self, id: NodeId) -> &[NodeId] {
        match self.nodes[id].parent {
            Some(parent) => &self.nodes[parent].children,
            None => &self.doc_children,
        }
    }
}

fn normalize_name(name: Option<&str>) -> Option<String> {
    name.filter(|name| !name.is_empty()).map(str::to_string)
}

fn local_name_from(name: &str) -> String {
    match name.split_once(':') {
        Some((_, local)) => local.to_string(),
        None => name.to_string(),
    }
}

fn parse_error_text(error: leptris::Error) -> String {
    match leptris::last_parse_error() {
        Some(parse_error) if !parse_error.message.is_empty() => format!(
            "{} (line {}, column {})",
            parse_error.message, parse_error.line, parse_error.column
        ),
        _ => error.to_string(),
    }
}

fn parse_arena(xml: &str, noblanks: bool) -> Result<Arena> {
    let mut options = ParseOptions::default();
    if noblanks {
        options.flags = leptris::parse_flags::DROP_WS_TEXT;
    }
    let doc = Document::parse_with_options(xml.as_bytes(), &options)
        .map_err(|error| Error::XmlParse(parse_error_text(error)))?;
    let mut arena = Arena::default();
    for child in doc.children() {
        if let Some(id) = arena.extract_node(&child)? {
            arena.doc_children.push(id);
        }
    }
    Ok(arena)
}

fn parse_fragment(arena: &mut Arena, content: &str) -> Result<Vec<NodeId>> {
    if content.is_empty() {
        return Ok(Vec::new());
    }
    let wrapped = format!("<{FRAGMENT_WRAPPER}>{content}</{FRAGMENT_WRAPPER}>");
    let doc = Document::parse(wrapped.as_bytes())
        .map_err(|error| Error::XmlParse(parse_error_text(error)))?;
    let Some(wrapper) = doc.root() else {
        return Ok(Vec::new());
    };
    let mut nodes = Vec::new();
    for child in wrapper.child_nodes() {
        if let Some(id) = arena.extract_node(&child)? {
            nodes.push(id);
        }
    }
    Ok(nodes)
}

// -- serialization ---------------------------------------------------------

/// The Ruby `escape_text` used by diff rendering: `&`, `<`, `>`.
fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// The Ruby `escape_attribute` used by diff rendering.
fn escape_attribute(text: &str) -> String {
    escape_text(text).replace('"', "&quot;")
}

/// Element-serializer text escaping (moxml `to_xml`): `&`, `<`, `>`,
/// and CR as a character reference so a re-parse keeps it.
fn escape_node_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    out
}

/// Element-serializer attribute escaping (moxml `to_xml`): `&`, `<`,
/// `>`, `"`, and CR/LF/TAB as character references.
fn escape_node_attribute(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            '\n' => out.push_str("&#10;"),
            '\t' => out.push_str("&#9;"),
            other => out.push(other),
        }
    }
    out
}

fn serialize_node(arena: &Arena, id: NodeId) -> String {
    let node = &arena.nodes[id];
    match node.kind {
        Kind::Text => escape_text(&node.content),
        Kind::CData => format!("<![CDATA[{}]]>", node.content),
        Kind::Comment => format!("<!--{}-->", node.content),
        Kind::Pi => {
            if node.content.is_empty() {
                format!("<?{}?>", node.name)
            } else {
                format!("<?{} {}?>", node.name, node.content)
            }
        }
        Kind::Element => serialize_element(arena, id),
    }
}

fn serialize_element(arena: &Arena, id: NodeId) -> String {
    let node = &arena.nodes[id];
    let qualified = match &node.prefix {
        Some(prefix) => format!("{prefix}:{}", node.name),
        None => node.name.clone(),
    };
    let mut out = String::new();
    out.push('<');
    out.push_str(&qualified);
    for declaration in &node.declarations {
        match &declaration.prefix {
            None => out.push_str(&format!(
                " xmlns=\"{}\"",
                escape_node_attribute(&declaration.uri)
            )),
            Some(prefix) => out.push_str(&format!(
                " xmlns:{prefix}=\"{}\"",
                escape_node_attribute(&declaration.uri)
            )),
        }
    }
    for attribute in &node.attributes {
        out.push_str(&format!(
            " {}=\"{}\"",
            attribute.name,
            escape_node_attribute(&attribute.value)
        ));
    }
    out.push('>');
    for &child in &node.children {
        // An element's descendant text escapes CR as `&#13;` (moxml
        // `to_xml` element serialization); a standalone text node does
        // not.
        if arena.nodes[child].kind == Kind::Text {
            out.push_str(&escape_node_text(&arena.nodes[child].content));
        } else {
            out.push_str(&serialize_node(arena, child));
        }
    }
    out.push_str("</");
    out.push_str(&qualified);
    out.push('>');
    out
}

/// A target subtree is emitted as patch content: any namespace
/// declaration it inherits from ancestors in the target document is
/// declared on the fragment root so the content is self-contained.
fn serialize_node_with_ns(arena: &Arena, id: NodeId) -> String {
    let xml = serialize_node(arena, id);
    if arena.nodes[id].kind != Kind::Element {
        return xml;
    }
    inject_namespaces(arena, id, xml)
}

fn inject_namespaces(arena: &Arena, id: NodeId, xml: String) -> String {
    let own: Vec<Option<String>> = declared_namespaces(arena, id)
        .into_iter()
        .map(|(prefix, _)| prefix)
        .collect();
    let needed: Vec<(Option<String>, String)> = in_scope_namespaces(arena, id)
        .into_iter()
        .filter(|(prefix, _)| !own.contains(prefix))
        .collect();
    if needed.is_empty() {
        return xml;
    }
    let mut declarations = String::new();
    for (prefix, uri) in needed {
        match prefix {
            None => declarations.push_str(&format!(" xmlns=\"{}\"", escape_attribute(&uri))),
            Some(prefix) => {
                declarations.push_str(&format!(" xmlns:{prefix}=\"{}\"", escape_attribute(&uri)))
            }
        }
    }
    let bytes = xml.as_bytes();
    let mut end = 1usize;
    while end < bytes.len() && !matches!(bytes[end], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
        end += 1;
    }
    format!("{}{}{}", &xml[..end], declarations, &xml[end..])
}

/// The namespace declarations written on an element, deduplicated by
/// prefix (last value wins, first position kept — Ruby `to_h` order).
fn declared_namespaces(arena: &Arena, id: NodeId) -> Vec<(Option<String>, String)> {
    let mut out: Vec<(Option<String>, String)> = Vec::new();
    for declaration in &arena.nodes[id].declarations {
        let prefix = declaration.prefix.clone();
        if let Some(entry) = out.iter_mut().find(|(existing, _)| *existing == prefix) {
            entry.1 = declaration.uri.clone();
        } else {
            out.push((prefix, declaration.uri.clone()));
        }
    }
    out
}

fn in_scope_namespaces(arena: &Arena, id: NodeId) -> Vec<(Option<String>, String)> {
    let mut namespaces: Vec<(Option<String>, String)> = Vec::new();
    let mut current = Some(id);
    while let Some(node_id) = current {
        if arena.nodes[node_id].kind != Kind::Element {
            break;
        }
        for (prefix, uri) in declared_namespaces(arena, node_id) {
            if prefix.as_deref() == Some("xml") {
                continue;
            }
            if !namespaces.iter().any(|(existing, _)| *existing == prefix) {
                namespaces.push((prefix, uri));
            }
        }
        current = arena.nodes[node_id].parent;
    }
    namespaces
}

fn serialize_document(arena: &Arena) -> String {
    let mut out = String::new();
    for &id in &arena.doc_children {
        out.push_str(&serialize_node(arena, id));
    }
    out
}

// -- selectors -------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct NamespaceMap {
    entries: Vec<(String, String)>,
}

impl NamespaceMap {
    fn set(&mut self, prefix: String, uri: String) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(existing, _)| *existing == prefix)
        {
            entry.1 = uri;
        } else {
            self.entries.push((prefix, uri));
        }
    }

    fn get(&self, prefix: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(existing, _)| existing == prefix)
            .map(|(_, uri)| uri.as_str())
    }
}

fn resolve_prefix<'a>(prefix: &str, namespaces: &'a NamespaceMap) -> Result<&'a str> {
    if prefix == "xml" {
        return Ok(XML_NAMESPACE);
    }
    namespaces
        .get(prefix)
        .ok_or_else(|| patch_error(format!("undefined namespace prefix {prefix:?}")))
}

fn expected_namespace(prefix: Option<&str>, namespaces: &NamespaceMap) -> Result<Option<String>> {
    match prefix {
        None => Ok(None),
        Some(prefix) => Ok(Some(resolve_prefix(prefix, namespaces)?.to_string())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepKind {
    Element,
    Text,
    Comment,
    Pi,
    Attribute,
}

#[derive(Debug, Clone)]
struct Step {
    kind: StepKind,
    name: Option<String>,
    position: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
enum Target {
    Element(NodeId),
    Text(NodeId),
    Comment(NodeId),
    Pi(NodeId),
    Attribute { element: NodeId, index: usize },
}

impl Target {
    fn kind_name(self) -> &'static str {
        match self {
            Target::Element(_) => "element",
            Target::Text(_) => "text",
            Target::Comment(_) => "comment",
            Target::Pi(_) => "processing_instruction",
            Target::Attribute { .. } => "attribute",
        }
    }

    fn node_id(self) -> Option<NodeId> {
        match self {
            Target::Element(id) | Target::Text(id) | Target::Comment(id) | Target::Pi(id) => {
                Some(id)
            }
            Target::Attribute { .. } => None,
        }
    }
}

fn split_qname(name: &str) -> (Option<&str>, &str) {
    match name.split_once(':') {
        Some((prefix, local)) => (Some(prefix), local),
        None => (None, name),
    }
}

fn parse_position(digits: &str) -> Option<usize> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()
}

fn split_position(token: &str) -> Option<(&str, Option<usize>)> {
    if let Some(stripped) = token.strip_suffix(']') {
        let open = stripped.rfind('[')?;
        let position = parse_position(&stripped[open + 1..])?;
        Some((&token[..open], Some(position)))
    } else {
        Some((token, None))
    }
}

fn parse_node_test(token: &str, head: &str, kind: StepKind) -> Option<Step> {
    let rest = token.strip_prefix(head)?;
    if rest.is_empty() {
        return Some(Step {
            kind,
            name: None,
            position: None,
        });
    }
    let digits = rest.strip_prefix('[')?.strip_suffix(']')?;
    let position = parse_position(digits)?;
    Some(Step {
        kind,
        name: None,
        position: Some(position),
    })
}

fn parse_pi_test(token: &str) -> Option<Step> {
    let (core, position) = if token.ends_with(']') {
        let open = token.rfind('[')?;
        let position = parse_position(&token[open + 1..token.len() - 1])?;
        (&token[..open], Some(position))
    } else {
        (token, None)
    };
    let inner = core
        .strip_prefix("processing-instruction(")?
        .strip_suffix(')')?;
    let inner = inner.trim();
    let quote = inner.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let rest = &inner[1..];
    let close = rest.find(quote)?;
    let target = &rest[..close];
    if !rest[close + 1..].trim().is_empty() {
        return None;
    }
    Some(Step {
        kind: StepKind::Pi,
        name: Some(target.to_string()),
        position,
    })
}

fn invalid_step(token: &str, sel: &str) -> Error {
    patch_error(format!("invalid selector step {token:?} in {sel:?}"))
}

fn parse_step(token: &str, sel: &str) -> Result<Step> {
    if let Some(step) = parse_node_test(token, "text()", StepKind::Text)
        .or_else(|| parse_node_test(token, "comment()", StepKind::Comment))
    {
        return Ok(step);
    }
    if token.starts_with("processing-instruction(") {
        return parse_pi_test(token).ok_or_else(|| invalid_step(token, sel));
    }
    if let Some(name) = token.strip_prefix('@') {
        if name.is_empty() {
            return Err(invalid_step(token, sel));
        }
        return Ok(Step {
            kind: StepKind::Attribute,
            name: Some(name.to_string()),
            position: None,
        });
    }
    let Some((core, position)) = split_position(token) else {
        return Err(invalid_step(token, sel));
    };
    if core.is_empty()
        || core
            .chars()
            .any(|c| matches!(c, '[' | ']' | '@' | '(' | ')'))
    {
        return Err(invalid_step(token, sel));
    }
    Ok(Step {
        kind: StepKind::Element,
        name: Some(core.to_string()),
        position,
    })
}

fn element_name_matches(
    arena: &Arena,
    id: NodeId,
    name: &str,
    namespaces: &NamespaceMap,
) -> Result<bool> {
    let (prefix, local) = split_qname(name);
    let expected = expected_namespace(prefix, namespaces)?;
    let node = &arena.nodes[id];
    Ok(node.name == local && node.namespace == expected)
}

fn attribute_name_matches(
    attribute: &Attribute,
    name: &str,
    namespaces: &NamespaceMap,
) -> Result<bool> {
    let (prefix, local) = split_qname(name);
    let expected = expected_namespace(prefix, namespaces)?;
    Ok(attribute.local == local && attribute.namespace == expected)
}

fn current_element(arena: &Arena, current: Target, sel: &str) -> Result<NodeId> {
    match current {
        Target::Element(id) => Ok(id),
        other => {
            let _ = arena;
            Err(patch_error(format!(
                "selector {sel:?} cannot descend from a {} node",
                other.kind_name()
            )))
        }
    }
}

fn pick(matches: &[NodeId], position: Option<usize>, sel: &str) -> Result<NodeId> {
    match position {
        Some(position) => {
            let chosen = if position == 0 {
                matches.last().copied()
            } else {
                matches.get(position - 1).copied()
            };
            chosen.ok_or_else(|| {
                patch_error(format!(
                    "selector {sel:?} found {} match(es), wanted #{position}",
                    matches.len()
                ))
            })
        }
        None => match matches.len() {
            1 => Ok(matches[0]),
            0 => Err(patch_error(format!("selector {sel:?} matched nothing"))),
            count => Err(patch_error(format!(
                "selector {sel:?} is ambiguous ({count} matches)"
            ))),
        },
    }
}

fn select_node(arena: &Arena, sel: &str, namespaces: &NamespaceMap) -> Result<Target> {
    let mut tokens: Vec<&str> = sel.split('/').collect();
    while tokens.last().is_some_and(|token| token.is_empty()) {
        tokens.pop();
    }
    if tokens.is_empty() || tokens.iter().any(|token| token.is_empty()) {
        return Err(patch_error(format!("invalid selector {sel:?}")));
    }
    let mut current: Option<Target> = None;
    for (index, token) in tokens.iter().enumerate() {
        let step = parse_step(token, sel)?;
        current = Some(if index == 0 {
            select_root(arena, &step, sel, namespaces)?
        } else {
            let current = current.expect("selection established");
            walk_step(arena, current, &step, sel, namespaces)?
        });
    }
    Ok(current.expect("non-empty selector"))
}

fn select_root(arena: &Arena, step: &Step, sel: &str, namespaces: &NamespaceMap) -> Result<Target> {
    if step.kind != StepKind::Element {
        return Err(patch_error(format!(
            "selector {sel:?} must start with an element step"
        )));
    }
    let Some(root) = arena.root() else {
        return Err(patch_error(format!(
            "selector {sel:?} does not match the document root"
        )));
    };
    let name = step.name.as_deref().unwrap_or("");
    if !element_name_matches(arena, root, name, namespaces)? {
        return Err(patch_error(format!(
            "selector {sel:?} does not match the document root"
        )));
    }
    Ok(Target::Element(root))
}

fn walk_step(
    arena: &Arena,
    current: Target,
    step: &Step,
    sel: &str,
    namespaces: &NamespaceMap,
) -> Result<Target> {
    match step.kind {
        StepKind::Element => {
            let element = current_element(arena, current, sel)?;
            let name = step.name.as_deref().unwrap_or("");
            let mut matches = Vec::new();
            for &child in &arena.nodes[element].children {
                if arena.nodes[child].kind == Kind::Element
                    && element_name_matches(arena, child, name, namespaces)?
                {
                    matches.push(child);
                }
            }
            let chosen = pick(&matches, step.position, sel)?;
            Ok(Target::Element(chosen))
        }
        StepKind::Text => {
            let element = current_element(arena, current, sel)?;
            let matches: Vec<NodeId> = arena.nodes[element]
                .children
                .iter()
                .copied()
                .filter(|&child| is_textish(arena, child))
                .collect();
            let chosen = pick(&matches, step.position, sel)?;
            Ok(Target::Text(chosen))
        }
        StepKind::Comment => {
            let element = current_element(arena, current, sel)?;
            let matches: Vec<NodeId> = arena.nodes[element]
                .children
                .iter()
                .copied()
                .filter(|&child| arena.nodes[child].kind == Kind::Comment)
                .collect();
            let chosen = pick(&matches, step.position, sel)?;
            Ok(Target::Comment(chosen))
        }
        StepKind::Pi => {
            let element = current_element(arena, current, sel)?;
            let target = step.name.as_deref().unwrap_or("");
            let matches: Vec<NodeId> = arena.nodes[element]
                .children
                .iter()
                .copied()
                .filter(|&child| {
                    arena.nodes[child].kind == Kind::Pi && arena.nodes[child].name == target
                })
                .collect();
            let chosen = pick(&matches, step.position, sel)?;
            Ok(Target::Pi(chosen))
        }
        StepKind::Attribute => {
            let element = current_element(arena, current, sel)?;
            let name = step.name.as_deref().unwrap_or("");
            for (index, attribute) in arena.nodes[element].attributes.iter().enumerate() {
                if attribute_name_matches(attribute, name, namespaces)? {
                    return Ok(Target::Attribute { element, index });
                }
            }
            Err(patch_error(format!(
                "selector {sel:?} matched no attribute"
            )))
        }
    }
}

// -- application -----------------------------------------------------------

#[derive(Debug, Clone)]
struct OpSpec {
    name: String,
    sel: String,
    pos: Option<String>,
    type_attr: Option<String>,
    content: String,
    text: String,
    raw: bool,
}

impl OpSpec {
    fn new(name: &str, sel: String) -> OpSpec {
        OpSpec {
            name: name.to_string(),
            sel,
            pos: None,
            type_attr: None,
            content: String::new(),
            text: String::new(),
            raw: false,
        }
    }
}

fn is_textish_kind(kind: Kind) -> bool {
    matches!(kind, Kind::Text | Kind::CData)
}

fn is_textish(arena: &Arena, id: NodeId) -> bool {
    is_textish_kind(arena.nodes[id].kind)
}

fn apply_spec(arena: &mut Arena, spec: &OpSpec, namespaces: &NamespaceMap) -> Result<()> {
    match spec.name.as_str() {
        "remove" => remove_target(arena, &spec.sel, namespaces),
        "add" => {
            if spec.type_attr.is_some() {
                add_attribute(arena, spec, namespaces)
            } else {
                add_nodes(arena, spec, namespaces)
            }
        }
        "replace" => replace_target(arena, spec, namespaces),
        other => Err(patch_error(format!(
            "unknown XML patch operation {other:?}"
        ))),
    }
}

fn remove_target(arena: &mut Arena, sel: &str, namespaces: &NamespaceMap) -> Result<()> {
    let target = select_node(arena, sel, namespaces)?;
    match target {
        Target::Attribute { element, index } => {
            arena.nodes[element].attributes.remove(index);
            Ok(())
        }
        other => {
            let id = other.node_id().expect("non-attribute target");
            if other.kind_name() == "element" && arena.nodes[id].parent.is_none() {
                return Err(patch_error(format!(
                    "cannot remove the document root at {sel:?}"
                )));
            }
            remove_node_with_text_merge(arena, id);
            Ok(())
        }
    }
}

/// RFC 5261 section 4.5.6: removing a node whose immediate siblings are
/// text nodes combines their content.
fn remove_node_with_text_merge(arena: &mut Arena, id: NodeId) {
    let siblings = arena.siblings(id).to_vec();
    let position = siblings
        .iter()
        .position(|&child| child == id)
        .expect("node is attached");
    let previous = position.checked_sub(1).map(|index| siblings[index]);
    let following = siblings.get(position + 1).copied();
    arena.detach(id);
    if let (Some(previous), Some(following)) = (previous, following) {
        if is_textish(arena, previous) && is_textish(arena, following) {
            let combined = format!(
                "{}{}",
                arena.nodes[previous].content, arena.nodes[following].content
            );
            arena.nodes[previous].content = combined;
            arena.detach(following);
        }
    }
}

fn add_attribute(arena: &mut Arena, spec: &OpSpec, namespaces: &NamespaceMap) -> Result<()> {
    let target = select_node(arena, &spec.sel, namespaces)?;
    let Target::Element(element) = target else {
        return Err(patch_error(format!(
            "add with type must locate an element at {:?}",
            spec.sel
        )));
    };
    let type_attr = spec.type_attr.as_deref().unwrap_or("");
    let name = type_attr.strip_prefix('@').unwrap_or(type_attr);
    set_attribute(arena, element, name, &spec.text, namespaces)
}

fn set_attribute(
    arena: &mut Arena,
    element: NodeId,
    name: &str,
    value: &str,
    namespaces: &NamespaceMap,
) -> Result<()> {
    let (prefix, local) = split_qname(name);
    let Some(prefix) = prefix else {
        set_attribute_qname(arena, element, local, local, None, None, value);
        return Ok(());
    };
    let uri = resolve_prefix(prefix, namespaces)?.to_string();
    if uri == XML_NAMESPACE {
        let qname = format!("xml:{local}");
        set_attribute_qname(
            arena,
            element,
            &qname,
            local,
            Some("xml"),
            Some(XML_NAMESPACE),
            value,
        );
        return Ok(());
    }
    if let Some(scope_prefix) = in_scope_prefix(arena, element, &uri) {
        let qname = format!("{scope_prefix}:{local}");
        set_attribute_qname(
            arena,
            element,
            &qname,
            local,
            Some(&scope_prefix),
            Some(&uri),
            value,
        );
    } else {
        arena.nodes[element].declarations.push(NsDecl {
            prefix: Some(prefix.to_string()),
            uri: uri.clone(),
        });
        let qname = format!("{prefix}:{local}");
        set_attribute_qname(
            arena,
            element,
            &qname,
            local,
            Some(prefix),
            Some(&uri),
            value,
        );
    }
    Ok(())
}

fn in_scope_prefix(arena: &Arena, element: NodeId, uri: &str) -> Option<String> {
    let mut current = Some(element);
    while let Some(node_id) = current {
        if arena.nodes[node_id].kind != Kind::Element {
            break;
        }
        for (prefix, declared_uri) in declared_namespaces(arena, node_id) {
            if let Some(prefix) = prefix {
                if declared_uri == uri {
                    return Some(prefix);
                }
            }
        }
        current = arena.nodes[node_id].parent;
    }
    None
}

fn set_attribute_qname(
    arena: &mut Arena,
    element: NodeId,
    name: &str,
    local: &str,
    prefix: Option<&str>,
    namespace: Option<&str>,
    value: &str,
) {
    let node = &mut arena.nodes[element];
    if let Some(existing) = node
        .attributes
        .iter_mut()
        .find(|attribute| attribute.local == local && attribute.namespace.as_deref() == namespace)
    {
        existing.value = value.to_string();
    } else {
        node.attributes.push(Attribute {
            name: name.to_string(),
            local: local.to_string(),
            prefix: prefix.map(str::to_string),
            namespace: namespace.map(str::to_string),
            value: value.to_string(),
        });
    }
}

fn add_nodes(arena: &mut Arena, spec: &OpSpec, namespaces: &NamespaceMap) -> Result<()> {
    let target = select_node(arena, &spec.sel, namespaces)?;
    let nodes = parse_fragment(arena, &spec.content)?;
    match spec.pos.as_deref() {
        Some("before") | Some("after") => {
            let reference = match target {
                Target::Attribute { .. } => {
                    return Err(patch_error(format!(
                        "cannot position relative to an attribute at {:?}",
                        spec.sel
                    )))
                }
                other => other.node_id().expect("non-attribute target"),
            };
            let parent = arena.nodes[reference].parent;
            let children = arena.siblings(reference).to_vec();
            let mut index = children
                .iter()
                .position(|&child| child == reference)
                .expect("reference is attached");
            if spec.pos.as_deref() == Some("after") {
                index += 1;
            }
            insert_nodes(arena, parent, &children, index, nodes);
        }
        Some("prepend") => {
            let Target::Element(element) = target else {
                return Err(patch_error(format!(
                    "add must locate an element at {:?}",
                    spec.sel
                )));
            };
            let children = arena.nodes[element].children.clone();
            insert_nodes(arena, Some(element), &children, 0, nodes);
        }
        None => {
            let Target::Element(element) = target else {
                return Err(patch_error(format!(
                    "add must locate an element at {:?}",
                    spec.sel
                )));
            };
            let children = arena.nodes[element].children.clone();
            let index = children.len();
            insert_nodes(arena, Some(element), &children, index, nodes);
        }
        Some(other) => {
            return Err(patch_error(format!("unknown add position {other:?}")));
        }
    }
    Ok(())
}

fn insert_nodes(
    arena: &mut Arena,
    parent: Option<NodeId>,
    children: &[NodeId],
    index: usize,
    nodes: Vec<NodeId>,
) {
    let mut collapsed = coalesce_text_nodes(arena, nodes);
    if index > 0 {
        let previous = children.get(index - 1).copied();
        merge_seam_text(arena, &mut collapsed, previous, true);
    }
    if index < children.len() {
        let following = children.get(index).copied();
        merge_seam_text(arena, &mut collapsed, following, false);
    }
    if collapsed.is_empty() {
        return;
    }
    if let Some(&anchor) = children.get(index) {
        for node in collapsed {
            arena.insert_before(anchor, node);
        }
    } else if let Some(parent) = parent {
        for node in collapsed {
            arena.append_child(parent, node);
        }
    } else {
        for node in collapsed {
            arena.detach(node);
            arena.doc_children.push(node);
        }
    }
}

/// XPath text nodes cannot be adjacent: neighbouring text content is
/// combined, as RFC 5261 section 4.3.5 requires.
fn coalesce_text_nodes(arena: &mut Arena, nodes: Vec<NodeId>) -> Vec<NodeId> {
    let mut merged: Vec<NodeId> = Vec::new();
    for node in nodes {
        if is_textish(arena, node) {
            if let Some(&last) = merged.last() {
                if is_textish(arena, last) {
                    let text =
                        format!("{}{}", arena.nodes[last].content, arena.nodes[node].content);
                    let kind = if arena.nodes[last].kind == Kind::CData
                        || arena.nodes[node].kind == Kind::CData
                    {
                        Kind::CData
                    } else {
                        Kind::Text
                    };
                    let combined = arena.push_leaf(kind, text);
                    let last_index = merged.len() - 1;
                    merged[last_index] = combined;
                    continue;
                }
            }
        }
        merged.push(node);
    }
    merged
}

fn merge_seam_text(
    arena: &mut Arena,
    collapsed: &mut Vec<NodeId>,
    neighbor: Option<NodeId>,
    prepend: bool,
) {
    let Some(neighbor) = neighbor else {
        return;
    };
    if !is_textish(arena, neighbor) {
        return;
    }
    if prepend {
        let Some(&node) = collapsed.first() else {
            return;
        };
        if !is_textish(arena, node) {
            return;
        }
        let combined = format!(
            "{}{}",
            arena.nodes[neighbor].content, arena.nodes[node].content
        );
        arena.nodes[neighbor].content = combined;
        collapsed.remove(0);
    } else {
        let Some(&node) = collapsed.last() else {
            return;
        };
        if !is_textish(arena, node) {
            return;
        }
        let combined = format!(
            "{}{}",
            arena.nodes[node].content, arena.nodes[neighbor].content
        );
        arena.nodes[neighbor].content = combined;
        collapsed.pop();
    }
}

fn replace_target(arena: &mut Arena, spec: &OpSpec, namespaces: &NamespaceMap) -> Result<()> {
    let target = select_node(arena, &spec.sel, namespaces)?;
    if let Target::Attribute { element, index } = target {
        arena.nodes[element].attributes[index].value = spec.text.clone();
        return Ok(());
    }
    let nodes = parse_fragment(arena, &spec.content)?;
    if matches!(target, Target::Text(_)) {
        if !(nodes.is_empty() || (nodes.len() == 1 && is_textish(arena, nodes[0]))) {
            return Err(patch_error(format!(
                "replace of a text node must carry text at {:?}",
                spec.sel
            )));
        }
        replace_node_with(arena, target, nodes, &spec.sel)
    } else {
        replace_node_with(arena, target, nodes, &spec.sel)
    }
}

fn replace_node_with(
    arena: &mut Arena,
    target: Target,
    nodes: Vec<NodeId>,
    sel: &str,
) -> Result<()> {
    if nodes.len() > 1 {
        return Err(patch_error(format!(
            "replace must carry a single node at {sel:?}"
        )));
    }
    if nodes.len() == 1 && !replacement_kind(arena, target, nodes[0]) {
        return Err(patch_error(format!(
            "replace node type mismatch at {sel:?}"
        )));
    }
    let old = target.node_id().expect("non-attribute target");
    let parent = arena.nodes[old].parent;
    if parent.is_none() {
        let Some(new_id) = nodes.first().copied() else {
            return Err(patch_error(format!(
                "replace must carry a single node at {sel:?}"
            )));
        };
        arena.detach(new_id);
        let Some(position) = arena.doc_children.iter().position(|&child| child == old) else {
            return Err(patch_error(format!(
                "replace must carry a single node at {sel:?}"
            )));
        };
        arena.doc_children[position] = new_id;
        arena.nodes[new_id].parent = None;
    } else if nodes.is_empty() {
        remove_node_with_text_merge(arena, old);
    } else {
        let new_id = nodes[0];
        arena.insert_after(old, new_id);
        arena.detach(old);
    }
    Ok(())
}

fn replacement_kind(arena: &Arena, target: Target, node: NodeId) -> bool {
    match target {
        Target::Text(_) => is_textish(arena, node),
        Target::Element(_) => arena.nodes[node].kind == Kind::Element,
        Target::Comment(_) => arena.nodes[node].kind == Kind::Comment,
        Target::Pi(_) => arena.nodes[node].kind == Kind::Pi,
        Target::Attribute { .. } => false,
    }
}

// -- patch parsing ---------------------------------------------------------

fn attribute_value(arena: &Arena, id: NodeId, name: &str) -> Option<String> {
    arena.nodes[id]
        .attributes
        .iter()
        .find(|attribute| attribute.prefix.is_none() && attribute.local == name)
        .map(|attribute| attribute.value.clone())
}

fn element_text(arena: &Arena, id: NodeId) -> String {
    let mut out = String::new();
    for &child in &arena.nodes[id].children {
        let node = &arena.nodes[child];
        match node.kind {
            Kind::Text | Kind::CData => out.push_str(&node.content),
            Kind::Element => out.push_str(&element_text(arena, child)),
            Kind::Comment | Kind::Pi => {}
        }
    }
    out
}

fn parse_operation(arena: &Arena, id: NodeId) -> Result<OpSpec> {
    let name = arena.nodes[id].name.clone();
    if !OPERATIONS.contains(&name.as_str()) {
        return Err(patch_error(format!("unknown XML patch operation <{name}>")));
    }
    let Some(sel) = attribute_value(arena, id, "sel") else {
        return Err(patch_error(format!(
            "the <{name}> operation needs a sel attribute"
        )));
    };
    let content: String = arena.nodes[id]
        .children
        .iter()
        .map(|&child| serialize_node(arena, child))
        .collect();
    let text = element_text(arena, id);
    let pos = attribute_value(arena, id, "pos");
    let type_attr = attribute_value(arena, id, "type");
    Ok(OpSpec {
        name,
        sel,
        pos,
        type_attr,
        content,
        text,
        raw: true,
    })
}

fn parse_patch(arena: &Arena) -> Result<(NamespaceMap, Vec<OpSpec>)> {
    let Some(root) = arena.root() else {
        return Err(patch_error(format!(
            "the XML patch document must have a <{DIFF_NAME}> root element"
        )));
    };
    if arena.nodes[root].name != DIFF_NAME {
        return Err(patch_error(format!(
            "the XML patch document must have a <{DIFF_NAME}> root element"
        )));
    }
    let mut namespaces = NamespaceMap::default();
    for (prefix, uri) in declared_namespaces(arena, root) {
        if let Some(prefix) = prefix {
            namespaces.set(prefix, uri);
        }
    }
    namespaces.set("xml".to_string(), XML_NAMESPACE.to_string());
    let mut specs = Vec::new();
    for &child in &arena.nodes[root].children {
        if arena.nodes[child].kind == Kind::Element {
            specs.push(parse_operation(arena, child)?);
        }
    }
    Ok((namespaces, specs))
}

// -- generation ------------------------------------------------------------

struct GenState {
    /// Namespace prefix bindings in allocation order: `(uri, prefix)`.
    prefixes: Vec<(String, String)>,
    ops: Vec<OpSpec>,
}

impl GenState {
    fn new() -> GenState {
        GenState {
            prefixes: Vec::new(),
            ops: Vec::new(),
        }
    }

    /// The prefix bound to a namespace URI, declared on `<diff>`. An
    /// existing document prefix is preferred; a fresh `nsN` prefix is
    /// allocated when the preferred spelling is unusable or taken.
    fn prefix_for(&mut self, uri: &str, preferred: Option<&str>) -> String {
        if let Some((_, prefix)) = self
            .prefixes
            .iter()
            .find(|(existing_uri, _)| existing_uri == uri)
        {
            return prefix.clone();
        }
        if uri == XML_NAMESPACE {
            return "xml".to_string();
        }
        let prefix = self
            .usable_prefix(preferred)
            .unwrap_or_else(|| self.fresh_prefix());
        self.prefixes.push((uri.to_string(), prefix.clone()));
        prefix
    }

    fn usable_prefix(&self, preferred: Option<&str>) -> Option<String> {
        let preferred = preferred?;
        if preferred.is_empty() || preferred == "xmlns" {
            return None;
        }
        if self.prefixes.iter().any(|(_, prefix)| prefix == preferred) {
            return None;
        }
        Some(preferred.to_string())
    }

    fn fresh_prefix(&self) -> String {
        let mut index = self.prefixes.len() + 1;
        loop {
            let candidate = format!("ns{index}");
            if !self.prefixes.iter().any(|(_, prefix)| *prefix == candidate) {
                return candidate;
            }
            index += 1;
        }
    }

    fn namespace_map(&self) -> NamespaceMap {
        let mut map = NamespaceMap::default();
        for (uri, prefix) in &self.prefixes {
            map.set(prefix.clone(), uri.clone());
        }
        map
    }

    /// Only the prefixes an operation's selector or type attribute
    /// actually spells are declared; added content carries its own.
    fn render(&self) -> String {
        let selectors: String = self
            .ops
            .iter()
            .map(|spec| format!("{} {}", spec.sel, spec.type_attr.as_deref().unwrap_or("")))
            .collect::<Vec<_>>()
            .join(" ");
        let mut declarations = String::new();
        for (uri, prefix) in &self.prefixes {
            if selectors.contains(&format!("{prefix}:")) {
                declarations.push_str(&format!(" xmlns:{prefix}=\"{}\"", escape_attribute(uri)));
            }
        }
        if self.ops.is_empty() {
            return format!("<{DIFF_NAME}{declarations}/>");
        }
        let body: Vec<String> = self
            .ops
            .iter()
            .map(|spec| format!("  {}", render_op(spec)))
            .collect();
        format!(
            "<{DIFF_NAME}{declarations}>\n{}\n</{DIFF_NAME}>",
            body.join("\n")
        )
    }
}

fn render_op(spec: &OpSpec) -> String {
    let mut attributes = format!("sel=\"{}\"", escape_attribute(&spec.sel));
    if let Some(pos) = &spec.pos {
        attributes.push_str(&format!(" pos=\"{pos}\""));
    }
    if let Some(type_attr) = &spec.type_attr {
        attributes.push_str(&format!(" type=\"{}\"", escape_attribute(type_attr)));
    }
    let content = render_content(spec);
    if content.is_empty() {
        format!("<{} {}/>", spec.name, attributes)
    } else {
        format!("<{} {}>{}</{}>", spec.name, attributes, content, spec.name)
    }
}

fn render_content(spec: &OpSpec) -> String {
    if spec.raw {
        spec.content.clone()
    } else {
        escape_text(&spec.content)
    }
}

fn emit(arena: &mut Arena, state: &mut GenState, spec: OpSpec) -> Result<()> {
    let namespaces = state.namespace_map();
    apply_spec(arena, &spec, &namespaces)?;
    state.ops.push(spec);
    Ok(())
}

fn same_name_in(left: &Arena, left_id: NodeId, right: &Arena, right_id: NodeId) -> bool {
    let left_node = &left.nodes[left_id];
    let right_node = &right.nodes[right_id];
    left_node.name == right_node.name && left_node.namespace == right_node.namespace
}

fn attribute_maps(arena: &Arena, id: NodeId) -> BTreeMap<(Option<String>, String), String> {
    let mut map = BTreeMap::new();
    for attribute in &arena.nodes[id].attributes {
        map.insert(
            (attribute.namespace.clone(), attribute.local.clone()),
            attribute.value.clone(),
        );
    }
    map
}

fn elements_equal(left: &Arena, left_id: NodeId, right: &Arena, right_id: NodeId) -> bool {
    if !same_name_in(left, left_id, right, right_id) {
        return false;
    }
    if attribute_maps(left, left_id) != attribute_maps(right, right_id) {
        return false;
    }
    let left_children = &left.nodes[left_id].children;
    let right_children = &right.nodes[right_id].children;
    if left_children.len() != right_children.len() {
        return false;
    }
    left_children
        .iter()
        .zip(right_children.iter())
        .all(|(&left_child, &right_child)| nodes_equal(left, left_child, right, right_child))
}

fn nodes_equal(left: &Arena, left_id: NodeId, right: &Arena, right_id: NodeId) -> bool {
    if serialize_node(left, left_id) == serialize_node(right, right_id) {
        return true;
    }
    let left_node = &left.nodes[left_id];
    let right_node = &right.nodes[right_id];
    if left_node.kind != right_node.kind {
        return false;
    }
    match left_node.kind {
        Kind::Element => elements_equal(left, left_id, right, right_id),
        Kind::Text | Kind::CData | Kind::Comment => left_node.content == right_node.content,
        Kind::Pi => left_node.name == right_node.name && left_node.content == right_node.content,
    }
}

fn replaceable(left: &Arena, left_id: NodeId, right: &Arena, right_id: NodeId) -> bool {
    let left_node = &left.nodes[left_id];
    let right_node = &right.nodes[right_id];
    if left_node.kind == Kind::Element && right_node.kind == Kind::Element {
        return true;
    }
    if is_textish_kind(left_node.kind) && is_textish_kind(right_node.kind) {
        return true;
    }
    if right_node.kind == Kind::Comment && left_node.kind == Kind::Comment {
        return true;
    }
    left_node.kind == Kind::Pi && right_node.kind == Kind::Pi && left_node.name == right_node.name
}

fn same_name_siblings(arena: &Arena, id: NodeId) -> Vec<NodeId> {
    let Some(parent) = arena.nodes[id].parent else {
        return vec![id];
    };
    if arena.nodes[parent].kind != Kind::Element {
        return vec![id];
    }
    arena.nodes[parent]
        .children
        .iter()
        .copied()
        .filter(|&child| {
            arena.nodes[child].kind == Kind::Element && same_name_in(arena, child, arena, id)
        })
        .collect()
}

fn element_step(arena: &Arena, id: NodeId, state: &mut GenState) -> String {
    let node = &arena.nodes[id];
    let name = match node.namespace.as_deref() {
        None => node.name.clone(),
        Some(uri) => {
            let prefix = state.prefix_for(uri, node.prefix.as_deref());
            format!("{prefix}:{}", node.name)
        }
    };
    let siblings = same_name_siblings(arena, id);
    if siblings.len() == 1 {
        return name;
    }
    let position = siblings
        .iter()
        .position(|&sibling| sibling == id)
        .map_or(0, |index| index + 1);
    format!("{name}[{position}]")
}

fn element_selector(arena: &Arena, id: NodeId, state: &mut GenState) -> String {
    let mut steps: Vec<String> = Vec::new();
    let mut current = Some(id);
    while let Some(node_id) = current {
        if arena.nodes[node_id].kind != Kind::Element {
            break;
        }
        steps.insert(0, element_step(arena, node_id, state));
        current = arena.nodes[node_id].parent;
    }
    steps.join("/")
}

fn text_selector(arena: &Arena, id: NodeId, state: &mut GenState) -> String {
    let parent = arena.nodes[id].parent.expect("text node has a parent");
    let siblings: Vec<NodeId> = arena.nodes[parent]
        .children
        .iter()
        .copied()
        .filter(|&child| is_textish(arena, child))
        .collect();
    let position = siblings
        .iter()
        .position(|&sibling| sibling == id)
        .map_or(0, |index| index + 1);
    let base = element_selector(arena, parent, state);
    format!("{base}/text()[{position}]")
}

fn comment_selector(arena: &Arena, id: NodeId, state: &mut GenState) -> String {
    let parent = arena.nodes[id].parent.expect("comment node has a parent");
    let siblings: Vec<NodeId> = arena.nodes[parent]
        .children
        .iter()
        .copied()
        .filter(|&child| arena.nodes[child].kind == Kind::Comment)
        .collect();
    let position = siblings
        .iter()
        .position(|&sibling| sibling == id)
        .map_or(0, |index| index + 1);
    let base = element_selector(arena, parent, state);
    format!("{base}/comment()[{position}]")
}

fn pi_selector(arena: &Arena, id: NodeId, state: &mut GenState) -> String {
    let parent = arena.nodes[id].parent.expect("PI node has a parent");
    let target = arena.nodes[id].name.clone();
    let siblings: Vec<NodeId> = arena.nodes[parent]
        .children
        .iter()
        .copied()
        .filter(|&child| arena.nodes[child].kind == Kind::Pi && arena.nodes[child].name == target)
        .collect();
    let position = siblings
        .iter()
        .position(|&sibling| sibling == id)
        .map_or(0, |index| index + 1);
    let predicate = if siblings.len() > 1 {
        format!("[{position}]")
    } else {
        String::new()
    };
    let base = element_selector(arena, parent, state);
    format!("{base}/processing-instruction('{target}'){predicate}")
}

fn node_selector(arena: &Arena, id: NodeId, state: &mut GenState) -> String {
    match arena.nodes[id].kind {
        Kind::Element => element_selector(arena, id, state),
        Kind::Text | Kind::CData => text_selector(arena, id, state),
        Kind::Comment => comment_selector(arena, id, state),
        Kind::Pi => pi_selector(arena, id, state),
    }
}

#[derive(Debug, Clone)]
struct AttrEntry {
    key: (Option<String>, String),
    local: String,
    prefix: Option<String>,
    namespace: Option<String>,
    value: String,
}

fn attribute_entries(attributes: &[Attribute]) -> Vec<AttrEntry> {
    attributes
        .iter()
        .map(|attribute| AttrEntry {
            key: (attribute.namespace.clone(), attribute.local.clone()),
            local: attribute.local.clone(),
            prefix: attribute.prefix.clone(),
            namespace: attribute.namespace.clone(),
            value: attribute.value.clone(),
        })
        .collect()
}

fn attribute_selector_name(entry: &AttrEntry, state: &mut GenState) -> String {
    match entry.namespace.as_deref() {
        None => entry.local.clone(),
        Some(uri) => {
            let prefix = state.prefix_for(uri, entry.prefix.as_deref());
            format!("{prefix}:{}", entry.local)
        }
    }
}

fn diff_element(
    work: &mut Arena,
    work_id: NodeId,
    target: &Arena,
    target_id: NodeId,
    state: &mut GenState,
) -> Result<()> {
    diff_attributes(work, work_id, target, target_id, state)?;
    diff_children(work, work_id, target, target_id, state)
}

fn diff_attributes(
    work: &mut Arena,
    work_id: NodeId,
    target: &Arena,
    target_id: NodeId,
    state: &mut GenState,
) -> Result<()> {
    let work_entries = attribute_entries(&work.nodes[work_id].attributes);
    let target_entries = attribute_entries(&target.nodes[target_id].attributes);
    let selector = element_selector(work, work_id, state);

    for entry in &work_entries {
        if !target_entries.iter().any(|target| target.key == entry.key) {
            let name = attribute_selector_name(entry, state);
            emit(
                work,
                state,
                OpSpec::new("remove", format!("{selector}/@{name}")),
            )?;
        }
    }

    for entry in &target_entries {
        let current = work_entries
            .iter()
            .rev()
            .find(|work_entry| work_entry.key == entry.key);
        let name = attribute_selector_name(entry, state);
        match current {
            None => {
                let mut spec = OpSpec::new("add", selector.clone());
                spec.type_attr = Some(format!("@{name}"));
                spec.content = entry.value.clone();
                spec.text = entry.value.clone();
                emit(work, state, spec)?;
            }
            Some(current) if current.value != entry.value => {
                let mut spec = OpSpec::new("replace", format!("{selector}/@{name}"));
                spec.content = entry.value.clone();
                spec.text = entry.value.clone();
                emit(work, state, spec)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn signature_later(
    nodes: &[NodeId],
    index: usize,
    nodes_arena: &Arena,
    probe_arena: &Arena,
    probe: NodeId,
) -> bool {
    let signature = serialize_node(probe_arena, probe);
    nodes
        .iter()
        .skip(index + 1)
        .any(|&id| serialize_node(nodes_arena, id) == signature)
}

fn add_node(
    work: &mut Arena,
    work_parent: NodeId,
    target: &Arena,
    target_node: NodeId,
    anchor: Option<NodeId>,
    state: &mut GenState,
) -> Result<()> {
    let content = serialize_node_with_ns(target, target_node);
    if let Some(anchor) = anchor {
        let mut spec = OpSpec::new("add", node_selector(work, anchor, state));
        spec.pos = Some("before".to_string());
        spec.content = content;
        spec.raw = true;
        emit(work, state, spec)
    } else {
        let mut spec = OpSpec::new("add", element_selector(work, work_parent, state));
        spec.content = content;
        spec.raw = true;
        emit(work, state, spec)
    }
}

fn replace_node(
    work: &mut Arena,
    work_node: NodeId,
    target: &Arena,
    target_node: NodeId,
    state: &mut GenState,
) -> Result<()> {
    let content = serialize_node_with_ns(target, target_node);
    let mut spec = OpSpec::new("replace", node_selector(work, work_node, state));
    spec.content = content;
    spec.raw = true;
    emit(work, state, spec)
}

fn remove_surplus_children(
    work: &mut Arena,
    work_id: NodeId,
    keep_length: usize,
    state: &mut GenState,
) -> Result<()> {
    loop {
        let children: Vec<NodeId> = work.nodes[work_id].children.clone();
        if children.len() <= keep_length {
            break;
        }
        let last = *children.last().expect("non-empty children");
        let spec = OpSpec::new("remove", node_selector(work, last, state));
        emit(work, state, spec)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn diff_child_step(
    work: &mut Arena,
    work_children: &[NodeId],
    target: &Arena,
    target_children: &[NodeId],
    index: usize,
    work_node: NodeId,
    target_node: NodeId,
    state: &mut GenState,
) -> Result<usize> {
    if nodes_equal(work, work_node, target, target_node) {
        return Ok(index + 1);
    }
    if signature_later(work_children, index, work, target, target_node) {
        let sel = node_selector(work, work_node, state);
        emit(work, state, OpSpec::new("remove", sel))?;
        return Ok(index);
    }
    if signature_later(target_children, index, target, work, work_node) {
        let work_id = work.nodes[work_node].parent.expect("attached work node");
        add_node(work, work_id, target, target_node, Some(work_node), state)?;
        return Ok(index + 1);
    }
    if work.nodes[work_node].kind == Kind::Element
        && target.nodes[target_node].kind == Kind::Element
        && same_name_in(work, work_node, target, target_node)
    {
        diff_element(work, work_node, target, target_node, state)?;
        return Ok(index + 1);
    }
    if replaceable(work, work_node, target, target_node) {
        replace_node(work, work_node, target, target_node, state)?;
        return Ok(index + 1);
    }
    let sel = node_selector(work, work_node, state);
    emit(work, state, OpSpec::new("remove", sel))?;
    Ok(index)
}

fn diff_children(
    work: &mut Arena,
    work_id: NodeId,
    target: &Arena,
    target_id: NodeId,
    state: &mut GenState,
) -> Result<()> {
    let target_children: Vec<NodeId> = target.nodes[target_id].children.clone();
    let mut index = 0usize;
    while index < target_children.len() {
        let work_children: Vec<NodeId> = work.nodes[work_id].children.clone();
        let target_node = target_children[index];
        if index >= work_children.len() {
            add_node(work, work_id, target, target_node, None, state)?;
            index += 1;
            continue;
        }
        let work_node = work_children[index];
        index = diff_child_step(
            work,
            &work_children,
            target,
            &target_children,
            index,
            work_node,
            target_node,
            state,
        )?;
    }
    remove_surplus_children(work, work_id, target_children.len(), state)
}

// -- public API ------------------------------------------------------------

/// Emit the RFC 5261 XML diff document taking `from` to `to`.
///
/// # Errors
///
/// Returns parse errors and [`Error::PatchError`] for a document
/// without a root element or an unresolvable selector.
pub fn generate(from: &str, to: &str) -> Result<String> {
    let mut work = parse_arena(from, true)?;
    let target = parse_arena(to, true)?;
    let Some(work_root) = work.root() else {
        return Err(patch_error("the XML document has no root element"));
    };
    let Some(target_root) = target.root() else {
        return Err(patch_error("the XML document has no root element"));
    };
    let mut state = GenState::new();
    if same_name_in(&work, work_root, &target, target_root) {
        diff_element(&mut work, work_root, &target, target_root, &mut state)?;
    } else {
        let selector = element_selector(&work, work_root, &mut state);
        let content = serialize_node_with_ns(&target, target_root);
        let mut spec = OpSpec::new("replace", selector);
        spec.content = content;
        spec.raw = true;
        emit(&mut work, &mut state, spec)?;
    }
    Ok(state.render())
}

/// Apply an RFC 5261 XML diff document and return the canonical form of
/// the patched document (C14N 1.1 with comments, so comments and
/// processing instructions survive the application).
///
/// # Errors
///
/// Returns parse errors and [`Error::PatchError`] naming the selector
/// that matched nothing or more than one node, an undefined namespace
/// prefix, a node-type mismatch in `replace`, an attempt to remove the
/// document root, or an unknown operation element.
pub fn apply(document: &str, patch: &str) -> Result<String> {
    let mut arena = parse_arena(document, true)?;
    let patch_arena = parse_arena(patch, true)?;
    let (namespaces, specs) = parse_patch(&patch_arena)?;
    for spec in &specs {
        apply_spec(&mut arena, spec, &namespaces)?;
    }
    let serialized = serialize_document(&arena);
    crate::xml::canonicalize(&serialized, true)
}
