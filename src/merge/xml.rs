//! XML and HTML structural three-way merge (moxml/canon-rs#41,
//! moxml/canon#478).
//!
//! The XML/HTML lane mirrors the JSON/YAML merge semantics on the
//! element tree instead of the data tree:
//!
//! * **Inputs** are normalized through the format's canonical form
//!   first — C14N 1.1 with comments for XML, the HTML canonical form
//!   for HTML — so formatting, attribute order, CDATA vs text and
//!   entity-spelling differences vanish before the merge. Equality
//!   compares expanded names (`{namespace-uri}local`), so namespace
//!   prefix spelling never conflicts either.
//! * **Attributes** merge as a map keyed by expanded name: identical
//!   edits apply once, one-sided additions/deletions/changes apply,
//!   both sides adding the same attribute differently is an
//!   [`ConflictReason::AddAdd`] conflict, one side modifying while the
//!   other deletes is a [`ConflictReason::ModifyDelete`] conflict, and
//!   differing changes are a [`ConflictReason::Value`] conflict.
//! * **Element children** align by identity attribute — `xml:id` for
//!   XML, `id` for HTML, or a caller-supplied attribute
//!   ([`super::MergeOptions::identity_attribute`]) — and fall back to
//!   canonical-subtree equality plus positional alignment for unkeyed
//!   nodes (including text, comments and processing instructions).
//!   Each side's edits are expressed as hunks over the base children;
//!   non-overlapping hunks compose, overlapping hunks with identical
//!   results merge once, an overlapping keyed region resolves element
//!   by element (producing `add_add` / `modify_delete` conflicts for
//!   elements added or deleted on one side), an equal-length overlap
//!   recurses positionally, and any other overlap is a
//!   [`ConflictReason::SequenceOverlap`] conflict at the parent's
//!   selector with the conflicting base/ours/theirs slices.
//! * **Elements, text, comments, processing instructions** merge by
//!   canonical equality: equal edits are taken once, a one-sided edit
//!   wins, and pairwise-different edits recurse (elements with the same
//!   expanded name) or report a [`ConflictReason::Value`] conflict.
//!
//! # Conflict paths
//!
//! Conflict paths use the RFC 5261 selector shape of
//! [`crate::patch::xml`], rooted at the document:
//!
//! * an element step is its qualified name (`doc`, `a:item`), with a
//!   one-based predicate among same-expanded-name siblings when there
//!   is more than one (`doc/item[2]`);
//! * an attribute step is `@qname` (`doc/item[2]/@status`,
//!   `doc/@xml:id`); a namespaced attribute added by both sides with
//!   different prefixes uses `@{uri}local`;
//! * text, comment and processing-instruction steps are `text()[n]`,
//!   `comment()[n]` and `processing-instruction('target')[n]`
//!   (the predicate is omitted for a PI when it is the only sibling of
//!   its target);
//! * an element inserted by both sides (an `add_add` conflict) carries
//!   an explicit positional predicate counted in the base parent
//!   (`doc/item[3]`), and a document-level conflict path is empty.
//!
//! Conflict values are [`PatchValue::String`]s: the attribute value,
//! the text or comment content, or the serialized node (for elements
//! and processing instructions). A sequence-region conflict carries
//! [`PatchValue::Sequence`]s of those values.
//!
//! # Output
//!
//! The merged document is rendered in the format's canonical form:
//! C14N 1.1 **with comments** for XML (the same product the RFC 5261
//! patch layer returns — comments and processing instructions survive
//! the merge), and the HTML canonical form for HTML (`Format::Html`
//! keeps the XHTML lane when the inputs are XHTML). Conflict detection
//! is symmetric: swapping `ours` and `theirs` yields the same conflict
//! paths, reasons and values (swapped), and a clean merge is
//! commutative.

use std::collections::{BTreeMap, HashMap, HashSet};

use leptris::{
    Document as LeptrisDocument, Element as LeptrisElement, Node as LeptrisNode, NodeKind,
};

use crate::error::{Error, Result};
use crate::format::Format;
use crate::patch::PatchValue;
use crate::xml::XML_NAMESPACE_URI;

use super::{
    lcs_pairs, ranges_overlap, Conflict, ConflictReason, MergeOptions, MergeResult, UnionFind,
    ARRAY_MERGE_CELL_BUDGET,
};

/// The serialization/canonicalization lane of a merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    /// `Format::Xml`: XML serialization, C14N 1.1 with comments output.
    Xml,
    /// `Format::Html4` / `Format::Html5`, or HTML-lane `Format::Html`:
    /// HTML serialization, HTML canonical form output.
    Html5,
    /// `Format::Html` with XHTML input: XML serialization, the XHTML
    /// canonical form output.
    Xhtml,
}

struct Context {
    lane: Lane,
    format: Format,
    identity: Option<IdentityTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Element,
    Text,
    Comment,
    Pi,
    DocType,
}

#[derive(Debug, Clone, PartialEq)]
struct Attr {
    ns: Option<String>,
    local: String,
    prefix: Option<String>,
    value: String,
}

impl Attr {
    fn qname(&self) -> String {
        match &self.prefix {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}:{}", self.local),
            _ => self.local.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Node {
    kind: Kind,
    /// Element local name, PI target, or doctype name.
    name: String,
    /// Element namespace URI.
    ns: Option<String>,
    /// Element prefix as spelled in the source.
    prefix: Option<String>,
    /// Namespace declarations written on the element, as spelled.
    declarations: Vec<(Option<String>, String)>,
    attrs: Vec<Attr>,
    /// Text/comment content or PI data.
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn qname(&self) -> String {
        match &self.prefix {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}:{}", self.name),
            _ => self.name.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
struct Document {
    children: Vec<Node>,
}

// -- entry point -----------------------------------------------------------

pub(super) fn merge_documents(
    format: Format,
    base: &str,
    ours: &str,
    theirs: &str,
    options: &MergeOptions,
) -> Result<MergeResult> {
    let lane = output_lane(format, base, ours, theirs);
    let base_doc = parse_input(base, format)?;
    let ours_doc = parse_input(ours, format)?;
    let theirs_doc = parse_input(theirs, format)?;
    let ctx = Context {
        lane,
        format,
        identity: identity_target(options, format),
    };
    let mut conflicts = Vec::new();
    let children = merge_children(
        &base_doc.children,
        &ours_doc.children,
        &theirs_doc.children,
        "",
        &ctx,
        &mut conflicts,
    );
    conflicts.sort_by(|left, right| left.path.cmp(&right.path));
    let clean = conflicts.is_empty();
    let merged = render_document(&Document { children }, &ctx)?;
    Ok(MergeResult {
        merged,
        conflicts,
        clean,
    })
}

fn output_lane(format: Format, base: &str, ours: &str, theirs: &str) -> Lane {
    match format {
        Format::Xml => Lane::Xml,
        Format::Html => {
            if [base, ours, theirs]
                .iter()
                .any(|input| crate::html::is_xhtml_input(input))
            {
                Lane::Xhtml
            } else {
                Lane::Html5
            }
        }
        Format::Html4 | Format::Html5 => Lane::Html5,
        _ => Lane::Xml,
    }
}

// -- parsing ---------------------------------------------------------------

fn parse_input(input: &str, format: Format) -> Result<Document> {
    match format {
        Format::Xml => {
            let canonical = crate::xml::canonicalize(input, true)?;
            let doc = crate::xml::parse_document(&canonical)?;
            from_leptris_document(&doc).map_err(|error| Error::XmlParse(error.to_string()))
        }
        Format::Html | Format::Html4 | Format::Html5 => {
            let canonical = crate::html::canonical_form(input, format)?;
            if format == Format::Html && crate::html::is_xhtml_input(input) {
                let doc = crate::xml::parse_document(&canonical)?;
                from_leptris_document(&doc).map_err(|error| Error::XmlParse(error.to_string()))
            } else {
                let doc = crate::html::parse_html_document(&canonical)?;
                let mut tree = from_leptris_document(&doc)
                    .map_err(|error| Error::HtmlParse(error.to_string()))?;
                prune_html_formatting_whitespace(&mut tree);
                Ok(tree)
            }
        }
        other => Err(Error::UnsupportedMergeFormat(other)),
    }
}

fn from_leptris_document(doc: &LeptrisDocument) -> std::result::Result<Document, leptris::Error> {
    let mut children = Vec::new();
    for child in doc.children() {
        if matches!(child.kind(), NodeKind::Text | NodeKind::CData) {
            // Document-level whitespace is formatting; the canonical
            // parse never carries meaningful character data there.
            continue;
        }
        if let Some(node) = from_leptris_node(&child)? {
            push_child(&mut children, node);
        }
    }
    Ok(Document { children })
}

fn from_leptris_node(node: &LeptrisNode<'_>) -> std::result::Result<Option<Node>, leptris::Error> {
    match node.kind() {
        NodeKind::Element => {
            let Some(element) = node.element() else {
                return Ok(None);
            };
            Ok(Some(from_leptris_element(&element)?))
        }
        NodeKind::Text | NodeKind::CData => Ok(Some(Node {
            kind: Kind::Text,
            name: String::new(),
            ns: None,
            prefix: None,
            declarations: Vec::new(),
            attrs: Vec::new(),
            text: node.text().unwrap_or("").to_string(),
            children: Vec::new(),
        })),
        NodeKind::Comment => Ok(Some(Node {
            kind: Kind::Comment,
            name: String::new(),
            ns: None,
            prefix: None,
            declarations: Vec::new(),
            attrs: Vec::new(),
            text: node.text().unwrap_or("").to_string(),
            children: Vec::new(),
        })),
        NodeKind::Pi => Ok(Some(Node {
            kind: Kind::Pi,
            name: node.pi_target().unwrap_or("").to_string(),
            ns: None,
            prefix: None,
            declarations: Vec::new(),
            attrs: Vec::new(),
            text: node.text().unwrap_or("").to_string(),
            children: Vec::new(),
        })),
        NodeKind::DocType => Ok(Some(Node {
            kind: Kind::DocType,
            name: node
                .element()
                .map(|element| element.name().to_string())
                .unwrap_or_else(|| node.text().unwrap_or("html").to_string()),
            ns: None,
            prefix: None,
            declarations: Vec::new(),
            attrs: Vec::new(),
            text: node.text().unwrap_or("").to_string(),
            children: Vec::new(),
        })),
        _ => Ok(None),
    }
}

fn from_leptris_element(element: &LeptrisElement<'_>) -> std::result::Result<Node, leptris::Error> {
    let declarations = element
        .namespace_declarations()
        .into_iter()
        .map(|declaration| {
            (
                declaration
                    .prefix
                    .filter(|prefix| !prefix.is_empty())
                    .map(str::to_string),
                declaration.uri.to_string(),
            )
        })
        .collect();
    let attrs = element
        .attribute_rows()?
        .into_iter()
        .map(|row| {
            let prefix = row.prefix.filter(|prefix| !prefix.is_empty());
            let local = match &prefix {
                Some(prefix) => row
                    .name
                    .strip_prefix(&format!("{prefix}:"))
                    .map_or_else(|| local_name_from(&row.name), str::to_string),
                None => local_name_from(&row.name),
            };
            let mut ns = row.namespace.filter(|uri| !uri.is_empty());
            if ns.is_none() && prefix.as_deref() == Some("xml") {
                ns = Some(XML_NAMESPACE_URI.to_string());
            }
            Attr {
                ns,
                local,
                prefix,
                value: row.value,
            }
        })
        .collect();
    let mut children = Vec::new();
    for child in element.child_nodes() {
        if matches!(child.kind(), NodeKind::DocType) {
            continue;
        }
        if let Some(node) = from_leptris_node(&child)? {
            push_child(&mut children, node);
        }
    }
    Ok(Node {
        kind: Kind::Element,
        name: element.name().to_string(),
        ns: element
            .namespace_uri()
            .filter(|uri| !uri.is_empty())
            .map(str::to_string),
        prefix: element
            .prefix()
            .filter(|prefix| !prefix.is_empty())
            .map(str::to_string),
        declarations,
        attrs,
        text: String::new(),
        children,
    })
}

/// Drops the block-spacing whitespace text nodes the HTML canonical
/// formatter inserts between adjacent block elements. The final
/// `canonical_form` render re-inserts them, so the merged tree is
/// free of formatting noise while every semantically visible space
/// (inline runs, leading/trailing block spaces, whitespace-sensitive
/// elements) is kept.
fn prune_html_formatting_whitespace(doc: &mut Document) {
    let mut children = std::mem::take(&mut doc.children);
    prune_html_children(&mut children, false);
    doc.children = children;
}

fn prune_html_children(children: &mut Vec<Node>, inside_sensitive: bool) {
    if inside_sensitive || children.is_empty() {
        return;
    }
    let count = children.len();
    let mut keep = vec![true; count];
    for index in 0..count {
        let node = &children[index];
        if node.kind != Kind::Text || !is_html_strip_only(&node.text) {
            continue;
        }
        let previous = children[..index]
            .iter()
            .rev()
            .find(|sibling| sibling.kind == Kind::Element);
        let next = children[index + 1..]
            .iter()
            .find(|sibling| sibling.kind == Kind::Element);
        if previous.is_some_and(|sibling| is_html_block(&sibling.name))
            && next.is_some_and(|sibling| is_html_block(&sibling.name))
        {
            keep[index] = false;
        }
    }
    let mut pruned = Vec::with_capacity(count);
    for (index, mut node) in std::mem::take(children).into_iter().enumerate() {
        if !keep[index] {
            continue;
        }
        if node.kind == Kind::Element {
            let sensitive = is_html_whitespace_sensitive(&node.name);
            prune_html_children(&mut node.children, sensitive);
        }
        pruned.push(node);
    }
    *children = pruned;
}

/// Ruby `WhitespacePolicy::STRIP_ONLY`: ASCII whitespace plus NUL.
fn is_html_strip_only(text: &str) -> bool {
    text.chars()
        .all(|ch| matches!(ch, '\0' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' '))
}

fn is_html_block(name: &str) -> bool {
    crate::html::HTML_BLOCK_ELEMENTS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(name))
}

fn is_html_whitespace_sensitive(name: &str) -> bool {
    crate::html::HTML_WHITESPACE_SENSITIVE_ELEMENTS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(name))
}

fn local_name_from(name: &str) -> String {
    match name.split_once(':') {
        Some((_, local)) => local.to_string(),
        None => name.to_string(),
    }
}

/// Appends a child, coalescing adjacent text nodes (the XPath data
/// model has one text node per run).
fn push_child(children: &mut Vec<Node>, node: Node) {
    if node.kind == Kind::Text {
        if let Some(last) = children.last_mut() {
            if last.kind == Kind::Text {
                last.text.push_str(&node.text);
                return;
            }
        }
    }
    children.push(node);
}

// -- canonical equality ----------------------------------------------------

fn push_field(out: &mut String, value: &str) {
    out.push_str(&value.len().to_string());
    out.push(':');
    out.push_str(value);
    out.push(',');
}

fn expanded_name(ns: Option<&str>, local: &str) -> String {
    match ns {
        Some(uri) if !uri.is_empty() => format!("{{{uri}}}{local}"),
        _ => local.to_string(),
    }
}

fn canonical_key_into(node: &Node, out: &mut String) {
    match node.kind {
        Kind::Element => {
            out.push('E');
            push_field(out, node.ns.as_deref().unwrap_or(""));
            push_field(out, &node.name);
            let mut attrs: Vec<&Attr> = node.attrs.iter().collect();
            attrs.sort_by(|left, right| {
                (left.ns.as_deref().unwrap_or(""), left.local.as_str())
                    .cmp(&(right.ns.as_deref().unwrap_or(""), right.local.as_str()))
            });
            out.push('[');
            for attr in attrs {
                push_field(out, attr.ns.as_deref().unwrap_or(""));
                push_field(out, &attr.local);
                push_field(out, &attr.value);
            }
            out.push(']');
            out.push('(');
            for child in &node.children {
                canonical_key_into(child, out);
            }
            out.push(')');
        }
        Kind::Text => {
            out.push('T');
            push_field(out, &node.text);
        }
        Kind::Comment => {
            out.push('C');
            push_field(out, &node.text);
        }
        Kind::Pi => {
            out.push('P');
            push_field(out, &node.name);
            push_field(out, &node.text);
        }
        Kind::DocType => {
            out.push('D');
            push_field(out, &node.name);
            push_field(out, &node.text);
        }
    }
}

fn canonical_key(node: &Node) -> String {
    let mut out = String::new();
    canonical_key_into(node, &mut out);
    out
}

fn canonical_eq(left: &Node, right: &Node) -> bool {
    canonical_key(left) == canonical_key(right)
}

fn lists_equal(left: &[Node], right: &[Node]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left_node, right_node)| canonical_eq(left_node, right_node))
}

fn same_expanded_element(left: &Node, right: &Node) -> bool {
    left.kind == Kind::Element
        && right.kind == Kind::Element
        && left.name == right.name
        && left.ns == right.ns
}

/// Deterministic, side-symmetric choice between canonically equal
/// nodes: the lexicographically smaller serialized spelling.
fn choose_node(left: &Node, right: &Node, ctx: &Context) -> Node {
    if serialize_node(left, ctx) <= serialize_node(right, ctx) {
        left.clone()
    } else {
        right.clone()
    }
}

fn choose_list(left: &[Node], right: &[Node], ctx: &Context) -> Vec<Node> {
    let key = |nodes: &[Node]| -> Vec<String> {
        nodes.iter().map(|node| serialize_node(node, ctx)).collect()
    };
    if key(left) <= key(right) {
        left.to_vec()
    } else {
        right.to_vec()
    }
}

// -- identity attributes ---------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum IdentityTarget {
    /// Expanded-name match: `ns: None` is the no-namespace attribute.
    Expanded { ns: Option<String>, local: String },
    /// Lexical qualified-name match for a caller-supplied non-`xml`
    /// prefix that cannot be resolved before parsing.
    Qualified { prefix: String, local: String },
}

fn identity_target(options: &MergeOptions, format: Format) -> Option<IdentityTarget> {
    let name = match &options.identity_attribute {
        Some(name) if name.is_empty() => return None,
        Some(name) => name.clone(),
        None => match format {
            Format::Xml => "xml:id".to_string(),
            Format::Html | Format::Html4 | Format::Html5 => "id".to_string(),
            _ => return None,
        },
    };
    Some(parse_identity_target(&name))
}

fn parse_identity_target(name: &str) -> IdentityTarget {
    if let Some(rest) = name.strip_prefix('{') {
        if let Some(close) = rest.find('}') {
            let uri = &rest[..close];
            let local = &rest[close + 1..];
            return IdentityTarget::Expanded {
                ns: if uri.is_empty() {
                    None
                } else {
                    Some(uri.to_string())
                },
                local: local.to_string(),
            };
        }
    }
    if let Some((prefix, local)) = name.split_once(':') {
        if prefix == "xml" {
            return IdentityTarget::Expanded {
                ns: Some(XML_NAMESPACE_URI.to_string()),
                local: local.to_string(),
            };
        }
        return IdentityTarget::Qualified {
            prefix: prefix.to_string(),
            local: local.to_string(),
        };
    }
    IdentityTarget::Expanded {
        ns: None,
        local: name.to_string(),
    }
}

fn identity_value<'a>(node: &'a Node, target: &IdentityTarget) -> Option<&'a str> {
    if node.kind != Kind::Element {
        return None;
    }
    node.attrs
        .iter()
        .find(|attr| match target {
            IdentityTarget::Expanded { ns, local } => {
                attr.local == *local && attr.ns.as_deref() == ns.as_deref()
            }
            IdentityTarget::Qualified { prefix, local } => {
                attr.local == *local && attr.prefix.as_deref() == Some(prefix.as_str())
            }
        })
        .map(|attr| attr.value.as_str())
}

/// The identity key of an element: expanded element name plus the
/// configured identity attribute's value.
fn node_identity_key(node: &Node, target: &IdentityTarget) -> Option<String> {
    let value = identity_value(node, target)?;
    let mut key = String::from("I");
    push_field(&mut key, node.ns.as_deref().unwrap_or(""));
    push_field(&mut key, &node.name);
    push_field(&mut key, value);
    Some(key)
}

/// The LCS alignment key: the identity key for elements carrying the
/// configured identity attribute, the canonical subtree key otherwise.
fn alignment_key(node: &Node, ctx: &Context) -> String {
    if let Some(target) = &ctx.identity {
        if let Some(key) = node_identity_key(node, target) {
            return key;
        }
    }
    let mut key = String::from("K");
    push_field(&mut key, &canonical_key(node));
    key
}

// -- conflict paths --------------------------------------------------------

fn join_path(parent: &str, step: &str) -> String {
    if parent.is_empty() {
        step.to_string()
    } else {
        format!("{parent}/{step}")
    }
}

/// The selector step of `siblings[index]` in the base tree, mirroring
/// the RFC 5261 selector grammar of [`crate::patch::xml`].
fn base_child_step(siblings: &[Node], index: usize) -> String {
    let node = &siblings[index];
    match node.kind {
        Kind::Element => {
            let positions: Vec<usize> = siblings
                .iter()
                .enumerate()
                .filter(|(_, sibling)| same_expanded_element(sibling, node))
                .map(|(position, _)| position)
                .collect();
            let name = node.qname();
            if positions.len() > 1 {
                let ordinal = positions
                    .iter()
                    .position(|&position| position == index)
                    .map_or(0, |position| position + 1);
                format!("{name}[{ordinal}]")
            } else {
                name
            }
        }
        Kind::Text => {
            let positions: Vec<usize> = siblings
                .iter()
                .enumerate()
                .filter(|(_, sibling)| sibling.kind == Kind::Text)
                .map(|(position, _)| position)
                .collect();
            let ordinal = positions
                .iter()
                .position(|&position| position == index)
                .map_or(0, |position| position + 1);
            format!("text()[{ordinal}]")
        }
        Kind::Comment => {
            let positions: Vec<usize> = siblings
                .iter()
                .enumerate()
                .filter(|(_, sibling)| sibling.kind == Kind::Comment)
                .map(|(position, _)| position)
                .collect();
            let ordinal = positions
                .iter()
                .position(|&position| position == index)
                .map_or(0, |position| position + 1);
            format!("comment()[{ordinal}]")
        }
        Kind::Pi => {
            let positions: Vec<usize> = siblings
                .iter()
                .enumerate()
                .filter(|(_, sibling)| sibling.kind == Kind::Pi && sibling.name == node.name)
                .map(|(position, _)| position)
                .collect();
            let base = format!("processing-instruction('{}')", node.name);
            if positions.len() > 1 {
                let ordinal = positions
                    .iter()
                    .position(|&position| position == index)
                    .map_or(0, |position| position + 1);
                format!("{base}[{ordinal}]")
            } else {
                base
            }
        }
        Kind::DocType => "doctype()".to_string(),
    }
}

fn child_path(parent: &str, siblings: &[Node], index: usize) -> String {
    join_path(parent, &base_child_step(siblings, index))
}

/// The selector step of an element inserted at `gap_index` in the base
/// sibling list (a symmetric name from the two sides and an explicit
/// positional predicate counted in the base parent).
fn inserted_element_step(
    siblings: &[Node],
    gap_index: usize,
    ours: &Node,
    theirs: &Node,
) -> String {
    let name = if ours.qname() == theirs.qname() {
        ours.qname()
    } else if ours.ns.is_some() && ours.ns == theirs.ns {
        expanded_name(ours.ns.as_deref(), &ours.name)
    } else {
        ours.qname()
    };
    let count = siblings
        .iter()
        .take(gap_index.min(siblings.len()))
        .filter(|sibling| same_expanded_element(sibling, ours))
        .count();
    format!("{name}[{}]", count + 1)
}

fn inserted_element_path(
    parent: &str,
    siblings: &[Node],
    gap_index: usize,
    ours: &Node,
    theirs: &Node,
) -> String {
    join_path(
        parent,
        &inserted_element_step(siblings, gap_index, ours, theirs),
    )
}

fn attr_step_name(base: Option<&Attr>, ours: Option<&Attr>, theirs: Option<&Attr>) -> String {
    if let Some(base) = base {
        return base.qname();
    }
    let (ours, theirs) = match (ours, theirs) {
        (Some(ours), Some(theirs)) => (ours, theirs),
        (Some(ours), None) => return ours.qname(),
        (None, Some(theirs)) => return theirs.qname(),
        (None, None) => return String::new(),
    };
    if ours.qname() == theirs.qname() {
        return ours.qname();
    }
    match ours.ns.as_deref() {
        Some(uri) if !uri.is_empty() => format!("{{{uri}}}{}", ours.local),
        _ => ours.local.clone(),
    }
}

// -- conflict construction -------------------------------------------------

fn push_conflict(
    path: &str,
    base: Option<PatchValue>,
    ours: Option<PatchValue>,
    theirs: Option<PatchValue>,
    reason: ConflictReason,
    conflicts: &mut Vec<Conflict>,
) {
    conflicts.push(Conflict {
        path: path.to_string(),
        base,
        ours,
        theirs,
        reason,
    });
}

fn node_value(node: &Node, ctx: &Context) -> PatchValue {
    match node.kind {
        Kind::Text | Kind::Comment => PatchValue::String(node.text.clone()),
        Kind::Element | Kind::Pi | Kind::DocType => PatchValue::String(serialize_node(node, ctx)),
    }
}

fn list_value(nodes: &[Node], ctx: &Context) -> PatchValue {
    PatchValue::Sequence(nodes.iter().map(|node| node_value(node, ctx)).collect())
}

// -- child-sequence merge --------------------------------------------------

#[derive(Debug, Clone)]
struct Hunk {
    start: usize,
    end: usize,
    items: Vec<Node>,
}

fn hunks_overlap(left: &Hunk, right: &Hunk) -> bool {
    ranges_overlap(left.start, left.end, right.start, right.end)
}

fn hunks_equal(left: &Hunk, right: &Hunk) -> bool {
    left.start == right.start && left.end == right.end && lists_equal(&left.items, &right.items)
}

#[derive(Default)]
struct ComponentGroup {
    ours: Vec<Hunk>,
    theirs: Vec<Hunk>,
}

fn group_span(group: &ComponentGroup) -> (usize, usize) {
    let start = group
        .ours
        .iter()
        .chain(&group.theirs)
        .map(|hunk| hunk.start)
        .min()
        .unwrap_or(0);
    let end = group
        .ours
        .iter()
        .chain(&group.theirs)
        .map(|hunk| hunk.end)
        .max()
        .unwrap_or(start);
    (start, end)
}

fn side_hunks(base: &[Node], side: &[Node], ctx: &Context) -> Vec<Hunk> {
    if lists_equal(base, side) {
        return Vec::new();
    }
    if base.is_empty() {
        return vec![Hunk {
            start: 0,
            end: 0,
            items: side.to_vec(),
        }];
    }
    if side.is_empty() {
        return vec![Hunk {
            start: 0,
            end: base.len(),
            items: Vec::new(),
        }];
    }
    if base.len().saturating_mul(side.len()) > ARRAY_MERGE_CELL_BUDGET {
        return vec![Hunk {
            start: 0,
            end: base.len(),
            items: side.to_vec(),
        }];
    }
    let base_keys: Vec<String> = base.iter().map(|node| alignment_key(node, ctx)).collect();
    let side_keys: Vec<String> = side.iter().map(|node| alignment_key(node, ctx)).collect();
    let pairs = lcs_pairs(&base_keys, &side_keys);
    let moved = moved_identity_pairs(base, side, &pairs, ctx);
    if moved.is_empty() {
        return gap_hunks(base, side, &pairs);
    }

    // A keyed element that exists in both base and side but fell outside
    // the LCS pairs was moved. Express the reordered region as one
    // replacement hunk, expanded until every LCS anchor is wholly inside
    // or wholly outside and no anchor is crossed by a move.
    let (base_min, base_max, side_min, side_max) = move_region(&moved, &pairs);
    let mut hunks = Vec::new();
    let prefix_pairs: Vec<(usize, usize)> = pairs
        .iter()
        .copied()
        .filter(|&(bi, si)| bi < base_min && si < side_min)
        .collect();
    hunks.extend(gap_hunks(
        &base[..base_min],
        &side[..side_min],
        &prefix_pairs,
    ));
    hunks.push(Hunk {
        start: base_min,
        end: base_max + 1,
        items: side[side_min..=side_max].to_vec(),
    });
    let base_offset = base_max + 1;
    let side_offset = side_max + 1;
    let suffix_pairs: Vec<(usize, usize)> = pairs
        .iter()
        .copied()
        .filter(|&(bi, si)| bi > base_max && si > side_max)
        .map(|(bi, si)| (bi - base_offset, si - side_offset))
        .collect();
    for hunk in gap_hunks(&base[base_offset..], &side[side_offset..], &suffix_pairs) {
        hunks.push(Hunk {
            start: hunk.start + base_offset,
            end: hunk.end + base_offset,
            items: hunk.items,
        });
    }
    hunks
}

/// The plain hunk construction over matched pairs: an unmatched gap is a
/// replacement/insertion/deletion hunk, and a pair whose content changed
/// (matched by identity key) is a one-element replacement hunk.
fn gap_hunks(base: &[Node], side: &[Node], pairs: &[(usize, usize)]) -> Vec<Hunk> {
    let mut hunks = Vec::new();
    let mut next_base = 0usize;
    let mut next_side = 0usize;
    for &(base_index, side_index) in pairs {
        if next_base < base_index || next_side < side_index {
            hunks.push(Hunk {
                start: next_base,
                end: base_index,
                items: side[next_side..side_index].to_vec(),
            });
        }
        if !canonical_eq(&base[base_index], &side[side_index]) {
            // Matched by identity key, but the content changed.
            hunks.push(Hunk {
                start: base_index,
                end: base_index + 1,
                items: vec![side[side_index].clone()],
            });
        }
        next_base = base_index + 1;
        next_side = side_index + 1;
    }
    if next_base < base.len() || next_side < side.len() {
        hunks.push(Hunk {
            start: next_base,
            end: base.len(),
            items: side[next_side..].to_vec(),
        });
    }
    hunks
}

/// Unmatched base/side elements sharing an identity key (unique on both
/// sides, and not already matched by the LCS pairs) are moved elements.
fn moved_identity_pairs(
    base: &[Node],
    side: &[Node],
    pairs: &[(usize, usize)],
    ctx: &Context,
) -> Vec<(usize, usize)> {
    let Some(identity) = &ctx.identity else {
        return Vec::new();
    };
    let mut matched_base = vec![false; base.len()];
    let mut matched_side = vec![false; side.len()];
    for &(base_index, side_index) in pairs {
        if base_index < matched_base.len() && side_index < matched_side.len() {
            matched_base[base_index] = true;
            matched_side[side_index] = true;
        }
    }
    let mut base_by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, node) in base.iter().enumerate() {
        if matched_base[index] {
            continue;
        }
        if let Some(key) = node_identity_key(node, identity) {
            base_by_key.entry(key).or_default().push(index);
        }
    }
    let mut side_by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, node) in side.iter().enumerate() {
        if matched_side[index] {
            continue;
        }
        if let Some(key) = node_identity_key(node, identity) {
            side_by_key.entry(key).or_default().push(index);
        }
    }
    let mut moved = Vec::new();
    for (key, base_indices) in &base_by_key {
        if base_indices.len() != 1 {
            continue;
        }
        if let Some(side_indices) = side_by_key.get(key) {
            if side_indices.len() == 1 {
                moved.push((base_indices[0], side_indices[0]));
            }
        }
    }
    moved.sort_unstable();
    moved
}

fn move_region(moved: &[(usize, usize)], pairs: &[(usize, usize)]) -> (usize, usize, usize, usize) {
    let mut base_min = moved
        .iter()
        .map(|&(base_index, _)| base_index)
        .min()
        .unwrap_or(0);
    let mut base_max = moved
        .iter()
        .map(|&(base_index, _)| base_index)
        .max()
        .unwrap_or(0);
    let mut side_min = moved
        .iter()
        .map(|&(_, side_index)| side_index)
        .min()
        .unwrap_or(0);
    let mut side_max = moved
        .iter()
        .map(|&(_, side_index)| side_index)
        .max()
        .unwrap_or(0);
    loop {
        let mut changed = false;
        for &(base_index, side_index) in pairs {
            let base_in = (base_min..=base_max).contains(&base_index);
            let side_in = (side_min..=side_max).contains(&side_index);
            let crossed = moved.iter().any(|&(moved_base, moved_side)| {
                (base_index > moved_base && side_index < moved_side)
                    || (base_index < moved_base && side_index > moved_side)
            });
            if base_in != side_in || crossed {
                let next = (
                    base_min.min(base_index),
                    base_max.max(base_index),
                    side_min.min(side_index),
                    side_max.max(side_index),
                );
                if next != (base_min, base_max, side_min, side_max) {
                    (base_min, base_max, side_min, side_max) = next;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    (base_min, base_max, side_min, side_max)
}

fn splice_component(
    base: &[Node],
    span_start: usize,
    span_end: usize,
    hunks: &[Hunk],
) -> Vec<Node> {
    let mut sorted: Vec<&Hunk> = hunks.iter().collect();
    sorted.sort_by_key(|hunk| (hunk.start, hunk.end));
    let mut items = Vec::new();
    let mut cursor = span_start;
    for hunk in sorted {
        debug_assert!(cursor <= hunk.start, "disjoint hunks on one side");
        items.extend(base[cursor..hunk.start].iter().cloned());
        items.extend(hunk.items.iter().cloned());
        cursor = hunk.end;
    }
    debug_assert!(cursor <= span_end);
    items.extend(base[cursor..span_end].iter().cloned());
    items
}

/// Resolves a component whose elements all carry the configured
/// identity attribute: keyed element-by-element merging, `add_add` for
/// elements introduced by both sides, `modify_delete` for a keyed
/// element modified on one side and deleted on the other. A reorder by
/// one side is preserved when the other side did not reorder; differing
/// reorders by both sides are a sequence-overlap conflict. Returns
/// `None` when the component is not entirely keyed (caller falls back
/// to positional recursion or a sequence-overlap conflict).
#[allow(clippy::too_many_arguments)]
fn resolve_keyed_component(
    base_slice: &[Node],
    ours_result: &[Node],
    theirs_result: &[Node],
    span_start: usize,
    base_siblings: &[Node],
    parent_path: &str,
    ctx: &Context,
    conflicts: &mut Vec<Conflict>,
) -> Option<Vec<Node>> {
    let identity = ctx.identity.as_ref()?;
    let base_keys: Vec<String> = base_slice
        .iter()
        .map(|node| node_identity_key(node, identity))
        .collect::<Option<_>>()?;
    let ours_keys: Vec<String> = ours_result
        .iter()
        .map(|node| node_identity_key(node, identity))
        .collect::<Option<_>>()?;
    let theirs_keys: Vec<String> = theirs_result
        .iter()
        .map(|node| node_identity_key(node, identity))
        .collect::<Option<_>>()?;
    if has_duplicates(&base_keys) || has_duplicates(&ours_keys) || has_duplicates(&theirs_keys) {
        return None;
    }

    let base_positions: BTreeMap<&str, usize> = base_keys
        .iter()
        .enumerate()
        .map(|(index, key)| (key.as_str(), index))
        .collect();
    let ours_entries: BTreeMap<&str, &Node> = ours_keys
        .iter()
        .zip(ours_result)
        .map(|(key, node)| (key.as_str(), node))
        .collect();
    let theirs_entries: BTreeMap<&str, &Node> = theirs_keys
        .iter()
        .zip(theirs_result)
        .map(|(key, node)| (key.as_str(), node))
        .collect();

    let mut outputs: Vec<Option<Node>> = vec![None; base_keys.len()];
    for (base_index, base_key) in base_keys.iter().enumerate() {
        let base_node = &base_slice[base_index];
        let path = child_path(parent_path, base_siblings, span_start + base_index);
        match (
            ours_entries.get(base_key.as_str()).copied(),
            theirs_entries.get(base_key.as_str()).copied(),
        ) {
            (Some(ours_node), Some(theirs_node)) => {
                outputs[base_index] = Some(merge_node(
                    base_node,
                    ours_node,
                    theirs_node,
                    &path,
                    ctx,
                    conflicts,
                ));
            }
            (Some(ours_node), None) => {
                if !canonical_eq(ours_node, base_node) {
                    push_conflict(
                        &path,
                        Some(node_value(base_node, ctx)),
                        Some(node_value(ours_node, ctx)),
                        None,
                        ConflictReason::ModifyDelete,
                        conflicts,
                    );
                    outputs[base_index] = Some(ours_node.clone());
                }
            }
            (None, Some(theirs_node)) => {
                if !canonical_eq(theirs_node, base_node) {
                    push_conflict(
                        &path,
                        Some(node_value(base_node, ctx)),
                        None,
                        Some(node_value(theirs_node, ctx)),
                        ConflictReason::ModifyDelete,
                        conflicts,
                    );
                }
                // Ours deleted the element (wins).
            }
            (None, None) => {}
        }
    }

    // Output order: base order unless exactly one side reordered the
    // surviving base-keyed elements (then that side's order wins).
    let ours_sequence: Vec<&str> = ours_keys
        .iter()
        .filter(|key| base_positions.contains_key(key.as_str()))
        .map(String::as_str)
        .collect();
    let theirs_sequence: Vec<&str> = theirs_keys
        .iter()
        .filter(|key| base_positions.contains_key(key.as_str()))
        .map(String::as_str)
        .collect();
    let ours_reordered = ours_sequence != base_order_restricted(&base_keys, &ours_keys);
    let theirs_reordered = theirs_sequence != base_order_restricted(&base_keys, &theirs_keys);
    let mut order: Vec<&str> = if ours_reordered && !theirs_reordered {
        ours_sequence
    } else if theirs_reordered && !ours_reordered {
        theirs_sequence
    } else if ours_reordered && theirs_reordered {
        if ours_sequence == theirs_sequence {
            ours_sequence
        } else {
            push_conflict(
                parent_path,
                Some(list_value(base_slice, ctx)),
                Some(list_value(ours_result, ctx)),
                Some(list_value(theirs_result, ctx)),
                ConflictReason::SequenceOverlap,
                conflicts,
            );
            ours_sequence
        }
    } else {
        base_keys
            .iter()
            .enumerate()
            .filter(|(index, _)| outputs[*index].is_some())
            .map(|(_, key)| key.as_str())
            .collect()
    };
    for (base_index, base_key) in base_keys.iter().enumerate() {
        if outputs[base_index].is_some() && !order.contains(&base_key.as_str()) {
            order.push(base_key.as_str());
        }
    }

    let ours_anchors = insertion_anchors(&ours_keys, &base_positions);
    let theirs_anchors = insertion_anchors(&theirs_keys, &base_positions);
    let mut insertion_keys: Vec<&str> = Vec::new();
    for key in ours_keys.iter().chain(theirs_keys.iter()) {
        if !base_positions.contains_key(key.as_str()) && !insertion_keys.contains(&key.as_str()) {
            insertion_keys.push(key.as_str());
        }
    }
    insertion_keys.sort_unstable();
    let mut insertions: BTreeMap<Option<String>, Vec<Node>> = BTreeMap::new();
    for key in insertion_keys {
        let ours_node = ours_entries.get(key).copied();
        let theirs_node = theirs_entries.get(key).copied();
        let ours_anchor = ours_anchors.get(key).cloned().flatten();
        let theirs_anchor = theirs_anchors.get(key).cloned().flatten();
        let anchor: Option<String> = match (ours_node, theirs_node) {
            (Some(_), Some(_)) => {
                if anchor_rank(&ours_anchor, &base_positions)
                    <= anchor_rank(&theirs_anchor, &base_positions)
                {
                    ours_anchor
                } else {
                    theirs_anchor
                }
            }
            (Some(_), None) => ours_anchor,
            (None, Some(_)) => theirs_anchor,
            (None, None) => continue,
        };
        let gap_index = match &anchor {
            Some(anchor_key) => base_positions
                .get(anchor_key.as_str())
                .map_or(span_start, |&index| span_start + index + 1),
            None => span_start,
        };
        let node = match (ours_node, theirs_node) {
            (Some(ours_node), Some(theirs_node)) => {
                if canonical_eq(ours_node, theirs_node) {
                    choose_node(ours_node, theirs_node, ctx)
                } else {
                    let path = inserted_element_path(
                        parent_path,
                        base_siblings,
                        gap_index,
                        ours_node,
                        theirs_node,
                    );
                    push_conflict(
                        &path,
                        None,
                        Some(node_value(ours_node, ctx)),
                        Some(node_value(theirs_node, ctx)),
                        ConflictReason::AddAdd,
                        conflicts,
                    );
                    ours_node.clone()
                }
            }
            (Some(ours_node), None) => ours_node.clone(),
            (None, Some(theirs_node)) => theirs_node.clone(),
            (None, None) => continue,
        };
        insertions.entry(anchor).or_default().push(node);
    }

    let mut output = Vec::new();
    if let Some(items) = insertions.remove(&None) {
        output.extend(items);
    }
    for base_key in &order {
        if let Some(&base_index) = base_positions.get(*base_key) {
            if let Some(node) = outputs[base_index].take() {
                output.push(node);
            }
        }
        if let Some(items) = insertions.remove(&Some((*base_key).to_string())) {
            output.extend(items);
        }
    }
    // Insertions anchored on a base element that did not survive.
    for (_, items) in insertions {
        output.extend(items);
    }
    Some(output)
}

/// Base order restricted to the keys present in `keys`.
fn base_order_restricted<'a>(base_keys: &'a [String], keys: &[String]) -> Vec<&'a str> {
    base_keys
        .iter()
        .filter(|key| keys.iter().any(|side_key| side_key == *key))
        .map(String::as_str)
        .collect()
}

/// For each side result's identity-keyed insertion (a key not in base),
/// the preceding base-keyed element in that result, if any.
fn insertion_anchors<'a>(
    keys: &'a [String],
    base_positions: &BTreeMap<&str, usize>,
) -> BTreeMap<&'a str, Option<String>> {
    let mut anchors = BTreeMap::new();
    let mut last_base: Option<String> = None;
    for key in keys {
        if base_positions.contains_key(key.as_str()) {
            last_base = Some(key.clone());
        } else {
            anchors.insert(key.as_str(), last_base.clone());
        }
    }
    anchors
}

fn anchor_rank(anchor: &Option<String>, base_positions: &BTreeMap<&str, usize>) -> usize {
    match anchor {
        None => 0,
        Some(key) => base_positions
            .get(key.as_str())
            .map_or(usize::MAX, |&index| index + 1),
    }
}

fn has_duplicates(keys: &[String]) -> bool {
    let mut seen = HashSet::with_capacity(keys.len());
    !keys.iter().all(|key| seen.insert(key.as_str()))
}

fn merge_children(
    base: &[Node],
    ours: &[Node],
    theirs: &[Node],
    parent_path: &str,
    ctx: &Context,
    conflicts: &mut Vec<Conflict>,
) -> Vec<Node> {
    if lists_equal(ours, theirs) {
        return choose_list(ours, theirs, ctx);
    }
    if lists_equal(ours, base) {
        return theirs.to_vec();
    }
    if lists_equal(theirs, base) {
        return ours.to_vec();
    }
    let ours_hunks = side_hunks(base, ours, ctx);
    let theirs_hunks = side_hunks(base, theirs, ctx);
    if ours_hunks.is_empty() && theirs_hunks.is_empty() {
        return base.to_vec();
    }

    let ours_count = ours_hunks.len();
    let total = ours_count + theirs_hunks.len();
    let mut union_find = UnionFind::new(total);
    let mut paired = vec![false; total];
    for (ours_index, ours_hunk) in ours_hunks.iter().enumerate() {
        for (theirs_index, theirs_hunk) in theirs_hunks.iter().enumerate() {
            if hunks_equal(ours_hunk, theirs_hunk) {
                paired[ours_index] = true;
                paired[ours_count + theirs_index] = true;
                break;
            }
            if hunks_overlap(ours_hunk, theirs_hunk) {
                union_find.union(ours_index, ours_count + theirs_index);
            }
        }
    }

    let mut plan: Vec<Hunk> = Vec::new();
    for (index, hunk) in ours_hunks.iter().enumerate() {
        if paired[index] {
            plan.push(hunk.clone());
        }
    }
    let mut groups: BTreeMap<usize, ComponentGroup> = BTreeMap::new();
    for index in 0..total {
        if paired[index] {
            continue;
        }
        let group = groups.entry(union_find.find(index)).or_default();
        if index < ours_count {
            group.ours.push(ours_hunks[index].clone());
        } else {
            group.theirs.push(theirs_hunks[index - ours_count].clone());
        }
    }

    let mut group_list: Vec<ComponentGroup> = groups.into_values().collect();
    group_list.sort_by_key(group_span);
    for group in group_list {
        if group.ours.is_empty() {
            plan.extend(group.theirs);
            continue;
        }
        if group.theirs.is_empty() {
            plan.extend(group.ours);
            continue;
        }
        let (span_start, span_end) = group_span(&group);
        let base_slice = &base[span_start..span_end];
        let ours_result = splice_component(base, span_start, span_end, &group.ours);
        let theirs_result = splice_component(base, span_start, span_end, &group.theirs);
        if lists_equal(&ours_result, &theirs_result) {
            plan.push(Hunk {
                start: span_start,
                end: span_end,
                items: choose_list(&ours_result, &theirs_result, ctx),
            });
            continue;
        }
        if let Some(items) = resolve_keyed_component(
            base_slice,
            &ours_result,
            &theirs_result,
            span_start,
            base,
            parent_path,
            ctx,
            conflicts,
        ) {
            plan.push(Hunk {
                start: span_start,
                end: span_end,
                items,
            });
            continue;
        }
        if !base_slice.is_empty()
            && ours_result.len() == base_slice.len()
            && theirs_result.len() == base_slice.len()
        {
            let mut items = Vec::with_capacity(base_slice.len());
            for index in 0..base_slice.len() {
                let path = child_path(parent_path, base, span_start + index);
                items.push(merge_node(
                    &base_slice[index],
                    &ours_result[index],
                    &theirs_result[index],
                    &path,
                    ctx,
                    conflicts,
                ));
            }
            plan.push(Hunk {
                start: span_start,
                end: span_end,
                items,
            });
            continue;
        }
        push_conflict(
            parent_path,
            Some(list_value(base_slice, ctx)),
            Some(list_value(&ours_result, ctx)),
            Some(list_value(&theirs_result, ctx)),
            ConflictReason::SequenceOverlap,
            conflicts,
        );
        plan.push(Hunk {
            start: span_start,
            end: span_end,
            items: ours_result,
        });
    }

    plan.sort_by_key(|hunk| (hunk.start, hunk.end));
    let mut output = Vec::new();
    let mut cursor = 0usize;
    for hunk in plan {
        debug_assert!(cursor <= hunk.start, "non-overlapping child plan");
        output.extend(base[cursor..hunk.start].iter().cloned());
        output.extend(hunk.items);
        cursor = hunk.end;
    }
    output.extend(base[cursor..].iter().cloned());
    output
}

// -- node merge ------------------------------------------------------------

fn merge_node(
    base: &Node,
    ours: &Node,
    theirs: &Node,
    path: &str,
    ctx: &Context,
    conflicts: &mut Vec<Conflict>,
) -> Node {
    if canonical_eq(ours, theirs) {
        return choose_node(ours, theirs, ctx);
    }
    if canonical_eq(ours, base) {
        return theirs.clone();
    }
    if canonical_eq(theirs, base) {
        return ours.clone();
    }
    if same_expanded_element(base, ours) && same_expanded_element(base, theirs) {
        return merge_element(base, ours, theirs, path, ctx, conflicts);
    }
    push_conflict(
        path,
        Some(node_value(base, ctx)),
        Some(node_value(ours, ctx)),
        Some(node_value(theirs, ctx)),
        ConflictReason::Value,
        conflicts,
    );
    ours.clone()
}

fn merge_element(
    base: &Node,
    ours: &Node,
    theirs: &Node,
    path: &str,
    ctx: &Context,
    conflicts: &mut Vec<Conflict>,
) -> Node {
    let attrs = merge_attributes(&base.attrs, &ours.attrs, &theirs.attrs, path, conflicts);
    let children = merge_children(
        &base.children,
        &ours.children,
        &theirs.children,
        path,
        ctx,
        conflicts,
    );
    Node {
        kind: Kind::Element,
        name: base.name.clone(),
        ns: base.ns.clone(),
        prefix: base.prefix.clone(),
        declarations: base.declarations.clone(),
        attrs,
        text: String::new(),
        children,
    }
}

fn attr_order_key(attr: &Attr) -> (&str, &str) {
    (attr.ns.as_deref().unwrap_or(""), attr.local.as_str())
}

fn choose_attr(left: &Attr, right: &Attr) -> Attr {
    let key = |attr: &Attr| format!("{}={}", attr.qname(), attr.value);
    if key(left) <= key(right) {
        left.clone()
    } else {
        right.clone()
    }
}

fn choose_attr3(first: &Attr, second: &Attr, third: &Attr) -> Attr {
    choose_attr(&choose_attr(first, second), third)
}

fn find_attr(attrs: &[Attr], ns: &Option<String>, local: &str) -> Option<Attr> {
    attrs
        .iter()
        .find(|attr| attr.local == local && attr.ns == *ns)
        .cloned()
}

fn merge_attributes(
    base: &[Attr],
    ours: &[Attr],
    theirs: &[Attr],
    path: &str,
    conflicts: &mut Vec<Conflict>,
) -> Vec<Attr> {
    let mut keys: Vec<(Option<String>, String)> = Vec::new();
    for attrs in [base, ours, theirs] {
        for attr in attrs {
            let key = (attr.ns.clone(), attr.local.clone());
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys.sort_by(|left, right| {
        (left.0.as_deref().unwrap_or(""), left.1.as_str())
            .cmp(&(right.0.as_deref().unwrap_or(""), right.1.as_str()))
    });

    let mut merged = Vec::new();
    for (ns, local) in &keys {
        let base_attr = find_attr(base, ns, local);
        let ours_attr = find_attr(ours, ns, local);
        let theirs_attr = find_attr(theirs, ns, local);
        let name = attr_step_name(base_attr.as_ref(), ours_attr.as_ref(), theirs_attr.as_ref());
        let attr_path = join_path(path, &format!("@{name}"));
        let result: Option<Attr> = match (&base_attr, &ours_attr, &theirs_attr) {
            (Some(base_attr), Some(ours_attr), Some(theirs_attr)) => {
                if ours_attr.value == theirs_attr.value {
                    if base_attr.value == ours_attr.value {
                        Some(choose_attr3(base_attr, ours_attr, theirs_attr))
                    } else {
                        Some(choose_attr(ours_attr, theirs_attr))
                    }
                } else if ours_attr.value == base_attr.value {
                    Some(theirs_attr.clone())
                } else if theirs_attr.value == base_attr.value {
                    Some(ours_attr.clone())
                } else {
                    push_conflict(
                        &attr_path,
                        Some(PatchValue::String(base_attr.value.clone())),
                        Some(PatchValue::String(ours_attr.value.clone())),
                        Some(PatchValue::String(theirs_attr.value.clone())),
                        ConflictReason::Value,
                        conflicts,
                    );
                    Some(ours_attr.clone())
                }
            }
            (Some(base_attr), Some(ours_attr), None) => {
                if ours_attr.value == base_attr.value {
                    None
                } else {
                    push_conflict(
                        &attr_path,
                        Some(PatchValue::String(base_attr.value.clone())),
                        Some(PatchValue::String(ours_attr.value.clone())),
                        None,
                        ConflictReason::ModifyDelete,
                        conflicts,
                    );
                    Some(ours_attr.clone())
                }
            }
            (Some(base_attr), None, Some(theirs_attr)) => {
                if theirs_attr.value == base_attr.value {
                    None
                } else {
                    push_conflict(
                        &attr_path,
                        Some(PatchValue::String(base_attr.value.clone())),
                        None,
                        Some(PatchValue::String(theirs_attr.value.clone())),
                        ConflictReason::ModifyDelete,
                        conflicts,
                    );
                    None
                }
            }
            (Some(_), None, None) => None,
            (None, Some(ours_attr), Some(theirs_attr)) => {
                if ours_attr.value == theirs_attr.value {
                    Some(choose_attr(ours_attr, theirs_attr))
                } else {
                    push_conflict(
                        &attr_path,
                        None,
                        Some(PatchValue::String(ours_attr.value.clone())),
                        Some(PatchValue::String(theirs_attr.value.clone())),
                        ConflictReason::AddAdd,
                        conflicts,
                    );
                    Some(ours_attr.clone())
                }
            }
            (None, Some(ours_attr), None) => Some(ours_attr.clone()),
            (None, None, Some(theirs_attr)) => Some(theirs_attr.clone()),
            (None, None, None) => None,
        };
        if let Some(attr) = result {
            merged.push(attr);
        }
    }
    merged.sort_by(|left, right| attr_order_key(left).cmp(&attr_order_key(right)));
    merged
}

// -- serialization ---------------------------------------------------------

fn serialize_node(node: &Node, ctx: &Context) -> String {
    let mut out = String::new();
    match ctx.lane {
        Lane::Xml | Lane::Xhtml => {
            let scope = vec![("xml".to_string(), XML_NAMESPACE_URI.to_string())];
            serialize_xml_node(node, &scope, &mut out);
        }
        Lane::Html5 => serialize_html_node(node, &mut out),
    }
    out
}

fn render_document(doc: &Document, ctx: &Context) -> Result<String> {
    match ctx.lane {
        Lane::Xml => {
            let mut out = String::new();
            let scope = vec![("xml".to_string(), XML_NAMESPACE_URI.to_string())];
            for child in &doc.children {
                serialize_xml_node(child, &scope, &mut out);
            }
            crate::xml::canonicalize(&out, true)
        }
        Lane::Html5 => {
            let mut out = String::new();
            for child in &doc.children {
                serialize_html_node(child, &mut out);
            }
            crate::html::canonical_form(&out, ctx.format)
        }
        Lane::Xhtml => {
            let mut out = String::new();
            let scope = vec![("xml".to_string(), XML_NAMESPACE_URI.to_string())];
            for child in &doc.children {
                serialize_xml_node(child, &scope, &mut out);
            }
            crate::html::canonical_form(&out, Format::Html)
        }
    }
}

// -- XML serializer --------------------------------------------------------

fn apply_declaration(
    scope: &mut Vec<(String, String)>,
    declarations: &mut Vec<(Option<String>, String)>,
    prefix: Option<String>,
    uri: &str,
) {
    let key = prefix.clone().unwrap_or_default();
    if let Some(entry) = scope.iter_mut().find(|entry| entry.0.as_str() == key) {
        entry.1 = uri.to_string();
    } else {
        scope.push((key.clone(), uri.to_string()));
    }
    match declarations
        .iter_mut()
        .find(|entry| entry.0.as_deref().unwrap_or("") == key)
    {
        Some(entry) => entry.1 = uri.to_string(),
        None => declarations.push((prefix, uri.to_string())),
    }
}

fn scope_binding(scope: &[(String, String)], prefix: &str) -> Option<String> {
    scope
        .iter()
        .find(|entry| entry.0.as_str() == prefix)
        .map(|entry| entry.1.clone())
}

fn fresh_prefix(scope: &[(String, String)], declarations: &[(Option<String>, String)]) -> String {
    let mut index = 0usize;
    loop {
        let candidate = format!("ns{index}");
        let taken = scope.iter().any(|entry| entry.0 == candidate)
            || declarations
                .iter()
                .any(|entry| entry.0.as_deref() == Some(candidate.as_str()));
        if !taken {
            return candidate;
        }
        index += 1;
    }
}

fn resolve_element_qname(
    scope: &mut Vec<(String, String)>,
    declarations: &mut Vec<(Option<String>, String)>,
    node: &Node,
    reserved: &mut Vec<(String, String)>,
) -> String {
    match node.ns.as_deref().filter(|uri| !uri.is_empty()) {
        None => {
            if scope_binding(scope, "").is_some_and(|uri| !uri.is_empty()) {
                apply_declaration(scope, declarations, None, "");
            }
            node.name.clone()
        }
        Some(uri) if uri == XML_NAMESPACE_URI => {
            reserved.push(("xml".to_string(), uri.to_string()));
            format!("xml:{}", node.name)
        }
        Some(uri) => match node.prefix.as_deref().filter(|prefix| !prefix.is_empty()) {
            Some(prefix) => {
                if scope_binding(scope, prefix).as_deref() != Some(uri) {
                    apply_declaration(scope, declarations, Some(prefix.to_string()), uri);
                }
                reserved.push((prefix.to_string(), uri.to_string()));
                format!("{prefix}:{}", node.name)
            }
            None => {
                if scope_binding(scope, "").as_deref() != Some(uri) {
                    apply_declaration(scope, declarations, None, uri);
                }
                node.name.clone()
            }
        },
    }
}

fn resolve_attr_qname(
    scope: &mut Vec<(String, String)>,
    declarations: &mut Vec<(Option<String>, String)>,
    attr: &Attr,
    reserved: &mut Vec<(String, String)>,
) -> String {
    let ns = attr.ns.as_deref().filter(|uri| !uri.is_empty());
    let Some(uri) = ns else {
        return attr.local.clone();
    };
    if uri == XML_NAMESPACE_URI {
        return format!("xml:{}", attr.local);
    }
    let prefix = attr.prefix.as_deref().filter(|prefix| !prefix.is_empty());
    let usable_in_scope = |scope: &[(String, String)], reserved: &[(String, String)]| {
        scope
            .iter()
            .find(|entry| {
                !entry.0.is_empty()
                    && entry.0.as_str() != "xml"
                    && entry.1.as_str() == uri
                    && reserved
                        .iter()
                        .all(|used| used.0 != entry.0 || used.1.as_str() == uri)
            })
            .map(|entry| entry.0.clone())
    };
    let chosen = if let Some(prefix) = prefix {
        let bound = scope_binding(scope, prefix);
        let conflicts_with_used = reserved
            .iter()
            .any(|used| used.0 == prefix && used.1.as_str() != uri);
        if bound.as_deref() == Some(uri) {
            prefix.to_string()
        } else if !conflicts_with_used {
            apply_declaration(scope, declarations, Some(prefix.to_string()), uri);
            prefix.to_string()
        } else if let Some(usable) = usable_in_scope(scope, reserved) {
            usable
        } else {
            let fresh = fresh_prefix(scope, declarations);
            apply_declaration(scope, declarations, Some(fresh.clone()), uri);
            fresh
        }
    } else if let Some(usable) = usable_in_scope(scope, reserved) {
        usable
    } else {
        let fresh = fresh_prefix(scope, declarations);
        apply_declaration(scope, declarations, Some(fresh.clone()), uri);
        fresh
    };
    reserved.push((chosen.clone(), uri.to_string()));
    format!("{chosen}:{}", attr.local)
}

fn push_xml_text(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

fn push_xml_attr_value(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

fn serialize_xml_node(node: &Node, scope: &[(String, String)], out: &mut String) {
    match node.kind {
        Kind::Element => serialize_xml_element(node, scope, out),
        Kind::Text => push_xml_text(&node.text, out),
        Kind::Comment => {
            out.push_str("<!--");
            out.push_str(&node.text);
            out.push_str("-->");
        }
        Kind::Pi => {
            out.push_str("<?");
            out.push_str(&node.name);
            if !node.text.is_empty() {
                out.push(' ');
                out.push_str(&node.text);
            }
            out.push_str("?>");
        }
        Kind::DocType => {
            out.push_str("<!DOCTYPE ");
            out.push_str(&node.name);
            out.push('>');
        }
    }
}

fn serialize_xml_element(node: &Node, parent_scope: &[(String, String)], out: &mut String) {
    let mut scope = parent_scope.to_vec();
    let mut declarations: Vec<(Option<String>, String)> = Vec::new();
    for (prefix, uri) in &node.declarations {
        apply_declaration(&mut scope, &mut declarations, prefix.clone(), uri);
    }
    let mut reserved: Vec<(String, String)> = Vec::new();
    let qname = resolve_element_qname(&mut scope, &mut declarations, node, &mut reserved);
    let mut attributes = String::new();
    for attr in &node.attrs {
        let attr_qname = resolve_attr_qname(&mut scope, &mut declarations, attr, &mut reserved);
        attributes.push(' ');
        attributes.push_str(&attr_qname);
        attributes.push_str("=\"");
        push_xml_attr_value(&attr.value, &mut attributes);
        attributes.push('"');
    }
    out.push('<');
    out.push_str(&qname);
    for (prefix, uri) in &declarations {
        match prefix {
            Some(prefix) => {
                out.push_str(" xmlns:");
                out.push_str(prefix);
            }
            None => out.push_str(" xmlns"),
        }
        out.push_str("=\"");
        push_xml_attr_value(uri, out);
        out.push('"');
    }
    out.push_str(&attributes);
    out.push('>');
    for child in &node.children {
        serialize_xml_node(child, &scope, out);
    }
    out.push_str("</");
    out.push_str(&qname);
    out.push('>');
}

// -- HTML serializer -------------------------------------------------------

const HTML_VOID_ELEMENTS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

const HTML_RAW_TEXT_ELEMENTS: [&str; 7] = [
    "script",
    "style",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
    "plaintext",
];

const HTML_RCDATA_ELEMENTS: [&str; 2] = ["textarea", "title"];

fn push_html_text(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
}

fn push_html_attr_value(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
}

fn push_html_rcdata(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
}

fn serialize_html_node(node: &Node, out: &mut String) {
    match node.kind {
        Kind::Element => serialize_html_element(node, out),
        Kind::Text => push_html_text(&node.text, out),
        Kind::Comment => {
            out.push_str("<!--");
            out.push_str(&node.text);
            out.push_str("-->");
        }
        Kind::Pi => {
            out.push_str("<?");
            out.push_str(&node.name);
            if !node.text.is_empty() {
                out.push(' ');
                out.push_str(&node.text);
            }
            out.push('>');
        }
        Kind::DocType => {
            out.push_str("<!DOCTYPE ");
            out.push_str(&node.name);
            out.push('>');
        }
    }
}

fn serialize_html_element(node: &Node, out: &mut String) {
    let lower = node.name.to_ascii_lowercase();
    out.push('<');
    out.push_str(&node.name);
    for attr in &node.attrs {
        let name = match &attr.prefix {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}:{}", attr.local),
            _ => attr.local.clone(),
        };
        out.push(' ');
        out.push_str(&name);
        out.push_str("=\"");
        push_html_attr_value(&attr.value, out);
        out.push('"');
    }
    out.push('>');
    if HTML_VOID_ELEMENTS.contains(&lower.as_str()) {
        return;
    }
    if HTML_RAW_TEXT_ELEMENTS.contains(&lower.as_str()) {
        for child in &node.children {
            if child.kind == Kind::Text {
                out.push_str(&child.text);
            }
        }
        out.push_str("</");
        out.push_str(&node.name);
        out.push('>');
        return;
    }
    if HTML_RCDATA_ELEMENTS.contains(&lower.as_str()) {
        for child in &node.children {
            if child.kind == Kind::Text {
                push_html_rcdata(&child.text, out);
            } else {
                serialize_html_node(child, out);
            }
        }
        out.push_str("</");
        out.push_str(&node.name);
        out.push('>');
        return;
    }
    for child in &node.children {
        serialize_html_node(child, out);
    }
    out.push_str("</");
    out.push_str(&node.name);
    out.push('>');
}
