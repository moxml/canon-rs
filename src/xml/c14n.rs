//! Inclusive and exclusive C14N canonicalization on the leptris
//! engine, matching Ruby Canon's XML canonical forms: the inclusive
//! lanes drop whitespace-only character runs under canon's own
//! per-element classification (Ruby `WhitespacePolicy.prune_ignorable_blanks`
//! — libxml2 areBlanks: a blank run is indentation between elements,
//! and survives as an element's only child, after a text sibling, or
//! when the element's first kept child is text; `xml:space="preserve"`
//! suspends the drop until `xml:space="default"`), relative namespace
//! URIs are refused, and the canonical bytes match the Ruby reference
//! processors.
//!
//! * [`canonicalize`] — inclusive C14N 1.1 (`Canon::Xml::C14n.canonicalize`).
//! * [`canonicalize_exclusive`] / [`canonicalize_exclusive_with`] —
//!   W3C Exclusive XML Canonicalization (REC xml-exc-c14n) with the
//!   InclusiveNamespaces PrefixList and the C14N subset selection
//!   (Ruby `Canon::Xml::ExclusiveC14n.canonicalize`).
//! * [`canonicalize_subset`] — C14N 1.1 node-set canonicalization
//!   selected by an XPath expression (Ruby
//!   `Canon::Xml::C14n.canonicalize_subset`).

use leptris::{
    c14n_canonicalize_ex, c14n_canonicalize_nodeset, c14n_canonicalize_with_comments, parse_flags,
    C14NMode, C14NVersion, C14nNode, C14nNodeKind, Document, Element, Node, NodeKind, ParseOptions,
};

use crate::error::{Error, Result};

use super::model::{build_model, ModelOptions, NodeId, NodeType, XmlModel, XML_NAMESPACE_URI};
use super::render;
use super::selection;

/// Exclusive XML Canonicalization options (Ruby
/// `Canon::Xml::ExclusiveC14n.canonicalize` keywords).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusiveC14nOptions {
    /// XML only: include comment nodes in the canonical form. The
    /// default (`false`) drops comments.
    pub with_comments: bool,
    /// InclusiveNamespaces PrefixList tokens: `#default` imports the
    /// default namespace, bare prefixes name a prefix (a trailing `:`
    /// is spelling, as in Ruby).
    pub inclusive_ns_prefixes: Vec<String>,
    /// Subset selection expression; `None` canonicalizes the whole
    /// document (Ruby `xpath:`).
    pub xpath: Option<String>,
}

impl ExclusiveC14nOptions {
    /// Options with comments retained.
    #[must_use]
    pub const fn with_comments() -> Self {
        ExclusiveC14nOptions {
            with_comments: true,
            inclusive_ns_prefixes: Vec::new(),
            xpath: None,
        }
    }
}

/// Canonicalizes XML with C14N 1.1 (comments dropped unless
/// `with_comments`).
///
/// # Errors
///
/// Returns parse errors, [`Error::XmlRelativeNamespaceUri`] for
/// relative namespace declarations, and [`Error::C14n`] for
/// canonicalization refusals.
pub fn canonicalize(xml: &str, with_comments: bool) -> Result<String> {
    let doc = parse_c14n_data_model(xml)?;
    c14n_canonicalize_with_comments(&doc, C14NVersion::V11, with_comments)
        .map_err(|error| Error::C14n(error.to_string()))
}

/// W3C Exclusive XML Canonicalization (REC xml-exc-c14n) of the whole
/// document: no comments, no InclusiveNamespaces PrefixList.
///
/// # Errors
///
/// Returns parse errors, [`Error::XmlRelativeNamespaceUri`] for
/// relative namespace declarations, and [`Error::C14n`] for
/// canonicalization or predicate refusals.
pub fn canonicalize_exclusive(xml: &str) -> Result<String> {
    canonicalize_exclusive_with(xml, &ExclusiveC14nOptions::default())
}

/// W3C Exclusive XML Canonicalization (REC xml-exc-c14n), whole
/// document or an XPath-selected node-set subset, mirroring Ruby
/// `Canon::Xml::ExclusiveC14n.canonicalize`.
///
/// # Errors
///
/// Returns parse errors, [`Error::XmlRelativeNamespaceUri`] for
/// relative namespace declarations, and [`Error::C14n`] for
/// canonicalization or predicate refusals.
pub fn canonicalize_exclusive_with(xml: &str, options: &ExclusiveC14nOptions) -> Result<String> {
    match options.xpath.as_deref() {
        None => canonicalize_exclusive_document(xml, options),
        Some(xpath) => canonicalize_exclusive_subset(xml, xpath, options),
    }
}

/// Canonical XML 1.1 node-set (subset) canonicalization selected by
/// `xpath`, mirroring Ruby `Canon::Xml::C14n.canonicalize_subset`.
///
/// # Errors
///
/// Returns parse errors, [`Error::XmlRelativeNamespaceUri`] for
/// relative namespace declarations, and [`Error::C14n`] for
/// canonicalization refusals.
pub fn canonicalize_subset(xml: &str, xpath: &str, with_comments: bool) -> Result<String> {
    let doc = parse_c14n_data_model(xml)?;
    // The data-model parse already dropped the ignorable blank runs
    // (the same per-element classification Ruby's reference model
    // applies via WhitespacePolicy.prune_ignorable_blanks); the
    // survivors are content the model must keep.
    let built = build_model(
        &doc,
        &ModelOptions {
            preserve_whitespace: true,
        },
    );
    let mut model = built.model;
    let matched = selection::evaluate_xpath(&model, xpath);
    selection::mark(&mut model, &matched, true);
    Ok(render::render_inclusive_subset(&model, with_comments))
}

fn canonicalize_exclusive_document(xml: &str, options: &ExclusiveC14nOptions) -> Result<String> {
    let doc = parse_c14n_document(xml, parse_flags::DTDATTR)?;
    validate_namespaces(&doc)?;
    // Ruby's ExclusiveC14n reference processor is the pure-Ruby
    // pipeline over canon's data model, which lays document-level
    // siblings under the root after the document element (root-first
    // output with newline separators). When document-level processing
    // instructions (always rendered) or comments (with_comments)
    // participate, ride that model for byte parity; otherwise the
    // whole-document canonical form is the engine's exclusive C14N.
    if document_level_nodes_participate(&doc, options.with_comments)
        || document_has_leading_whitespace_pi(&doc)
    {
        let built = build_model(
            &doc,
            &ModelOptions {
                preserve_whitespace: true,
            },
        );
        return Ok(render::render_exclusive_subset(
            &built.model,
            options.with_comments,
            &options.inclusive_ns_prefixes,
        ));
    }
    let prefixes = exclusive_engine_prefixes(&options.inclusive_ns_prefixes);
    let prefix_refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    c14n_canonicalize_ex(
        &doc,
        C14NVersion::V11,
        C14NMode::Exclusive,
        &prefix_refs,
        options.with_comments,
    )
    .map_err(|error| Error::C14n(error.to_string()))
}

fn canonicalize_exclusive_subset(
    xml: &str,
    xpath: &str,
    options: &ExclusiveC14nOptions,
) -> Result<String> {
    let doc = parse_c14n_document(xml, parse_flags::DTDATTR)?;
    validate_namespaces(&doc)?;
    let built = build_model(
        &doc,
        &ModelOptions {
            preserve_whitespace: true,
        },
    );
    let mut model = built.model;
    let namespaces = selection::wrapper_namespaces(xpath);
    match selection::c14n_selection_idiom(xpath) {
        Some(selection::C14nIdiom::AncestorOrSelf { prefix, local }) => {
            let matched =
                selection::select_ancestor_or_self(&model, prefix.as_deref(), &local, &namespaces);
            selection::mark(&mut model, &matched, false);
        }
        Some(selection::C14nIdiom::Predicate(predicate)) => {
            let refs = selection::select_predicate(&mut model, &predicate, &namespaces)?;
            selection::mark_exact(&mut model, &refs);
        }
        None => {
            let matched = selection::evaluate_xpath(&model, xpath);
            selection::mark(&mut model, &matched, true);
        }
    }
    // Node sets whose elements/axis nodes travel together (the suite's
    // `ancestor-or-self::` subtree selections and whole-element XPath
    // matches) are exactly the shape `c14n_canonicalize_nodeset`
    // expresses: ride the engine with a filter over the marked node
    // set. Selective axis node sets (namespace-only or attribute-only
    // selections, partial namespace sets — REC xml-exc-c14n §3.1's
    // constrained implementation) and document-level quirks render
    // through canon's Ruby-parity C14N processor instead.
    if engine_representable(&model) {
        if let Ok(output) =
            canonicalize_exclusive_engine(&doc, &model, &built.elements, &built.nodes, options)
        {
            return Ok(output);
        }
    }
    Ok(render::render_exclusive_subset(
        &model,
        options.with_comments,
        &options.inclusive_ns_prefixes,
    ))
}

/// True when the marked node set is one the leptris node-set walker
/// can render identically to Ruby's processor: element axis nodes
/// travel with their element (all or none), no document-level node is
/// selected, and every selected comment/PI has a selected ancestor
/// element (only then does Ruby withhold its document-level newline
/// separators).
fn engine_representable(model: &XmlModel) -> bool {
    for &child in &model.node(model.root).children {
        if model.node(child).node_type != NodeType::Element && model.node(child).in_node_set {
            return false;
        }
    }
    for (id, node) in model.nodes.iter().enumerate() {
        match node.node_type {
            NodeType::Element => {
                let axis_selected = node
                    .attributes
                    .iter()
                    .any(|attribute| attribute.in_node_set)
                    || node
                        .namespaces
                        .iter()
                        .any(|namespace| namespace.in_node_set);
                if node.in_node_set {
                    if node
                        .attributes
                        .iter()
                        .any(|attribute| !attribute.in_node_set)
                        || node
                            .namespaces
                            .iter()
                            .any(|namespace| !namespace.in_node_set)
                    {
                        return false;
                    }
                } else if axis_selected {
                    return false;
                }
            }
            NodeType::Comment => {
                if node.in_node_set && !has_in_node_set_element_ancestor(model, id) {
                    return false;
                }
            }
            NodeType::ProcessingInstruction if node.in_node_set => {
                if !has_in_node_set_element_ancestor(model, id) {
                    return false;
                }
                // Ruby's processor strips leading whitespace from PI
                // data; the engine emits the data verbatim.
                if pi_data_has_leading_whitespace(&node.value) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn has_in_node_set_element_ancestor(model: &XmlModel, id: NodeId) -> bool {
    let mut parent = model.node(id).parent;
    while let Some(current) = parent {
        let node = model.node(current);
        if node.node_type == NodeType::Element && node.in_node_set {
            return true;
        }
        parent = node.parent;
    }
    false
}

fn find_element_id<'a, 'b>(
    elements: &[(NodeId, Element<'a>)],
    element: Option<Element<'b>>,
) -> Option<NodeId> {
    let element = element?;
    elements
        .iter()
        .find(|(_, candidate)| *candidate == element)
        .map(|(id, _)| *id)
}

fn find_node_id<'a, 'b>(nodes: &[(NodeId, Node<'a>)], node: Node<'b>) -> Option<NodeId> {
    nodes
        .iter()
        .find(|(_, candidate)| *candidate == node)
        .map(|(id, _)| *id)
}

fn canonicalize_exclusive_engine(
    doc: &Document,
    model: &XmlModel,
    elements: &[(NodeId, Element<'_>)],
    nodes: &[(NodeId, Node<'_>)],
    options: &ExclusiveC14nOptions,
) -> Result<String> {
    let prefixes = exclusive_engine_prefixes(&options.inclusive_ns_prefixes);
    let prefix_refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    let mut current_element: Option<NodeId> = None;
    let mut filter = |c14n_node: C14nNode<'_>| -> bool {
        match c14n_node.kind() {
            C14nNodeKind::Element => {
                let id = find_element_id(elements, c14n_node.element());
                current_element = id;
                id.is_some_and(|id| model.node(id).in_node_set)
            }
            C14nNodeKind::Attribute => {
                let Some(element_id) = current_element else {
                    return false;
                };
                let Some(qname) = c14n_node.attribute_name() else {
                    return false;
                };
                model
                    .node(element_id)
                    .attributes
                    .iter()
                    .any(|attribute| attribute.in_node_set && attribute.qname() == qname)
            }
            C14nNodeKind::Namespace => {
                let Some(element_id) = find_element_id(elements, c14n_node.element()) else {
                    return false;
                };
                let prefix = c14n_node.namespace_prefix().unwrap_or("");
                model
                    .node(element_id)
                    .namespaces
                    .iter()
                    .any(|namespace| namespace.in_node_set && namespace.prefix == prefix)
            }
            C14nNodeKind::Text | C14nNodeKind::Comment | C14nNodeKind::Pi => c14n_node
                .node()
                .and_then(|node| find_node_id(nodes, node))
                .is_some_and(|id| model.node(id).in_node_set),
        }
    };
    c14n_canonicalize_nodeset(
        doc,
        C14NVersion::V11,
        C14NMode::Exclusive,
        &prefix_refs,
        options.with_comments,
        Some(&mut filter),
    )
    .map_err(|error| Error::C14n(error.to_string()))
}

/// The InclusiveNamespaces PrefixList the engine receives: Ruby
/// chomps one trailing `:` per token, treats `#default` specially, and
/// compares every other token verbatim against namespace prefixes
/// (which are NCNames). The engine splits entries as NMTOKENS lists and
/// strips a trailing `:`, so tokens Ruby could never match (whitespace
/// or internal colons) are dropped to keep the two listings aligned.
fn exclusive_engine_prefixes(prefixes: &[String]) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for raw in prefixes {
        let token = raw.strip_suffix(':').unwrap_or(raw);
        if token == "#default" {
            if !tokens.iter().any(|existing| existing == "#default") {
                tokens.push("#default".to_string());
            }
            continue;
        }
        if token.is_empty()
            || token.contains(':')
            || token.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
        {
            continue;
        }
        if !tokens.iter().any(|existing| existing == token) {
            tokens.push(token.to_string());
        }
    }
    tokens
}

fn pi_data_has_leading_whitespace(data: &str) -> bool {
    data.starts_with([' ', '\t', '\r', '\n'])
}

fn document_has_leading_whitespace_pi(doc: &Document) -> bool {
    fn walk(node: Node<'_>) -> bool {
        match node.kind() {
            NodeKind::Pi => pi_data_has_leading_whitespace(node.text().unwrap_or("")),
            NodeKind::Element => node.children().any(walk),
            _ => false,
        }
    }
    doc.children().any(walk)
}

fn document_level_nodes_participate(doc: &Document, with_comments: bool) -> bool {
    for child in doc.children() {
        match child.kind() {
            NodeKind::Element => {}
            NodeKind::Pi => return true,
            NodeKind::Comment if with_comments => return true,
            _ => {}
        }
    }
    false
}

/// Parses XML for the inclusive C14N lanes and applies canon's
/// per-element blank-run classification (mirroring Ruby canon's
/// `Canon::Xml::WhitespacePolicy.prune_ignorable_blanks`) together
/// with the relative-namespace refusal in a single allocation-free
/// tree walk: the parse keeps every text node (no engine parse flag),
/// and one pass drops the blank runs that are formatting between
/// elements.
///
/// The classification is owned here rather than delegated to the
/// engine's `DROP_WS_TEXT` flag: engine main makes `DROP_WS_TEXT`
/// honor `xml:space="preserve"` (leptris/leptris#2591), and the
/// canon-owned rule follows libxml2's areBlanks `xml:space` handling
/// identically on every engine version.
fn parse_c14n_data_model(xml: &str) -> Result<Document> {
    let doc = parse_c14n_document(xml, 0)?;
    if let Some(root) = doc.root() {
        // A document whose source text has no `xmlns` cannot carry a
        // namespace declaration, so the namespace refusal is a no-op
        // there.
        let validate = xml.contains("xmlns");
        prune_and_validate_element(&root, false, validate)?;
    }
    Ok(doc)
}

/// Effective `xml:space` state for one element: `xml:space="preserve"`
/// suspends the blank-run drop for the element and its descendants;
/// `xml:space="default"` restores the heuristic; any other value
/// inherits the ancestor state (`xml:space` is an XML-namespace
/// attribute, matched by namespace URI and local name).
fn element_preserves_space(element: &Element<'_>, inherited: bool) -> Result<bool> {
    // Most elements carry no `space`-named attribute at all; the raw
    // attribute iterator settles that without the batched snapshot.
    let maybe_space = element
        .attributes()
        .any(|(name, _)| name == "space" || name.ends_with(":space"));
    if !maybe_space {
        return Ok(inherited);
    }
    let rows = element
        .attribute_rows()
        .map_err(|error| Error::C14n(error.to_string()))?;
    for row in rows {
        let local = match row.prefix.as_deref() {
            Some(prefix) => row
                .name
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix(':'))
                .unwrap_or(&row.name),
            None => row.name.as_str(),
        };
        if local == "space" && row.namespace.as_deref() == Some(XML_NAMESPACE_URI) {
            return Ok(match row.value.as_str() {
                "preserve" => true,
                "default" => false,
                _ => inherited,
            });
        }
    }
    Ok(inherited)
}

/// One tree pass: refuses relative namespace URIs (when `validate`)
/// and drops the whitespace-only text runs that are indentation
/// between elements, following Ruby
/// `Canon::Xml::WhitespacePolicy.prune_ignorable_blanks` (libxml2
/// areBlanks).
///
/// A blank text node survives when it is the element's only child (a
/// whitespace-only leaf such as `<spec>\n</spec>`), when its
/// immediately preceding kept sibling is a text node, when the
/// element's first kept child is a text node (libxml2 `areBlanks`'
/// last-child-text / first-child-text mixed-content checks), or when
/// the element inherits `xml:space="preserve"` (suspended until a
/// descendant sets `xml:space="default"`). A CDATA section is literal
/// content, never a blank-run candidate, and never counts as a text
/// node for the two text checks. Document-level children are not
/// pruned (the data model carries no root text children).
fn prune_and_validate_element(
    element: &Element<'_>,
    inherited_preserve: bool,
    validate: bool,
) -> Result<()> {
    if validate {
        for decl in element.namespace_declarations() {
            if decl.uri.is_empty() || has_uri_scheme(decl.uri) {
                continue;
            }
            return Err(Error::XmlRelativeNamespaceUri(decl.uri.to_string()));
        }
    }
    let preserve = element_preserves_space(element, inherited_preserve)?;
    let Some(first) = element.as_node().children().next() else {
        return Ok(());
    };
    let only_child = first.next_sibling().is_none();
    let mut first_text = false;
    let mut prev_text = false;
    let mut kept_any = false;
    let mut current = Some(first);
    while let Some(child) = current {
        current = child.next_sibling();
        let text_child = match child.kind() {
            NodeKind::Text => {
                let content = child.text().unwrap_or_default();
                // Ruby WhitespacePolicy::SAX_DROPPED: /[ \t\r\n]*/.
                let blank = content
                    .bytes()
                    .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
                if blank && !preserve && !(only_child || prev_text || first_text) {
                    child
                        .remove()
                        .map_err(|error| Error::C14n(error.to_string()))?;
                    continue;
                }
                true
            }
            NodeKind::Element => {
                if let Some(child_element) = child.element() {
                    prune_and_validate_element(&child_element, preserve, validate)?;
                }
                false
            }
            // CDATA is literal content (kept, but never a text node for
            // the first/last-child checks); comments and PIs are kept
            // and count as non-text children.
            _ => false,
        };
        if !kept_any {
            first_text = text_child;
            kept_any = true;
        }
        prev_text = text_child;
    }
    Ok(())
}

/// Parses XML through the leptris engine, falling back to stripping a
/// DOCTYPE declaration when the document does not parse with it.
pub(crate) fn parse_document(xml: &str) -> Result<Document> {
    parse_c14n_document(xml, 0)
}

/// Parses XML for C14N processing with the given engine parse flags
/// and the DOCTYPE-stripping fallback: no flags for the inclusive
/// lanes and comparison parsing, `DTDATTR` for the exclusive lanes
/// (Ruby's exclusive C14N parse policy).
fn parse_c14n_document(xml: &str, flags: u32) -> Result<Document> {
    let options = ParseOptions {
        flags,
        ..ParseOptions::default()
    };
    match Document::parse_with_options(xml.as_bytes(), &options) {
        Ok(doc) => Ok(doc),
        Err(error) => {
            if let Some(stripped) = strip_doctype(xml) {
                if let Ok(doc) = Document::parse_with_options(stripped.as_bytes(), &options) {
                    return Ok(doc);
                }
            }
            Err(Error::XmlParse(parse_error_text(error)))
        }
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

/// Refuses relative namespace URIs (Canon's XML contract).
pub(crate) fn validate_namespaces(doc: &Document) -> Result<()> {
    if let Some(root) = doc.root() {
        validate_element_namespaces(&root)?;
    }
    Ok(())
}

fn validate_element_namespaces(element: &Element<'_>) -> Result<()> {
    for decl in element.namespace_declarations() {
        if decl.uri.is_empty() {
            continue;
        }
        if !has_uri_scheme(decl.uri) {
            return Err(Error::XmlRelativeNamespaceUri(decl.uri.to_string()));
        }
    }
    for node in element.child_nodes() {
        if node.kind() == NodeKind::Element {
            if let Some(child) = node.element() {
                validate_element_namespaces(&child)?;
            }
        }
    }
    Ok(())
}

fn has_uri_scheme(uri: &str) -> bool {
    let Some(colon) = uri.find(':') else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    let mut chars = uri[..colon].chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn strip_doctype(xml: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && xml[i..].starts_with("<!")
            && !xml[i..].starts_with("<!--")
            && !xml[i..].starts_with("<![CDATA[")
        {
            let end = markup_end(xml, i)?;
            if xml[i..].to_ascii_uppercase().starts_with("<!DOCTYPE") {
                return Some(format!("{}{}", &xml[..i], &xml[end..]));
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

/// Returns the byte offset just past the markup token beginning at
/// `start` (`<...>`, `<!--...-->`, `<![CDATA[...]]>`, `<?...?>`).
fn markup_end(xml: &str, start: usize) -> Option<usize> {
    let bytes = xml.as_bytes();
    if xml[start..].starts_with("<!--") {
        return xml[start + 4..]
            .find("-->")
            .map(|offset| start + 4 + offset + 3);
    }
    if xml[start..].starts_with("<![CDATA[") {
        return xml[start + 9..]
            .find("]]>")
            .map(|offset| start + 9 + offset + 3);
    }
    if xml[start..].starts_with("<?") {
        return xml[start + 2..]
            .find("?>")
            .map(|offset| start + 2 + offset + 2);
    }
    if xml[start..].starts_with("<!") {
        // DOCTYPE (with optional internal subset) or another
        // declaration: scan to the matching '>' outside quotes and
        // outside the bracketed internal subset.
        let mut i = start + 2;
        let mut quote: Option<u8> = None;
        let mut subset_depth = 0usize;
        while i < bytes.len() {
            let byte = bytes[i];
            if let Some(q) = quote {
                if byte == q {
                    quote = None;
                }
            } else {
                match byte {
                    b'"' | b'\'' => quote = Some(byte),
                    b'[' => subset_depth += 1,
                    b']' => subset_depth = subset_depth.saturating_sub(1),
                    b'>' if subset_depth == 0 => return Some(i + 1),
                    _ => {}
                }
            }
            i += 1;
        }
        return None;
    }
    // Ordinary start, empty-element, or end tag; respect quoted
    // attribute values.
    let mut i = start + 1;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let byte = bytes[i];
        if let Some(q) = quote {
            if byte == q {
                quote = None;
            }
        } else {
            match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'>' => return Some(i + 1),
                _ => {}
            }
        }
        i += 1;
    }
    None
}
