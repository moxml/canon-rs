//! HTML canonical form, mirroring `Canon::Formatters::HtmlFormatterBase`:
//! parse through the leptris HTML engine (the WHATWG-compatible lane the
//! Ruby canon gem rides), sort attributes by name, normalize text-node
//! whitespace, serialize, and fold block-element spacing.

use leptris::{Document, Element as LeptrisElement, Node, NodeKind, ParseOptions};

use crate::error::{Error, Result};
use crate::format::Format;

/// HTML elements where every whitespace character is significant.
pub(crate) const WHITESPACE_SENSITIVE_ELEMENTS: [&str; 5] =
    ["pre", "code", "textarea", "script", "style"];

/// Block-level elements that keep single-space separation.
pub(crate) const BLOCK_ELEMENTS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "dd",
    "details",
    "dialog",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hgroup",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "ul",
];

/// Returns the canonical form of an HTML document (`Format::Html`,
/// `Format::Html4`, or `Format::Html5`).
///
/// # Errors
///
/// Returns [`Error::HtmlParse`] for an XHTML parse failure or an engine
/// serialization failure.
pub fn canonical_form(input: &str, format: Format) -> Result<String> {
    let xhtml = matches!(format, Format::Html) && is_xhtml_input(input);
    let doc = if xhtml {
        parse_xhtml_document(input)?
    } else {
        parse_html_document(input)?
    };
    sort_attributes(&doc)?;
    normalize_whitespace(&doc)?;
    let serialized = if xhtml {
        // Declaration presence follows the input: the engine emits
        // `<?xml ...?>` only for a document whose parse carried one
        // (`doc->had_declaration`), matching Ruby's `to_xml`.
        leptris::serialize_with_options(&doc, 2, false, false)
            .map_err(|error| Error::HtmlParse(error.to_string()))?
    } else {
        doc.serialize()
            .map_err(|error| Error::HtmlParse(error.to_string()))?
    };
    let spaced = ensure_block_element_spacing(&serialized);
    Ok(ruby_strip(&spaced).to_string())
}

/// Ruby `Canon::Formatters::HtmlFormatter.xhtml?`: XHTML input is
/// treated as XML (XML parse + XML-shaped serialization).
pub(crate) fn is_xhtml_input(input: &str) -> bool {
    if input.contains("XHTML") || input.contains("xmlns=\"http://www.w3.org/1999/xhtml\"") {
        return true;
    }
    // Ruby: html.match?(/xmlns:\w+/)
    input.match_indices("xmlns:").any(|(index, _)| {
        input
            .as_bytes()
            .get(index + "xmlns:".len())
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    })
}

pub(crate) fn parse_html_document(input: &str) -> Result<Document> {
    // The WHATWG lane: the Ruby canon gem's engine_html_parse calls
    // moxml parse_html, whose default became the HTML5 (WHATWG) parser
    // in moxml 0.6.59 — the document always carries the implied
    // <html><head/><body> shape (leptris crate: Document::parse_html).
    let doc = Document::parse_html(input.as_bytes())
        .map_err(|error| Error::HtmlParse(error.to_string()))?;
    coalesce_text_nodes(&doc)?;
    Ok(doc)
}

/// Mirrors moxml's `HtmlInput.coalesce_document` (moxml 0.6.90+):
/// adjacent text nodes the engine emits are merged into the preceding
/// one, per element (WHATWG DOM character insertion keeps one Text
/// node). Text and CDATA both count as text nodes; document-level
/// children are left untouched. Without this, adjacent whitespace
/// runs reach the formatter as separate nodes and each normalizes to
/// its own space (`</div>   </body>` instead of `</div> </body>`).
fn coalesce_text_nodes(doc: &Document) -> Result<()> {
    for child in doc.children() {
        if child.kind() == NodeKind::Element {
            if let Some(element) = child.element() {
                coalesce_element_text(&element)?;
            }
        }
    }
    Ok(())
}

fn coalesce_element_text(element: &LeptrisElement<'_>) -> Result<()> {
    let children: Vec<Node<'_>> = element.child_nodes().collect();
    let mut previous_text: Option<Node<'_>> = None;
    for child in children {
        match child.kind() {
            NodeKind::Text | NodeKind::CData => {
                if let Some(previous) = previous_text {
                    let merged = format!(
                        "{}{}",
                        previous.text().unwrap_or_default(),
                        child.text().unwrap_or_default()
                    );
                    previous
                        .set_text_content(&merged)
                        .map_err(|error| Error::HtmlParse(error.to_string()))?;
                    child
                        .remove()
                        .map_err(|error| Error::HtmlParse(error.to_string()))?;
                } else {
                    previous_text = Some(child);
                }
            }
            NodeKind::Element => {
                previous_text = None;
                if let Some(child_element) = child.element() {
                    coalesce_element_text(&child_element)?;
                }
            }
            _ => {
                previous_text = None;
            }
        }
    }
    Ok(())
}

fn parse_xhtml_document(input: &str) -> Result<Document> {
    // Ruby `HtmlFormatter.parse` trims a leading whitespace/BOM run
    // ahead of the XML declaration for the XHTML lane: generated XHTML
    // (isodoc/Word output) carries it, and libxml2's recovering parse
    // tolerates it while the strict engine parse requires the
    // declaration at byte 0.
    let trimmed = trim_leading_before_xml_declaration(input);
    Document::parse_with_options(trimmed.as_bytes(), &ParseOptions::default())
        .map_err(|error| Error::HtmlParse(error.to_string()))
}

/// Ruby `HtmlFormatter.trim_leading_before_xml_declaration`: a leading
/// BOM/space/tab/CR/LF run is trimmed only when an XML declaration
/// follows it (`<?xml` then one of space/tab/CR/LF/`?`).
fn trim_leading_before_xml_declaration(input: &str) -> &str {
    let trimmed = input.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    match trimmed.strip_prefix("<?xml") {
        Some(rest) if matches!(rest.chars().next(), Some(' ' | '\t' | '\r' | '\n' | '?')) => {
            trimmed
        }
        _ => input,
    }
}

fn sort_attributes(doc: &Document) -> Result<()> {
    if let Some(root) = doc.root() {
        sort_element_tree(&root)?;
    }
    Ok(())
}

fn sort_element_tree(element: &LeptrisElement<'_>) -> Result<()> {
    sort_element_attributes(element)?;
    for node in element.child_nodes() {
        if node.kind() == NodeKind::Element {
            if let Some(child) = node.element() {
                sort_element_tree(&child)?;
            }
        }
    }
    Ok(())
}

fn sort_element_attributes(element: &LeptrisElement<'_>) -> Result<()> {
    let rows = element
        .attribute_rows()
        .map_err(|error| Error::HtmlParse(error.to_string()))?;
    if rows.is_empty() {
        return Ok(());
    }
    // Ruby `Canon::Xml::AttributeSorter` sorts by `Attribute#name`,
    // which the Moxml wrapper exposes as the LOCAL name (the part
    // after the prefix) — `href` sorts before `epub:type`, since
    // `href` < `type`. Already-sorted elements are left untouched so
    // qualified names survive verbatim.
    let names: Vec<&str> = rows
        .iter()
        .map(|row| attribute_local_name(&row.name))
        .collect();
    if names.windows(2).all(|pair| pair[0] <= pair[1]) {
        return Ok(());
    }
    let mut sorted: Vec<(String, String)> = rows
        .iter()
        .map(|row| {
            (
                attribute_local_name(&row.name).to_string(),
                row.value.clone(),
            )
        })
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for row in &rows {
        element
            .remove_attribute(&row.name)
            .map_err(|error| Error::HtmlParse(error.to_string()))?;
    }
    // Re-attach by local name, matching Ruby's
    // `element[attr.name] = attr.value` re-add (a bare-name assignment
    // targets the no-namespace attribute).
    for (name, value) in &sorted {
        element
            .set_attribute(name, value)
            .map_err(|error| Error::HtmlParse(error.to_string()))?;
    }
    Ok(())
}

/// Local part of an attribute name (`epub:type` → `type`): the name
/// Ruby's Moxml wrapper exposes as `Attribute#name`.
fn attribute_local_name(name: &str) -> &str {
    match name.split_once(':') {
        Some((_, local)) => local,
        None => name,
    }
}

fn normalize_whitespace(doc: &Document) -> Result<()> {
    if let Some(root) = doc.root() {
        normalize_element(&root, false)?;
    }
    Ok(())
}

fn normalize_element(element: &LeptrisElement<'_>, inside_sensitive: bool) -> Result<()> {
    let name = element.name().to_string();
    let sensitive = inside_sensitive || is_whitespace_sensitive(&name);
    let children: Vec<Node<'_>> = element.child_nodes().collect();
    for (index, node) in children.iter().enumerate() {
        match node.kind() {
            NodeKind::Text => {
                if sensitive {
                    continue;
                }
                let content = node.text().unwrap_or_default().to_string();
                if is_strip_only(&content) {
                    let prev = prev_element(&children, index);
                    let next = next_element(&children, index);
                    if block_element(prev.as_deref())
                        || block_element(next.as_deref())
                        || block_element(Some(&name))
                    {
                        node.set_text_content(" ")
                            .map_err(|error| Error::HtmlParse(error.to_string()))?;
                    } else {
                        node.remove()
                            .map_err(|error| Error::HtmlParse(error.to_string()))?;
                    }
                } else {
                    let mut normalized = collapse_whitespace(&content);
                    if name.eq_ignore_ascii_case("body")
                        && (first_real_child(&children, index) || last_real_child(&children, index))
                    {
                        normalized = ruby_strip(&normalized).to_string();
                    }
                    if normalized != content {
                        node.set_text_content(&normalized)
                            .map_err(|error| Error::HtmlParse(error.to_string()))?;
                    }
                }
            }
            NodeKind::Element => {
                if let Some(child) = node.element() {
                    normalize_element(&child, sensitive)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_whitespace_sensitive(name: &str) -> bool {
    WHITESPACE_SENSITIVE_ELEMENTS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(name))
}

/// Ruby `Canon::Xml::WhitespacePolicy::STRIP_ONLY`: ASCII whitespace
/// plus NUL.
fn is_strip_only(content: &str) -> bool {
    content
        .chars()
        .all(|ch| matches!(ch, '\0' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' '))
}

/// Ruby `String#strip` (ASCII whitespace plus NUL at both ends).
fn ruby_strip(text: &str) -> &str {
    text.trim_matches(|ch| matches!(ch, '\0' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' '))
}

/// Ruby `content.gsub(/\s+/, " ")`.
fn collapse_whitespace(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut in_run = false;
    for ch in content.chars() {
        if matches!(ch, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ') {
            if !in_run {
                out.push(' ');
                in_run = true;
            }
        } else {
            out.push(ch);
            in_run = false;
        }
    }
    out
}

fn element_name(node: &Node<'_>) -> Option<String> {
    if node.kind() != NodeKind::Element {
        return None;
    }
    node.element().map(|element| element.name().to_string())
}

fn prev_element(children: &[Node<'_>], index: usize) -> Option<String> {
    children[..index].iter().rev().find_map(element_name)
}

fn next_element(children: &[Node<'_>], index: usize) -> Option<String> {
    children[index + 1..].iter().find_map(element_name)
}

fn block_element(name: Option<&str>) -> bool {
    match name {
        Some(name) => BLOCK_ELEMENTS
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(name)),
        None => false,
    }
}

fn whitespace_only_text(node: &Node<'_>) -> bool {
    node.kind() == NodeKind::Text && is_strip_only(node.text().unwrap_or_default())
}

fn first_real_child(children: &[Node<'_>], index: usize) -> bool {
    children.iter().position(|node| !whitespace_only_text(node)) == Some(index)
}

fn last_real_child(children: &[Node<'_>], index: usize) -> bool {
    children
        .iter()
        .rposition(|node| !whitespace_only_text(node))
        == Some(index)
}

fn is_whitespace_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn block_close_end(html: &str, index: usize) -> Option<usize> {
    let rest = html[index..].strip_prefix("</")?;
    for block in BLOCK_ELEMENTS {
        if let Some(after) = rest.strip_prefix(block) {
            if after.starts_with('>') {
                return Some(index + 2 + block.len() + 1);
            }
        }
    }
    None
}

fn block_open_end(html: &str, index: usize) -> Option<usize> {
    let rest = html[index..].strip_prefix('<')?;
    let bytes = rest.as_bytes();
    for block in BLOCK_ELEMENTS {
        if rest.strip_prefix(block).is_some() {
            let byte = bytes.get(block.len()).copied();
            if byte.is_some_and(|b| is_whitespace_byte(b) || b == b'>') {
                return Some(index + 1 + block.len() + 1);
            }
        }
    }
    None
}

/// Mirrors `Canon::Formatters::HtmlFormatterBase.ensure_block_element_spacing`:
/// fold `</block>(newlines)<block…` into `</block> <block…`, then fold
/// `</block>(newlines)<(not /)` into `</block> <`.
fn ensure_block_element_spacing(html: &str) -> String {
    let first = fold_block_spacing(html);
    fold_block_newlines(&first)
}

fn fold_block_spacing(html: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(close_end) = block_close_end(html, i) {
            let mut k = close_end;
            while bytes.get(k) == Some(&b'\n') {
                k += 1;
            }
            if let Some(open_end) = block_open_end(html, k) {
                out.push_str(&html[i..close_end]);
                out.push(' ');
                out.push_str(&html[k..open_end]);
                i = open_end;
                continue;
            }
        }
        let ch = html[i..].chars().next().expect("char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn fold_block_newlines(html: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(close_end) = block_close_end(html, i) {
            let mut k = close_end;
            while bytes.get(k) == Some(&b'\n') {
                k += 1;
            }
            if k > close_end && bytes.get(k) == Some(&b'<') && bytes.get(k + 1) != Some(&b'/') {
                out.push_str(&html[i..close_end]);
                out.push(' ');
                out.push('<');
                i = k + 1;
                continue;
            }
        }
        let ch = html[i..].chars().next().expect("char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
