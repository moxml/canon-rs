//! Semantic tree model and format adapters.
//!
//! The semantic tree diff operates on an arena-backed tree mirroring
//! Ruby canon's `Canon::TreeDiff::Core::TreeNode` construction:
//!
//! * XML — `XMLAdapter` over Canon XML nodes: element labels
//!   `{namespace_uri}local` when namespaced, qname-keyed attributes
//!   sorted by qname, whitespace-only text nodes dropped, comments and
//!   processing instructions kept as `comment` /
//!   `processing-instruction` nodes.
//! * HTML — `HTMLAdapter`: lowercased element labels, source-order
//!   attributes with `xmlns` declarations filtered, whitespace-only
//!   text dropped outside `pre`/`code`/`textarea`/`script`/`style`,
//!   body content at a synthetic `root` node.
//! * JSON / YAML — `JSONAdapter` / `YAMLAdapter`: `object`, `array`
//!   and `value` nodes with `key` and `type` attributes.
//!
//! The builder also records the derived data the matcher and operation
//! converter need: canonical `DiffNode` path (`PathBuilder` shape),
//! `TreeNode#xpath` (one-based sibling ordinals), Ruby `NodeWeight`,
//! node serialization (`NodeSerializer` shape), and the equivalence
//! class of each text value under the match options.

use crate::error::{Error, Result};
use crate::format::Format;

pub(crate) const WHITESPACE_SENSITIVE_TAGS: [&str; 5] =
    ["pre", "code", "textarea", "script", "style"];

/// True when `label` is an HTML/code whitespace-sensitive element name
/// (`pre`, `code`, `textarea`, `script`, `style`), compared
/// case-insensitively like Ruby `label.to_s.downcase`.
pub(crate) fn is_whitespace_sensitive_tag(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    WHITESPACE_SENSITIVE_TAGS.contains(&lower.as_str())
}

/// Node kinds needed beyond the label/value pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeKind {
    Element,
    Text,
    Comment,
    ProcessingInstruction,
    Object,
    Array,
    Value,
    Root,
}

/// One node of a semantic tree.
#[derive(Debug, Clone)]
pub(crate) struct SNode {
    pub label: String,
    pub value: Option<String>,
    /// Attributes in Ruby `TreeNode#attributes` iteration order: sorted
    /// by qname for XML, insertion order (`key`, `type`) for
    /// JSON/YAML/HTML.
    pub attributes: Vec<(String, String)>,
    pub children: Vec<usize>,
    pub parent: Option<usize>,
    /// Index among the parent's children (`TreeNode#position`).
    pub position: usize,
    pub depth: usize,
    pub kind: NodeKind,
    /// True when this node or an ancestor is a whitespace-sensitive
    /// element (`TreeNode` whitespace context).
    pub ws_context: bool,
    /// `NodeSerializer` rendering of the source node (empty for
    /// JSON/YAML tree nodes, whose `source_node` is `nil`).
    pub serialized: String,
    /// Element local name for the metadata-element check
    /// (`NodeInspector.name`); `None` for text/comment/PI and
    /// JSON/YAML nodes.
    pub element_name: Option<String>,
    /// `PathBuilder.build` path (`/root[0]/child[0]/...`).
    pub path: String,
    /// `TreeNode#xpath` path (`/root/child[1]/...`).
    pub xpath: String,
    /// Ruby `NodeWeight` (text leaves `1 + ln(len + 1)`, elements
    /// `1 + sum(child weights)`).
    pub weight: f64,
    /// Path signature id (labels + attributes, shared interner).
    pub sig: usize,
    /// Loose path signature id (labels only, shared interner).
    pub loose_sig: usize,
    /// Bottom-up subtree hash under `HashMatcher#subtrees_match?`
    /// equality (labels, text equivalence class, attribute key set,
    /// ordered children).
    pub tree_hash: u128,
}

impl SNode {
    pub(crate) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// True when the node is a `HashMatcher` text node (`TreeNode#text?`:
    /// leaf with a non-nil value).
    pub(crate) fn is_text_like(&self) -> bool {
        self.children.is_empty() && self.value.is_some()
    }
}

/// A semantic tree (arena).
#[derive(Debug, Clone)]
pub(crate) struct Tree {
    pub nodes: Vec<SNode>,
    pub root: usize,
}

impl Tree {
    /// Pre-order walk (node then children, depth-first), matching
    /// `OperationDetector#collect_all_nodes` and
    /// `HashMatcher#collect_nodes` order.
    pub(crate) fn preorder(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.nodes.len());
        let mut stack = vec![self.root];
        while let Some(id) = stack.pop() {
            out.push(id);
            for &child in self.nodes[id].children.iter().rev() {
                stack.push(child);
            }
        }
        out
    }
}

/// Arena builder shared by the format adapters.
#[derive(Debug, Default)]
struct Builder {
    nodes: Vec<SNode>,
}

impl Builder {
    fn push(&mut self, mut node: SNode) -> usize {
        node.sig = 0;
        node.loose_sig = 0;
        node.tree_hash = 0;
        let id = self.nodes.len();
        self.nodes.push(node);
        id
    }

    fn attach(&mut self, parent: usize, child: usize) {
        let position = self.nodes[parent].children.len();
        self.nodes[child].parent = Some(parent);
        self.nodes[child].position = position;
        self.nodes[parent].children.push(child);
    }

    fn leaf(
        &mut self,
        label: &str,
        value: Option<String>,
        attributes: Vec<(String, String)>,
        kind: NodeKind,
        element_name: Option<String>,
        serialized: String,
    ) -> usize {
        self.push(SNode {
            label: label.to_string(),
            value,
            attributes,
            children: Vec::new(),
            parent: None,
            position: 0,
            depth: 0,
            kind,
            ws_context: false,
            serialized,
            element_name,
            path: String::new(),
            xpath: String::new(),
            weight: 0.0,
            sig: 0,
            loose_sig: 0,
            tree_hash: 0,
        })
    }
}

/// Builds the semantic tree for `format`.
pub(crate) fn build_tree(format: Format, content: &str) -> Result<Tree> {
    match format {
        Format::Xml => build_xml_tree(content),
        Format::Html | Format::Html4 | Format::Html5 => build_html_tree(content),
        Format::Json => build_json_tree(content),
        Format::Yaml => build_yaml_tree(content),
        #[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
        Format::Toml => build_toml_tree(content),
        #[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
        Format::Toml => Err(crate::toml_unavailable_in_wasm()),
        Format::String => Err(Error::UnsupportedFormat(
            "string has no semantic tree (no element structure)".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// XML adapter (`Canon::TreeDiff::Adapters::XMLAdapter`)
// ---------------------------------------------------------------------------

struct XmlAttr {
    qname: String,
    local: String,
    namespace_uri: String,
    value: String,
}

fn build_xml_tree(xml: &str) -> Result<Tree> {
    let doc = crate::xml::parse_document(xml)?;
    crate::xml::validate_namespaces(&doc)?;
    let root_element = doc
        .root()
        .ok_or_else(|| Error::XmlParse("document has no root element".to_string()))?;
    let mut builder = Builder::default();
    let (root, _serialized) = build_xml_element(&mut builder, &root_element)?;

    // Document-level comments and processing instructions ride the root
    // element's children the way `XMLAdapter#to_tree_from_canon_root`
    // splices them: prologue nodes unshifted (in reverse source order),
    // epilogue nodes appended after the element's children.
    let mut seen_element = false;
    for child in doc.children() {
        match child.kind() {
            leptris::NodeKind::Element => {
                seen_element = true;
            }
            leptris::NodeKind::Comment => {
                let value = child.text().unwrap_or("").to_string();
                let serialized = format!("<!--{value}-->");
                let id = builder.leaf(
                    "comment",
                    Some(value),
                    Vec::new(),
                    NodeKind::Comment,
                    None,
                    serialized,
                );
                if seen_element {
                    builder.attach(root, id);
                } else {
                    builder.insert_child_front(root, id);
                }
            }
            leptris::NodeKind::Pi => {
                let (id, _) = build_xml_pi(&mut builder, &child);
                if seen_element {
                    builder.attach(root, id);
                } else {
                    builder.insert_child_front(root, id);
                }
            }
            _ => {}
        }
    }

    Ok(finish_tree(builder, root))
}

impl Builder {
    /// `TreeNode#children.unshift` equivalent used by
    /// `to_tree_from_canon_root` for prologue comments/PIs.
    fn insert_child_front(&mut self, parent: usize, child: usize) {
        self.nodes[child].parent = Some(parent);
        self.nodes[parent].children.insert(0, child);
    }
}

fn build_xml_pi(builder: &mut Builder, child: &leptris::Node<'_>) -> (usize, String) {
    let target = child.pi_target().unwrap_or("").to_string();
    let data = child.text().unwrap_or("").to_string();
    let value = format!("{target} {data}").trim().to_string();
    let serialized = format!("<?{target} {data}?>");
    let id = builder.leaf(
        "processing-instruction",
        Some(value),
        Vec::new(),
        NodeKind::ProcessingInstruction,
        None,
        serialized.clone(),
    );
    (id, serialized)
}

fn build_xml_element(
    builder: &mut Builder,
    element: &leptris::Element<'_>,
) -> Result<(usize, String)> {
    let local = element.name().to_string();
    let namespace_uri = element.namespace_uri().unwrap_or("").to_string();
    let label = if namespace_uri.is_empty() {
        local.clone()
    } else {
        format!("{{{namespace_uri}}}{local}")
    };

    let rows = element
        .attribute_rows()
        .map_err(|error| Error::XmlParse(error.to_string()))?;
    let mut attrs: Vec<XmlAttr> = Vec::new();
    for row in rows {
        let prefix = row.prefix.filter(|prefix| !prefix.is_empty());
        let local_attr = match &prefix {
            Some(prefix) => row
                .name
                .strip_prefix(&format!("{prefix}:"))
                .unwrap_or(&row.name)
                .to_string(),
            None => row.name.clone(),
        };
        let mut namespace = row.namespace;
        if namespace.is_none() && prefix.as_deref() == Some("xml") {
            namespace = Some(crate::xml::XML_NAMESPACE_URI.to_string());
        }
        let namespace = namespace.unwrap_or_default();
        let qname = match &prefix {
            Some(prefix) => format!("{prefix}:{local_attr}"),
            None => local_attr.clone(),
        };
        if attrs
            .iter()
            .any(|existing| existing.local == local_attr && existing.namespace_uri == namespace)
        {
            continue;
        }
        attrs.push(XmlAttr {
            qname,
            local: local_attr,
            namespace_uri: namespace,
            value: row.value,
        });
    }

    // `TreeNode#attributes`: sorted by qname (Ruby Hash#sort on string
    // keys).
    let mut display: Vec<(String, String)> = attrs
        .iter()
        .map(|attr| (attr.qname.clone(), attr.value.clone()))
        .collect();
    display.sort_by(|left, right| left.0.cmp(&right.0));

    let node = builder.push(SNode {
        label,
        value: None,
        attributes: display,
        children: Vec::new(),
        parent: None,
        position: 0,
        depth: 0,
        kind: NodeKind::Element,
        ws_context: false,
        serialized: String::new(),
        element_name: Some(local.clone()),
        path: String::new(),
        xpath: String::new(),
        weight: 0.0,
        sig: 0,
        loose_sig: 0,
        tree_hash: 0,
    });

    let mut child_serialized = String::new();
    let mut child_count = 0usize;
    for child in element.child_nodes() {
        match child.kind() {
            leptris::NodeKind::Element => {
                if let Some(child_element) = child.element() {
                    let (child_id, serialized) = build_xml_element(builder, &child_element)?;
                    builder.attach(node, child_id);
                    child_serialized.push_str(&serialized);
                    child_count += 1;
                }
            }
            leptris::NodeKind::Text | leptris::NodeKind::CData => {
                let value = child.text().unwrap_or("");
                if is_ruby_whitespace_only(value) {
                    continue;
                }
                let id = builder.leaf(
                    "text",
                    Some(value.to_string()),
                    Vec::new(),
                    NodeKind::Text,
                    None,
                    value.to_string(),
                );
                builder.attach(node, id);
                child_serialized.push_str(value);
                child_count += 1;
            }
            leptris::NodeKind::Comment => {
                let value = child.text().unwrap_or("").to_string();
                let serialized = format!("<!--{value}-->");
                let id = builder.leaf(
                    "comment",
                    Some(value),
                    Vec::new(),
                    NodeKind::Comment,
                    None,
                    serialized.clone(),
                );
                builder.attach(node, id);
                child_serialized.push_str(&serialized);
                child_count += 1;
            }
            leptris::NodeKind::Pi => {
                let (id, serialized) = build_xml_pi(builder, &child);
                builder.attach(node, id);
                child_serialized.push_str(&serialized);
                child_count += 1;
            }
            _ => {}
        }
    }

    // `NodeSerializer.serialize_element_node`: attributes sorted by
    // (namespace URI, local name), written by local name; an element
    // with no children self-closes.
    let mut sorted_attrs: Vec<&XmlAttr> = attrs.iter().collect();
    sorted_attrs.sort_by(|left, right| {
        left.namespace_uri
            .cmp(&right.namespace_uri)
            .then_with(|| left.local.cmp(&right.local))
    });
    let mut serialized = format!("<{local}");
    for attr in sorted_attrs {
        serialized.push(' ');
        serialized.push_str(&attr.local);
        serialized.push_str("=\"");
        serialized.push_str(&attr.value);
        serialized.push('"');
    }
    if child_count == 0 {
        serialized.push_str("/>");
    } else {
        serialized.push('>');
        serialized.push_str(&child_serialized);
        serialized.push_str(&format!("</{local}>"));
    }
    builder.nodes[node].serialized = serialized.clone();
    Ok((node, serialized))
}

// ---------------------------------------------------------------------------
// HTML adapter (`Canon::TreeDiff::Adapters::HTMLAdapter`)
// ---------------------------------------------------------------------------

fn build_html_tree(html: &str) -> Result<Tree> {
    let doc = crate::html::parse_html_document(html)?;
    let mut builder = Builder::default();
    // The synthetic `:root` node (`HTMLAdapter#to_tree_from_canon_root`);
    // Ruby parses HTML through a WHATWG fragment, so body content sits
    // at the root. The full-document parse puts the same content under
    // `<html><body>`; take the body children.
    let root = builder.push(SNode {
        label: "root".to_string(),
        value: None,
        attributes: Vec::new(),
        children: Vec::new(),
        parent: None,
        position: 0,
        depth: 0,
        kind: NodeKind::Root,
        ws_context: false,
        serialized: String::new(),
        element_name: None,
        path: String::new(),
        xpath: String::new(),
        weight: 0.0,
        sig: 0,
        loose_sig: 0,
        tree_hash: 0,
    });

    let body = find_html_body(&doc);
    let mut root_serialized = String::new();
    if let Some(body) = body {
        for child in body.child_nodes() {
            build_html_child(&mut builder, root, &child, false, &mut root_serialized)?;
        }
    } else if let Some(html_root) = doc.root() {
        for child in html_root.child_nodes() {
            build_html_child(&mut builder, root, &child, false, &mut root_serialized)?;
        }
    }
    builder.nodes[root].serialized = root_serialized;
    Ok(finish_tree(builder, root))
}

fn find_html_body<'doc>(doc: &'doc leptris::Document) -> Option<leptris::Element<'doc>> {
    let root = doc.root()?;
    for child in root.child_nodes() {
        if child.kind() == leptris::NodeKind::Element {
            if let Some(element) = child.element() {
                if element.name().eq_ignore_ascii_case("body") {
                    return Some(element);
                }
            }
        }
    }
    None
}

fn html_whitespace_only(value: &str) -> bool {
    is_ruby_whitespace_only(value)
}

/// `HTMLAdapter#formatting_whitespace?`: whitespace-only containing a
/// newline.
fn html_formatting_whitespace(value: &str) -> bool {
    html_whitespace_only(value) && value.contains('\n')
}

fn build_html_child(
    builder: &mut Builder,
    parent: usize,
    child: &leptris::Node<'_>,
    parent_ws_sensitive: bool,
    serialized_out: &mut String,
) -> Result<()> {
    match child.kind() {
        leptris::NodeKind::Element => {
            if let Some(element) = child.element() {
                let (id, serialized) = build_html_element(builder, &element, parent_ws_sensitive)?;
                builder.attach(parent, id);
                serialized_out.push_str(&serialized);
            }
        }
        leptris::NodeKind::Text | leptris::NodeKind::CData => {
            let value = child.text().unwrap_or("");
            if value.is_empty() {
                return Ok(());
            }
            if !parent_ws_sensitive
                && (html_whitespace_only(value) || html_formatting_whitespace(value))
            {
                return Ok(());
            }
            let id = builder.leaf(
                "text",
                Some(value.to_string()),
                Vec::new(),
                NodeKind::Text,
                None,
                value.to_string(),
            );
            builder.attach(parent, id);
            serialized_out.push_str(value);
        }
        leptris::NodeKind::Comment => {
            let value = child.text().unwrap_or("").to_string();
            let serialized = format!("<!--{value}-->");
            let id = builder.leaf(
                "comment",
                Some(value),
                Vec::new(),
                NodeKind::Comment,
                None,
                serialized.clone(),
            );
            builder.attach(parent, id);
            serialized_out.push_str(&serialized);
        }
        leptris::NodeKind::Pi => {
            let target = child.pi_target().unwrap_or("").to_string();
            let data = child.text().unwrap_or("").to_string();
            let value = format!("{target} {data}").trim().to_string();
            let serialized = format!("<?{target} {data}?>");
            let id = builder.leaf(
                "processing-instruction",
                Some(value),
                Vec::new(),
                NodeKind::ProcessingInstruction,
                None,
                serialized.clone(),
            );
            builder.attach(parent, id);
            serialized_out.push_str(&serialized);
        }
        _ => {}
    }
    Ok(())
}

fn build_html_element(
    builder: &mut Builder,
    element: &leptris::Element<'_>,
    parent_ws_sensitive: bool,
) -> Result<(usize, String)> {
    let local = element.name().to_ascii_lowercase();
    let ws_sensitive = is_whitespace_sensitive_tag(&local) || parent_ws_sensitive;
    let rows = element
        .attribute_rows()
        .map_err(|error| Error::HtmlParse(error.to_string()))?;
    let mut attributes: Vec<(String, String)> = Vec::new();
    for row in rows {
        let prefix = row.prefix.filter(|prefix| !prefix.is_empty());
        let name = match &prefix {
            Some(prefix) => {
                let local_attr = row
                    .name
                    .strip_prefix(&format!("{prefix}:"))
                    .unwrap_or(&row.name);
                format!("{prefix}:{local_attr}")
            }
            None => row.name.clone(),
        };
        // HTMLAdapter filters `xmlns` namespace declarations.
        if name.starts_with("xmlns") {
            continue;
        }
        attributes.push((name, row.value));
    }

    let node = builder.push(SNode {
        label: local.clone(),
        value: None,
        attributes,
        children: Vec::new(),
        parent: None,
        position: 0,
        depth: 0,
        kind: NodeKind::Element,
        ws_context: ws_sensitive,
        serialized: String::new(),
        element_name: Some(local.clone()),
        path: String::new(),
        xpath: String::new(),
        weight: 0.0,
        sig: 0,
        loose_sig: 0,
        tree_hash: 0,
    });

    let mut child_serialized = String::new();
    let mut child_count = 0usize;
    for child in element.child_nodes() {
        let before = builder.nodes[node].children.len();
        build_html_child(builder, node, &child, ws_sensitive, &mut child_serialized)?;
        child_count += builder.nodes[node].children.len() - before;
    }

    // `NodeSerializer.serialize_element_node` on the Canon element:
    // attributes sorted by (namespace URI, local name); HTML attributes
    // are unnamespaced so this is local-name order.
    let mut sorted_attrs = builder.nodes[node].attributes.clone();
    sorted_attrs.sort_by(|left, right| left.0.cmp(&right.0));
    let mut serialized = format!("<{local}");
    for (name, value) in &sorted_attrs {
        serialized.push(' ');
        serialized.push_str(name);
        serialized.push_str("=\"");
        serialized.push_str(value);
        serialized.push('"');
    }
    if child_count == 0 {
        serialized.push_str("/>");
    } else {
        serialized.push('>');
        serialized.push_str(&child_serialized);
        serialized.push_str(&format!("</{local}>"));
    }
    builder.nodes[node].serialized = serialized.clone();
    Ok((node, serialized))
}

// ---------------------------------------------------------------------------
// JSON adapter (`Canon::TreeDiff::Adapters::JSONAdapter`)
// ---------------------------------------------------------------------------

fn build_json_tree(content: &str) -> Result<Tree> {
    let value = crate::json::parse(content)?;
    let mut builder = Builder::default();
    let root = build_json_node(&mut builder, &value, None);
    Ok(finish_tree(builder, root))
}

fn json_value_type(value: &crate::json::JsonValue) -> &'static str {
    use crate::json::{JsonNumber, JsonValue};
    match value {
        JsonValue::String(_) => "string",
        JsonValue::Number(JsonNumber::Int(_)) => "integer",
        JsonValue::Number(JsonNumber::Float(_)) => "float",
        JsonValue::Bool(_) => "boolean",
        JsonValue::Null => "null",
        JsonValue::Array(_) | JsonValue::Object(_) => "unknown",
    }
}

fn json_value_to_s(value: &crate::json::JsonValue) -> String {
    use crate::json::{JsonNumber, JsonValue};
    match value {
        JsonValue::Null => String::new(),
        JsonValue::Bool(flag) => flag.to_string(),
        JsonValue::Number(JsonNumber::Int(number)) => number.to_string(),
        JsonValue::Number(JsonNumber::Float(number)) => crate::util::ruby_float_to_s(*number),
        JsonValue::String(text) => text.clone(),
        JsonValue::Array(_) | JsonValue::Object(_) => value.ruby_to_s(),
    }
}

fn key_attr(key: Option<&str>) -> Vec<(String, String)> {
    match key {
        Some(key) => vec![("key".to_string(), key.to_string())],
        None => Vec::new(),
    }
}

fn build_json_node(
    builder: &mut Builder,
    value: &crate::json::JsonValue,
    key: Option<&str>,
) -> usize {
    use crate::json::JsonValue;
    match value {
        JsonValue::Object(entries) => {
            let node = builder.push(SNode {
                label: "object".to_string(),
                value: None,
                attributes: key_attr(key),
                children: Vec::new(),
                parent: None,
                position: 0,
                depth: 0,
                kind: NodeKind::Object,
                ws_context: false,
                serialized: String::new(),
                element_name: None,
                path: String::new(),
                xpath: String::new(),
                weight: 0.0,
                sig: 0,
                loose_sig: 0,
                tree_hash: 0,
            });
            for (child_key, child_value) in entries {
                let child = build_json_node(builder, child_value, Some(child_key));
                builder.attach(node, child);
            }
            node
        }
        JsonValue::Array(items) => {
            let node = builder.push(SNode {
                label: "array".to_string(),
                value: None,
                attributes: key_attr(key),
                children: Vec::new(),
                parent: None,
                position: 0,
                depth: 0,
                kind: NodeKind::Array,
                ws_context: false,
                serialized: String::new(),
                element_name: None,
                path: String::new(),
                xpath: String::new(),
                weight: 0.0,
                sig: 0,
                loose_sig: 0,
                tree_hash: 0,
            });
            for (index, item) in items.iter().enumerate() {
                let child = build_json_node(builder, item, Some(&index.to_string()));
                builder.attach(node, child);
            }
            node
        }
        other => {
            let mut attributes = key_attr(key);
            attributes.push(("type".to_string(), json_value_type(other).to_string()));
            builder.leaf(
                "value",
                Some(json_value_to_s(other)),
                attributes,
                NodeKind::Value,
                None,
                String::new(),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// TOML adapter
// ---------------------------------------------------------------------------

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn build_toml_tree(content: &str) -> Result<Tree> {
    let value = crate::toml::parse(content)?;
    let mut builder = Builder::default();
    let root = build_toml_node(&mut builder, &value, None);
    Ok(finish_tree(builder, root))
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn toml_value_type(value: &crate::toml::TomlValue) -> &'static str {
    use crate::toml::{TomlDatetimeKind, TomlValue};
    match value {
        TomlValue::String(_) => "string",
        TomlValue::Integer(_) => "integer",
        TomlValue::Float(_) => "float",
        TomlValue::Boolean(_) => "boolean",
        TomlValue::Datetime(datetime) => match datetime.kind {
            TomlDatetimeKind::Offset => "offset_datetime",
            TomlDatetimeKind::LocalDateTime => "local_datetime",
            TomlDatetimeKind::Date => "date",
            TomlDatetimeKind::LocalTime => "time",
        },
        TomlValue::Array(_) | TomlValue::Table(_) => "unknown",
    }
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn toml_scalar_to_s(value: &crate::toml::TomlValue) -> String {
    use crate::toml::TomlValue;
    match value {
        TomlValue::String(text) => text.clone(),
        TomlValue::Integer(number) => number.to_string(),
        TomlValue::Float(number) => crate::util::ruby_float_to_s(*number),
        TomlValue::Boolean(flag) => flag.to_string(),
        TomlValue::Datetime(datetime) => datetime.to_string(),
        TomlValue::Array(_) | TomlValue::Table(_) => crate::toml::value_text(value),
    }
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn build_toml_node(
    builder: &mut Builder,
    value: &crate::toml::TomlValue,
    key: Option<&str>,
) -> usize {
    use crate::toml::TomlValue;
    match value {
        TomlValue::Table(entries) => {
            let node = builder.push(SNode {
                label: "object".to_string(),
                value: None,
                attributes: key_attr(key),
                children: Vec::new(),
                parent: None,
                position: 0,
                depth: 0,
                kind: NodeKind::Object,
                ws_context: false,
                serialized: String::new(),
                element_name: None,
                path: String::new(),
                xpath: String::new(),
                weight: 0.0,
                sig: 0,
                loose_sig: 0,
                tree_hash: 0,
            });
            for (child_key, child_value) in entries {
                let child = build_toml_node(builder, child_value, Some(child_key));
                builder.attach(node, child);
            }
            node
        }
        TomlValue::Array(items) => {
            let node = builder.push(SNode {
                label: "array".to_string(),
                value: None,
                attributes: key_attr(key),
                children: Vec::new(),
                parent: None,
                position: 0,
                depth: 0,
                kind: NodeKind::Array,
                ws_context: false,
                serialized: String::new(),
                element_name: None,
                path: String::new(),
                xpath: String::new(),
                weight: 0.0,
                sig: 0,
                loose_sig: 0,
                tree_hash: 0,
            });
            for (index, item) in items.iter().enumerate() {
                let child = build_toml_node(builder, item, Some(&index.to_string()));
                builder.attach(node, child);
            }
            node
        }
        other => {
            let mut attributes = key_attr(key);
            attributes.push(("type".to_string(), toml_value_type(other).to_string()));
            builder.leaf(
                "value",
                Some(toml_scalar_to_s(other)),
                attributes,
                NodeKind::Value,
                None,
                String::new(),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// YAML adapter (`Canon::TreeDiff::Adapters::YAMLAdapter`)
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
fn build_yaml_tree(content: &str) -> Result<Tree> {
    let value = crate::yaml::parse(&crate::util::normalize_line_endings(content))?;
    build_yaml_tree_from_value(&value)
}

#[cfg(target_arch = "wasm32")]
fn build_yaml_tree(_content: &str) -> Result<Tree> {
    Err(crate::yaml_unavailable_in_wasm())
}

#[cfg(not(target_arch = "wasm32"))]
fn build_yaml_tree_from_value(value: &crate::yaml::YamlValue) -> Result<Tree> {
    let mut builder = Builder::default();
    let root = build_yaml_node(&mut builder, value, None);
    Ok(finish_tree(builder, root))
}

#[cfg(not(target_arch = "wasm32"))]
fn yaml_value_type(value: &crate::yaml::YamlValue) -> &'static str {
    use crate::yaml::YamlValue;
    match value {
        YamlValue::String(_) => "string",
        YamlValue::Int(_) => "integer",
        YamlValue::Float(_) => "float",
        YamlValue::Bool(_) => "boolean",
        YamlValue::Null => "null",
        YamlValue::Symbol(_) => "symbol",
        YamlValue::Date(_) => "date",
        YamlValue::Sequence(_) | YamlValue::Mapping(_) => "unknown",
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn yaml_scalar_to_s(value: &crate::yaml::YamlValue) -> String {
    use crate::yaml::YamlValue;
    match value {
        YamlValue::Null => String::new(),
        YamlValue::Bool(flag) => flag.to_string(),
        YamlValue::Int(number) => number.to_string(),
        YamlValue::Float(number) => crate::util::ruby_float_to_s(*number),
        YamlValue::String(text) | YamlValue::Date(text) | YamlValue::Symbol(text) => text.clone(),
        YamlValue::Sequence(_) | YamlValue::Mapping(_) => value.ruby_to_s(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn build_yaml_node(
    builder: &mut Builder,
    value: &crate::yaml::YamlValue,
    key: Option<&str>,
) -> usize {
    use crate::yaml::YamlValue;
    match value {
        YamlValue::Mapping(entries) => {
            let node = builder.push(SNode {
                label: "object".to_string(),
                value: None,
                attributes: key_attr(key),
                children: Vec::new(),
                parent: None,
                position: 0,
                depth: 0,
                kind: NodeKind::Object,
                ws_context: false,
                serialized: String::new(),
                element_name: None,
                path: String::new(),
                xpath: String::new(),
                weight: 0.0,
                sig: 0,
                loose_sig: 0,
                tree_hash: 0,
            });
            for (child_key, child_value) in entries {
                let key_string = yaml_scalar_to_s(child_key);
                let child = build_yaml_node(builder, child_value, Some(&key_string));
                builder.attach(node, child);
            }
            node
        }
        YamlValue::Sequence(items) => {
            let node = builder.push(SNode {
                label: "array".to_string(),
                value: None,
                attributes: key_attr(key),
                children: Vec::new(),
                parent: None,
                position: 0,
                depth: 0,
                kind: NodeKind::Array,
                ws_context: false,
                serialized: String::new(),
                element_name: None,
                path: String::new(),
                xpath: String::new(),
                weight: 0.0,
                sig: 0,
                loose_sig: 0,
                tree_hash: 0,
            });
            for (index, item) in items.iter().enumerate() {
                let child = build_yaml_node(builder, item, Some(&index.to_string()));
                builder.attach(node, child);
            }
            node
        }
        other => {
            let mut attributes = key_attr(key);
            attributes.push(("type".to_string(), yaml_value_type(other).to_string()));
            builder.leaf(
                "value",
                Some(yaml_scalar_to_s(other)),
                attributes,
                NodeKind::Value,
                None,
                String::new(),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Shared finalization: positions, depth, paths, weights
// ---------------------------------------------------------------------------

fn is_ruby_whitespace_only(text: &str) -> bool {
    // XMLAdapter / HTMLAdapter: /\A[\s\p{Zs}]*\z/ — ASCII whitespace,
    // NUL, and Unicode space separators.
    text.chars()
        .all(|c| c.is_whitespace() || c == '\0' || is_space_separator(c))
}

fn is_space_separator(c: char) -> bool {
    // Unicode category Zs (space separators).
    matches!(
        c,
        '\u{0020}' | '\u{00a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

fn finish_tree(builder: Builder, root: usize) -> Tree {
    let mut tree = Tree {
        nodes: builder.nodes,
        root,
    };
    finalize(&mut tree);
    tree
}

fn finalize(tree: &mut Tree) {
    // Top-down pass: positions, depth, whitespace context, DiffNode
    // path (`PathBuilder`: zero-based ordinal among same-label
    // siblings; text segments carry the parent label) and
    // `TreeNode#xpath` (one-based ordinal among same-label siblings;
    // the root carries no ordinal). One pass per parent keeps the
    // computation linear even for thousands of identical siblings.
    let order = tree.preorder();
    let root = tree.root;
    tree.nodes[root].depth = 0;
    tree.nodes[root].ws_context = is_whitespace_sensitive_tag(&tree.nodes[root].label);
    tree.nodes[root].path = format!("/{}[0]", tree.nodes[root].label);
    tree.nodes[root].xpath = format!("/{}", tree.nodes[root].label);
    for &parent in &order {
        let children = tree.nodes[parent].children.clone();
        if children.is_empty() {
            continue;
        }
        let parent_path = tree.nodes[parent].path.clone();
        let parent_xpath = tree.nodes[parent].xpath.clone();
        let parent_label = tree.nodes[parent].label.clone();
        let parent_depth = tree.nodes[parent].depth;
        let parent_ws = tree.nodes[parent].ws_context;
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (position, &child) in children.iter().enumerate() {
            let label = tree.nodes[child].label.clone();
            let ordinal = *counts.get(&label).unwrap_or(&0);
            counts.insert(label.clone(), ordinal + 1);
            let node = &mut tree.nodes[child];
            node.position = position;
            node.depth = parent_depth + 1;
            node.ws_context = parent_ws || is_whitespace_sensitive_tag(&label);
            let segment = if (label == "text" || label == "#text")
                && parent_label != "#document"
                && parent_label != "#document-fragment"
            {
                format!("{parent_label}/text()[{ordinal}]")
            } else {
                format!("{label}[{ordinal}]")
            };
            node.path = format!("{parent_path}/{segment}");
            node.xpath = format!("{parent_xpath}/{label}[{}]", ordinal + 1);
        }
    }
    // Bottom-up weights (`NodeWeight`).
    for &id in order.iter().rev() {
        let node = &tree.nodes[id];
        let weight = if node.is_text_like() {
            let length = node.value.as_deref().unwrap_or("").chars().count();
            1.0 + ((length + 1) as f64).ln()
        } else if node.children.is_empty() {
            1.0
        } else {
            let sum: f64 = node
                .children
                .iter()
                .map(|child| tree.nodes[*child].weight)
                .sum();
            1.0 + sum
        };
        tree.nodes[id].weight = weight;
    }
}

/// Removes comment nodes and merges adjacent text nodes — the
/// `TreeDiffIntegrator#filter_comments_from_tree!` pass run when
/// `comments: :ignore`.
pub(crate) fn filter_comments(tree: &mut Tree) {
    let order = tree.preorder();
    for &id in order.iter().rev() {
        let children = tree.nodes[id].children.clone();
        if !children
            .iter()
            .any(|child| tree.nodes[*child].label == "comment")
        {
            continue;
        }
        let mut merged: Vec<usize> = Vec::with_capacity(children.len());
        let mut removed_comment = false;
        for child in children {
            if tree.nodes[child].label == "comment" {
                removed_comment = true;
                continue;
            }
            if tree.nodes[child].label == "text"
                && merged
                    .last()
                    .is_some_and(|last| tree.nodes[*last].label == "text")
            {
                let last = *merged.last().unwrap();
                let extra = tree.nodes[child].value.clone().unwrap_or_default();
                let base = tree.nodes[last].value.get_or_insert_with(String::new);
                base.push_str(&extra);
                removed_comment = true;
                continue;
            }
            merged.push(child);
        }
        if removed_comment {
            for (index, child) in merged.iter().enumerate() {
                tree.nodes[*child].parent = Some(id);
                tree.nodes[*child].position = index;
            }
            tree.nodes[id].children = merged;
        }
    }
    finalize(tree);
}
