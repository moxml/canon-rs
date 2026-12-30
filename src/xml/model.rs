//! Owned XPath data model for canon's C14N subset processing.
//!
//! Mirrors Ruby Canon's `Canon::Xml::DataModel` / `TreeBuilder`
//! construction over a leptris `Document`: element/attribute local
//! names, prefixes and namespace URIs, the in-scope namespace-node axis
//! (the `xml` binding prebound at the root, declarations in document
//! order, empty-default undeclarations kept as empty-URI nodes), and
//! per-node node-set flags used by the C14N processing model.

use leptris::{Document, Element, Node, NodeKind};

pub(crate) const XML_NAMESPACE_URI: &str = "http://www.w3.org/XML/1998/namespace";

pub(crate) type NodeId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeType {
    Root,
    Element,
    Text,
    Comment,
    ProcessingInstruction,
}

#[derive(Debug, Clone)]
pub(crate) struct AttributeNode {
    /// The attribute's local name.
    pub name: String,
    pub prefix: Option<String>,
    pub namespace_uri: Option<String>,
    pub value: String,
    pub in_node_set: bool,
}

impl AttributeNode {
    pub(crate) fn qname(&self) -> String {
        match &self.prefix {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}:{}", self.name),
            _ => self.name.clone(),
        }
    }

    pub(crate) fn local_name(&self) -> &str {
        &self.name
    }

    pub(crate) fn xml_attribute(&self) -> bool {
        self.namespace_uri.as_deref() == Some(XML_NAMESPACE_URI)
    }

    /// `xml:lang` / `xml:space`: the simple inheritable attributes
    /// C14N 1.1 carries across omitted ancestors.
    pub(crate) fn simple_inheritable(&self) -> bool {
        self.xml_attribute() && (self.name == "lang" || self.name == "space")
    }

    pub(crate) fn xml_base(&self) -> bool {
        self.xml_attribute() && self.name == "base"
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NamespaceNode {
    /// Empty string for the default namespace.
    pub prefix: String,
    pub uri: String,
    pub in_node_set: bool,
}

impl NamespaceNode {
    pub(crate) fn default_namespace(&self) -> bool {
        self.prefix.is_empty()
    }

    pub(crate) fn xml_namespace(&self) -> bool {
        self.prefix == "xml" && self.uri == XML_NAMESPACE_URI
    }

    pub(crate) fn local_name(&self) -> &str {
        &self.prefix
    }
}

#[derive(Debug, Clone)]
pub(crate) struct XmlNode {
    pub node_type: NodeType,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub in_node_set: bool,
    /// Element local name (empty for non-elements).
    pub name: String,
    /// Element prefix (`None` when unprefixed).
    pub prefix: Option<String>,
    pub namespace_uri: Option<String>,
    pub attributes: Vec<AttributeNode>,
    /// In-scope namespace nodes (the namespace axis).
    pub namespaces: Vec<NamespaceNode>,
    /// Text/comment content or PI data.
    pub value: String,
    /// PI target.
    pub target: String,
}

impl XmlNode {
    fn new(node_type: NodeType) -> Self {
        XmlNode {
            node_type,
            parent: None,
            children: Vec::new(),
            in_node_set: true,
            name: String::new(),
            prefix: None,
            namespace_uri: None,
            attributes: Vec::new(),
            namespaces: Vec::new(),
            value: String::new(),
            target: String::new(),
        }
    }

    pub(crate) fn qname(&self) -> String {
        match &self.prefix {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}:{}", self.name),
            _ => self.name.clone(),
        }
    }

    pub(crate) fn prefix_is_empty(&self) -> bool {
        self.prefix.as_deref().unwrap_or("").is_empty()
    }
}

pub(crate) struct XmlModel {
    pub nodes: Vec<XmlNode>,
    pub root: NodeId,
}

impl XmlModel {
    pub(crate) fn node(&self, id: NodeId) -> &XmlNode {
        &self.nodes[id]
    }

    pub(crate) fn node_mut(&mut self, id: NodeId) -> &mut XmlNode {
        &mut self.nodes[id]
    }

    pub(crate) fn is_element(&self, id: NodeId) -> bool {
        self.nodes[id].node_type == NodeType::Element
    }

    /// Ruby `Node#text_content`: element/root concatenate children;
    /// text and comment nodes contribute their value; PIs contribute
    /// nothing.
    pub(crate) fn text_content(&self, id: NodeId) -> String {
        let node = &self.nodes[id];
        match node.node_type {
            NodeType::Root | NodeType::Element => {
                let mut out = String::new();
                for &child in &node.children {
                    out.push_str(&self.text_content(child));
                }
                out
            }
            NodeType::Text | NodeType::Comment => node.value.clone(),
            NodeType::ProcessingInstruction => String::new(),
        }
    }
}

pub(crate) struct ModelOptions {
    /// Keep whitespace-only character data (exclusive C14N's parse
    /// policy); the inclusive subset lane drops it like Ruby's default
    /// `DataModel.from_xml`.
    pub preserve_whitespace: bool,
}

/// A model plus the leptris handles it was built from, for mapping
/// `C14nNode` filter callbacks back onto the marked node set.
pub(crate) struct ModelBuild<'doc> {
    pub model: XmlModel,
    pub elements: Vec<(NodeId, Element<'doc>)>,
    pub nodes: Vec<(NodeId, Node<'doc>)>,
}

/// Ruby `WhitespacePolicy::STRIP_ONLY`: ASCII whitespace plus NUL.
pub(crate) fn strip_only(content: &str) -> bool {
    content
        .chars()
        .all(|c| matches!(c, '\0' | '\t' | '\n' | '\x0b' | '\x0c' | '\r' | ' '))
}

struct Builder<'doc> {
    model: XmlModel,
    elements: Vec<(NodeId, Element<'doc>)>,
    nodes: Vec<(NodeId, Node<'doc>)>,
    preserve_whitespace: bool,
}

impl<'doc> Builder<'doc> {
    fn push_node(&mut self, node: XmlNode) -> NodeId {
        let id = self.model.nodes.len();
        self.model.nodes.push(node);
        id
    }

    fn build_element(
        &mut self,
        element: Element<'doc>,
        parent_scope: Option<&[(String, String)]>,
    ) -> NodeId {
        let mut node = XmlNode::new(NodeType::Element);
        node.name = element.name().to_string();
        node.prefix = element
            .prefix()
            .filter(|prefix| !prefix.is_empty())
            .map(str::to_string);
        node.namespace_uri = element.namespace_uri().map(str::to_string);

        // In-scope namespace scope: the xml binding is prebound at the
        // root; the element's own declarations shadow inherited
        // bindings while keeping the inherited slot order (Ruby Hash
        // assignment semantics).
        let mut scope: Vec<(String, String)> = match parent_scope {
            Some(scope) => scope.to_vec(),
            None => vec![("xml".to_string(), XML_NAMESPACE_URI.to_string())],
        };
        for declaration in element.namespace_declarations() {
            let prefix = declaration
                .prefix
                .filter(|prefix| !prefix.is_empty())
                .unwrap_or("")
                .to_string();
            let uri = declaration.uri.to_string();
            if let Some(existing) = scope.iter_mut().find(|(name, _)| *name == prefix) {
                existing.1 = uri;
            } else {
                scope.push((prefix, uri));
            }
        }
        node.namespaces = scope
            .iter()
            .map(|(prefix, uri)| NamespaceNode {
                prefix: prefix.clone(),
                uri: uri.clone(),
                in_node_set: true,
            })
            .collect();

        if let Ok(rows) = element.attribute_rows() {
            for row in rows {
                let prefix = row.prefix.filter(|prefix| !prefix.is_empty());
                let local = match &prefix {
                    Some(prefix) => row
                        .name
                        .strip_prefix(&format!("{prefix}:"))
                        .unwrap_or(&row.name)
                        .to_string(),
                    None => row.name.clone(),
                };
                let mut namespace_uri = row.namespace;
                if namespace_uri.is_none() && prefix.as_deref() == Some("xml") {
                    namespace_uri = Some(XML_NAMESPACE_URI.to_string());
                }
                let duplicate = node
                    .attributes
                    .iter()
                    .any(|attr| attr.name == local && attr.namespace_uri == namespace_uri);
                if !duplicate {
                    node.attributes.push(AttributeNode {
                        name: local,
                        prefix,
                        namespace_uri,
                        value: row.value,
                        in_node_set: true,
                    });
                }
            }
        }

        let id = self.push_node(node);
        self.elements.push((id, element));

        let mut children = Vec::new();
        for child in element.child_nodes() {
            match child.kind() {
                NodeKind::Element => {
                    if let Some(child_element) = child.element() {
                        let child_id = self.build_element(child_element, Some(&scope));
                        self.model.node_mut(child_id).parent = Some(id);
                        children.push(child_id);
                    }
                }
                NodeKind::Text | NodeKind::CData => {
                    let content = child.text().unwrap_or("");
                    if self.preserve_whitespace || !strip_only(content) {
                        let mut text = XmlNode::new(NodeType::Text);
                        text.value = content.to_string();
                        text.parent = Some(id);
                        let text_id = self.push_node(text);
                        self.nodes.push((text_id, child));
                        children.push(text_id);
                    }
                }
                NodeKind::Comment => {
                    let mut comment = XmlNode::new(NodeType::Comment);
                    comment.value = child.text().unwrap_or("").to_string();
                    comment.parent = Some(id);
                    let comment_id = self.push_node(comment);
                    self.nodes.push((comment_id, child));
                    children.push(comment_id);
                }
                NodeKind::Pi => {
                    let mut pi = XmlNode::new(NodeType::ProcessingInstruction);
                    pi.target = child.pi_target().unwrap_or("").to_string();
                    pi.value = child.text().unwrap_or("").to_string();
                    pi.parent = Some(id);
                    let pi_id = self.push_node(pi);
                    self.nodes.push((pi_id, child));
                    children.push(pi_id);
                }
                _ => {}
            }
        }
        self.model.node_mut(id).children = children;
        id
    }
}

/// Builds the data model from a parsed leptris document, mirroring
/// Ruby's `DataModel.build_from_moxml` construction (the document
/// element rides first under the root node, followed by prolog/epilog
/// comments and processing instructions in document order).
pub(crate) fn build_model<'doc>(doc: &'doc Document, options: &ModelOptions) -> ModelBuild<'doc> {
    let mut builder = Builder {
        model: XmlModel {
            nodes: vec![XmlNode::new(NodeType::Root)],
            root: 0,
        },
        elements: Vec::new(),
        nodes: Vec::new(),
        preserve_whitespace: options.preserve_whitespace,
    };

    let mut root_children = Vec::new();
    if let Some(element) = doc.root() {
        let id = builder.build_element(element, None);
        builder.model.node_mut(id).parent = Some(0);
        root_children.push(id);
    }
    for child in doc.children() {
        match child.kind() {
            NodeKind::Element => {}
            NodeKind::Comment => {
                let mut comment = XmlNode::new(NodeType::Comment);
                comment.value = child.text().unwrap_or("").to_string();
                comment.parent = Some(0);
                let id = builder.push_node(comment);
                builder.nodes.push((id, child));
                root_children.push(id);
            }
            NodeKind::Pi => {
                let mut pi = XmlNode::new(NodeType::ProcessingInstruction);
                pi.target = child.pi_target().unwrap_or("").to_string();
                pi.value = child.text().unwrap_or("").to_string();
                pi.parent = Some(0);
                let id = builder.push_node(pi);
                builder.nodes.push((id, child));
                root_children.push(id);
            }
            NodeKind::Text | NodeKind::CData => {
                let content = child.text().unwrap_or("");
                // Document-level character data is whitespace-only in
                // well-formed XML and the XPath data model has no root
                // text children; Ruby's moxml feed never surfaces it.
                if !strip_only(content) {
                    let mut text = XmlNode::new(NodeType::Text);
                    text.value = content.to_string();
                    text.parent = Some(0);
                    let id = builder.push_node(text);
                    builder.nodes.push((id, child));
                    root_children.push(id);
                }
            }
            _ => {}
        }
    }
    builder.model.node_mut(0).children = root_children;
    ModelBuild {
        model: builder.model,
        elements: builder.elements,
        nodes: builder.nodes,
    }
}
