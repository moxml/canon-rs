//! Ruby Canon's C14N processing model (the `Processor` +
//! `NamespaceHandler` / `ExclusiveNamespaceHandler` +
//! `AttributeHandler` + `XmlBaseHandler` pipeline) over the owned
//! model: exclusive and inclusive node-set canonicalization, matching
//! Ruby byte-for-byte.

use std::collections::HashMap;

use super::model::{AttributeNode, NodeId, NodeType, XmlModel, XML_NAMESPACE_URI};

pub(crate) fn render_exclusive_subset(
    model: &XmlModel,
    with_comments: bool,
    inclusive_ns_prefixes: &[String],
) -> String {
    let mut renderer = Renderer::new(model, with_comments, true, inclusive_ns_prefixes);
    renderer.run();
    renderer.output
}

pub(crate) fn render_inclusive_subset(model: &XmlModel, with_comments: bool) -> String {
    let mut renderer = Renderer::new(model, with_comments, false, &[]);
    renderer.run();
    renderer.output
}

struct Renderer<'m> {
    model: &'m XmlModel,
    with_comments: bool,
    exclusive: bool,
    inherit_xml_attributes: bool,
    xml_base_fixup: bool,
    inclusive: Vec<String>,
    inclusive_default: bool,
    output_bindings: HashMap<NodeId, HashMap<String, Option<String>>>,
    output: String,
}

impl<'m> Renderer<'m> {
    fn new(
        model: &'m XmlModel,
        with_comments: bool,
        exclusive: bool,
        inclusive_ns_prefixes: &[String],
    ) -> Self {
        let mut inclusive: Vec<String> = Vec::new();
        let mut inclusive_default = false;
        if exclusive {
            for raw in inclusive_ns_prefixes {
                let token = raw.strip_suffix(':').unwrap_or(raw);
                if token == "#default" {
                    inclusive_default = true;
                } else {
                    inclusive.push(token.to_string());
                }
            }
        }
        Renderer {
            model,
            with_comments,
            exclusive,
            inherit_xml_attributes: !exclusive,
            xml_base_fixup: !exclusive,
            inclusive,
            inclusive_default,
            output_bindings: HashMap::new(),
            output: String::new(),
        }
    }

    fn run(&mut self) {
        let children = self.model.node(self.model.root).children.clone();
        for child in children {
            self.process_node(child, None, &[]);
        }
    }

    fn process_node(
        &mut self,
        id: NodeId,
        parent_element: Option<NodeId>,
        omitted_ancestors: &[NodeId],
    ) {
        match self.model.node(id).node_type {
            NodeType::Element => {
                if self.model.node(id).in_node_set {
                    self.render_element(id, parent_element, omitted_ancestors);
                } else {
                    let mut new_omitted = omitted_ancestors.to_vec();
                    new_omitted.push(id);
                    self.process_namespaces(id, parent_element);
                    self.process_attributes(id, &new_omitted);
                    let children = self.model.node(id).children.clone();
                    for child in children {
                        self.process_node(child, parent_element, &new_omitted);
                    }
                }
            }
            NodeType::Text => {
                if self.model.node(id).in_node_set {
                    let value = self.model.node(id).value.clone();
                    self.output.push_str(&encode_text(&value));
                }
            }
            NodeType::Comment => {
                if self.with_comments && self.model.node(id).in_node_set {
                    if parent_element.is_none() && !self.output.is_empty() {
                        self.output.push('\n');
                    }
                    let value = self.model.node(id).value.clone();
                    self.output.push_str("<!--");
                    self.output.push_str(&value);
                    self.output.push_str("-->");
                    if parent_element.is_none() {
                        self.output.push('\n');
                    }
                }
            }
            NodeType::ProcessingInstruction => {
                if self.model.node(id).in_node_set {
                    if parent_element.is_none() && !self.output.is_empty() {
                        self.output.push('\n');
                    }
                    let target = self.model.node(id).target.clone();
                    let data = self.model.node(id).value.clone();
                    let data = data.trim_start_matches([' ', '\t', '\r', '\n']);
                    self.output.push_str("<?");
                    self.output.push_str(&target);
                    if !data.is_empty() {
                        self.output.push(' ');
                        self.output.push_str(data);
                    }
                    self.output.push_str("?>");
                    if parent_element.is_none() {
                        self.output.push('\n');
                    }
                }
            }
            NodeType::Root => {
                let children = self.model.node(id).children.clone();
                for child in children {
                    self.process_node(child, parent_element, omitted_ancestors);
                }
            }
        }
    }

    fn render_element(
        &mut self,
        id: NodeId,
        parent_element: Option<NodeId>,
        omitted_ancestors: &[NodeId],
    ) {
        let qname = self.model.node(id).qname();
        self.output.push('<');
        self.output.push_str(&qname);
        self.process_namespaces(id, parent_element);
        self.process_attributes(id, omitted_ancestors);
        self.output.push('>');
        let children = self.model.node(id).children.clone();
        for child in children {
            self.process_node(child, Some(id), &[]);
        }
        self.output.push_str("</");
        self.output.push_str(&qname);
        self.output.push('>');
    }

    fn process_namespaces(&mut self, element_id: NodeId, parent_element: Option<NodeId>) {
        let namespaces = self.renderable_namespaces(element_id);
        if self.should_emit_empty_default_namespace(element_id, &namespaces, parent_element) {
            self.output.push_str(" xmlns=\"\"");
        }
        for index in namespaces {
            if self.should_skip_namespace(element_id, index, parent_element) {
                continue;
            }
            let (prefix, uri) = {
                let namespace = &self.model.node(element_id).namespaces[index];
                (namespace.prefix.clone(), namespace.uri.clone())
            };
            if prefix.is_empty() {
                self.output.push_str(" xmlns");
            } else {
                self.output.push_str(" xmlns:");
                self.output.push_str(&prefix);
            }
            self.output.push_str("=\"");
            self.output.push_str(&encode_attribute(&uri));
            self.output.push('"');
        }
    }

    fn renderable_namespaces(&self, element_id: NodeId) -> Vec<usize> {
        let node = self.model.node(element_id);
        let mut indices: Vec<usize> = if self.exclusive {
            let utilized = self.visibly_utilized_prefixes(element_id);
            let included = node.in_node_set;
            node.namespaces
                .iter()
                .enumerate()
                .filter_map(|(index, namespace)| {
                    if !namespace.in_node_set {
                        return None;
                    }
                    if namespace.default_namespace() && namespace.uri.is_empty() {
                        return None;
                    }
                    let renderable = if namespace.default_namespace() {
                        self.inclusive_default || (included && node.prefix_is_empty())
                    } else {
                        self.inclusive
                            .iter()
                            .any(|prefix| prefix == &namespace.prefix)
                            || (included && utilized.iter().any(|p| p == &namespace.prefix))
                    };
                    if renderable {
                        Some(index)
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            node.namespaces
                .iter()
                .enumerate()
                .filter_map(|(index, namespace)| {
                    if !namespace.in_node_set {
                        return None;
                    }
                    if namespace.default_namespace() && namespace.uri.is_empty() {
                        return None;
                    }
                    Some(index)
                })
                .collect()
        };
        indices.sort_by(|&a, &b| {
            node.namespaces[a]
                .local_name()
                .cmp(node.namespaces[b].local_name())
        });
        indices
    }

    fn visibly_utilized_prefixes(&self, element_id: NodeId) -> Vec<String> {
        let node = self.model.node(element_id);
        let mut prefixes = Vec::new();
        if let Some(prefix) = &node.prefix {
            if !prefix.is_empty() {
                prefixes.push(prefix.clone());
            }
        }
        for attribute in &node.attributes {
            if !attribute.in_node_set {
                continue;
            }
            if attribute.xml_base() {
                continue;
            }
            if attribute.name == "xml:base" {
                continue;
            }
            let prefix = attribute.prefix.as_deref().unwrap_or("");
            if prefix.is_empty() || prefix == "xmlns" {
                continue;
            }
            if !prefixes.iter().any(|existing| existing == prefix) {
                prefixes.push(prefix.to_string());
            }
        }
        prefixes
    }

    fn inclusive_should_emit_empty_default_namespace(
        &self,
        element_id: NodeId,
        namespaces: &[usize],
        parent_element: Option<NodeId>,
    ) -> bool {
        let node = self.model.node(element_id);
        if !node.in_node_set {
            return false;
        }
        if let Some(&first) = namespaces.first() {
            if node.namespaces[first].default_namespace() {
                return false;
            }
        }
        let Some(parent) = parent_element else {
            return false;
        };
        self.model
            .node(parent)
            .namespaces
            .iter()
            .find(|namespace| namespace.default_namespace() && namespace.in_node_set)
            .is_some_and(|namespace| !namespace.uri.is_empty())
    }

    fn should_emit_empty_default_namespace(
        &self,
        element_id: NodeId,
        namespaces: &[usize],
        parent_element: Option<NodeId>,
    ) -> bool {
        if self.inclusive_default {
            return self.inclusive_should_emit_empty_default_namespace(
                element_id,
                namespaces,
                parent_element,
            );
        }
        let node = self.model.node(element_id);
        if !node.in_node_set {
            return false;
        }
        if namespaces
            .iter()
            .any(|&index| node.namespaces[index].default_namespace())
        {
            return false;
        }
        if !node.prefix_is_empty() {
            return false;
        }
        let mut ancestor = parent_element;
        while let Some(current) = ancestor {
            let ancestor_node = self.model.node(current);
            if ancestor_node.prefix_is_empty() {
                return ancestor_node.namespaces.iter().any(|namespace| {
                    namespace.default_namespace()
                        && namespace.in_node_set
                        && !namespace.uri.is_empty()
                });
            }
            ancestor = self.nearest_rendered_ancestor(current);
        }
        false
    }

    fn nearest_rendered_ancestor(&self, element_id: NodeId) -> Option<NodeId> {
        let mut ancestor = self.model.node(element_id).parent;
        while let Some(current) = ancestor {
            let node = self.model.node(current);
            if node.node_type == NodeType::Element && node.in_node_set {
                return Some(current);
            }
            ancestor = node.parent;
        }
        None
    }

    fn output_bindings(&mut self, element_id: NodeId) -> HashMap<String, Option<String>> {
        if let Some(cached) = self.output_bindings.get(&element_id) {
            return cached.clone();
        }
        let parent = self.nearest_rendered_ancestor(element_id);
        let mut state = match parent {
            Some(parent) => self.output_bindings(parent),
            None => HashMap::new(),
        };
        let renderable = self.renderable_namespaces(element_id);
        if self.should_emit_empty_default_namespace(element_id, &renderable, parent) {
            state.insert(String::new(), None);
        }
        for index in renderable {
            let namespace = &self.model.node(element_id).namespaces[index];
            state.insert(namespace.prefix.clone(), Some(namespace.uri.clone()));
        }
        self.output_bindings.insert(element_id, state.clone());
        state
    }

    fn should_skip_namespace(
        &mut self,
        element_id: NodeId,
        namespace_index: usize,
        parent_element: Option<NodeId>,
    ) -> bool {
        let (prefix, uri, xml_namespace) = {
            let namespace = &self.model.node(element_id).namespaces[namespace_index];
            (
                namespace.prefix.clone(),
                namespace.uri.clone(),
                namespace.xml_namespace(),
            )
        };
        if xml_namespace {
            return true;
        }
        if self.exclusive {
            let Some(parent) = parent_element else {
                return false;
            };
            let bindings = self.output_bindings(parent);
            return matches!(bindings.get(&prefix), Some(Some(bound)) if bound == &uri);
        }
        let Some(parent) = parent_element else {
            return false;
        };
        self.model
            .node(parent)
            .namespaces
            .iter()
            .find(|namespace| namespace.prefix == prefix && namespace.in_node_set)
            .is_some_and(|namespace| namespace.uri == uri)
    }

    fn collect_inherited_attributes(
        &self,
        element_id: NodeId,
        omitted_ancestors: &[NodeId],
    ) -> Vec<AttributeNode> {
        let mut inherited = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for attribute in &self.model.node(element_id).attributes {
            if attribute.simple_inheritable() && !seen.contains(&attribute.name) {
                seen.push(attribute.name.clone());
            }
        }
        for &ancestor in omitted_ancestors.iter().rev() {
            for attribute in &self.model.node(ancestor).attributes {
                if !attribute.simple_inheritable() {
                    continue;
                }
                if seen.contains(&attribute.name) {
                    continue;
                }
                inherited.push(attribute.clone());
                seen.push(attribute.name.clone());
            }
        }
        inherited
    }

    fn process_attributes(&mut self, element_id: NodeId, omitted_ancestors: &[NodeId]) {
        let in_node_set = self.model.node(element_id).in_node_set;
        let mut attributes: Vec<AttributeNode> = self
            .model
            .node(element_id)
            .attributes
            .iter()
            .filter(|attribute| attribute.in_node_set)
            .cloned()
            .collect();
        if in_node_set && self.inherit_xml_attributes && !omitted_ancestors.is_empty() {
            let inherited = self.collect_inherited_attributes(element_id, omitted_ancestors);
            attributes.extend(inherited);
        }
        // C14N 1.1 section 2.4 xml:base fixup: the fixed-up value joins
        // the omitted ancestors' xml:base values with the element's own
        // xml:base (if any) and replaces it on the attribute axis; an
        // empty result removes the attribute.
        if in_node_set && self.xml_base_fixup && !omitted_ancestors.is_empty() {
            if let Some(fixed) = fixup_xml_base(self.model, element_id, omitted_ancestors) {
                attributes.retain(|attribute| !attribute.xml_base());
                if !fixed.is_empty() {
                    attributes.push(AttributeNode {
                        name: "base".to_string(),
                        prefix: Some("xml".to_string()),
                        namespace_uri: Some(XML_NAMESPACE_URI.to_string()),
                        value: fixed,
                        in_node_set: true,
                    });
                }
            }
        }
        attributes.sort_by(compare_attribute_nodes);
        for attribute in &attributes {
            self.output.push(' ');
            self.output.push_str(&attribute.qname());
            self.output.push_str("=\"");
            self.output.push_str(&encode_attribute(&attribute.value));
            self.output.push('"');
        }
    }
}

fn compare_attribute_nodes(a: &AttributeNode, b: &AttributeNode) -> std::cmp::Ordering {
    let uri_a = a.namespace_uri.as_deref().unwrap_or("");
    let uri_b = b.namespace_uri.as_deref().unwrap_or("");
    uri_a
        .cmp(uri_b)
        .then_with(|| a.local_name().cmp(b.local_name()))
}

fn encode_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    out
}

fn encode_attribute(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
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
    out
}

/* ---- xml:base fixup (Ruby Canon's XmlBaseHandler) ---- */

struct UriParts {
    scheme: Option<String>,
    authority: Option<String>,
    path: Option<String>,
    query: Option<String>,
}

fn parse_uri(uri: &str) -> UriParts {
    let mut rest = uri;
    let mut scheme = None;
    let leading: String = rest
        .chars()
        .take_while(|ch| !matches!(ch, ':' | '/' | '?' | '#'))
        .collect();
    if !leading.is_empty() && rest[leading.len()..].starts_with(':') {
        scheme = Some(leading);
        rest = &rest[scheme.as_ref().map_or(0, String::len) + 1..];
    }
    let mut authority = None;
    if let Some(after) = rest.strip_prefix("//") {
        let auth: String = after
            .chars()
            .take_while(|ch| !matches!(ch, '/' | '?' | '#'))
            .collect();
        rest = &after[auth.len()..];
        authority = Some(auth);
    }
    let path: String = rest
        .chars()
        .take_while(|ch| !matches!(ch, '?' | '#'))
        .collect();
    rest = &rest[path.len()..];
    let mut query = None;
    if let Some(after) = rest.strip_prefix('?') {
        let value: String = after.chars().take_while(|ch| *ch != '#').collect();
        query = Some(value);
    }
    UriParts {
        scheme,
        authority,
        path: Some(path),
        query,
    }
}

fn sub_last_segment(output: &str) -> String {
    match output.rfind('/') {
        Some(index) => output[..index].to_string(),
        None => output.to_string(),
    }
}

fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_string();
    if input.ends_with("/..") {
        input = format!("{}/../", &input[..input.len() - 3]);
    }
    let mut output = String::new();
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest.to_string();
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest.to_string();
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = format!("/{rest}");
        } else if input == "/." {
            input = "/".to_string();
        } else if let Some(rest) = input.strip_prefix("/../") {
            input = format!("/{rest}");
            output = sub_last_segment(&output);
        } else if input == "/.." {
            input = "/".to_string();
            output = sub_last_segment(&output);
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let end = if let Some(stripped) = input.strip_prefix('/') {
                match stripped.find('/') {
                    Some(offset) => offset + 1,
                    None => input.len(),
                }
            } else {
                match input.find('/') {
                    Some(offset) => offset,
                    None => input.len(),
                }
            };
            output.push_str(&input[..end]);
            input = input[end..].to_string();
        }
    }
    let mut squeezed = String::with_capacity(output.len());
    let mut previous_slash = false;
    for ch in output.chars() {
        if ch == '/' {
            if !previous_slash {
                squeezed.push('/');
            }
            previous_slash = true;
        } else {
            squeezed.push(ch);
            previous_slash = false;
        }
    }
    if squeezed.ends_with("/..") {
        squeezed.push('/');
    }
    squeezed
}

fn merge_paths(base_path: Option<&str>, reference_path: &str) -> String {
    match base_path {
        Some(base) if base.contains('/') => {
            let prefix = match base.rfind('/') {
                Some(index) => &base[..index],
                None => base,
            };
            format!("{prefix}/{reference_path}")
        }
        _ => reference_path.to_string(),
    }
}

fn reconstruct_uri(parts: &UriParts) -> String {
    let mut result = String::new();
    if let Some(scheme) = &parts.scheme {
        result.push_str(scheme);
        result.push(':');
    }
    if let Some(authority) = &parts.authority {
        result.push_str("//");
        result.push_str(authority);
    }
    if let Some(path) = &parts.path {
        result.push_str(path);
    }
    if let Some(query) = &parts.query {
        result.push('?');
        result.push_str(query);
    }
    result
}

fn join_uri_references(base: &str, reference: &str) -> String {
    let reference_parts = parse_uri(reference);
    if reference_parts.scheme.is_some() {
        return remove_dot_segments(reference_parts.path.as_deref().unwrap_or(""));
    }
    let base_parts = parse_uri(base);
    let authority;
    let path;
    let query;
    if let Some(auth) = reference_parts.authority {
        authority = Some(auth);
        path = Some(remove_dot_segments(
            reference_parts.path.as_deref().unwrap_or(""),
        ));
        query = reference_parts.query;
    } else {
        if reference_parts
            .path
            .as_deref()
            .map(str::is_empty)
            .unwrap_or(true)
        {
            path = base_parts.path.clone();
            query = reference_parts.query.or_else(|| base_parts.query.clone());
        } else {
            let reference_path = reference_parts.path.as_deref().unwrap_or("");
            if reference_path.starts_with('/') {
                path = Some(remove_dot_segments(reference_path));
            } else {
                path = Some(remove_dot_segments(&merge_paths(
                    base_parts.path.as_deref(),
                    reference_path,
                )));
            }
            query = reference_parts.query;
        }
        authority = base_parts.authority;
    }
    reconstruct_uri(&UriParts {
        scheme: base_parts.scheme,
        authority,
        path,
        query,
    })
}

fn fixup_xml_base(
    model: &XmlModel,
    element_id: NodeId,
    omitted_ancestors: &[NodeId],
) -> Option<String> {
    if omitted_ancestors.is_empty() {
        return None;
    }
    // The fixup only applies when at least one omitted ancestor carries
    // an xml:base attribute (REC-xml-c14n11 section 2.4); an apex's own
    // xml:base alone is an ordinary attribute.
    let has_ancestor_base = omitted_ancestors.iter().any(|&ancestor| {
        model
            .node(ancestor)
            .attributes
            .iter()
            .any(AttributeNode::xml_base)
    });
    if !has_ancestor_base {
        return None;
    }
    let mut values = Vec::new();
    for &ancestor in omitted_ancestors {
        if let Some(attribute) = model
            .node(ancestor)
            .attributes
            .iter()
            .find(|attribute| attribute.xml_base())
        {
            values.push(attribute.value.clone());
        }
    }
    if let Some(attribute) = model
        .node(element_id)
        .attributes
        .iter()
        .find(|attribute| attribute.xml_base())
    {
        values.push(attribute.value.clone());
    }
    if values.is_empty() {
        return None;
    }
    let mut result = values[0].clone();
    for reference in &values[1..] {
        result = join_uri_references(&result, reference);
    }
    Some(result)
}
