//! XPath node-set selection for C14N subset canonicalization,
//! matching Ruby Canon's `ExclusiveC14n` selection idiom parser,
//! `SubsetPredicate` closed-grammar predicate evaluator,
//! `XPathEngine` path evaluator, and `NodeSetMarker` marking law.

use std::collections::HashMap;

use crate::error::{Error, Result};

use super::model::{NodeId, NodeType, XmlModel, XML_NAMESPACE_URI};

/// One selected node: a tree node, or an attribute / namespace node of
/// its owner element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefTarget {
    Node(NodeId),
    Attribute(NodeId, usize),
    Namespace(NodeId, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodeRef {
    pub target: RefTarget,
    pub owner: Option<NodeId>,
}

impl NodeRef {
    pub(crate) fn node(id: NodeId) -> Self {
        NodeRef {
            target: RefTarget::Node(id),
            owner: None,
        }
    }

    fn attribute(element: NodeId, index: usize) -> Self {
        NodeRef {
            target: RefTarget::Attribute(element, index),
            owner: Some(element),
        }
    }

    fn namespace(element: NodeId, index: usize) -> Self {
        NodeRef {
            target: RefTarget::Namespace(element, index),
            owner: Some(element),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefKind {
    Root,
    Element,
    Text,
    Comment,
    Pi,
    Attribute,
    Namespace,
}

fn ref_kind(model: &XmlModel, reference: NodeRef) -> RefKind {
    match reference.target {
        RefTarget::Node(id) => match model.node(id).node_type {
            NodeType::Root => RefKind::Root,
            NodeType::Element => RefKind::Element,
            NodeType::Text => RefKind::Text,
            NodeType::Comment => RefKind::Comment,
            NodeType::ProcessingInstruction => RefKind::Pi,
        },
        RefTarget::Attribute(_, _) => RefKind::Attribute,
        RefTarget::Namespace(_, _) => RefKind::Namespace,
    }
}

fn node_id_of(reference: NodeRef) -> Option<NodeId> {
    match reference.target {
        RefTarget::Node(id) => Some(id),
        _ => None,
    }
}

fn element_node_id(model: &XmlModel, reference: NodeRef) -> Option<NodeId> {
    match reference.target {
        RefTarget::Node(id) if model.is_element(id) => Some(id),
        _ => None,
    }
}

fn attribute_of(model: &XmlModel, reference: NodeRef) -> &super::model::AttributeNode {
    match reference.target {
        RefTarget::Attribute(element, index) => &model.node(element).attributes[index],
        _ => unreachable!("attribute reference expected"),
    }
}

fn namespace_of(model: &XmlModel, reference: NodeRef) -> &super::model::NamespaceNode {
    match reference.target {
        RefTarget::Namespace(element, index) => &model.node(element).namespaces[index],
        _ => unreachable!("namespace reference expected"),
    }
}

fn ref_string_value(model: &XmlModel, reference: NodeRef) -> String {
    match reference.target {
        RefTarget::Node(id) => {
            let node = model.node(id);
            match node.node_type {
                NodeType::Element | NodeType::Root => model.text_content(id),
                NodeType::Text | NodeType::Comment | NodeType::ProcessingInstruction => {
                    node.value.clone()
                }
            }
        }
        RefTarget::Attribute(_, _) => attribute_of(model, reference).value.clone(),
        RefTarget::Namespace(_, _) => namespace_of(model, reference).uri.clone(),
    }
}

fn ref_name(model: &XmlModel, reference: NodeRef) -> String {
    match reference.target {
        RefTarget::Node(id) => {
            let node = model.node(id);
            match node.node_type {
                NodeType::Element => node.qname(),
                NodeType::ProcessingInstruction => node.target.clone(),
                _ => String::new(),
            }
        }
        RefTarget::Attribute(_, _) => attribute_of(model, reference).qname(),
        RefTarget::Namespace(_, _) => namespace_of(model, reference).prefix.clone(),
    }
}

fn ref_namespace_uri(model: &XmlModel, reference: NodeRef) -> String {
    match reference.target {
        RefTarget::Node(id) => match model.node(id).node_type {
            NodeType::Element => model.node(id).namespace_uri.clone().unwrap_or_default(),
            _ => String::new(),
        },
        RefTarget::Attribute(_, _) => attribute_of(model, reference)
            .namespace_uri
            .clone()
            .unwrap_or_default(),
        RefTarget::Namespace(_, _) => String::new(),
    }
}

fn ref_context_element(model: &XmlModel, reference: NodeRef) -> Option<NodeId> {
    match ref_kind(model, reference) {
        RefKind::Element => node_id_of(reference),
        RefKind::Root => None,
        RefKind::Attribute | RefKind::Namespace => reference.owner,
        RefKind::Text | RefKind::Comment | RefKind::Pi => node_id_of(reference)
            .and_then(|id| model.node(id).parent)
            .filter(|parent| model.is_element(*parent)),
    }
}

fn parent_ref(model: &XmlModel, reference: NodeRef) -> Option<NodeRef> {
    if ref_kind(model, reference) == RefKind::Root {
        return None;
    }
    if let Some(owner) = reference.owner {
        return Some(NodeRef::node(owner));
    }
    let id = node_id_of(reference)?;
    model.node(id).parent.map(NodeRef::node)
}

fn ancestor_refs(model: &XmlModel, reference: NodeRef) -> Vec<NodeRef> {
    let mut chain = vec![reference];
    let mut current = parent_ref(model, reference);
    while let Some(parent) = current {
        chain.push(parent);
        current = parent_ref(model, parent);
    }
    chain
}

fn child_node_refs(model: &XmlModel, reference: NodeRef) -> Vec<NodeRef> {
    match reference.target {
        RefTarget::Node(id) => model
            .node(id)
            .children
            .iter()
            .map(|&child| NodeRef::node(child))
            .collect(),
        _ => Vec::new(),
    }
}

fn dedupe_refs(refs: Vec<NodeRef>) -> Vec<NodeRef> {
    let mut out = Vec::new();
    for reference in refs {
        if !out.contains(&reference) {
            out.push(reference);
        }
    }
    out
}

/* ---- NodeSetMarker ---- */

pub(crate) fn mark(model: &mut XmlModel, matched: &[NodeRef], keep_root: bool) {
    mark_all(model, model.root, false);
    if matched.is_empty() {
        mark_all(model, model.root, true);
    } else {
        for reference in matched {
            mark_node_and_descendants(model, *reference);
        }
        if keep_root {
            model.node_mut(model.root).in_node_set = true;
        }
    }
}

pub(crate) fn mark_exact(model: &mut XmlModel, matched: &[NodeRef]) {
    clear_all(model, model.root);
    for reference in matched {
        match reference.target {
            RefTarget::Node(id) => model.node_mut(id).in_node_set = true,
            RefTarget::Attribute(element, index) => {
                model.node_mut(element).attributes[index].in_node_set = true;
            }
            RefTarget::Namespace(element, index) => {
                model.node_mut(element).namespaces[index].in_node_set = true;
            }
        }
    }
}

fn mark_all(model: &mut XmlModel, id: NodeId, value: bool) {
    model.node_mut(id).in_node_set = value;
    mark_axis_nodes(model, id, value);
    let children = model.node(id).children.clone();
    for child in children {
        mark_all(model, child, value);
    }
}

fn mark_node_and_descendants(model: &mut XmlModel, reference: NodeRef) {
    match reference.target {
        RefTarget::Node(id) => {
            model.node_mut(id).in_node_set = true;
            mark_axis_nodes(model, id, true);
            let children = model.node(id).children.clone();
            for child in children {
                mark_node_and_descendants(model, NodeRef::node(child));
            }
        }
        RefTarget::Attribute(element, index) => {
            model.node_mut(element).attributes[index].in_node_set = true;
        }
        RefTarget::Namespace(element, index) => {
            model.node_mut(element).namespaces[index].in_node_set = true;
        }
    }
}

fn mark_axis_nodes(model: &mut XmlModel, id: NodeId, value: bool) {
    if !model.is_element(id) {
        return;
    }
    let node = model.node_mut(id);
    for attribute in &mut node.attributes {
        attribute.in_node_set = value;
    }
    for namespace in &mut node.namespaces {
        namespace.in_node_set = value;
    }
}

fn clear_all(model: &mut XmlModel, id: NodeId) {
    model.node_mut(id).in_node_set = false;
    let children = model.node(id).children.clone();
    for child in children {
        clear_all(model, child);
    }
    if model.is_element(id) {
        let node = model.node_mut(id);
        for attribute in &mut node.attributes {
            attribute.in_node_set = false;
        }
        for namespace in &mut node.namespaces {
            namespace.in_node_set = false;
        }
    }
}

/* ---- Exclusive C14N selection idiom ---- */

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum C14nIdiom {
    AncestorOrSelf {
        prefix: Option<String>,
        local: String,
    },
    Predicate(String),
}

fn is_ruby_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0b' | '\x0c')
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// Ruby `ExclusiveC14n.idiom_text`: strips the suite's `<XPath>` wrapper
/// and inline comments by index, then squeezes runs of spaces.
pub(crate) fn idiom_text(xpath: &str) -> String {
    let mut text = match xpath.rfind("</XPath>") {
        Some(close_tag) => xpath[..close_tag].to_string(),
        None => xpath.to_string(),
    };
    if let Some(decl) = text.find("<?") {
        if let Some(offset) = text[decl..].find("?>") {
            text = text[decl + offset + 2..].to_string();
        }
    }
    if let Some(xopen) = text.find("<XPath") {
        if let Some(offset) = text[xopen..].find('>') {
            text = text[xopen + offset + 1..].to_string();
        }
    }
    while let Some(open) = text.find("<!--") {
        match text[open + 4..].find("-->") {
            Some(offset) => {
                let close = open + 4 + offset;
                text = format!("{}{}", &text[..open], &text[close + 3..]);
            }
            None => {
                text = text[..open].to_string();
            }
        }
    }
    let mut squeezed = String::with_capacity(text.len());
    let mut previous_space = false;
    for ch in text.chars() {
        if ch == ' ' {
            if !previous_space {
                squeezed.push(' ');
            }
            previous_space = true;
        } else {
            squeezed.push(ch);
            previous_space = false;
        }
    }
    squeezed
}

/// Ruby `ExclusiveC14n.bracket_contents`: the predicate bracket contents
/// and the text after it, honoring quotes and nested brackets.
pub(crate) fn bracket_contents(text: &str, open_pos: usize) -> (Option<String>, String) {
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let chars: Vec<(usize, char)> = text[open_pos + 1..].char_indices().collect();
    let mut index = 0usize;
    while index < chars.len() {
        let (offset, ch) = chars[index];
        let i = open_pos + 1 + offset;
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '"' | '\'' => quote = Some(ch),
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return (
                            Some(text[open_pos + 1..i].to_string()),
                            text[i + ch.len_utf8()..].to_string(),
                        );
                    }
                }
                _ => {}
            }
        }
        index += 1;
    }
    (None, String::new())
}

/// Matches `IDIOM_OPEN` at the start of `text`; returns the byte index
/// of the `[`.
fn match_idiom_open(text: &str) -> Option<usize> {
    let chars: Vec<char> = text.chars().collect();
    let mut positions: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    positions.push(text.len());
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < chars.len() && is_ruby_whitespace(chars[*i]) {
            *i += 1;
        }
    };
    let consume = |i: &mut usize, literal: &str| -> bool {
        let target: Vec<char> = literal.chars().collect();
        if chars.len() - *i < target.len() || chars[*i..*i + target.len()] != target[..] {
            return false;
        }
        *i += target.len();
        true
    };
    skip_ws(&mut i);
    if !consume(&mut i, "(//.") {
        return None;
    }
    skip_ws(&mut i);
    if !consume(&mut i, "|") {
        return None;
    }
    skip_ws(&mut i);
    if !consume(&mut i, "//@*") {
        return None;
    }
    skip_ws(&mut i);
    if !consume(&mut i, "|") {
        return None;
    }
    skip_ws(&mut i);
    if !consume(&mut i, "//namespace::*") {
        return None;
    }
    if !consume(&mut i, ")") {
        return None;
    }
    skip_ws(&mut i);
    if i < chars.len() && chars[i] == '[' {
        return Some(positions[i]);
    }
    None
}

/// Matches `FAST_PREDICATE` on a trimmed predicate; returns
/// `(prefix, local)`.
fn match_fast_predicate(text: &str) -> Option<(Option<String>, String)> {
    let rest = text.strip_prefix("ancestor-or-self::")?;
    let chars: Vec<char> = rest.chars().collect();
    if chars.is_empty() || !is_name_start(chars[0]) {
        return None;
    }
    let mut i = 1usize;
    while i < chars.len() && (is_word(chars[i]) || matches!(chars[i], '.' | '-')) {
        i += 1;
    }
    let first: String = chars[..i].iter().collect();
    if i == chars.len() {
        return Some((None, first));
    }
    if chars[i] != ':' {
        return None;
    }
    i += 1;
    let start = i;
    while i < chars.len() && (is_word(chars[i]) || matches!(chars[i], '.' | '-')) {
        i += 1;
    }
    if i == start || i != chars.len() {
        return None;
    }
    let local: String = chars[start..i].iter().collect();
    Some((Some(first), local))
}

/// Ruby `ExclusiveC14n.c14n_selection_idiom`.
pub(crate) fn c14n_selection_idiom(xpath: &str) -> Option<C14nIdiom> {
    let text = idiom_text(xpath);
    let open = match_idiom_open(&text)?;
    let (inside, after) = bracket_contents(&text, open);
    let inside = inside?;
    if !after.trim().is_empty() {
        return None;
    }
    let trimmed = inside.trim();
    match match_fast_predicate(trimmed) {
        Some((Some(prefix), local)) => Some(C14nIdiom::AncestorOrSelf {
            prefix: Some(prefix),
            local,
        }),
        Some((None, local)) => Some(C14nIdiom::AncestorOrSelf {
            prefix: None,
            local,
        }),
        None => Some(C14nIdiom::Predicate(trimmed.to_string())),
    }
}

/// Ruby `ExclusiveC14n.wrapper_namespaces`: the `xmlns:*` declarations
/// carried by the suite's `<XPath>` wrapper element.
pub(crate) fn wrapper_namespaces(xpath: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(open) = xpath.find("<XPath") else {
        return map;
    };
    let Some(gt_offset) = xpath[open..].find('>') else {
        return map;
    };
    let tag = &xpath[open..open + gt_offset];
    scan_xmlns(tag, '"', &mut map);
    scan_xmlns(tag, '\'', &mut map);
    map
}

fn scan_xmlns(tag: &str, quote: char, map: &mut HashMap<String, String>) {
    let mut cursor = 0usize;
    while let Some(offset) = tag[cursor..].find("xmlns:") {
        let start = cursor + offset + "xmlns:".len();
        let chars: Vec<char> = tag[start..].chars().collect();
        let mut i = 0usize;
        if i >= chars.len() || !is_name_start(chars[i]) {
            cursor = start;
            continue;
        }
        i += 1;
        while i < chars.len() && (is_word(chars[i]) || matches!(chars[i], '.' | '-')) {
            i += 1;
        }
        let prefix: String = chars[..i].iter().collect();
        while i < chars.len() && is_ruby_whitespace(chars[i]) {
            i += 1;
        }
        if i >= chars.len() || chars[i] != '=' {
            cursor = start;
            continue;
        }
        i += 1;
        while i < chars.len() && is_ruby_whitespace(chars[i]) {
            i += 1;
        }
        if i >= chars.len() || chars[i] != quote {
            cursor = start;
            continue;
        }
        i += 1;
        let value_start = i;
        while i < chars.len() && chars[i] != quote {
            i += 1;
        }
        if i >= chars.len() {
            cursor = start;
            continue;
        }
        let uri: String = chars[value_start..i].iter().collect();
        let consumed_chars = start + chars[..=i].iter().map(|c| c.len_utf8()).sum::<usize>();
        map.insert(prefix, uri);
        cursor = consumed_chars;
    }
}

/// Ruby `ExclusiveC14n.select_ancestor_or_self`: the topmost elements
/// whose ancestor-or-self chain touches the target name.
pub(crate) fn select_ancestor_or_self(
    model: &XmlModel,
    prefix: Option<&str>,
    local_name: &str,
    namespaces: &HashMap<String, String>,
) -> Vec<NodeRef> {
    let target_uri: Option<String> = match prefix {
        Some(prefix) => namespaces
            .get(prefix)
            .cloned()
            .or_else(|| scan_prefix_uri(model, prefix)),
        None => None,
    };
    let mut tops = Vec::new();
    for &child in &model.node(model.root).children {
        if model.is_element(child) {
            collect_ancestor_or_self(
                model,
                child,
                prefix,
                local_name,
                target_uri.as_deref(),
                &mut tops,
            );
        }
    }
    tops
}

fn collect_ancestor_or_self(
    model: &XmlModel,
    id: NodeId,
    prefix: Option<&str>,
    local_name: &str,
    target_uri: Option<&str>,
    tops: &mut Vec<NodeRef>,
) {
    let node = model.node(id);
    if node.node_type != NodeType::Element {
        return;
    }
    let hit = match prefix {
        Some(_) => {
            target_uri.is_some_and(|uri| node.namespace_uri.as_deref() == Some(uri))
                && node.name == local_name
        }
        None => {
            node.namespace_uri
                .as_deref()
                .map(str::is_empty)
                .unwrap_or(true)
                && node.name == local_name
        }
    };
    if hit {
        tops.push(NodeRef::node(id));
    } else {
        for &child in &node.children {
            if model.is_element(child) {
                collect_ancestor_or_self(model, child, prefix, local_name, target_uri, tops);
            }
        }
    }
}

/// Ruby `ExclusiveC14n.scan_prefix_uri`: first in-scope binding of
/// `prefix` in the (reverse) stack walk.
pub(crate) fn scan_prefix_uri(model: &XmlModel, prefix: &str) -> Option<String> {
    let mut stack: Vec<NodeId> = model
        .node(model.root)
        .children
        .iter()
        .copied()
        .filter(|&id| model.is_element(id))
        .collect();
    while let Some(id) = stack.pop() {
        let node = model.node(id);
        if let Some(namespace) = node.namespaces.iter().find(|ns| ns.prefix == prefix) {
            return Some(namespace.uri.clone());
        }
        for &child in &node.children {
            if model.is_element(child) {
                stack.push(child);
            }
        }
    }
    None
}

/* ---- SubsetPredicate: closed-grammar predicate parser + evaluator ---- */

#[derive(Debug, Clone, Copy, PartialEq)]
enum NumVal {
    Int(i64),
    Float(f64),
}

impl NumVal {
    fn as_f64(self) -> f64 {
        match self {
            NumVal::Int(value) => value as f64,
            NumVal::Float(value) => value,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Str(String),
    Num(NumVal),
    Op(String),
    Axis,
    Name(String),
    Star,
}

#[derive(Debug, Clone)]
enum Ast {
    Or(Box<Ast>, Box<Ast>),
    And(Box<Ast>, Box<Ast>),
    Not(Box<Ast>),
    Cmp(String, Box<Ast>, Box<Ast>),
    Arith(Box<Ast>, Box<Ast>),
    Group(Box<Ast>),
    Str(String),
    Num(NumVal),
    Union(Vec<Ast>),
    Path(Box<Ast>, Vec<Ast>),
    Axis(String, Box<Ast>),
    Func(String, Vec<Ast>),
    NameMark(String),
    Star,
    TextTest,
    NodeTest,
    CommentTest,
    PiTest,
}

const AXES: &[&str] = &[
    "ancestor-or-self",
    "parent",
    "self",
    "namespace",
    "child",
    "descendant-or-self",
    "attribute",
];

fn tokenize(chars: &[char]) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if is_ruby_whitespace(chars[i]) {
            while i < chars.len() && is_ruby_whitespace(chars[i]) {
                i += 1;
            }
            continue;
        }
        if chars[i] == '"' || chars[i] == '\'' {
            let quote = chars[i];
            if let Some(end) = (i + 1..chars.len()).find(|&j| chars[j] == quote) {
                tokens.push(Token::Str(chars[i + 1..end].iter().collect()));
                i = end + 1;
                continue;
            }
            break;
        }
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let mut is_float = false;
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let text: String = chars[start..i].iter().collect();
            let value = if is_float {
                NumVal::Float(text.parse::<f64>().unwrap_or(0.0))
            } else {
                NumVal::Int(text.parse::<i64>().unwrap_or(0))
            };
            tokens.push(Token::Num(value));
            continue;
        }
        if matches!(chars[i], '<' | '>' | '!') && i + 1 < chars.len() && chars[i + 1] == '=' {
            tokens.push(Token::Op(format!("{}=", chars[i])));
            i += 2;
            continue;
        }
        if matches!(
            chars[i],
            '=' | '<' | '>' | '+' | '|' | '/' | '(' | ')' | ','
        ) {
            tokens.push(Token::Op(chars[i].to_string()));
            i += 1;
            continue;
        }
        if chars[i] == ':' && i + 1 < chars.len() && chars[i + 1] == ':' {
            tokens.push(Token::Axis);
            i += 2;
            continue;
        }
        if is_name_start(chars[i]) {
            let start = i;
            i += 1;
            while i < chars.len() && (is_word(chars[i]) || matches!(chars[i], '.' | '-')) {
                i += 1;
            }
            if i + 1 < chars.len() && chars[i] == ':' && is_name_start(chars[i + 1]) {
                i += 2;
                while i < chars.len() && (is_word(chars[i]) || matches!(chars[i], '.' | '-')) {
                    i += 1;
                }
            }
            tokens.push(Token::Name(chars[start..i].iter().collect()));
            continue;
        }
        if chars[i] == '*' {
            tokens.push(Token::Star);
            i += 1;
            continue;
        }
        break;
    }
    tokens
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn parse(text: &str) -> Result<Ast> {
        let chars: Vec<char> = text.chars().collect();
        let mut parser = Parser {
            tokens: tokenize(&chars),
            pos: 0,
        };
        let expr = parser.parse_or()?;
        if parser.pos < parser.tokens.len() {
            return Err(predicate_error(format!(
                "trailing tokens in predicate: {:?}",
                &parser.tokens[parser.pos..]
            )));
        }
        Ok(expr)
    }

    fn peek(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn take(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn keyword(&self, word: &str, offset: usize) -> bool {
        matches!(self.peek(offset), Some(Token::Name(name)) if name == word)
    }

    fn expect_op(&mut self, operator: &str) -> Result<()> {
        let token = self.take();
        match token {
            Some(Token::Op(ref op)) if op == operator => Ok(()),
            other => Err(predicate_error(format!(
                "expected {operator:?}, got {other:?}"
            ))),
        }
    }

    fn parse_or(&mut self) -> Result<Ast> {
        let mut left = self.parse_and()?;
        while self.keyword("or", 0) {
            self.take();
            let right = self.parse_and()?;
            left = Ast::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Ast> {
        let mut left = self.parse_equality()?;
        while self.keyword("and", 0) {
            self.take();
            let right = self.parse_equality()?;
            left = Ast::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<Ast> {
        let left = self.parse_additive()?;
        if let Some(Token::Op(op)) = self.peek(0) {
            if op == "=" || op == "!=" {
                let op = op.clone();
                self.take();
                let right = self.parse_additive()?;
                return Ok(Ast::Cmp(op, Box::new(left), Box::new(right)));
            }
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Ast> {
        let mut left = self.parse_union()?;
        while self.keyword("mod", 0) {
            self.take();
            let right = self.parse_union()?;
            left = Ast::Arith(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_union(&mut self) -> Result<Ast> {
        let mut parts = vec![self.parse_path()?];
        while matches!(self.peek(0), Some(Token::Op(op)) if op == "|") {
            self.take();
            parts.push(self.parse_path()?);
        }
        if parts.len() == 1 {
            Ok(parts.remove(0))
        } else {
            Ok(Ast::Union(parts))
        }
    }

    fn parse_path(&mut self) -> Result<Ast> {
        let first = self.parse_step()?;
        let mut steps = vec![first];
        while matches!(self.peek(0), Some(Token::Op(op)) if op == "/") {
            self.take();
            steps.push(self.parse_step()?);
        }
        if steps.len() == 1 {
            Ok(steps.remove(0))
        } else {
            let first = steps.remove(0);
            Ok(Ast::Path(Box::new(first), steps))
        }
    }

    fn parse_step(&mut self) -> Result<Ast> {
        if self.keyword("not", 0) && matches!(self.peek(1), Some(Token::Op(op)) if op == "(") {
            self.take();
            self.take();
            let inner = self.parse_or()?;
            self.expect_op(")")?;
            return Ok(Ast::Not(Box::new(inner)));
        }
        if let Some(Token::Name(name)) = self.peek(0) {
            if AXES.contains(&name.as_str()) && matches!(self.peek(1), Some(Token::Axis)) {
                let axis = match self.take() {
                    Some(Token::Name(name)) => name,
                    _ => unreachable!(),
                };
                self.take();
                let test = self.parse_node_test()?;
                return Ok(Ast::Axis(axis, Box::new(test)));
            }
        }
        if matches!(self.peek(0), Some(Token::Name(_)))
            && matches!(self.peek(1), Some(Token::Op(op)) if op == "(")
        {
            return self.parse_function_call();
        }
        self.parse_primary()
    }

    fn parse_node_test(&mut self) -> Result<Ast> {
        let token = self.take();
        match token {
            Some(Token::Star) => Ok(Ast::Star),
            Some(Token::Name(name)) => {
                if matches!(self.peek(0), Some(Token::Op(op)) if op == "(") {
                    self.take();
                    self.expect_op(")")?;
                    Ok(match name.as_str() {
                        "text" => Ast::TextTest,
                        "node" => Ast::NodeTest,
                        "comment" => Ast::CommentTest,
                        "processing-instruction" => Ast::PiTest,
                        _ => Ast::PiTest,
                    })
                } else {
                    Ok(Ast::NameMark(name))
                }
            }
            other => Err(predicate_error(format!("bad node test: {other:?}"))),
        }
    }

    fn parse_function_call(&mut self) -> Result<Ast> {
        let name = match self.take() {
            Some(Token::Name(name)) => name,
            other => return Err(predicate_error(format!("bad function name: {other:?}"))),
        };
        self.expect_op("(")?;
        let mut args = Vec::new();
        if !matches!(self.peek(0), Some(Token::Op(op)) if op == ")") {
            args.push(self.parse_or()?);
            while matches!(self.peek(0), Some(Token::Op(op)) if op == ",") {
                self.take();
                args.push(self.parse_or()?);
            }
        }
        self.expect_op(")")?;
        Ok(Ast::Func(name, args))
    }

    fn parse_primary(&mut self) -> Result<Ast> {
        let Some(token) = self.take() else {
            return Err(predicate_error("unexpected end of predicate".to_string()));
        };
        match token {
            Token::Str(value) => Ok(Ast::Str(value)),
            Token::Num(value) => Ok(Ast::Num(value)),
            Token::Op(op) => {
                if op == "(" {
                    let expr = self.parse_or()?;
                    self.expect_op(")")?;
                    Ok(Ast::Group(Box::new(expr)))
                } else {
                    Err(predicate_error(format!(
                        "unexpected operator: {:?}",
                        Token::Op(op)
                    )))
                }
            }
            Token::Name(name) => Ok(Ast::NameMark(name)),
            other => Err(predicate_error(format!("unexpected token: {other:?}"))),
        }
    }
}

fn predicate_error(message: String) -> Error {
    Error::C14n(format!("subset predicate: {message}"))
}

#[derive(Debug, Clone)]
enum Value {
    Bool(bool),
    Num(NumVal),
    Str(String),
    Refs(Vec<NodeRef>),
    NameLit,
}

struct Evaluator<'m> {
    model: &'m XmlModel,
    position: usize,
    namespaces: &'m HashMap<String, String>,
}

fn truthy(value: &Value, position: usize) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::Num(number) => match number {
            NumVal::Int(value) => *value == position as i64,
            NumVal::Float(value) => *value == position as f64,
        },
        Value::Str(text) => !text.is_empty(),
        Value::Refs(refs) => !refs.is_empty(),
        Value::NameLit => true,
    }
}

fn ruby_str_to_f(text: &str) -> f64 {
    let trimmed = text.trim_start_matches(is_ruby_whitespace);
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let mut digits = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
        digits += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return 0.0;
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let save = i;
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let mut exponent_digits = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            exponent_digits += 1;
        }
        if exponent_digits == 0 {
            i = save;
        }
    }
    trimmed[..i].parse::<f64>().unwrap_or(0.0)
}

fn ruby_float_to_s(value: f64) -> String {
    let text = format!("{value}");
    if text.contains('.') || text.contains('e') || text.contains('E') {
        text
    } else {
        format!("{text}.0")
    }
}

fn ruby_mod(left: f64, right: f64) -> f64 {
    if right == 0.0 {
        return f64::NAN;
    }
    left - right * (left / right).floor()
}

impl<'m> Evaluator<'m> {
    fn evaluate(&self, ast: &Ast, reference: NodeRef) -> Result<Value> {
        match ast {
            Ast::Or(left, right) => {
                let left_value = self.evaluate(left, reference)?;
                if truthy(&left_value, self.position) {
                    return Ok(Value::Bool(true));
                }
                let right_value = self.evaluate(right, reference)?;
                Ok(Value::Bool(truthy(&right_value, self.position)))
            }
            Ast::And(left, right) => {
                let left_value = self.evaluate(left, reference)?;
                if !truthy(&left_value, self.position) {
                    return Ok(Value::Bool(false));
                }
                let right_value = self.evaluate(right, reference)?;
                Ok(Value::Bool(truthy(&right_value, self.position)))
            }
            Ast::Not(inner) => {
                let value = self.evaluate(inner, reference)?;
                Ok(Value::Bool(!truthy(&value, self.position)))
            }
            Ast::Cmp(operator, left, right) => {
                let left_value = self.evaluate(left, reference)?;
                let right_value = self.evaluate(right, reference)?;
                self.compare(operator, &left_value, &right_value)
            }
            Ast::Arith(left, right) => {
                let left_value = self.evaluate(left, reference)?;
                let right_value = self.evaluate(right, reference)?;
                let lhs = self.to_f(&left_value)?;
                let rhs = self.to_f(&right_value)?;
                Ok(Value::Num(NumVal::Float(ruby_mod(lhs, rhs))))
            }
            Ast::Group(inner) => self.evaluate(inner, reference),
            Ast::Str(value) => Ok(Value::Str(value.clone())),
            Ast::Num(value) => Ok(Value::Num(*value)),
            Ast::Union(parts) => {
                let mut refs = Vec::new();
                for part in parts {
                    match self.evaluate(part, reference)? {
                        Value::Refs(part_refs) => refs.extend(part_refs),
                        _ => {
                            return Err(predicate_error(
                                "union operand is not a node-set".to_string(),
                            ))
                        }
                    }
                }
                Ok(Value::Refs(dedupe_refs(refs)))
            }
            Ast::Path(first, steps) => self.eval_path(first, steps, reference),
            Ast::Axis(axis, test) => Ok(Value::Refs(axis_select(
                self.model,
                axis,
                test,
                &[reference],
                self.namespaces,
            ))),
            Ast::Func(name, args) => self.call(name, args, reference),
            Ast::NameMark(_) => Ok(Value::NameLit),
            Ast::Star | Ast::TextTest | Ast::NodeTest | Ast::CommentTest | Ast::PiTest => {
                Ok(Value::NameLit)
            }
        }
    }

    fn eval_path(&self, first: &Ast, steps: &[Ast], reference: NodeRef) -> Result<Value> {
        let mut current = match self.evaluate(first, reference)? {
            Value::Refs(refs) => refs,
            _ => return Err(predicate_error("path step is not a node-set".to_string())),
        };
        for step in steps {
            if current.is_empty() {
                break;
            }
            current = match step {
                Ast::Axis(axis, test) => {
                    axis_select(self.model, axis, test, &current, self.namespaces)
                }
                other => current
                    .iter()
                    .copied()
                    .filter(|reference| {
                        step_matches(self.model, *reference, other, self.namespaces)
                    })
                    .collect(),
            };
        }
        Ok(Value::Refs(current))
    }

    fn call(&self, name: &str, args: &[Ast], reference: NodeRef) -> Result<Value> {
        match name {
            "name" => {
                let target = if args.is_empty() {
                    Some(reference)
                } else {
                    first_ref(&self.evaluate(&args[0], reference)?)
                };
                Ok(Value::Str(
                    target.map(|r| ref_name(self.model, r)).unwrap_or_default(),
                ))
            }
            "namespace-uri" => {
                let target = if args.is_empty() {
                    Some(reference)
                } else {
                    first_ref(&self.evaluate(&args[0], reference)?)
                };
                Ok(Value::Str(
                    target
                        .map(|r| ref_namespace_uri(self.model, r))
                        .unwrap_or_default(),
                ))
            }
            "string" => {
                let value = if args.is_empty() {
                    Value::Refs(vec![reference])
                } else {
                    self.evaluate(&args[0], reference)?
                };
                Ok(Value::Str(self.to_string_value(&value)))
            }
            "count" => {
                let Some(argument) = args.first() else {
                    return Err(predicate_error(
                        "wrong number of arguments for count()".to_string(),
                    ));
                };
                let value = self.evaluate(argument, reference)?;
                let count = match value {
                    Value::Refs(refs) => refs.len() as i64,
                    _ => 0,
                };
                Ok(Value::Num(NumVal::Int(count)))
            }
            "string-length" => {
                let value = if args.is_empty() {
                    Value::Refs(vec![reference])
                } else {
                    self.evaluate(&args[0], reference)?
                };
                Ok(Value::Num(NumVal::Int(
                    self.to_string_value(&value).chars().count() as i64,
                )))
            }
            "position" => Ok(Value::Num(NumVal::Int(self.position as i64))),
            other => Err(predicate_error(format!(
                "unsupported XPath function in predicate: {other}()"
            ))),
        }
    }

    fn to_string_value(&self, value: &Value) -> String {
        match value {
            Value::Str(text) => text.clone(),
            Value::Refs(refs) => refs
                .first()
                .map(|reference| ref_string_value(self.model, *reference))
                .unwrap_or_default(),
            Value::Num(NumVal::Int(number)) => number.to_string(),
            Value::Num(NumVal::Float(number)) => {
                if number.is_finite() && *number == number.trunc() && number.abs() < 1e15 {
                    format!("{}", *number as i64)
                } else {
                    ruby_float_to_s(*number)
                }
            }
            Value::Bool(flag) => {
                if *flag {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            Value::NameLit => String::new(),
        }
    }

    fn to_f(&self, value: &Value) -> Result<f64> {
        match value {
            Value::Num(number) => Ok(number.as_f64()),
            Value::Str(text) => Ok(ruby_str_to_f(text)),
            _ => Err(predicate_error(
                "operand does not respond to to_f".to_string(),
            )),
        }
    }

    fn numeric_value(&self, value: &Value) -> f64 {
        match value {
            Value::Num(number) => number.as_f64(),
            Value::Refs(_) => ruby_str_to_f(&self.to_string_value(value)),
            Value::Bool(flag) => {
                if *flag {
                    1.0
                } else {
                    0.0
                }
            }
            Value::Str(text) => ruby_str_to_f(text),
            Value::NameLit => 0.0,
        }
    }

    fn compare(&self, operator: &str, left: &Value, right: &Value) -> Result<Value> {
        let left_refs = matches!(left, Value::Refs(_));
        let right_refs = matches!(right, Value::Refs(_));
        if left_refs || right_refs {
            let left_set: Vec<String> = match left {
                Value::Refs(refs) => refs
                    .iter()
                    .map(|reference| ref_string_value(self.model, *reference))
                    .collect(),
                other => vec![self.to_string_value(other)],
            };
            let right_set: Vec<String> = match right {
                Value::Refs(refs) => refs
                    .iter()
                    .map(|reference| ref_string_value(self.model, *reference))
                    .collect(),
                other => vec![self.to_string_value(other)],
            };
            let result = if operator == "=" {
                left_set.iter().any(|l| right_set.iter().any(|r| l == r))
            } else {
                left_set.iter().any(|l| right_set.iter().any(|r| l != r))
            };
            return Ok(Value::Bool(result));
        }
        let left_num = matches!(left, Value::Num(_));
        let right_num = matches!(right, Value::Num(_));
        if left_num || right_num {
            let lhs = self.numeric_value(left);
            let rhs = self.numeric_value(right);
            Ok(Value::Bool(if operator == "=" {
                lhs == rhs
            } else {
                lhs != rhs
            }))
        } else {
            let lhs = self.to_string_value(left);
            let rhs = self.to_string_value(right);
            Ok(Value::Bool(if operator == "=" {
                lhs == rhs
            } else {
                lhs != rhs
            }))
        }
    }
}

fn first_ref(value: &Value) -> Option<NodeRef> {
    match value {
        Value::Refs(refs) => refs.first().copied(),
        _ => None,
    }
}

fn step_matches(
    model: &XmlModel,
    reference: NodeRef,
    step: &Ast,
    namespaces: &HashMap<String, String>,
) -> bool {
    match step {
        Ast::Star => true,
        Ast::NameMark(qname) => predicate_name_matches(model, reference, qname, namespaces),
        Ast::TextTest => ref_kind(model, reference) == RefKind::Text,
        Ast::CommentTest => ref_kind(model, reference) == RefKind::Comment,
        Ast::NodeTest => true,
        _ => true,
    }
}

fn resolve_prefix(
    model: &XmlModel,
    reference: NodeRef,
    prefix: Option<&str>,
    namespaces: &HashMap<String, String>,
) -> Option<String> {
    if prefix == Some("xml") {
        return Some(XML_NAMESPACE_URI.to_string());
    }
    let prefix = prefix?;
    if let Some(uri) = namespaces.get(prefix) {
        return Some(uri.clone());
    }
    let element = ref_context_element(model, reference)?;
    model
        .node(element)
        .namespaces
        .iter()
        .find(|namespace| namespace.prefix == prefix)
        .map(|namespace| namespace.uri.clone())
}

fn predicate_name_matches(
    model: &XmlModel,
    reference: NodeRef,
    qname: &str,
    namespaces: &HashMap<String, String>,
) -> bool {
    let (prefix, local) = match qname.split_once(':') {
        Some((prefix, local)) => (Some(prefix), local),
        None => (None, qname),
    };
    match ref_kind(model, reference) {
        RefKind::Element => {
            let id = match node_id_of(reference) {
                Some(id) => id,
                None => return false,
            };
            let node = model.node(id);
            match prefix {
                Some(prefix) => {
                    let Some(uri) = resolve_prefix(model, reference, Some(prefix), namespaces)
                    else {
                        return false;
                    };
                    node.namespace_uri.as_deref() == Some(uri.as_str()) && node.name == local
                }
                None => {
                    node.namespace_uri
                        .as_deref()
                        .map(str::is_empty)
                        .unwrap_or(true)
                        && node.name == local
                }
            }
        }
        RefKind::Attribute => {
            let attribute = attribute_of(model, reference);
            match prefix {
                Some(prefix) => {
                    let Some(uri) = resolve_prefix(model, reference, Some(prefix), namespaces)
                    else {
                        return false;
                    };
                    attribute.namespace_uri.as_deref() == Some(uri.as_str())
                        && attribute.name == local
                }
                None => {
                    attribute.name == local
                        && attribute
                            .namespace_uri
                            .as_deref()
                            .map(str::is_empty)
                            .unwrap_or(true)
                }
            }
        }
        RefKind::Namespace => prefix.is_none() && namespace_of(model, reference).prefix == qname,
        _ => false,
    }
}

fn axis_select(
    model: &XmlModel,
    axis_name: &str,
    test: &Ast,
    refs: &[NodeRef],
    namespaces: &HashMap<String, String>,
) -> Vec<NodeRef> {
    let mut result = Vec::new();
    for reference in refs {
        match axis_name {
            "self" => {
                if step_matches(model, *reference, test, namespaces) {
                    result.push(*reference);
                }
            }
            "parent" => {
                if let Some(parent) = parent_ref(model, *reference) {
                    if step_matches(model, parent, test, namespaces) {
                        result.push(parent);
                    }
                }
            }
            "ancestor-or-self" => {
                for ancestor in ancestor_refs(model, *reference) {
                    if step_matches(model, ancestor, test, namespaces) {
                        result.push(ancestor);
                    }
                }
            }
            "namespace" => {
                if let Some(element) = element_node_id(model, *reference) {
                    let count = model.node(element).namespaces.len();
                    for index in 0..count {
                        let namespace_ref = NodeRef::namespace(element, index);
                        if step_matches(model, namespace_ref, test, namespaces) {
                            result.push(namespace_ref);
                        }
                    }
                }
            }
            "child" => {
                for child in child_node_refs(model, *reference) {
                    if step_matches(model, child, test, namespaces) {
                        result.push(child);
                    }
                }
            }
            _ => {}
        }
    }
    dedupe_refs(result)
}

fn candidates_for(model: &XmlModel) -> Vec<NodeRef> {
    let mut refs = vec![NodeRef::node(model.root)];
    for &child in &model.node(model.root).children {
        walk_candidates(model, child, &mut refs);
    }
    refs
}

fn walk_candidates(model: &XmlModel, id: NodeId, refs: &mut Vec<NodeRef>) {
    let node = model.node(id);
    match node.node_type {
        NodeType::Element => {
            refs.push(NodeRef::node(id));
            for index in 0..node.attributes.len() {
                refs.push(NodeRef::attribute(id, index));
            }
            for index in 0..node.namespaces.len() {
                refs.push(NodeRef::namespace(id, index));
            }
            for &child in &node.children {
                walk_candidates(model, child, refs);
            }
        }
        NodeType::Text | NodeType::Comment | NodeType::ProcessingInstruction => {
            refs.push(NodeRef::node(id));
        }
        NodeType::Root => {}
    }
}

/// Ruby `SubsetPredicate.select`: evaluate the predicate over every
/// candidate node, in document order.
pub(crate) fn select_predicate(
    model: &mut XmlModel,
    predicate_text: &str,
    namespaces: &HashMap<String, String>,
) -> Result<Vec<NodeRef>> {
    let ast = Parser::parse(predicate_text)?;
    let candidates = candidates_for(model);
    let mut matched = Vec::new();
    for (index, reference) in candidates.iter().enumerate() {
        let evaluator = Evaluator {
            model,
            position: index + 1,
            namespaces,
        };
        let value = evaluator.evaluate(&ast, *reference)?;
        if truthy(&value, index + 1) {
            matched.push(*reference);
        }
    }
    Ok(matched)
}

/* ---- XPathEngine: path selection for C14N subsets ---- */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepKind {
    Element,
    Attribute,
    Parent,
    SelfStep,
}

#[derive(Debug, Clone)]
enum Predicate {
    Position(i64),
    AttributeExists(Option<String>),
    AttributeValue {
        name: Option<String>,
        value: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct Step {
    kind: StepKind,
    name: Option<String>,
    predicates: Vec<Predicate>,
}

struct PathScanner {
    chars: Vec<char>,
    pos: usize,
}

impl PathScanner {
    fn new(text: &str) -> Self {
        PathScanner {
            chars: text.chars().collect(),
            pos: 0,
        }
    }

    fn eos(&self) -> bool {
        self.pos >= self.chars.len()
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if is_ruby_whitespace(ch) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_char(&mut self, target: char) -> bool {
        if self.peek() == Some(target) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn starts_with(&self, literal: &str) -> bool {
        let target: Vec<char> = literal.chars().collect();
        self.chars.len() - self.pos >= target.len()
            && self.chars[self.pos..self.pos + target.len()] == target[..]
    }

    fn advance(&mut self, count: usize) {
        self.pos += count;
    }

    fn scan_name(&mut self) -> Option<String> {
        if self.peek() == Some('*') {
            self.pos += 1;
            return Some("*".to_string());
        }
        match self.peek() {
            Some(ch) if is_name_start(ch) => {
                let start = self.pos;
                self.pos += 1;
                while let Some(c) = self.peek() {
                    if is_word(c) || matches!(c, ':' | '.' | '-') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Some(self.chars[start..self.pos].iter().collect())
            }
            _ => None,
        }
    }

    fn scan_attr_name(&mut self) -> Option<String> {
        match self.peek() {
            Some(ch) if is_name_start(ch) => {
                let start = self.pos;
                self.pos += 1;
                while let Some(c) = self.peek() {
                    if is_word(c) || matches!(c, '.' | '-') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Some(self.chars[start..self.pos].iter().collect())
            }
            _ => None,
        }
    }

    fn scan_predicates(&mut self) -> Vec<Predicate> {
        let mut predicates = Vec::new();
        while self.skip_char('[') {
            self.skip_ws();
            let predicate = self.scan_predicate();
            self.skip_ws();
            self.skip_char(']');
            if let Some(predicate) = predicate {
                predicates.push(predicate);
            }
        }
        predicates
    }

    fn scan_predicate(&mut self) -> Option<Predicate> {
        if matches!(self.peek(), Some(ch) if ch.is_ascii_digit()) {
            let start = self.pos;
            while matches!(self.peek(), Some(ch) if ch.is_ascii_digit()) {
                self.pos += 1;
            }
            let text: String = self.chars[start..self.pos].iter().collect();
            return Some(Predicate::Position(text.parse().unwrap_or(0)));
        }
        if self.skip_char('@') {
            let name = self.scan_attr_name();
            if self.skip_char('=') {
                if matches!(self.peek(), Some('\'') | Some('"')) {
                    self.pos += 1;
                }
                let start = self.pos;
                while let Some(ch) = self.peek() {
                    if matches!(ch, '\'' | '"' | ']') {
                        break;
                    }
                    self.pos += 1;
                }
                let value = if self.pos > start {
                    Some(self.chars[start..self.pos].iter().collect())
                } else {
                    None
                };
                if matches!(self.peek(), Some('\'') | Some('"')) {
                    self.pos += 1;
                }
                return Some(Predicate::AttributeValue { name, value });
            }
            return Some(Predicate::AttributeExists(name));
        }
        None
    }
}

fn parse_steps(path: &str) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut scanner = PathScanner::new(path);
    while !scanner.eos() {
        scanner.skip_ws();
        if scanner.eos() {
            break;
        }
        scanner.skip_char('/');
        scanner.skip_ws();
        if scanner.starts_with("..") {
            scanner.advance(2);
            steps.push(Step {
                kind: StepKind::Parent,
                name: None,
                predicates: Vec::new(),
            });
            continue;
        }
        if scanner.starts_with(".") {
            scanner.advance(1);
            steps.push(Step {
                kind: StepKind::SelfStep,
                name: None,
                predicates: Vec::new(),
            });
            continue;
        }
        if scanner.skip_char('@') {
            let name = scanner.scan_attr_name();
            steps.push(Step {
                kind: StepKind::Attribute,
                name,
                predicates: Vec::new(),
            });
            continue;
        }
        let Some(name) = scanner.scan_name() else {
            break;
        };
        let predicates = scanner.scan_predicates();
        steps.push(Step {
            kind: StepKind::Element,
            name: Some(name),
            predicates,
        });
    }
    steps
}

fn ruby_split(text: &str, separator: char) -> Vec<String> {
    let mut parts: Vec<String> = text.split(separator).map(str::to_string).collect();
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

fn xpath_name_matches(node: &super::model::XmlNode, name: &str) -> bool {
    if name == "*" {
        return true;
    }
    if let Some((prefix, local)) = name.split_once(':') {
        node.prefix.as_deref() == Some(prefix) && node.name == local
    } else {
        node.name == name
    }
}

fn attr_name_matches(attribute: &super::model::AttributeNode, name: Option<&str>) -> bool {
    let Some(name) = name else {
        return false;
    };
    if name == "*" {
        return true;
    }
    if let Some((prefix, local)) = name.split_once(':') {
        attribute.prefix.as_deref() == Some(prefix) && attribute.name == local
    } else {
        attribute.name == name
    }
}

fn attribute_matches(model: &XmlModel, element: NodeId, step: &Step) -> Vec<NodeRef> {
    let mut out = Vec::new();
    for (index, attribute) in model.node(element).attributes.iter().enumerate() {
        if attr_name_matches(attribute, step.name.as_deref()) {
            out.push(NodeRef::attribute(element, index));
        }
    }
    out
}

fn xpath_predicate_matches(model: &XmlModel, element: NodeId, predicate: &Predicate) -> bool {
    let node = model.node(element);
    match predicate {
        Predicate::Position(position) => {
            let siblings: Vec<NodeId> = match node.parent {
                Some(parent) => model
                    .node(parent)
                    .children
                    .iter()
                    .copied()
                    .filter(|&child| model.is_element(child) && model.node(child).name == node.name)
                    .collect(),
                None => Vec::new(),
            };
            siblings
                .iter()
                .position(|&child| child == element)
                .is_some_and(|index| (index as i64) + 1 == *position)
        }
        Predicate::AttributeExists(name) => node
            .attributes
            .iter()
            .any(|attribute| name.as_deref() == Some(attribute.name.as_str())),
        Predicate::AttributeValue { name, value } => node.attributes.iter().any(|attribute| {
            name.as_deref() == Some(attribute.name.as_str())
                && value.as_deref() == Some(attribute.value.as_str())
        }),
    }
}

fn xpath_step_matches(model: &XmlModel, reference: NodeRef, step: &Step) -> bool {
    let Some(id) = element_node_id(model, reference) else {
        return false;
    };
    let node = model.node(id);
    if !xpath_name_matches(node, step.name.as_deref().unwrap_or("")) {
        return false;
    }
    step.predicates
        .iter()
        .all(|predicate| xpath_predicate_matches(model, id, predicate))
}

fn parent_node_ref(model: &XmlModel, reference: NodeRef) -> Option<NodeRef> {
    match reference.target {
        RefTarget::Node(id) => model.node(id).parent.map(NodeRef::node),
        RefTarget::Attribute(element, _) | RefTarget::Namespace(element, _) => {
            Some(NodeRef::node(element))
        }
    }
}

fn descend(model: &XmlModel, nodes: &[NodeRef]) -> Vec<NodeRef> {
    let mut out = Vec::new();
    for reference in nodes {
        match reference.target {
            RefTarget::Node(id) => {
                for &child in &model.node(id).children {
                    out.push(NodeRef::node(child));
                }
            }
            RefTarget::Attribute(_, _) | RefTarget::Namespace(_, _) => {}
        }
    }
    out
}

fn axis_apply(model: &XmlModel, nodes: &[NodeRef], step: &Step) -> Vec<NodeRef> {
    match step.kind {
        StepKind::Parent => dedupe_refs(
            nodes
                .iter()
                .filter_map(|reference| parent_node_ref(model, *reference))
                .collect(),
        ),
        StepKind::SelfStep => nodes.to_vec(),
        StepKind::Attribute => {
            let mut out = Vec::new();
            for reference in nodes {
                if let Some(element) = element_node_id(model, *reference) {
                    out.extend(attribute_matches(model, element, step));
                }
            }
            dedupe_refs(out)
        }
        StepKind::Element => nodes.to_vec(),
    }
}

fn apply_steps(
    model: &XmlModel,
    nodes: Vec<NodeRef>,
    steps: &[Step],
    descend_first: bool,
) -> Vec<NodeRef> {
    let mut current = nodes;
    let mut descend_first = descend_first;
    for step in steps {
        if current.is_empty() {
            return Vec::new();
        }
        if step.kind == StepKind::Element {
            let level = if descend_first {
                descend(model, &current)
            } else {
                current
            };
            current = dedupe_refs(
                level
                    .into_iter()
                    .filter(|reference| xpath_step_matches(model, *reference, step))
                    .collect(),
            );
        } else {
            current = axis_apply(model, &current, step);
        }
        descend_first = true;
    }
    current
}

fn collect_elements(model: &XmlModel, node: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    for &child in &model.node(node).children {
        if model.is_element(child) {
            out.push(child);
            out.extend(collect_elements(model, child));
        }
    }
    out
}

fn evaluate_absolute(model: &XmlModel, path: &str) -> Vec<NodeRef> {
    if path.is_empty() {
        return Vec::new();
    }
    let steps = parse_steps(path);
    if steps.is_empty() {
        return Vec::new();
    }
    let nodes: Vec<NodeRef> = model
        .node(model.root)
        .children
        .iter()
        .map(|&id| NodeRef::node(id))
        .collect();
    apply_steps(model, nodes, &steps, false)
}

fn evaluate_descendant(model: &XmlModel, path: &str) -> Vec<NodeRef> {
    let mut steps = parse_steps(path);
    if steps.is_empty() {
        return Vec::new();
    }
    while steps
        .first()
        .is_some_and(|step| step.kind == StepKind::SelfStep)
    {
        steps.remove(0);
    }
    if steps.is_empty() {
        return Vec::new();
    }
    let all_elements = collect_elements(model, model.root);
    let first_step = steps[0].clone();
    let remaining = &steps[1..];
    let context: Vec<NodeRef> = match first_step.kind {
        StepKind::Attribute => all_elements
            .iter()
            .flat_map(|&element| attribute_matches(model, element, &first_step))
            .collect(),
        StepKind::Parent => return Vec::new(),
        _ => all_elements
            .iter()
            .filter(|&&element| xpath_step_matches(model, NodeRef::node(element), &first_step))
            .map(|&element| NodeRef::node(element))
            .collect(),
    };
    if remaining.is_empty() {
        return dedupe_refs(context);
    }
    dedupe_refs(apply_steps(model, context, remaining, true))
}

fn evaluate_path(model: &XmlModel, xpath: &str) -> Vec<NodeRef> {
    if let Some(rest) = xpath.strip_prefix("//") {
        evaluate_descendant(model, rest)
    } else if let Some(rest) = xpath.strip_prefix('/') {
        evaluate_absolute(model, rest)
    } else if let Some(rest) = xpath.strip_prefix("./") {
        evaluate_absolute(model, rest)
    } else {
        evaluate_descendant(model, xpath)
    }
}

/// Ruby `XPathEngine.evaluate`.
pub(crate) fn evaluate_xpath(model: &XmlModel, xpath: &str) -> Vec<NodeRef> {
    if xpath.contains('|') {
        let mut out = Vec::new();
        for part in ruby_split(xpath, '|') {
            out.extend(evaluate_path(model, part.trim()));
        }
        dedupe_refs(out)
    } else {
        evaluate_path(model, xpath.trim())
    }
}
