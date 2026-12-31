//! Near-linear semantic tree matcher.
//!
//! The matching pipeline preserves Ruby canon 0.3.149's operation
//! output on the shared corpus while replacing the quadratic scans:
//!
//! 1. **Exact anchors (Merkle)** — bottom-up subtree hashes and
//!    interned path signatures find identical subtrees in
//!    `O(n log n)` (the hash of a subtree is compared in `O(1)` where
//!    Ruby's `subtrees_match?` re-walked the subtree per candidate).
//!    Ancestor propagation matches parents of exact matches.
//! 2. **Keyed alignment** (opt-in `match_by`) — children carrying an
//!    identity key (`@id`, `@xml:id`, JSON/YAML field path) align by
//!    key value rather than position; unmatched keyed children are
//!    inserts/deletes with no positional cascade, and keyed reorders
//!    are reported as moves (minimal move set via LIS over sibling
//!    positions).
//! 3. **Similarity matching** — content-set Jaccard pairing within
//!    loose-signature groups above `similarity_threshold`, with an
//!    inverted-index probe for large groups so the scan stays
//!    near-linear (the probe is exact: every candidate above the
//!    threshold shares at least one of the probed tokens).
//! 4. **Anchor child alignment (LCS)** — unmatched children of
//!    matched parents are aligned by subtree-hash anchors with a
//!    patience-style longest increasing subsequence.
//! 5. **Structural propagation** — Ruby's bottom-up parent matching
//!    and top-down unique-label child matching.
//! 6. **Opt-in move / rename matching** — `move_matching` pairs
//!    unmatched subtrees with identical hashes across different
//!    parents; `rename_detection` pairs unmatched same-parent children
//!    whose content matches above `rename_threshold` but whose labels
//!    differ. Both are off by default because Ruby 0.3.149 reports
//!    those edits as delete+insert (the shared corpus pins that
//!    output).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};

use crate::compare::{
    AttributeOrder, AttributeValues, CommentsBehavior, ElementPosition, NamespacePrefix,
    TextBehavior,
};
use crate::format::Format;

use crate::semantic::tree::{is_whitespace_sensitive_tag, SNode, Tree};

/// Threshold above which similarity groups switch to the inverted
/// index candidate probe (`nodes1 × nodes2` product).
const LARGE_GROUP_PRODUCT: usize = 65_536;

/// Resolved per-dimension match policy used by the semantic matcher
/// (Ruby `ResolvedMatchOptions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedPolicy {
    pub format: Format,
    pub text_content: TextBehavior,
    pub attribute_values: AttributeValues,
    pub attribute_order: AttributeOrder,
    pub element_position: ElementPosition,
    pub comments: CommentsBehavior,
    pub namespace_prefix: NamespacePrefix,
    pub canonicalize_first: bool,
}

impl ResolvedPolicy {
    /// Behavior token for a DiffNode dimension (`nil` when the
    /// dimension is not a configured match dimension for the format,
    /// which Ruby's `behavior_for` returns as `nil` → normative).
    pub(crate) fn behavior_for(&self, dimension: &str) -> Option<&'static str> {
        let xml_family = !matches!(
            self.format,
            Format::Json | Format::Yaml | Format::Toml | Format::String
        );
        let yaml = self.format == Format::Yaml;
        match dimension {
            "text_content" => Some(match self.text_content {
                TextBehavior::Strict => "strict",
                TextBehavior::Normalize => "normalize",
            }),
            "attribute_values" if xml_family => Some(match self.attribute_values {
                AttributeValues::Strict => "strict",
                AttributeValues::Normalize => "normalize",
            }),
            "attribute_order" if xml_family => Some(match self.attribute_order {
                AttributeOrder::Strict => "strict",
                AttributeOrder::Ignore => "ignore",
            }),
            "element_position" if xml_family => Some(match self.element_position {
                ElementPosition::Strict => "strict",
                ElementPosition::Ignore => "ignore",
            }),
            "comments" if xml_family || yaml => Some(match self.comments {
                CommentsBehavior::Strict => "strict",
                CommentsBehavior::Ignore => "ignore",
            }),
            _ => None,
        }
    }

    /// `OperationConverter#determine_normative`: a difference is
    /// normative unless its dimension's behavior is `:ignore`.
    pub(crate) fn normative(&self, dimension: &str) -> bool {
        self.behavior_for(dimension) != Some("ignore")
    }
}

/// Resolves the match policy for `format` + profile / custom options.
pub(crate) fn resolve_policy(
    format: Format,
    profile: crate::compare::Profile,
    custom: Option<crate::compare::CustomMatchOptions>,
) -> crate::error::Result<ResolvedPolicy> {
    use crate::compare::CustomMatchOptions;
    use crate::compare::Profile;

    if let Some(custom) = custom {
        match custom {
            CustomMatchOptions::Xml(options)
                if !matches!(format, Format::Json | Format::Yaml | Format::Toml) =>
            {
                return Ok(ResolvedPolicy {
                    format,
                    text_content: options.text_content,
                    attribute_values: options.attribute_values,
                    attribute_order: options.attribute_order,
                    element_position: options.element_position,
                    comments: options.comments,
                    namespace_prefix: options.namespace_prefix,
                    canonicalize_first: options.canonicalize_first,
                });
            }
            CustomMatchOptions::Json(options) if format == Format::Json => {
                let text_content = match profile {
                    Profile::ContentOnly => TextBehavior::Normalize,
                    _ => TextBehavior::Strict,
                };
                let _ = options;
                return Ok(ResolvedPolicy {
                    format,
                    text_content,
                    attribute_values: AttributeValues::Strict,
                    attribute_order: AttributeOrder::Ignore,
                    element_position: ElementPosition::Ignore,
                    comments: CommentsBehavior::Strict,
                    namespace_prefix: NamespacePrefix::Significant,
                    canonicalize_first: false,
                });
            }
            CustomMatchOptions::Yaml(options) if format == Format::Yaml => {
                let _ = options;
                let (text_content, comments) = match profile {
                    Profile::ContentOnly => (TextBehavior::Normalize, CommentsBehavior::Ignore),
                    Profile::Strict => (TextBehavior::Strict, CommentsBehavior::Strict),
                    _ => (TextBehavior::Strict, CommentsBehavior::Ignore),
                };
                return Ok(ResolvedPolicy {
                    format,
                    text_content,
                    attribute_values: AttributeValues::Strict,
                    attribute_order: AttributeOrder::Ignore,
                    element_position: ElementPosition::Ignore,
                    comments,
                    namespace_prefix: NamespacePrefix::Significant,
                    canonicalize_first: false,
                });
            }
            CustomMatchOptions::Toml(options) if format == Format::Toml => {
                let _ = options;
                let text_content = match profile {
                    Profile::ContentOnly => TextBehavior::Normalize,
                    _ => TextBehavior::Strict,
                };
                return Ok(ResolvedPolicy {
                    format,
                    text_content,
                    attribute_values: AttributeValues::Strict,
                    attribute_order: AttributeOrder::Ignore,
                    element_position: ElementPosition::Ignore,
                    comments: CommentsBehavior::Strict,
                    namespace_prefix: NamespacePrefix::Significant,
                    canonicalize_first: false,
                });
            }
            _ => {}
        }
    }

    match format {
        Format::Xml => Ok(xml_policy(format, profile, XmlDefaults::Xml)),
        Format::Html => Ok(xml_policy(format, profile, XmlDefaults::Html)),
        // Ruby `XmlResolver.format_defaults` has no :html4/:html5
        // entry and falls back to the XML defaults.
        Format::Html4 | Format::Html5 => Ok(xml_policy(format, profile, XmlDefaults::Xml)),
        Format::Json => {
            use crate::compare::JsonMatchOptions;
            let _ = JsonMatchOptions::from_profile(profile)?;
            let text_content = match profile {
                Profile::ContentOnly => TextBehavior::Normalize,
                _ => TextBehavior::Strict,
            };
            Ok(ResolvedPolicy {
                format,
                text_content,
                attribute_values: AttributeValues::Strict,
                attribute_order: AttributeOrder::Ignore,
                element_position: ElementPosition::Ignore,
                comments: CommentsBehavior::Strict,
                namespace_prefix: NamespacePrefix::Significant,
                canonicalize_first: false,
            })
        }
        Format::Yaml => {
            use crate::compare::YamlMatchOptions;
            let _ = YamlMatchOptions::from_profile(profile)?;
            let (text_content, comments) = match profile {
                Profile::ContentOnly => (TextBehavior::Normalize, CommentsBehavior::Ignore),
                Profile::Strict => (TextBehavior::Strict, CommentsBehavior::Strict),
                _ => (TextBehavior::Strict, CommentsBehavior::Ignore),
            };
            Ok(ResolvedPolicy {
                format,
                text_content,
                attribute_values: AttributeValues::Strict,
                attribute_order: AttributeOrder::Ignore,
                element_position: ElementPosition::Ignore,
                comments,
                namespace_prefix: NamespacePrefix::Significant,
                canonicalize_first: false,
            })
        }
        Format::Toml => {
            use crate::compare::TomlMatchOptions;
            let _ = TomlMatchOptions::from_profile(profile)?;
            let text_content = match profile {
                Profile::ContentOnly => TextBehavior::Normalize,
                _ => TextBehavior::Strict,
            };
            Ok(ResolvedPolicy {
                format,
                text_content,
                attribute_values: AttributeValues::Strict,
                attribute_order: AttributeOrder::Ignore,
                element_position: ElementPosition::Ignore,
                comments: CommentsBehavior::Strict,
                namespace_prefix: NamespacePrefix::Significant,
                canonicalize_first: false,
            })
        }
        Format::String => Err(crate::error::Error::UnsupportedFormat(
            "string has no semantic tree (no element structure)".to_string(),
        )),
    }
}

#[derive(Clone, Copy)]
enum XmlDefaults {
    Xml,
    Html,
}

fn xml_policy(
    format: Format,
    profile: crate::compare::Profile,
    defaults: XmlDefaults,
) -> ResolvedPolicy {
    use crate::compare::Profile;
    if profile == Profile::Default {
        return match defaults {
            XmlDefaults::Xml => ResolvedPolicy {
                format,
                text_content: TextBehavior::Strict,
                attribute_values: AttributeValues::Strict,
                attribute_order: AttributeOrder::Ignore,
                element_position: ElementPosition::Strict,
                comments: CommentsBehavior::Strict,
                namespace_prefix: NamespacePrefix::Significant,
                canonicalize_first: false,
            },
            XmlDefaults::Html => ResolvedPolicy {
                format,
                text_content: TextBehavior::Normalize,
                attribute_values: AttributeValues::Strict,
                attribute_order: AttributeOrder::Ignore,
                element_position: ElementPosition::Ignore,
                comments: CommentsBehavior::Ignore,
                namespace_prefix: NamespacePrefix::Significant,
                canonicalize_first: false,
            },
        };
    }
    match profile {
        Profile::Strict => ResolvedPolicy {
            format,
            text_content: TextBehavior::Strict,
            attribute_values: AttributeValues::Strict,
            attribute_order: AttributeOrder::Strict,
            element_position: ElementPosition::Strict,
            comments: CommentsBehavior::Strict,
            namespace_prefix: NamespacePrefix::Significant,
            canonicalize_first: false,
        },
        Profile::Rendered => ResolvedPolicy {
            format,
            text_content: TextBehavior::Normalize,
            attribute_values: AttributeValues::Strict,
            attribute_order: AttributeOrder::Ignore,
            element_position: ElementPosition::Strict,
            comments: CommentsBehavior::Ignore,
            namespace_prefix: NamespacePrefix::Significant,
            canonicalize_first: false,
        },
        Profile::SpecFriendly => ResolvedPolicy {
            format,
            text_content: TextBehavior::Normalize,
            attribute_values: AttributeValues::Normalize,
            attribute_order: AttributeOrder::Ignore,
            element_position: ElementPosition::Ignore,
            comments: CommentsBehavior::Ignore,
            namespace_prefix: NamespacePrefix::Ignore,
            canonicalize_first: false,
        },
        Profile::ContentOnly => ResolvedPolicy {
            format,
            text_content: TextBehavior::Normalize,
            attribute_values: AttributeValues::Normalize,
            attribute_order: AttributeOrder::Ignore,
            element_position: ElementPosition::Ignore,
            comments: CommentsBehavior::Ignore,
            namespace_prefix: NamespacePrefix::Ignore,
            canonicalize_first: true,
        },
        Profile::Html4 => ResolvedPolicy {
            format,
            text_content: TextBehavior::Normalize,
            attribute_values: AttributeValues::Normalize,
            attribute_order: AttributeOrder::Strict,
            element_position: ElementPosition::Ignore,
            comments: CommentsBehavior::Ignore,
            namespace_prefix: NamespacePrefix::Significant,
            canonicalize_first: false,
        },
        Profile::Html5 => ResolvedPolicy {
            format,
            text_content: TextBehavior::Normalize,
            attribute_values: AttributeValues::Strict,
            attribute_order: AttributeOrder::Strict,
            element_position: ElementPosition::Ignore,
            comments: CommentsBehavior::Ignore,
            namespace_prefix: NamespacePrefix::Significant,
            canonicalize_first: false,
        },
        Profile::Default => unreachable!("handled above"),
    }
}

/// A matched node pair set: `pairs` in insertion order, plus one-to-one
/// lookup maps (Ruby `Canon::TreeDiff::Core::Matching`).
#[derive(Debug, Clone)]
pub(crate) struct Matching {
    pub pairs: Vec<(usize, usize)>,
    map1: Vec<Option<usize>>,
    map2: Vec<Option<usize>>,
}

impl Matching {
    fn new(size1: usize, size2: usize) -> Self {
        Matching {
            pairs: Vec::new(),
            map1: vec![None; size1],
            map2: vec![None; size2],
        }
    }

    pub(crate) fn matched1(&self, node1: usize) -> bool {
        self.map1[node1].is_some()
    }

    pub(crate) fn matched2(&self, node2: usize) -> bool {
        self.map2[node2].is_some()
    }

    pub(crate) fn match_for1(&self, node1: usize) -> Option<usize> {
        self.map1[node1]
    }

    /// `Matching#add`: one-to-one plus Ruby's prefix-closure ancestor
    /// check (`valid_pair?`).
    fn add(&mut self, tree1: &Tree, tree2: &Tree, node1: usize, node2: usize) -> bool {
        self.add_with(tree1, tree2, node1, node2, true)
    }

    fn add_relaxed(&mut self, tree1: &Tree, tree2: &Tree, node1: usize, node2: usize) -> bool {
        self.add_with(tree1, tree2, node1, node2, false)
    }

    fn add_with(
        &mut self,
        tree1: &Tree,
        tree2: &Tree,
        node1: usize,
        node2: usize,
        check_ancestors: bool,
    ) -> bool {
        if self.map1[node1].is_some() || self.map2[node2].is_some() {
            return false;
        }
        if check_ancestors {
            let mut ancestor1 = tree1.nodes[node1].parent;
            let mut ancestor2 = tree2.nodes[node2].parent;
            while let Some(left) = ancestor1 {
                let Some(right) = ancestor2 else {
                    return false;
                };
                if let Some(matched) = self.map1[left] {
                    if matched != right {
                        return false;
                    }
                }
                if let Some(matched) = self.map2[right] {
                    if matched != left {
                        return false;
                    }
                }
                ancestor1 = tree1.nodes[left].parent;
                ancestor2 = tree2.nodes[right].parent;
            }
        }
        self.pairs.push((node1, node2));
        self.map1[node1] = Some(node2);
        self.map2[node2] = Some(node1);
        true
    }
}

// ---------------------------------------------------------------------------
// Text normalization and equivalence classes
// ---------------------------------------------------------------------------

/// Ruby `XmlEntityDecoder.decode_xml_entities`.
pub(crate) fn decode_xml_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'&' {
            let ch = text[index..].chars().next().unwrap();
            out.push(ch);
            index += ch.len_utf8();
            continue;
        }
        if let Some((consumed, replacement)) = decode_entity_at(&text[index..]) {
            out.push_str(&replacement);
            index += consumed;
        } else {
            out.push('&');
            index += 1;
        }
    }
    out
}

fn decode_entity_at(rest: &str) -> Option<(usize, String)> {
    let end = rest.find(';')?;
    if end > 12 {
        return None;
    }
    let inner = &rest[1..end];
    let replacement = match inner {
        "amp" => "&".to_string(),
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        _ if inner.starts_with("#x") || inner.starts_with("#X") => {
            let code = u32::from_str_radix(&inner[2..], 16).ok()?;
            decode_codepoint(code)
        }
        _ if inner.starts_with('#') => {
            let code = inner[1..].parse::<u32>().ok()?;
            decode_codepoint(code)
        }
        _ => return None,
    };
    Some((end + 1, replacement))
}

fn decode_codepoint(code: u32) -> String {
    if code > 0 && code <= 0x10FFFF {
        char::from_u32(code).map(String::from).unwrap_or_default()
    } else {
        String::new()
    }
}

/// Ruby `normalize_text`: decode XML entities, collapse `\s+` runs to
/// one space, strip.
pub(crate) fn normalize_text_ruby(text: &str) -> String {
    let decoded = decode_xml_entities(text);
    collapse_ascii_whitespace(&decoded)
}

/// Ruby `text.gsub(/\s+/, " ").strip`: collapse runs of Ruby `\s`
/// (ASCII whitespace) to one space, then strip ASCII whitespace and
/// NUL from both ends.
fn collapse_ascii_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for ch in text.chars() {
        if is_ruby_space(ch) {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out.trim_matches(|ch| {
        matches!(
            ch,
            ' ' | '\t' | '\n' | '\u{000b}' | '\u{000c}' | '\r' | '\0'
        )
    })
    .to_string()
}

fn is_ruby_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\u{000b}' | '\u{000c}' | '\r')
}

/// `HashMatcher#text_equivalent?` equivalence class.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TextClass {
    Empty,
    NormEmpty,
    Raw(String),
    Norm(String),
}

fn hash_text_class(value: Option<&str>, mode: TextBehavior) -> TextClass {
    let Some(text) = value else {
        return TextClass::Empty;
    };
    if text.is_empty() {
        return TextClass::Empty;
    }
    let normalized = normalize_text_ruby(text);
    if normalized.is_empty() {
        return TextClass::NormEmpty;
    }
    match mode {
        TextBehavior::Strict => TextClass::Raw(text.to_string()),
        TextBehavior::Normalize => TextClass::Norm(normalized),
    }
}

/// `HashMatcher#nodes_match?`: label equal, text equivalent, attribute
/// key lists equal (order included), values ignored.
///
/// Ruby's `TreeDiffIntegrator` builds the matcher options without the
/// resolved `text_content` key, so `HashMatcher#text_equivalent?`
/// always falls back to `:normalize` regardless of the profile; the
/// OperationDetector applies the resolved mode when reporting change
/// nodes.
fn nodes_match(left: &SNode, right: &SNode, _policy: &ResolvedPolicy) -> bool {
    if left.label != right.label {
        return false;
    }
    if hash_text_class(left.value.as_deref(), TextBehavior::Normalize)
        != hash_text_class(right.value.as_deref(), TextBehavior::Normalize)
    {
        return false;
    }
    attr_keys(left) == attr_keys(right)
}

fn attr_keys(node: &SNode) -> Vec<&str> {
    node.attributes
        .iter()
        .map(|(key, _)| key.as_str())
        .collect()
}

// ---------------------------------------------------------------------------
// Subtree hashes and signatures
// ---------------------------------------------------------------------------

struct SigInterner {
    map: HashMap<(usize, String), usize>,
    next: usize,
}

impl SigInterner {
    fn new() -> Self {
        SigInterner {
            map: HashMap::new(),
            next: 1,
        }
    }

    fn intern(&mut self, parent: usize, component: String) -> usize {
        if let Some(existing) = self.map.get(&(parent, component.clone())) {
            return *existing;
        }
        let id = self.next;
        self.next += 1;
        self.map.insert((parent, component), id);
        id
    }
}

fn ruby_inspect(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{000c}' => out.push_str("\\f"),
            '\u{000b}' => out.push_str("\\v"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0007}' => out.push_str("\\a"),
            '\u{001b}' => out.push_str("\\e"),
            '#' => out.push('#'),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn signature_component(node: &SNode, include_attributes: bool) -> String {
    let lower = node.label.to_lowercase();
    if lower.is_empty() || lower == "#text" || lower == "text" {
        return "#text".to_string();
    }
    let mut component = node.label.clone();
    if include_attributes && !node.attributes.is_empty() {
        let mut attributes: Vec<(&str, &str)> = node
            .attributes
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        attributes.sort_by(|left, right| left.0.cmp(right.0).then_with(|| left.1.cmp(right.1)));
        component.push('{');
        for (index, (key, value)) in attributes.iter().enumerate() {
            if index > 0 {
                component.push(',');
            }
            component.push_str(key);
            component.push('=');
            component.push_str(value);
        }
        component.push('}');
    }
    if include_attributes && is_whitespace_sensitive_tag(&node.label) {
        if let Some(value) = &node.value {
            component.push_str("[text=");
            component.push_str(&ruby_inspect(value));
            component.push(']');
        }
    }
    component
}

fn assign_signatures(
    tree: &mut Tree,
    preorder: &[usize],
    signature_interner: &mut SigInterner,
    loose_interner: &mut SigInterner,
) {
    for &id in preorder {
        let parent = tree.nodes[id].parent;
        let parent_signature = parent.map_or(0, |parent| tree.nodes[parent].sig);
        let parent_loose = parent.map_or(0, |parent| tree.nodes[parent].loose_sig);
        let component = signature_component(&tree.nodes[id], true);
        let loose_component = signature_component(&tree.nodes[id], false);
        let signature = signature_interner.intern(parent_signature, component);
        let loose = loose_interner.intern(parent_loose, loose_component);
        tree.nodes[id].sig = signature;
        tree.nodes[id].loose_sig = loose;
    }
}

fn hash_feed(lo: &mut u64, hi: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *lo ^= u64::from(*byte);
        *lo = lo.wrapping_mul(0x0000_0100_0000_01b3);
        *hi ^= u64::from(*byte).wrapping_add(0x9e37_79b9);
        *hi = hi.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

fn hash_feed_len(lo: &mut u64, hi: &mut u64, bytes: &[u8]) {
    hash_feed(lo, hi, &(bytes.len() as u64).to_le_bytes());
    hash_feed(lo, hi, bytes);
}

fn compute_tree_hash(
    label: &str,
    text_class: &TextClass,
    attribute_keys: &[&str],
    children: &[u128],
) -> u128 {
    let mut lo = 0xcbf2_9ce4_8422_2325u64;
    let mut hi = 0x8422_2325_cbf2_9ce4u64;
    hash_feed_len(&mut lo, &mut hi, b"node");
    hash_feed_len(&mut lo, &mut hi, label.as_bytes());
    match text_class {
        TextClass::Empty => hash_feed(&mut lo, &mut hi, b"E"),
        TextClass::NormEmpty => hash_feed(&mut lo, &mut hi, b"N"),
        TextClass::Raw(raw) => {
            hash_feed(&mut lo, &mut hi, b"R");
            hash_feed_len(&mut lo, &mut hi, raw.as_bytes());
        }
        TextClass::Norm(norm) => {
            hash_feed(&mut lo, &mut hi, b"M");
            hash_feed_len(&mut lo, &mut hi, norm.as_bytes());
        }
    }
    hash_feed(
        &mut lo,
        &mut hi,
        &(attribute_keys.len() as u64).to_le_bytes(),
    );
    for key in attribute_keys {
        hash_feed_len(&mut lo, &mut hi, key.as_bytes());
    }
    hash_feed(&mut lo, &mut hi, &(children.len() as u64).to_le_bytes());
    for child in children {
        hash_feed(&mut lo, &mut hi, &child.to_le_bytes());
    }
    (u128::from(hi) << 64) | u128::from(lo)
}

fn compute_hashes(tree: &mut Tree, preorder: &[usize], _policy: &ResolvedPolicy) {
    for &id in preorder.iter().rev() {
        // `HashMatcher` always normalizes text (see `nodes_match`).
        let text_class = hash_text_class(tree.nodes[id].value.as_deref(), TextBehavior::Normalize);
        let keys: Vec<&str> = tree.nodes[id]
            .attributes
            .iter()
            .map(|(key, _)| key.as_str())
            .collect();
        let child_hashes: Vec<u128> = tree.nodes[id]
            .children
            .iter()
            .map(|child| tree.nodes[*child].tree_hash)
            .collect();
        let hash = compute_tree_hash(&tree.nodes[id].label, &text_class, &keys, &child_hashes);
        tree.nodes[id].tree_hash = hash;
    }
}

// ---------------------------------------------------------------------------
// Content sets, similarity, attribute difference
// ---------------------------------------------------------------------------

/// `TreeNode#content_set` as a set of token strings.
fn content_tokens(tree: &Tree, id: usize) -> HashSet<String> {
    let node = &tree.nodes[id];
    let mut set = HashSet::new();
    set.insert(format!("label:{}", node.label));
    if let Some(value) = &node.value {
        set.insert(format!("value:{value}"));
    }
    for (key, _) in &node.attributes {
        set.insert(format!("attr:{key}"));
    }
    for &child in &node.children {
        set.insert(format!("child:{}", tree.nodes[child].label));
    }
    set
}

/// Content-set tokens without the node's own `label:` element (rename
/// similarity).
fn content_tokens_without_label(tree: &Tree, id: usize) -> HashSet<String> {
    let node = &tree.nodes[id];
    let mut set = HashSet::new();
    if let Some(value) = &node.value {
        set.insert(format!("value:{value}"));
    }
    for (key, _) in &node.attributes {
        set.insert(format!("attr:{key}"));
    }
    for &child in &node.children {
        set.insert(format!("child:{}", tree.nodes[child].label));
    }
    set
}

fn jaccard(left: &HashSet<String>, right: &HashSet<String>) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 0.0;
    }
    let (smaller, larger) = if left.len() <= right.len() {
        (left, right)
    } else {
        (right, left)
    };
    let intersection = smaller
        .iter()
        .filter(|token| larger.contains(*token))
        .count();
    intersection as f64 / (left.len() + right.len() - intersection) as f64
}

/// `TreeNode#attribute_difference`: fraction of union keys whose values
/// differ (missing key counts as `nil`).
fn attribute_difference(left: &SNode, right: &SNode) -> f64 {
    let mut keys: HashSet<&str> = HashSet::new();
    for (key, _) in &left.attributes {
        keys.insert(key.as_str());
    }
    for (key, _) in &right.attributes {
        keys.insert(key.as_str());
    }
    if keys.is_empty() {
        return 0.0;
    }
    let differing = keys
        .iter()
        .filter(|key| left.attribute(key) != right.attribute(key))
        .count();
    differing as f64 / keys.len() as f64
}

// ---------------------------------------------------------------------------
// Options driving the matcher
// ---------------------------------------------------------------------------

/// Keyed-matching identity specification parsed from the public
/// [`crate::semantic::MatchBy`].
#[derive(Debug, Clone)]
pub(crate) enum KeySpec {
    /// XML/HTML element attribute name (`id`, `xml:id`).
    Attribute(String),
    /// JSON/YAML object field path (`id`, `metadata.name`).
    FieldPath(String),
}

/// Internal matcher options (the public `SemanticDiffOptions` lowers
/// here).
#[derive(Debug, Clone)]
pub(crate) struct MatcherOptions {
    pub similarity_threshold: f64,
    pub hash_matching: bool,
    pub similarity_matching: bool,
    pub propagation: bool,
    pub rename_detection: bool,
    pub rename_threshold: f64,
    pub move_matching: bool,
    pub key: Option<KeySpec>,
}

impl Default for MatcherOptions {
    fn default() -> Self {
        MatcherOptions {
            similarity_threshold: 0.95,
            hash_matching: true,
            similarity_matching: true,
            propagation: true,
            rename_detection: false,
            rename_threshold: 0.9,
            move_matching: false,
            key: None,
        }
    }
}

/// Statistics of a matching run (Ruby `UniversalMatcher#statistics`
/// shape, plus the canon-rs matcher-phase counters).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MatchingStats {
    pub tree1_nodes: usize,
    pub tree2_nodes: usize,
    pub hash_matches: usize,
    pub similarity_matches: usize,
    pub propagation_matches: usize,
    pub keyed_matches: usize,
    pub lcs_matches: usize,
    pub move_matches: usize,
    pub rename_matches: usize,
    pub total_matches: usize,
    pub match_ratio_tree1: f64,
    pub match_ratio_tree2: f64,
    pub phases_executed: Vec<&'static str>,
}

/// Result of matching two trees.
pub(crate) struct MatchOutcome {
    pub matching: Matching,
    pub stats: MatchingStats,
    /// Matched pairs recognised as out-of-order keyed children (minimal
    /// move set); `(tree1 id, tree2 id)`.
    pub keyed_moves: HashSet<(usize, usize)>,
    /// Pairs aligned by a JSON/YAML array identity key. Their adapter
    /// `key` attribute is the positional array index, which shifts on
    /// insertions/reorders and is not a document attribute change.
    pub keyed_array_items: HashSet<(usize, usize)>,
}

/// Runs the structural matching pipeline for two prepared trees.
pub(crate) fn match_trees(
    tree1: &mut Tree,
    tree2: &mut Tree,
    policy: &ResolvedPolicy,
    options: &MatcherOptions,
    keyed_moves_out: &mut HashSet<(usize, usize)>,
    keyed_array_items_out: &mut HashSet<(usize, usize)>,
) -> MatchOutcome {
    prepare_trees(tree1, tree2, policy);

    let mut matching = Matching::new(tree1.nodes.len(), tree2.nodes.len());
    let mut stats = MatchingStats {
        // Count reachable nodes: the comments-ignore filter removes
        // comment nodes from the trees while the arena keeps them.
        tree1_nodes: tree1.preorder().len(),
        tree2_nodes: tree2.preorder().len(),
        hash_matches: 0,
        similarity_matches: 0,
        propagation_matches: 0,
        keyed_matches: 0,
        lcs_matches: 0,
        move_matches: 0,
        rename_matches: 0,
        total_matches: 0,
        match_ratio_tree1: 0.0,
        match_ratio_tree2: 0.0,
        phases_executed: Vec::new(),
    };
    let mut keyed_processed: HashSet<(usize, usize)> = HashSet::new();
    let mut lcs_processed: HashSet<(usize, usize)> = HashSet::new();

    // Phase 1: exact subtree anchors (Merkle hash + signature map).
    if options.hash_matching {
        stats.phases_executed.push("hash_matching");
        hash_matching(tree1, tree2, policy, &mut matching);
        stats.hash_matches = matching.pairs.len();
    }

    // Phase 1b: keyed alignment (opt-in `match_by`).
    if options.key.is_some() {
        let before = matching.pairs.len();
        pre_match_roots(tree1, tree2, policy, &mut matching);
        keyed_align(
            tree1,
            tree2,
            options,
            &mut matching,
            &mut keyed_processed,
            keyed_moves_out,
            keyed_array_items_out,
        );
        stats.keyed_matches += matching.pairs.len() - before;
    }

    // Phase 2: similarity matching.
    if options.similarity_matching {
        stats.phases_executed.push("similarity_matching");
        let before = matching.pairs.len();
        similarity_matching(tree1, tree2, policy, options, &mut matching);
        stats.similarity_matches = matching.pairs.len() - before;
    }

    // Phase 2b: anchor child alignment (LCS) for unmatched children of
    // matched parents.
    {
        let before = matching.pairs.len();
        lcs_align(tree1, tree2, &mut matching, &mut lcs_processed);
        stats.lcs_matches += matching.pairs.len() - before;
    }

    // Phase 2c: keyed alignment for parents matched by similarity.
    if options.key.is_some() {
        let before = matching.pairs.len();
        keyed_align(
            tree1,
            tree2,
            options,
            &mut matching,
            &mut keyed_processed,
            keyed_moves_out,
            keyed_array_items_out,
        );
        stats.keyed_matches += matching.pairs.len() - before;
    }

    // Phase 2d: opt-in hash-identity move matching.
    if options.move_matching {
        let before = matching.pairs.len();
        move_matching(tree1, tree2, &mut matching, keyed_moves_out);
        stats.move_matches += matching.pairs.len() - before;
    }

    // Phase 3: structural propagation.
    if options.propagation {
        stats.phases_executed.push("propagation");
        let before = matching.pairs.len();
        propagate(tree1, tree2, &mut matching);
        stats.propagation_matches = matching.pairs.len() - before;
    }

    // Phase 3b: keyed / anchor alignment for parents matched by
    // propagation.
    if options.key.is_some() {
        let before = matching.pairs.len();
        keyed_align(
            tree1,
            tree2,
            options,
            &mut matching,
            &mut keyed_processed,
            keyed_moves_out,
            keyed_array_items_out,
        );
        stats.keyed_matches += matching.pairs.len() - before;
    }
    {
        let before = matching.pairs.len();
        lcs_align(tree1, tree2, &mut matching, &mut lcs_processed);
        stats.lcs_matches += matching.pairs.len() - before;
    }

    // Phase 4: opt-in rename detection.
    if options.rename_detection {
        let before = matching.pairs.len();
        rename_matching(tree1, tree2, options, &mut matching);
        stats.rename_matches += matching.pairs.len() - before;
        // A renamed node's children are its continuation: align their
        // anchors like any other matched parent.
        let before = matching.pairs.len();
        lcs_align(tree1, tree2, &mut matching, &mut lcs_processed);
        stats.lcs_matches += matching.pairs.len() - before;
    }

    stats.total_matches = matching.pairs.len();
    stats.match_ratio_tree1 = if stats.tree1_nodes > 0 {
        stats.total_matches as f64 / stats.tree1_nodes as f64
    } else {
        0.0
    };
    stats.match_ratio_tree2 = if stats.tree2_nodes > 0 {
        stats.total_matches as f64 / stats.tree2_nodes as f64
    } else {
        0.0
    };

    MatchOutcome {
        matching,
        stats,
        keyed_moves: keyed_moves_out.clone(),
        keyed_array_items: keyed_array_items_out.clone(),
    }
}

fn prepare_trees(tree1: &mut Tree, tree2: &mut Tree, policy: &ResolvedPolicy) {
    let order1 = tree1.preorder();
    let order2 = tree2.preorder();
    let mut signature_interner = SigInterner::new();
    let mut loose_interner = SigInterner::new();
    assign_signatures(tree1, &order1, &mut signature_interner, &mut loose_interner);
    assign_signatures(tree2, &order2, &mut signature_interner, &mut loose_interner);
    compute_hashes(tree1, &order1, policy);
    compute_hashes(tree2, &order2, policy);
}

// ---------------------------------------------------------------------------
// Phase 1: exact subtree anchors
// ---------------------------------------------------------------------------

fn hash_matching(tree1: &Tree, tree2: &Tree, policy: &ResolvedPolicy, matching: &mut Matching) {
    // Exact-anchor index keyed by (signature, subtree hash): only
    // nodes that satisfy Ruby's signature equality AND
    // `subtrees_match?` equality are candidates, so a lookup is
    // O(log n) instead of scanning every same-signature sibling
    // (the quadratic scan moxml/canon#418 measured at 1 MB).
    let mut anchors: HashMap<(usize, u128), BTreeMap<usize, BTreeSet<usize>>> = HashMap::new();
    for id in tree1.preorder() {
        let node = &tree1.nodes[id];
        anchors
            .entry((node.sig, node.tree_hash))
            .or_default()
            .entry(node.position)
            .or_default()
            .insert(id);
    }

    let mut order2 = tree2.preorder();
    // Heaviest first (Ruby `sort_by { -NodeWeight }`); stable ties keep
    // the pre-order sequence.
    order2.sort_by(|&left, &right| {
        tree2.nodes[right]
            .weight
            .total_cmp(&tree2.nodes[left].weight)
    });

    for node2 in order2 {
        if matching.matched2(node2) {
            continue;
        }
        let node = &tree2.nodes[node2];
        let Some(positions) = anchors.get_mut(&(node.sig, node.tree_hash)) else {
            continue;
        };
        let Some(candidate) = take_nearest(positions, node.position, matching) else {
            continue;
        };
        if matching.add(tree1, tree2, candidate, node2) {
            propagate_ancestors(tree1, tree2, policy, matching, candidate, node2);
        }
    }
}

/// Picks the unmatched tree1 node at the sibling position closest to
/// `target` from a `(position -> node ids)` index, mirroring Ruby
/// `HashMatcher#match_node`'s `(pos1 - pos2).abs` candidate ordering
/// (ties pick the earliest pre-order node). Matched nodes are cleaned
/// lazily so each node is removed at most once.
fn take_nearest(
    positions: &mut BTreeMap<usize, BTreeSet<usize>>,
    target: usize,
    matching: &Matching,
) -> Option<usize> {
    fn nearest_side(
        positions: &mut BTreeMap<usize, BTreeSet<usize>>,
        matching: &Matching,
        below: bool,
        target: usize,
    ) -> Option<(usize, usize)> {
        loop {
            let key = if below {
                positions.range(..=target).next_back().map(|(key, _)| *key)
            } else {
                positions.range(target..).next().map(|(key, _)| *key)
            };
            let key = key?;
            let set = positions.get_mut(&key)?;
            // Drop only matched entries at the front of the set (a
            // full retain here would rescan every remaining node on
            // each lookup — quadratic for large duplicate buckets).
            while let Some(&first) = set.iter().next() {
                if matching.matched1(first) {
                    set.remove(&first);
                } else {
                    break;
                }
            }
            if set.is_empty() {
                positions.remove(&key);
                continue;
            }
            let id = *set.iter().next()?;
            return Some((key, id));
        }
    }

    let below = nearest_side(positions, matching, true, target);
    let above = nearest_side(positions, matching, false, target);
    let (position, id) = match (below, above) {
        (Some((below_pos, below_id)), Some((above_pos, above_id))) => {
            let below_distance = target - below_pos;
            let above_distance = above_pos - target;
            if below_distance < above_distance {
                (below_pos, below_id)
            } else if above_distance < below_distance {
                (above_pos, above_id)
            } else if below_id <= above_id {
                (below_pos, below_id)
            } else {
                (above_pos, above_id)
            }
        }
        (Some(choice), None) | (None, Some(choice)) => choice,
        (None, None) => return None,
    };
    if let Some(set) = positions.get_mut(&position) {
        set.remove(&id);
        if set.is_empty() {
            positions.remove(&position);
        }
    }
    Some(id)
}

fn propagate_ancestors(
    tree1: &Tree,
    tree2: &Tree,
    policy: &ResolvedPolicy,
    matching: &mut Matching,
    node1: usize,
    node2: usize,
) {
    let mut parent1 = tree1.nodes[node1].parent;
    let mut parent2 = tree2.nodes[node2].parent;
    while let (Some(left), Some(right)) = (parent1, parent2) {
        if matching.matched1(left) || matching.matched2(right) {
            break;
        }
        if tree1.nodes[left].sig != tree2.nodes[right].sig {
            break;
        }
        if !nodes_match(&tree1.nodes[left], &tree2.nodes[right], policy) {
            break;
        }
        if !matching.add(tree1, tree2, left, right) {
            break;
        }
        parent1 = tree1.nodes[left].parent;
        parent2 = tree2.nodes[right].parent;
    }
}

// ---------------------------------------------------------------------------
// Phase 1b: keyed alignment
// ---------------------------------------------------------------------------

fn pre_match_roots(tree1: &Tree, tree2: &Tree, policy: &ResolvedPolicy, matching: &mut Matching) {
    let root1 = tree1.root;
    let root2 = tree2.root;
    if matching.matched1(root1) || matching.matched2(root2) {
        return;
    }
    if nodes_match(&tree1.nodes[root1], &tree2.nodes[root2], policy) {
        matching.add(tree1, tree2, root1, root2);
    }
}

/// Top-down keyed alignment: start from every matched pair and align
/// keyed children, recursing into newly matched children.
fn keyed_align(
    tree1: &Tree,
    tree2: &Tree,
    options: &MatcherOptions,
    matching: &mut Matching,
    processed: &mut HashSet<(usize, usize)>,
    keyed_moves: &mut HashSet<(usize, usize)>,
    keyed_array_items: &mut HashSet<(usize, usize)>,
) {
    let Some(key) = options.key.as_ref() else {
        return;
    };
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    for &pair in &matching.pairs {
        if processed.insert(pair) {
            queue.push_back(pair);
        }
    }
    while let Some((node1, node2)) = queue.pop_front() {
        let added = align_keyed_children(
            tree1,
            tree2,
            key,
            matching,
            (node1, node2),
            keyed_moves,
            keyed_array_items,
        );
        for pair in added {
            if processed.insert(pair) {
                queue.push_back(pair);
            }
        }
    }
}

fn align_keyed_children(
    tree1: &Tree,
    tree2: &Tree,
    key: &KeySpec,
    matching: &mut Matching,
    (node1, node2): (usize, usize),
    keyed_moves: &mut HashSet<(usize, usize)>,
    keyed_array_items: &mut HashSet<(usize, usize)>,
) -> Vec<(usize, usize)> {
    let children1 = &tree1.nodes[node1].children;
    let children2 = &tree2.nodes[node2].children;
    if children1.is_empty() || children2.is_empty() {
        return Vec::new();
    }
    let mut new_pairs = Vec::new();
    match key {
        KeySpec::Attribute(attribute) => {
            // Pair element children that carry the identity attribute.
            let mut right_by_key: HashMap<String, VecDeque<usize>> = HashMap::new();
            for &child in children2 {
                let node = &tree2.nodes[child];
                if matches!(
                    node.kind,
                    crate::semantic::tree::NodeKind::Element
                        | crate::semantic::tree::NodeKind::Root
                ) {
                    if let Some(value) = node.attribute(attribute) {
                        if !value.is_empty() {
                            right_by_key
                                .entry(value.to_string())
                                .or_default()
                                .push_back(child);
                        }
                    }
                }
            }
            if right_by_key.is_empty() {
                return new_pairs;
            }
            let mut matched_pairs: Vec<(usize, usize)> = Vec::new();
            for &child in children1 {
                let node = &tree1.nodes[child];
                if !matches!(
                    node.kind,
                    crate::semantic::tree::NodeKind::Element
                        | crate::semantic::tree::NodeKind::Root
                ) {
                    continue;
                }
                let Some(value) = node.attribute(attribute) else {
                    continue;
                };
                if value.is_empty() {
                    continue;
                }
                if let Some(queue) = right_by_key.get_mut(value) {
                    if let Some(other) = queue.pop_front() {
                        matched_pairs.push((child, other));
                    }
                }
            }
            register_keyed_pairs(
                tree1,
                tree2,
                matching,
                &matched_pairs,
                keyed_moves,
                &mut new_pairs,
            );
        }
        KeySpec::FieldPath(path) => {
            // Mapping children carry a `key` attribute; array children
            // carry the identity field path inside each object item.
            let is_mapping_children = tree2.nodes[node2].label == "object";
            if is_mapping_children {
                let mut right_by_key: HashMap<String, VecDeque<usize>> = HashMap::new();
                for &child in children2 {
                    if let Some(field) = tree2.nodes[child].attribute("key") {
                        right_by_key
                            .entry(field.to_string())
                            .or_default()
                            .push_back(child);
                    }
                }
                let mut matched_pairs: Vec<(usize, usize)> = Vec::new();
                for &child in children1 {
                    if let Some(field) = tree1.nodes[child].attribute("key") {
                        if let Some(queue) = right_by_key.get_mut(field) {
                            if let Some(other) = queue.pop_front() {
                                matched_pairs.push((child, other));
                            }
                        }
                    }
                }
                register_keyed_pairs(
                    tree1,
                    tree2,
                    matching,
                    &matched_pairs,
                    keyed_moves,
                    &mut new_pairs,
                );
            } else {
                // Array: extract the identity key from each object
                // child; only align when both sides have keyed children.
                let mut right_by_key: HashMap<String, VecDeque<usize>> = HashMap::new();
                let mut right_keyed = 0usize;
                for &child in children2 {
                    if let Some(identity) = object_identity_key(tree2, child, path) {
                        right_keyed += 1;
                        right_by_key.entry(identity).or_default().push_back(child);
                    }
                }
                if right_keyed == 0 {
                    return new_pairs;
                }
                let mut matched_pairs: Vec<(usize, usize)> = Vec::new();
                for &child in children1 {
                    if let Some(identity) = object_identity_key(tree1, child, path) {
                        if let Some(queue) = right_by_key.get_mut(&identity) {
                            if let Some(other) = queue.pop_front() {
                                matched_pairs.push((child, other));
                            }
                        }
                    }
                }
                register_keyed_pairs(
                    tree1,
                    tree2,
                    matching,
                    &matched_pairs,
                    keyed_moves,
                    &mut new_pairs,
                );
                for &(child1, child2) in &matched_pairs {
                    if matching.match_for1(child1) == Some(child2) {
                        keyed_array_items.insert((child1, child2));
                    }
                }
            }
        }
    }
    new_pairs
}

fn register_keyed_pairs(
    tree1: &Tree,
    tree2: &Tree,
    matching: &mut Matching,
    matched_pairs: &[(usize, usize)],
    keyed_moves: &mut HashSet<(usize, usize)>,
    new_pairs: &mut Vec<(usize, usize)>,
) {
    let mut live_pairs: Vec<(usize, usize)> = Vec::new();
    for &(child1, child2) in matched_pairs {
        if matching.match_for1(child1) == Some(child2) {
            live_pairs.push((child1, child2));
        } else if !matching.matched1(child1)
            && !matching.matched2(child2)
            && matching.add(tree1, tree2, child1, child2)
        {
            live_pairs.push((child1, child2));
            new_pairs.push((child1, child2));
        }
    }
    // Minimal move set: keyed pairs outside the longest increasing
    // subsequence of sibling positions in tree2 are out of order. An
    // insertion shifts positions uniformly and keeps the order
    // increasing, so it yields no spurious moves.
    if live_pairs.len() < 2 {
        return;
    }
    let positions2: Vec<usize> = live_pairs
        .iter()
        .map(|(_, child2)| tree2.nodes[*child2].position)
        .collect();
    let keep = longest_increasing_flags(&positions2);
    for (index, pair) in live_pairs.iter().enumerate() {
        if !keep[index] {
            keyed_moves.insert(*pair);
        }
    }
}

/// Extracts the identity key of a JSON/YAML object node by following a
/// dotted field path (`id`, `metadata.name`) through `key` attributes to
/// a scalar `value` node. Returns `type:value` so an integer `1` and a
/// string `"1"` never collide.
fn object_identity_key(tree: &Tree, node: usize, path: &str) -> Option<String> {
    let mut current = node;
    if tree.nodes[current].label != "object" {
        return None;
    }
    let segments: Vec<&str> = path.split('.').collect();
    for (index, segment) in segments.iter().enumerate() {
        let is_last = index + 1 == segments.len();
        let child = tree.nodes[current]
            .children
            .iter()
            .copied()
            .find(|child| tree.nodes[*child].attribute("key") == Some(*segment))?;
        if is_last {
            if tree.nodes[child].label != "value" {
                return None;
            }
            let kind = tree.nodes[child].attribute("type").unwrap_or("");
            let value = tree.nodes[child].value.as_deref().unwrap_or("");
            return Some(format!("{kind}:{value}"));
        }
        if tree.nodes[child].label != "object" {
            return None;
        }
        current = child;
    }
    None
}

/// Patience-style LIS flags: `true` for indices kept in the longest
/// strictly increasing subsequence (deterministic, earliest-ending).
fn longest_increasing_flags(sequence: &[usize]) -> Vec<bool> {
    let length = sequence.len();
    let mut keep = vec![false; length];
    if length == 0 {
        return keep;
    }
    let mut tails: Vec<usize> = Vec::new(); // indices into sequence
    let mut predecessor: Vec<Option<usize>> = vec![None; length];
    for (index, &value) in sequence.iter().enumerate() {
        let position = tails.partition_point(|&tail| sequence[tail] < value);
        if position > 0 {
            predecessor[index] = Some(tails[position - 1]);
        }
        if position == tails.len() {
            tails.push(index);
        } else {
            tails[position] = index;
        }
    }
    let mut cursor = tails.last().copied();
    while let Some(index) = cursor {
        keep[index] = true;
        cursor = predecessor[index];
    }
    keep
}

// ---------------------------------------------------------------------------
// Phase 2: similarity matching
// ---------------------------------------------------------------------------

fn similarity_matching(
    tree1: &Tree,
    tree2: &Tree,
    _policy: &ResolvedPolicy,
    options: &MatcherOptions,
    matching: &mut Matching,
) {
    let threshold = options.similarity_threshold;
    if threshold.is_nan() || threshold >= 1.0 {
        // `similarity > threshold` with similarity <= 1.0 never holds.
        return;
    }
    let unmatched1: Vec<usize> = tree1
        .preorder()
        .into_iter()
        .filter(|id| !matching.matched1(*id))
        .collect();
    let unmatched2: Vec<usize> = tree2
        .preorder()
        .into_iter()
        .filter(|id| !matching.matched2(*id))
        .collect();

    let mut groups1: HashMap<usize, Vec<usize>> = HashMap::new();
    for &id in &unmatched1 {
        groups1
            .entry(tree1.nodes[id].loose_sig)
            .or_default()
            .push(id);
    }
    let mut group_order2: Vec<usize> = Vec::new();
    let mut groups2: HashMap<usize, Vec<usize>> = HashMap::new();
    for &id in &unmatched2 {
        let signature = tree2.nodes[id].loose_sig;
        if !groups2.contains_key(&signature) {
            group_order2.push(signature);
        }
        groups2.entry(signature).or_default().push(id);
    }

    for signature in group_order2 {
        let Some(nodes1) = groups1.get(&signature) else {
            continue;
        };
        let Some(nodes2) = groups2.get(&signature) else {
            continue;
        };
        if nodes1.is_empty() || nodes2.is_empty() {
            continue;
        }
        if nodes1.len().saturating_mul(nodes2.len()) <= LARGE_GROUP_PRODUCT {
            similarity_group_small(tree1, tree2, nodes1, nodes2, threshold, matching);
        } else {
            similarity_group_large(tree1, tree2, nodes1, nodes2, threshold, matching);
        }
    }
}

struct SimilarityContext<'a> {
    tree1: &'a Tree,
    tree2: &'a Tree,
    nodes1: &'a [usize],
    threshold: f64,
    ambiguous: bool,
    sets1: &'a [HashSet<String>],
    matching: &'a Matching,
}

/// Ruby `SimilarityMatcher#match_group` scoring loop over an explicit
/// candidate iterator (candidate indices into `nodes1`, ascending).
fn similarity_node2(
    ctx: &SimilarityContext<'_>,
    node2: usize,
    set2: &HashSet<String>,
    candidates: impl Iterator<Item = usize>,
) -> Option<(usize, f64)> {
    let tree1 = ctx.tree1;
    let tree2 = ctx.tree2;
    let nodes1 = ctx.nodes1;
    let threshold = ctx.threshold;
    let ambiguous = ctx.ambiguous;
    let sets1 = ctx.sets1;
    let matching = ctx.matching;
    if matching.matched2(node2) {
        return None;
    }
    let ws2 = is_whitespace_sensitive_tag(&tree2.nodes[node2].label);
    let mut best: Option<(usize, f64)> = None;
    let mut best_similarity = threshold;
    for candidate_index in candidates {
        let node1 = nodes1[candidate_index];
        if matching.matched1(node1) {
            continue;
        }
        if (is_whitespace_sensitive_tag(&tree1.nodes[node1].label) || ws2)
            && tree1.nodes[node1].value != tree2.nodes[node2].value
        {
            continue;
        }
        let mut similarity = jaccard(&sets1[candidate_index], set2);
        if similarity >= threshold && ambiguous && !tree1.nodes[node1].attributes.is_empty() {
            let attr_diff = attribute_difference(&tree1.nodes[node1], &tree2.nodes[node2]);
            if attr_diff > 0.0 {
                similarity *= 1.0 - attr_diff;
            }
        }
        if similarity > best_similarity {
            best_similarity = similarity;
            best = Some((candidate_index, similarity));
            if similarity >= 1.0 {
                break;
            }
        }
    }
    best
}

fn similarity_group_small(
    tree1: &Tree,
    tree2: &Tree,
    nodes1: &[usize],
    nodes2: &[usize],
    threshold: f64,
    matching: &mut Matching,
) {
    let ambiguous = nodes1.len() > 1;
    let sets1: Vec<HashSet<String>> = nodes1
        .iter()
        .map(|&node| content_tokens(tree1, node))
        .collect();
    let context = SimilarityContext {
        tree1,
        tree2,
        nodes1,
        threshold,
        ambiguous,
        sets1: &sets1,
        matching,
    };
    let mut matches: Vec<(usize, usize, f64)> = Vec::new();
    for &node2 in nodes2 {
        let set2 = content_tokens(tree2, node2);
        if let Some((index, similarity)) = similarity_node2(&context, node2, &set2, 0..nodes1.len())
        {
            matches.push((index, node2, similarity));
        }
    }
    // Ruby `matches.sort_by! { -similarity }` — stable by collection
    // order on ties.
    matches.sort_by(|left, right| right.2.partial_cmp(&left.2).unwrap_or(Ordering::Equal));
    for (index, node2, _) in matches {
        let node1 = nodes1[index];
        if matching.matched1(node1) || matching.matched2(node2) {
            continue;
        }
        matching.add(tree1, tree2, node1, node2);
    }
}

fn similarity_group_large(
    tree1: &Tree,
    tree2: &Tree,
    nodes1: &[usize],
    nodes2: &[usize],
    threshold: f64,
    matching: &mut Matching,
) {
    let ambiguous = nodes1.len() > 1;
    // Intern content-set tokens within the group.
    let mut token_ids: HashMap<String, u32> = HashMap::new();
    let mut intern = |tokens: HashSet<String>| -> Vec<u32> {
        let mut ids: Vec<u32> = tokens
            .into_iter()
            .map(|token| {
                let next = token_ids.len() as u32;
                *token_ids.entry(token).or_insert(next)
            })
            .collect();
        ids.sort_unstable();
        ids
    };
    let mut sets1_ids: Vec<Vec<u32>> = Vec::with_capacity(nodes1.len());
    let mut sets2_ids: Vec<Vec<u32>> = Vec::with_capacity(nodes2.len());
    for &node in nodes1 {
        sets1_ids.push(intern(content_tokens(tree1, node)));
    }
    for &node in nodes2 {
        sets2_ids.push(intern(content_tokens(tree2, node)));
    }
    let token_count = token_ids.len();
    let mut postings: Vec<Vec<usize>> = vec![Vec::new(); token_count];
    for (index, tokens) in sets1_ids.iter().enumerate() {
        for &token in tokens {
            postings[token as usize].push(index);
        }
    }
    let sets1: Vec<HashSet<String>> = nodes1
        .iter()
        .map(|&node| content_tokens(tree1, node))
        .collect();
    let context = SimilarityContext {
        tree1,
        tree2,
        nodes1,
        threshold,
        ambiguous,
        sets1: &sets1,
        matching,
    };
    let mut matches: Vec<(usize, usize, f64)> = Vec::new();
    for (node2_index, &node2) in nodes2.iter().enumerate() {
        if matching.matched2(node2) {
            continue;
        }
        let tokens2 = &sets2_ids[node2_index];
        let n = tokens2.len();
        if n == 0 {
            continue;
        }
        // Probe count: any set B with Jaccard(A, B) > t shares at least
        // floor(t*n)+1 tokens with A, so it must hit a probe subset of
        // size n - floor(t*n).
        let floor_tn = (threshold * n as f64).floor() as usize;
        let probe_count = n.saturating_sub(floor_tn);
        if probe_count == 0 {
            continue;
        }
        let mut probe: Vec<u32> = tokens2.clone();
        probe.sort_by_key(|token| (postings[*token as usize].len(), *token));
        probe.truncate(probe_count);
        // Lazy ascending merge of the probe posting lists.
        let mut heap: BinaryHeap<std::cmp::Reverse<(usize, usize, usize)>> = BinaryHeap::new();
        for (list_index, token) in probe.iter().enumerate() {
            let list = &postings[*token as usize];
            if let Some(&first) = list.first() {
                heap.push(std::cmp::Reverse((first, list_index, 0)));
            }
        }
        let mut last_index: Option<usize> = None;
        let candidate_stream = std::iter::from_fn(|| loop {
            let std::cmp::Reverse((index, list_index, position)) = heap.pop()?;
            let token = probe[list_index];
            let list = &postings[token as usize];
            if position + 1 < list.len() {
                heap.push(std::cmp::Reverse((
                    list[position + 1],
                    list_index,
                    position + 1,
                )));
            }
            if last_index == Some(index) {
                continue;
            }
            last_index = Some(index);
            return Some(index);
        });
        let set2 = content_tokens(tree2, node2);
        if let Some((index, similarity)) =
            similarity_node2(&context, node2, &set2, candidate_stream)
        {
            matches.push((index, node2, similarity));
        }
    }
    matches.sort_by(|left, right| right.2.partial_cmp(&left.2).unwrap_or(Ordering::Equal));
    for (index, node2, _) in matches {
        let node1 = nodes1[index];
        if matching.matched1(node1) || matching.matched2(node2) {
            continue;
        }
        matching.add(tree1, tree2, node1, node2);
    }
}

// ---------------------------------------------------------------------------
// Phase 2b: anchor child alignment (LCS)
// ---------------------------------------------------------------------------

fn lcs_align(
    tree1: &Tree,
    tree2: &Tree,
    matching: &mut Matching,
    processed: &mut HashSet<(usize, usize)>,
) {
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    for &pair in &matching.pairs {
        if processed.insert(pair) {
            queue.push_back(pair);
        }
    }
    while let Some((node1, node2)) = queue.pop_front() {
        let left: Vec<usize> = tree1.nodes[node1]
            .children
            .iter()
            .copied()
            .filter(|child| !matching.matched1(*child))
            .collect();
        let right: Vec<usize> = tree2.nodes[node2]
            .children
            .iter()
            .copied()
            .filter(|child| !matching.matched2(*child))
            .collect();
        if left.is_empty() || right.is_empty() {
            continue;
        }
        let mut positions: HashMap<u128, VecDeque<usize>> = HashMap::new();
        for (index, &child) in right.iter().enumerate() {
            positions
                .entry(tree2.nodes[child].tree_hash)
                .or_default()
                .push_back(index);
        }
        let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
        for &child1 in &left {
            if let Some(queue) = positions.get_mut(&tree1.nodes[child1].tree_hash) {
                if let Some(index2) = queue.pop_front() {
                    candidates.push((index2, child1, right[index2]));
                }
            }
        }
        if candidates.is_empty() {
            continue;
        }
        let sequence: Vec<usize> = candidates.iter().map(|(index2, _, _)| *index2).collect();
        let keep = longest_increasing_flags(&sequence);
        for (index, (_, child1, child2)) in candidates.into_iter().enumerate() {
            if !keep[index] {
                continue;
            }
            if matching.add(tree1, tree2, child1, child2) {
                let pair = (child1, child2);
                if processed.insert(pair) {
                    queue.push_back(pair);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 2d: hash-identity move matching (opt-in)
// ---------------------------------------------------------------------------

fn move_matching(
    tree1: &Tree,
    tree2: &Tree,
    matching: &mut Matching,
    move_roots: &mut HashSet<(usize, usize)>,
) {
    // Group unmatched nodes by subtree hash; pair identical subtrees
    // whose parents do not correspond (a cross-parent move). Descendants
    // of a moved subtree follow their moved parent.
    let mut right_by_hash: HashMap<u128, VecDeque<usize>> = HashMap::new();
    for id in tree2.preorder() {
        if !matching.matched2(id) {
            right_by_hash
                .entry(tree2.nodes[id].tree_hash)
                .or_default()
                .push_back(id);
        }
    }
    let mut move_phase: HashSet<(usize, usize)> = HashSet::new();
    for id in tree1.preorder() {
        if matching.matched1(id) {
            continue;
        }
        let Some(queue) = right_by_hash.get_mut(&tree1.nodes[id].tree_hash) else {
            continue;
        };
        let mut candidate = None;
        while let Some(other) = queue.pop_front() {
            if matching.matched2(other) {
                continue;
            }
            candidate = Some(other);
            break;
        }
        let Some(other) = candidate else {
            continue;
        };
        let parents_correspond = match (tree1.nodes[id].parent, tree2.nodes[other].parent) {
            (Some(left), Some(right)) => matching.match_for1(left) == Some(right),
            (None, None) => true,
            _ => false,
        };
        let parent_moved = match (tree1.nodes[id].parent, tree2.nodes[other].parent) {
            (Some(left), Some(right)) => {
                move_phase.contains(&(left, right)) || move_roots.contains(&(left, right))
            }
            _ => false,
        };
        if parents_correspond && !parent_moved {
            // Same-parent leftovers fall to similarity/propagation with
            // Ruby-compatible ordering.
            continue;
        }
        if matching.add_relaxed(tree1, tree2, id, other) {
            move_phase.insert((id, other));
            if !parents_correspond {
                move_roots.insert((id, other));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 3: structural propagation
// ---------------------------------------------------------------------------

fn propagate(tree1: &Tree, tree2: &Tree, matching: &mut Matching) {
    // Bottom-up: match parents of matched children.
    let snapshot: Vec<(usize, usize)> = matching.pairs.clone();
    for &(node1, node2) in snapshot.iter().rev() {
        let (Some(parent1), Some(parent2)) = (tree1.nodes[node1].parent, tree2.nodes[node2].parent)
        else {
            continue;
        };
        if matching.matched1(parent1) || matching.matched2(parent2) {
            continue;
        }
        if !parents_compatible(tree1, tree2, matching, parent1, parent2) {
            continue;
        }
        matching.add(tree1, tree2, parent1, parent2);
    }

    // Top-down: match children with unique labels.
    let snapshot: Vec<(usize, usize)> = matching.pairs.clone();
    for (node1, node2) in snapshot {
        let unmatched1: Vec<usize> = tree1.nodes[node1]
            .children
            .iter()
            .copied()
            .filter(|child| !matching.matched1(*child))
            .collect();
        let unmatched2: Vec<usize> = tree2.nodes[node2]
            .children
            .iter()
            .copied()
            .filter(|child| !matching.matched2(*child))
            .collect();
        if unmatched1.is_empty() || unmatched2.is_empty() {
            continue;
        }
        let mut by_label1: Vec<(String, Vec<usize>)> = Vec::new();
        for child in unmatched1 {
            let label = tree1.nodes[child].label.clone();
            if let Some(entry) = by_label1.iter_mut().find(|(name, _)| *name == label) {
                entry.1.push(child);
            } else {
                by_label1.push((label, vec![child]));
            }
        }
        let mut by_label2: Vec<(String, Vec<usize>)> = Vec::new();
        for child in unmatched2 {
            let label = tree2.nodes[child].label.clone();
            if let Some(entry) = by_label2.iter_mut().find(|(name, _)| *name == label) {
                entry.1.push(child);
            } else {
                by_label2.push((label, vec![child]));
            }
        }
        for (label1, nodes1) in &by_label1 {
            if nodes1.len() != 1 {
                continue;
            }
            let Some((_, nodes2)) = by_label2.iter().find(|(label2, _)| label2 == label1) else {
                continue;
            };
            if nodes2.len() != 1 {
                continue;
            }
            let child1 = nodes1[0];
            let child2 = nodes2[0];
            if (is_whitespace_sensitive_tag(&tree1.nodes[child1].label)
                || is_whitespace_sensitive_tag(&tree2.nodes[child2].label))
                && tree1.nodes[child1].value != tree2.nodes[child2].value
            {
                continue;
            }
            matching.add(tree1, tree2, child1, child2);
        }
    }
}

fn parents_compatible(
    tree1: &Tree,
    tree2: &Tree,
    matching: &Matching,
    parent1: usize,
    parent2: usize,
) -> bool {
    if tree1.nodes[parent1].label != tree2.nodes[parent2].label {
        return false;
    }
    let attr_similarity = 1.0 - attribute_difference(&tree1.nodes[parent1], &tree2.nodes[parent2]);
    if attr_similarity < 0.5 {
        return false;
    }
    let matched_children: Vec<usize> = tree1.nodes[parent1]
        .children
        .iter()
        .copied()
        .filter(|child| matching.matched1(*child))
        .collect();
    if matched_children.is_empty() {
        return false;
    }
    matched_children.iter().all(|child| {
        matching
            .match_for1(*child)
            .is_some_and(|other| tree2.nodes[parent2].children.contains(&other))
    })
}

// ---------------------------------------------------------------------------
// Phase 4: rename detection (opt-in)
// ---------------------------------------------------------------------------

fn rename_matching(tree1: &Tree, tree2: &Tree, options: &MatcherOptions, matching: &mut Matching) {
    let threshold = options.rename_threshold;
    let snapshot: Vec<(usize, usize)> = matching.pairs.clone();
    for (node1, node2) in snapshot {
        let left: Vec<usize> = tree1.nodes[node1]
            .children
            .iter()
            .copied()
            .filter(|child| !matching.matched1(*child))
            .collect();
        let right: Vec<usize> = tree2.nodes[node2]
            .children
            .iter()
            .copied()
            .filter(|child| !matching.matched2(*child))
            .collect();
        if left.is_empty() || right.is_empty() {
            continue;
        }
        let sets_left: Vec<HashSet<String>> = left
            .iter()
            .map(|&child| content_tokens_without_label(tree1, child))
            .collect();
        let sets_right: Vec<HashSet<String>> = right
            .iter()
            .map(|&child| content_tokens_without_label(tree2, child))
            .collect();
        let mut matches: Vec<(usize, usize, f64)> = Vec::new();
        for (right_index, &child2) in right.iter().enumerate() {
            let mut best: Option<(usize, f64)> = None;
            let mut best_similarity = threshold;
            for (left_index, &child1) in left.iter().enumerate() {
                if matching.matched1(child1) {
                    continue;
                }
                if tree1.nodes[child1].label == tree2.nodes[child2].label {
                    continue;
                }
                let similarity = jaccard(&sets_left[left_index], &sets_right[right_index]);
                if similarity > best_similarity {
                    best_similarity = similarity;
                    best = Some((left_index, similarity));
                }
            }
            if let Some((left_index, similarity)) = best {
                matches.push((left_index, right_index, similarity));
            }
        }
        matches.sort_by(|left_match, right_match| {
            right_match
                .2
                .partial_cmp(&left_match.2)
                .unwrap_or(Ordering::Equal)
        });
        for (left_index, right_index, _) in matches {
            let child1 = left[left_index];
            let child2 = right[right_index];
            if matching.matched1(child1) || matching.matched2(child2) {
                continue;
            }
            matching.add(tree1, tree2, child1, child2);
        }
    }
}

// ---------------------------------------------------------------------------
// Operation detector text equivalence
// ---------------------------------------------------------------------------

/// `OperationDetector#text_equivalent?`: whitespace-sensitive contexts
/// require raw equality; otherwise whitespace-normalized equality, with
/// `strict` retaining raw equality and `normalize` accepting
/// normalized equality.
pub(crate) fn text_equivalent_operation(
    text1: Option<&str>,
    text2: Option<&str>,
    whitespace_sensitive: bool,
    mode: TextBehavior,
) -> bool {
    let empty1 = text1.is_none_or(str::is_empty);
    let empty2 = text2.is_none_or(str::is_empty);
    if empty1 && empty2 {
        return true;
    }
    if empty1 || empty2 {
        return false;
    }
    let text1 = text1.unwrap_or("");
    let text2 = text2.unwrap_or("");
    if whitespace_sensitive {
        return text1 == text2;
    }
    let norm1 = normalize_text_ruby(text1);
    let norm2 = normalize_text_ruby(text2);
    if norm1.is_empty() && norm2.is_empty() {
        return true;
    }
    match mode {
        TextBehavior::Strict => text1 == text2,
        TextBehavior::Normalize => norm1 == norm2,
    }
}
