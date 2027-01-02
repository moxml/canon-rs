//! Semantic tree diff — the near-linear port of Ruby canon's
//! `Canon::TreeDiff` lane.
//!
//! Ruby canon ships two distinct comparison algorithms (`CLAUDE.md`,
//! "Two Comparison Algorithms — Distinct by Design"): the default DOM
//! comparator and the semantic signature-based tree diff producing
//! INSERT / DELETE / UPDATE / MOVE operations. This module is the
//! Rust runtime's semantic lane.
//!
//! # Pipeline
//!
//! 1. Parse to a semantic tree ([`tree`] adapters mirroring
//!    `XMLAdapter`, `HTMLAdapter`, `JSONAdapter`, `YAMLAdapter`).
//! 2. Match ([`matcher`]): bottom-up Merkle subtree-hash anchors and
//!    interned signatures, optional keyed alignment (`match_by`),
//!    similarity matching with a near-linear probe for large groups,
//!    LCS anchor child alignment, structural propagation, and opt-in
//!    hash-identity move and rename matching.
//! 3. Detect operations and convert them to DiffNodes ([`operations`])
//!    with Ruby's dimensions, reasons, paths, serialization and
//!    normative classification.
//!
//! # Example
//!
//! ```rust
//! use canon_rs::{semantic_diff, Format, OperationType, SemanticDiffOptions};
//!
//! let result = semantic_diff(
//!     Format::Xml,
//!     "<root><child>old</child></root>",
//!     "<root><child>new</child></root>",
//! )?;
//! assert!(!result.equivalent);
//! assert_eq!(result.operations.len(), 1);
//! assert_eq!(result.operations[0].kind, OperationType::Update);
//! assert_eq!(result.differences[0].dimension, "text_content");
//! assert_eq!(
//!     result.differences[0].path.as_deref(),
//!     Some("/root[0]/child[0]/child/text()[0]")
//! );
//! # Ok::<(), canon_rs::Error>(())
//! ```
//!
//! # Match-shape and result JSON
//!
//! [`SemanticDiffResult::to_json`] emits a JSON object with the Ruby
//! semantic result fields: `format`, `algorithm` (`"semantic"`),
//! `profile`, `profile_definition`, `equivalent`, `summary`,
//! `differences` (Ruby `DiffNode` serializable fields: `path`,
//! `dimension`, `reason`, `normative`, `serialized_before`,
//! `serialized_after`, `attributes_before`, `attributes_after`),
//! `operations` (Ruby `Operation` metadata), `statistics` (Ruby
//! `tree_diff_statistics` keys), `matches` (the matching pair list:
//! `a`, `b`, `a_label`, `b_label` using `TreeNode#xpath` paths), and
//! `matcher` (canon-rs's extra phase counters).
//!
//! # Ruby-parity ledger
//!
//! The matcher reproduces Ruby 0.3.149's operation output on the
//! shared `semantic_diff` corpus. Deliberate differences, all opt-in
//! or behaviour notes:
//!
//! * `match_by` (keyed alignment), `move_matching` (hash-identity
//!   moves) and `rename_detection` (label changes matched by content)
//!   are canon-rs extensions requested by moxml/canon#443/#450. Ruby
//!   0.3.149 has no keyed matching and reports moves/renames as
//!   delete+insert; the options default to off so the default lane
//!   stays Ruby-compatible.
//! * `hash_matching` / `similarity_matching` / `propagation` actually
//!   disable their phases here; in Ruby 0.3.149 the integrator passes
//!   `hash_matching:` keys that `UniversalMatcher` ignores, so the
//!   phases always run.
//! * `OperationConverterHelpers::PostProcessor.detect_attribute_order_diffs`
//!   is inert on Ruby's Moxml/Canon engine (it only accepts Nokogiri
//!   backend nodes); canon-rs holds no Nokogiri nodes and does not
//!   reclassify attribute-order pairs.
//! * Merge/split operation conversion keeps Ruby's `OperationConverter`
//!   lookup keys (`operation[:nodes]`, `operation[:result]`,
//!   `operation[:node]`, `operation[:results]`), so converted
//!   merge/split DiffNodes carry null nodes and the zero-count reason
//!   ("merged 0 nodes" / "split into 0 nodes"); the operation records
//!   themselves carry the source/target nodes.
//! * The matcher emits its extra phase counters (`keyed_matches`,
//!   `lcs_matches`, `move_matches`, `rename_matches`) separately; the
//!   Ruby `statistics` keys keep the Ruby semantics (per-phase match
//!   counts for the phases Ruby has).

mod matcher;
mod operations;
mod tree;

use std::collections::HashSet;

use crate::compare::{CommentsBehavior, CustomMatchOptions, Profile};
use crate::error::{Error, Result};
use crate::format::Format;
use crate::json::{JsonNumber, JsonValue};

pub use operations::{
    AttributeChange, AttributeOrderChange, LabelChange, OperationType, SemanticChanges,
    SemanticDifference, SemanticNode, SemanticOperation, ValueChange,
};

use matcher::{
    match_trees, resolve_policy, KeySpec, MatcherOptions, MatchingStats, ResolvedPolicy,
};
use operations::detect_and_convert;
use tree::{build_tree, filter_comments, Tree};

/// Identity-keyed matching specification (`match_by`).
///
/// * XML/HTML — [`MatchBy::Attribute`] names the identity attribute
///   (`id`, `xml:id`, `name`, `key`). `@` prefix is accepted and
///   stripped.
/// * JSON/YAML — [`MatchBy::Key`] names a field path inside array
///   object items (`id`, `name`, `metadata.name`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MatchBy {
    /// XML/HTML element attribute identity key.
    Attribute(String),
    /// JSON/YAML object field-path identity key.
    Key(String),
}

impl MatchBy {
    /// XML/HTML attribute identity key (accepts `@id` or `id`).
    #[must_use]
    pub fn attribute(name: impl AsRef<str>) -> Self {
        MatchBy::Attribute(name.as_ref().trim_start_matches('@').to_string())
    }

    /// JSON/YAML object field-path identity key.
    #[must_use]
    pub fn key(path: impl AsRef<str>) -> Self {
        MatchBy::Key(path.as_ref().trim_start_matches('@').to_string())
    }

    /// Parses a match-by specification for `format`: XML/HTML formats
    /// take an attribute name, JSON/YAML take a field path.
    #[must_use]
    pub fn parse(format: Format, spec: &str) -> Self {
        match format {
            Format::Xml | Format::Html | Format::Html4 | Format::Html5 => MatchBy::attribute(spec),
            Format::Json | Format::Yaml | Format::Toml | Format::String => MatchBy::key(spec),
        }
    }

    fn lowered(&self) -> KeySpec {
        match self {
            MatchBy::Attribute(name) => KeySpec::Attribute(name.clone()),
            MatchBy::Key(path) => KeySpec::FieldPath(path.clone()),
        }
    }
}

/// Options controlling the semantic tree diff.
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticDiffOptions {
    /// Match profile (defaults to the format's Ruby defaults).
    pub profile: Profile,
    /// Custom per-dimension match options; takes precedence over
    /// `profile` for the format family.
    pub custom: Option<CustomMatchOptions>,
    /// Similarity threshold for the similarity matching phase
    /// (default `0.95`; requires similarity strictly greater).
    pub similarity_threshold: f64,
    /// Enable the exact-anchor hash matching phase (default `true`).
    pub hash_matching: bool,
    /// Enable the similarity matching phase (default `true`).
    pub similarity_matching: bool,
    /// Enable structural propagation (default `true`).
    pub propagation: bool,
    /// Identity-keyed matching (`match_by`; see [`MatchBy`]).
    pub match_by: Option<MatchBy>,
    /// Enable rename detection: unmatched children of matched parents
    /// with different labels and rename similarity above
    /// `rename_threshold` match and report an UPDATE with a label
    /// change. Off by default (Ruby reports renames as delete+insert).
    pub rename_detection: bool,
    /// Rename similarity threshold (default `0.9`).
    pub rename_threshold: f64,
    /// Enable hash-identity move matching: unmatched subtrees with
    /// identical Merkle hashes under different parents match and
    /// report a MOVE. Off by default (Ruby reports delete+insert).
    pub move_matching: bool,
    /// Node-count limit (`TreeDiffIntegrator` `max_node_count`, default
    /// `100_000`; `0` disables the check).
    pub max_node_count: usize,
}

impl Default for SemanticDiffOptions {
    fn default() -> Self {
        SemanticDiffOptions {
            profile: Profile::Default,
            custom: None,
            similarity_threshold: 0.95,
            hash_matching: true,
            similarity_matching: true,
            propagation: true,
            match_by: None,
            rename_detection: false,
            rename_threshold: 0.9,
            move_matching: false,
            max_node_count: 100_000,
        }
    }
}

impl SemanticDiffOptions {
    /// Options with a preset profile.
    #[must_use]
    pub fn with_profile(profile: Profile) -> Self {
        SemanticDiffOptions {
            profile,
            ..SemanticDiffOptions::default()
        }
    }

    /// Options with custom match options.
    #[must_use]
    pub fn with_custom(custom: CustomMatchOptions) -> Self {
        SemanticDiffOptions {
            custom: Some(custom),
            ..SemanticDiffOptions::default()
        }
    }

    /// Sets `match_by` from a format-appropriate specification.
    #[must_use]
    pub fn with_match_by(mut self, format: Format, spec: impl AsRef<str>) -> Self {
        self.match_by = Some(MatchBy::parse(format, spec.as_ref()));
        self
    }

    /// Enables rename detection.
    #[must_use]
    pub const fn with_rename_detection(mut self, enabled: bool) -> Self {
        self.rename_detection = enabled;
        self
    }

    /// Enables hash-identity move matching.
    #[must_use]
    pub const fn with_move_matching(mut self, enabled: bool) -> Self {
        self.move_matching = enabled;
        self
    }

    /// Sets the similarity threshold.
    #[must_use]
    pub const fn with_similarity_threshold(mut self, threshold: f64) -> Self {
        self.similarity_threshold = threshold;
        self
    }

    fn matcher_options(&self) -> MatcherOptions {
        MatcherOptions {
            similarity_threshold: self.similarity_threshold,
            hash_matching: self.hash_matching,
            similarity_matching: self.similarity_matching,
            propagation: self.propagation,
            rename_detection: self.rename_detection,
            rename_threshold: self.rename_threshold,
            move_matching: self.move_matching,
            key: self.match_by.as_ref().map(MatchBy::lowered),
        }
    }
}

/// Statistics of the matching run (Ruby `tree_diff_statistics`
/// shape plus canon-rs's extra phase counters).
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticStatistics {
    /// Nodes in the first tree.
    pub tree1_nodes: usize,
    /// Nodes in the second tree.
    pub tree2_nodes: usize,
    /// Matches produced by the exact-anchor hash matching phase.
    pub hash_matches: usize,
    /// Matches produced by the similarity matching phase.
    pub similarity_matches: usize,
    /// Matches produced by structural propagation.
    pub propagation_matches: usize,
    /// Matches added by keyed alignment (`match_by`).
    pub keyed_matches: usize,
    /// Matches added by LCS anchor child alignment.
    pub lcs_matches: usize,
    /// Matches added by hash-identity move matching.
    pub move_matches: usize,
    /// Matches added by rename detection.
    pub rename_matches: usize,
    /// Total matched pairs.
    pub total_matches: usize,
    /// `total_matches / tree1_nodes`.
    pub match_ratio_tree1: f64,
    /// `total_matches / tree2_nodes`.
    pub match_ratio_tree2: f64,
    /// Phase names executed, in order (Ruby
    /// `phases_executed`).
    pub phases_executed: Vec<&'static str>,
}

/// One matched node pair (the match shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticMatch {
    /// First-tree node path (`TreeNode#xpath`).
    pub a: String,
    /// Second-tree node path (`TreeNode#xpath`).
    pub b: String,
    /// First-tree node label.
    pub a_label: String,
    /// Second-tree node label.
    pub b_label: String,
}

/// Result of a semantic tree diff.
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticDiffResult {
    /// Compared format.
    pub format: Format,
    /// Match profile used.
    pub profile: Profile,
    /// Custom profile definition name, when supplied by a caller
    /// wrapper.
    pub profile_definition: Option<String>,
    /// True when no normative difference exists.
    pub equivalent: bool,
    /// DiffNodes produced from the operations.
    pub differences: Vec<SemanticDifference>,
    /// Detected semantic operations in Ruby's operation order.
    pub operations: Vec<SemanticOperation>,
    /// Matching statistics.
    pub statistics: SemanticStatistics,
    /// Matched pairs in insertion order.
    pub matches: Vec<SemanticMatch>,
}

impl SemanticDiffResult {
    /// True when the documents are semantically equivalent.
    #[must_use]
    pub fn is_equivalent(&self) -> bool {
        self.equivalent
    }

    /// Iterator over normative differences.
    pub fn normative_differences(&self) -> impl Iterator<Item = &SemanticDifference> {
        self.differences.iter().filter(|diff| diff.normative)
    }

    /// Iterator over informative differences.
    pub fn informative_differences(&self) -> impl Iterator<Item = &SemanticDifference> {
        self.differences.iter().filter(|diff| !diff.normative)
    }

    /// Iterator over operations of `kind`.
    pub fn operations_of(&self, kind: OperationType) -> impl Iterator<Item = &SemanticOperation> {
        self.operations.iter().filter(move |op| op.kind == kind)
    }

    /// One-line summary mirroring Ruby `ComparisonResult#summary`.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.equivalent {
            return "Equivalent".to_string();
        }
        let Some(diff) = self
            .normative_differences()
            .next()
            .or_else(|| self.informative_differences().next())
            .or_else(|| self.differences.first())
        else {
            return "Not equivalent".to_string();
        };
        format!("Not equivalent: {}", diff.summary())
    }

    /// The result as a [`JsonValue`] (see the module docs for the
    /// shape).
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let matcher_stats = vec![
            (
                "keyed_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(self.statistics.keyed_matches as i128)),
            ),
            (
                "lcs_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(self.statistics.lcs_matches as i128)),
            ),
            (
                "move_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(self.statistics.move_matches as i128)),
            ),
            (
                "rename_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(self.statistics.rename_matches as i128)),
            ),
        ];
        let root = vec![
            (
                "format".to_string(),
                JsonValue::String(self.format.as_str().to_string()),
            ),
            (
                "algorithm".to_string(),
                JsonValue::String("semantic".to_string()),
            ),
            (
                "profile".to_string(),
                JsonValue::String(self.profile.as_str().to_string()),
            ),
            (
                "profile_definition".to_string(),
                self.profile_definition
                    .as_ref()
                    .map_or(JsonValue::Null, |name| JsonValue::String(name.clone())),
            ),
            ("equivalent".to_string(), JsonValue::Bool(self.equivalent)),
            ("summary".to_string(), JsonValue::String(self.summary())),
            (
                "differences".to_string(),
                JsonValue::Array(self.differences.iter().map(difference_json).collect()),
            ),
            (
                "operations".to_string(),
                JsonValue::Array(self.operations.iter().map(operation_json).collect()),
            ),
            ("statistics".to_string(), self.statistics_json()),
            (
                "matches".to_string(),
                JsonValue::Array(self.matches.iter().map(match_json).collect()),
            ),
            ("matcher".to_string(), JsonValue::Object(matcher_stats)),
        ];
        JsonValue::Object(root)
    }

    /// Compact JSON text of [`SemanticDiffResult::to_json_value`].
    ///
    /// # Errors
    ///
    /// Returns a number-range error only if a statistic is non-finite.
    pub fn to_json(&self) -> Result<String> {
        crate::json::generate_compact(&self.to_json_value())
    }

    fn statistics_json(&self) -> JsonValue {
        let stats = &self.statistics;
        JsonValue::Object(vec![
            (
                "tree1_nodes".to_string(),
                JsonValue::Number(JsonNumber::Int(stats.tree1_nodes as i128)),
            ),
            (
                "tree2_nodes".to_string(),
                JsonValue::Number(JsonNumber::Int(stats.tree2_nodes as i128)),
            ),
            (
                "hash_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(stats.hash_matches as i128)),
            ),
            (
                "similarity_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(stats.similarity_matches as i128)),
            ),
            (
                "propagation_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(stats.propagation_matches as i128)),
            ),
            (
                "total_matches".to_string(),
                JsonValue::Number(JsonNumber::Int(stats.total_matches as i128)),
            ),
            (
                "match_ratio_tree1".to_string(),
                JsonValue::Number(JsonNumber::Float(stats.match_ratio_tree1)),
            ),
            (
                "match_ratio_tree2".to_string(),
                JsonValue::Number(JsonNumber::Float(stats.match_ratio_tree2)),
            ),
            (
                "phases_executed".to_string(),
                JsonValue::Array(
                    stats
                        .phases_executed
                        .iter()
                        .map(|phase| JsonValue::String((*phase).to_string()))
                        .collect(),
                ),
            ),
        ])
    }
}

fn attributes_json(attributes: &[(String, String)]) -> JsonValue {
    JsonValue::Object(
        attributes
            .iter()
            .map(|(key, value)| (key.clone(), JsonValue::String(value.clone())))
            .collect(),
    )
}

fn optional_string(value: &Option<String>) -> JsonValue {
    match value {
        Some(text) => JsonValue::String(text.clone()),
        None => JsonValue::Null,
    }
}

fn difference_json(difference: &SemanticDifference) -> JsonValue {
    JsonValue::Object(vec![
        ("path".to_string(), optional_string(&difference.path)),
        (
            "dimension".to_string(),
            JsonValue::String(difference.dimension.clone()),
        ),
        (
            "reason".to_string(),
            JsonValue::String(difference.reason.clone()),
        ),
        (
            "normative".to_string(),
            JsonValue::Bool(difference.normative),
        ),
        (
            "serialized_before".to_string(),
            optional_string(&difference.serialized_before),
        ),
        (
            "serialized_after".to_string(),
            optional_string(&difference.serialized_after),
        ),
        (
            "attributes_before".to_string(),
            difference
                .attributes_before
                .as_ref()
                .map_or(JsonValue::Null, |attrs| attributes_json(attrs)),
        ),
        (
            "attributes_after".to_string(),
            difference
                .attributes_after
                .as_ref()
                .map_or(JsonValue::Null, |attrs| attributes_json(attrs)),
        ),
    ])
}

fn node_json(node: &SemanticNode) -> JsonValue {
    JsonValue::Object(vec![
        ("label".to_string(), JsonValue::String(node.label.clone())),
        ("value".to_string(), optional_string(&node.value)),
        ("attributes".to_string(), attributes_json(&node.attributes)),
        ("path".to_string(), JsonValue::String(node.path.clone())),
    ])
}

fn optional_usize_json(value: Option<usize>) -> JsonValue {
    match value {
        Some(number) => JsonValue::Number(JsonNumber::Int(number as i128)),
        None => JsonValue::Null,
    }
}

fn changes_json(changes: &SemanticChanges) -> JsonValue {
    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    if let Some(change) = &changes.label {
        entries.push((
            "label".to_string(),
            JsonValue::Object(vec![
                ("old".to_string(), JsonValue::String(change.old.clone())),
                ("new".to_string(), JsonValue::String(change.new.clone())),
            ]),
        ));
    }
    if let Some(change) = &changes.value {
        entries.push((
            "value".to_string(),
            JsonValue::Object(vec![
                ("old".to_string(), optional_string(&change.old)),
                ("new".to_string(), optional_string(&change.new)),
            ]),
        ));
    }
    if let Some(change) = &changes.attributes {
        entries.push((
            "attributes".to_string(),
            JsonValue::Object(vec![
                ("old".to_string(), attributes_json(&change.old)),
                ("new".to_string(), attributes_json(&change.new)),
            ]),
        ));
    }
    if let Some(change) = &changes.attribute_order {
        entries.push((
            "attribute_order".to_string(),
            JsonValue::Object(vec![
                (
                    "old".to_string(),
                    JsonValue::Array(
                        change
                            .old
                            .iter()
                            .map(|key| JsonValue::String(key.clone()))
                            .collect(),
                    ),
                ),
                (
                    "new".to_string(),
                    JsonValue::Array(
                        change
                            .new
                            .iter()
                            .map(|key| JsonValue::String(key.clone()))
                            .collect(),
                    ),
                ),
            ]),
        ));
    }
    JsonValue::Object(entries)
}

fn operation_json(operation: &SemanticOperation) -> JsonValue {
    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    entries.push((
        "type".to_string(),
        JsonValue::String(operation.kind.as_str().to_string()),
    ));
    match operation.kind {
        OperationType::Insert | OperationType::Delete => {
            if let Some(node) = &operation.node {
                entries.push(("node".to_string(), node_json(node)));
            }
            if let Some(parent) = &operation.parent {
                entries.push(("parent".to_string(), node_json(parent)));
            }
            if let Some(position) = operation.position {
                entries.push(("position".to_string(), optional_usize_json(Some(position))));
            }
            if let Some(path) = &operation.path {
                entries.push(("path".to_string(), JsonValue::String(path.clone())));
            }
            if let Some(content) = &operation.content {
                entries.push(("content".to_string(), JsonValue::String(content.clone())));
            }
        }
        OperationType::Update => {
            if let Some(node1) = &operation.node1 {
                entries.push(("node1".to_string(), node_json(node1)));
            }
            if let Some(node2) = &operation.node2 {
                entries.push(("node2".to_string(), node_json(node2)));
            }
            if let Some(changes) = &operation.changes {
                entries.push(("changes".to_string(), changes_json(changes)));
            }
            if let Some(path) = &operation.path {
                entries.push(("path".to_string(), JsonValue::String(path.clone())));
            }
            if let Some(content) = &operation.old_content {
                entries.push((
                    "old_content".to_string(),
                    JsonValue::String(content.clone()),
                ));
            }
            if let Some(content) = &operation.new_content {
                entries.push((
                    "new_content".to_string(),
                    JsonValue::String(content.clone()),
                ));
            }
        }
        OperationType::Move => {
            if let Some(node1) = &operation.node1 {
                entries.push(("node1".to_string(), node_json(node1)));
            }
            if let Some(node2) = &operation.node2 {
                entries.push(("node2".to_string(), node_json(node2)));
            }
            if let Some(parent) = &operation.old_parent {
                entries.push(("old_parent".to_string(), node_json(parent)));
            }
            if let Some(parent) = &operation.new_parent {
                entries.push(("new_parent".to_string(), node_json(parent)));
            }
            if let Some(position) = operation.old_position {
                entries.push((
                    "old_position".to_string(),
                    optional_usize_json(Some(position)),
                ));
            }
            if let Some(position) = operation.new_position {
                entries.push((
                    "new_position".to_string(),
                    optional_usize_json(Some(position)),
                ));
            }
            if let Some(path) = &operation.old_path {
                entries.push(("old_path".to_string(), JsonValue::String(path.clone())));
            }
            if let Some(path) = &operation.new_path {
                entries.push(("new_path".to_string(), JsonValue::String(path.clone())));
            }
        }
        OperationType::Merge => {
            if !operation.source_nodes.is_empty() {
                entries.push((
                    "source_nodes".to_string(),
                    JsonValue::Array(operation.source_nodes.iter().map(node_json).collect()),
                ));
            }
            if let Some(node) = &operation.target_node {
                entries.push(("target_node".to_string(), node_json(node)));
            }
            if !operation.merged_from.is_empty() {
                entries.push((
                    "merged_from".to_string(),
                    JsonValue::Array(
                        operation
                            .merged_from
                            .iter()
                            .map(|label| JsonValue::String(label.clone()))
                            .collect(),
                    ),
                ));
            }
        }
        OperationType::Split => {
            if let Some(node) = &operation.source_node {
                entries.push(("source_node".to_string(), node_json(node)));
            }
            if !operation.target_nodes.is_empty() {
                entries.push((
                    "target_nodes".to_string(),
                    JsonValue::Array(operation.target_nodes.iter().map(node_json).collect()),
                ));
            }
            if !operation.split_into.is_empty() {
                entries.push((
                    "split_into".to_string(),
                    JsonValue::Array(
                        operation
                            .split_into
                            .iter()
                            .map(|label| JsonValue::String(label.clone()))
                            .collect(),
                    ),
                ));
            }
        }
        OperationType::Upgrade | OperationType::Downgrade => {
            if let Some(node1) = &operation.node1 {
                entries.push(("node1".to_string(), node_json(node1)));
            }
            if let Some(node2) = &operation.node2 {
                entries.push(("node2".to_string(), node_json(node2)));
            }
            if let Some(depth) = operation.from_depth {
                entries.push(("from_depth".to_string(), optional_usize_json(Some(depth))));
            }
            if let Some(depth) = operation.to_depth {
                entries.push(("to_depth".to_string(), optional_usize_json(Some(depth))));
            }
            if let Some(delta) = operation.promoted_by {
                entries.push(("promoted_by".to_string(), optional_usize_json(Some(delta))));
            }
            if let Some(delta) = operation.demoted_by {
                entries.push(("demoted_by".to_string(), optional_usize_json(Some(delta))));
            }
        }
    }
    JsonValue::Object(entries)
}

fn match_json(pair: &SemanticMatch) -> JsonValue {
    JsonValue::Object(vec![
        ("a".to_string(), JsonValue::String(pair.a.clone())),
        ("b".to_string(), JsonValue::String(pair.b.clone())),
        (
            "a_label".to_string(),
            JsonValue::String(pair.a_label.clone()),
        ),
        (
            "b_label".to_string(),
            JsonValue::String(pair.b_label.clone()),
        ),
    ])
}

/// Semantic tree diff with default options.
///
/// # Errors
///
/// Returns parse errors, [`Error::UnsupportedProfile`] for profiles the
/// format does not define, or [`Error::SizeLimitExceeded`] when the
/// node-count limit is exceeded.
pub fn semantic_diff(format: Format, first: &str, second: &str) -> Result<SemanticDiffResult> {
    semantic_diff_with_options(format, first, second, &SemanticDiffOptions::default())
}

/// Semantic tree diff with explicit options.
///
/// # Errors
///
/// Returns parse errors, [`Error::UnsupportedProfile`] for profiles the
/// format does not define, or [`Error::SizeLimitExceeded`] when the
/// node-count limit is exceeded.
pub fn semantic_diff_with_options(
    format: Format,
    first: &str,
    second: &str,
    options: &SemanticDiffOptions,
) -> Result<SemanticDiffResult> {
    let policy = resolve_policy(format, options.profile, options.custom)?;
    if format == Format::String {
        return Err(Error::UnsupportedFormat(
            "string has no semantic tree (no element structure)".to_string(),
        ));
    }
    #[cfg(target_arch = "wasm32")]
    if format == Format::Yaml {
        return Err(crate::yaml_unavailable_in_wasm());
    }
    #[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
    if format == Format::Toml {
        return Err(crate::toml_unavailable_in_wasm());
    }

    let (source_a, source_b) = if policy.canonicalize_first {
        (
            crate::xml::canonicalize(first, false)?,
            crate::xml::canonicalize(second, false)?,
        )
    } else {
        (first.to_string(), second.to_string())
    };

    let mut tree1 = build_tree(format, &source_a)?;
    let mut tree2 = build_tree(format, &source_b)?;

    if policy.comments == CommentsBehavior::Ignore {
        filter_comments(&mut tree1);
        filter_comments(&mut tree2);
    }

    if options.max_node_count > 0 {
        for tree in [&tree1, &tree2] {
            let count = tree.nodes.len();
            if count > options.max_node_count {
                return Err(Error::SizeLimitExceeded {
                    kind: "node_count".to_string(),
                    actual: count,
                    limit: options.max_node_count,
                });
            }
        }
    }

    Ok(run_diff(format, options, &policy, &mut tree1, &mut tree2))
}

fn run_diff(
    format: Format,
    options: &SemanticDiffOptions,
    policy: &ResolvedPolicy,
    tree1: &mut Tree,
    tree2: &mut Tree,
) -> SemanticDiffResult {
    let matcher_options = options.matcher_options();
    let mut keyed_moves: HashSet<(usize, usize)> = HashSet::new();
    let mut keyed_array_items: HashSet<(usize, usize)> = HashSet::new();
    let outcome = match_trees(
        tree1,
        tree2,
        policy,
        &matcher_options,
        &mut keyed_moves,
        &mut keyed_array_items,
    );
    let batch = detect_and_convert(
        tree1,
        tree2,
        &outcome.matching,
        policy,
        &outcome.keyed_moves,
        &outcome.keyed_array_items,
    );
    let equivalent = batch
        .differences
        .iter()
        .all(|difference| !difference.normative);
    let matches: Vec<SemanticMatch> = outcome
        .matching
        .pairs
        .iter()
        .map(|&(node1, node2)| SemanticMatch {
            a: tree1.nodes[node1].xpath.clone(),
            b: tree2.nodes[node2].xpath.clone(),
            a_label: tree1.nodes[node1].label.clone(),
            b_label: tree2.nodes[node2].label.clone(),
        })
        .collect();
    let stats: MatchingStats = outcome.stats;
    SemanticDiffResult {
        format,
        profile: options.profile,
        profile_definition: None,
        equivalent,
        differences: batch.differences,
        operations: batch.operations,
        statistics: SemanticStatistics {
            tree1_nodes: stats.tree1_nodes,
            tree2_nodes: stats.tree2_nodes,
            hash_matches: stats.hash_matches,
            similarity_matches: stats.similarity_matches,
            propagation_matches: stats.propagation_matches,
            keyed_matches: stats.keyed_matches,
            lcs_matches: stats.lcs_matches,
            move_matches: stats.move_matches,
            rename_matches: stats.rename_matches,
            total_matches: stats.total_matches,
            match_ratio_tree1: stats.match_ratio_tree1,
            match_ratio_tree2: stats.match_ratio_tree2,
            phases_executed: stats.phases_executed,
        },
        matches,
    }
}

/// Semantic tree diff as compact JSON text (the Ruby semantic result
/// shape; see the module docs).
///
/// # Errors
///
/// Same as [`semantic_diff`].
pub fn semantic_diff_json(format: Format, first: &str, second: &str) -> Result<String> {
    semantic_diff_json_with_options(format, first, second, &SemanticDiffOptions::default())
}

/// Semantic tree diff as compact JSON text with explicit options.
///
/// # Errors
///
/// Same as [`semantic_diff_with_options`].
pub fn semantic_diff_json_with_options(
    format: Format,
    first: &str,
    second: &str,
    options: &SemanticDiffOptions,
) -> Result<String> {
    semantic_diff_with_options(format, first, second, options)?.to_json()
}

/// True when the documents are semantically equivalent under default
/// options.
///
/// # Errors
///
/// Same as [`semantic_diff`].
pub fn semantic_equivalent(format: Format, first: &str, second: &str) -> Result<bool> {
    semantic_equivalent_with_options(format, first, second, &SemanticDiffOptions::default())
}

/// True when the documents are semantically equivalent under `options`.
///
/// # Errors
///
/// Same as [`semantic_diff_with_options`].
pub fn semantic_equivalent_with_options(
    format: Format,
    first: &str,
    second: &str,
    options: &SemanticDiffOptions,
) -> Result<bool> {
    Ok(semantic_diff_with_options(format, first, second, options)?.equivalent)
}
