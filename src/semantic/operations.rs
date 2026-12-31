//! Semantic operation detection and DiffNode conversion.
//!
//! Ports `Canon::TreeDiff::Operations::OperationDetector`,
//! `Canon::TreeDiff::OperationConverter` and the
//! `OperationConverterHelpers` (`MetadataEnricher`, `ReasonBuilder`,
//! `UpdateChangeHandler`) over the arena tree.

use std::collections::{HashMap, HashSet};

use crate::compare::AttributeOrder;

use crate::semantic::matcher::{text_equivalent_operation, Matching, ResolvedPolicy};
use crate::semantic::tree::Tree;

type AttributePairs = Vec<(String, String)>;
type ParentGroups = Vec<(Option<usize>, Vec<(usize, usize)>)>;

/// The eight semantic operation types (Ruby `Operation::TYPES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationType {
    /// A node present only in the second document.
    Insert,
    /// A node present only in the first document.
    Delete,
    /// A matched node whose content, attributes, or label changed.
    Update,
    /// A matched node whose position or parent changed.
    Move,
    /// Multiple sibling nodes combined into one.
    Merge,
    /// One node divided into multiple nodes.
    Split,
    /// A node promoted to a shallower depth.
    Upgrade,
    /// A node demoted to a deeper depth.
    Downgrade,
}

impl OperationType {
    /// Ruby operation type name (`insert`, `delete`, `update`, `move`,
    /// `merge`, `split`, `upgrade`, `downgrade`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            OperationType::Insert => "insert",
            OperationType::Delete => "delete",
            OperationType::Update => "update",
            OperationType::Move => "move",
            OperationType::Merge => "merge",
            OperationType::Split => "split",
            OperationType::Upgrade => "upgrade",
            OperationType::Downgrade => "downgrade",
        }
    }
}

/// A node summary in an operation (Ruby `TreeNode` projection:
/// `label`, `value`, `attributes`, `path` = `TreeNode#xpath`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticNode {
    /// Node label (element name, `text`, `comment`, `object`, `value`,
    /// ...).
    pub label: String,
    /// Text/value content when the node carries one.
    pub value: Option<String>,
    /// Attributes in document/model order.
    pub attributes: Vec<(String, String)>,
    /// `TreeNode#xpath` path (one-based sibling ordinals).
    pub path: String,
}

/// A label change (`old` → `new`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelChange {
    /// Previous element label.
    pub old: String,
    /// New element label.
    pub new: String,
}

/// A text/value change (`old` → `new`; absent values are `None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueChange {
    /// Previous value.
    pub old: Option<String>,
    /// New value.
    pub new: Option<String>,
}

/// An attribute value change (full attribute maps before/after).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeChange {
    /// Attributes before the change.
    pub old: Vec<(String, String)>,
    /// Attributes after the change.
    pub new: Vec<(String, String)>,
}

/// An attribute order change (attribute key sequences before/after).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeOrderChange {
    /// Attribute key order before.
    pub old: Vec<String>,
    /// Attribute key order after.
    pub new: Vec<String>,
}

/// The change set of an UPDATE operation (Ruby
/// `detect_changes` hash: `label`, `value`, `attributes`,
/// `attribute_order`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SemanticChanges {
    /// Element label changed.
    pub label: Option<LabelChange>,
    /// Text value changed.
    pub value: Option<ValueChange>,
    /// Attribute values changed.
    pub attributes: Option<AttributeChange>,
    /// Attribute order changed (only under `attribute_order: :strict`).
    pub attribute_order: Option<AttributeOrderChange>,
}

impl SemanticChanges {
    /// True when no change was detected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.label.is_none()
            && self.value.is_none()
            && self.attributes.is_none()
            && self.attribute_order.is_none()
    }
}

/// One semantic operation.
///
/// Only the fields relevant to [`SemanticOperation::kind`] are
/// populated; the JSON projection emits those fields (plus `type`).
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticOperation {
    /// Operation type.
    pub kind: OperationType,
    /// Operation path (`TreeNode#xpath`): insert/delete/update.
    pub path: Option<String>,
    /// Insert/delete content summary (`extract_node_content`).
    pub content: Option<String>,
    /// Inserted/deleted node.
    pub node: Option<SemanticNode>,
    /// First matched node (update/move/upgrade/downgrade).
    pub node1: Option<SemanticNode>,
    /// Second matched node (update/move/upgrade/downgrade).
    pub node2: Option<SemanticNode>,
    /// Parent of an inserted/deleted node.
    pub parent: Option<SemanticNode>,
    /// Move: old parent.
    pub old_parent: Option<SemanticNode>,
    /// Move: new parent.
    pub new_parent: Option<SemanticNode>,
    /// Insert/delete position among siblings (0-based).
    pub position: Option<usize>,
    /// Move: old position among siblings.
    pub old_position: Option<usize>,
    /// Move: new position among siblings.
    pub new_position: Option<usize>,
    /// Move: old xpath.
    pub old_path: Option<String>,
    /// Move: new xpath.
    pub new_path: Option<String>,
    /// Update: detected changes.
    pub changes: Option<SemanticChanges>,
    /// Update: old node content summary.
    pub old_content: Option<String>,
    /// Update: new node content summary.
    pub new_content: Option<String>,
    /// Merge: source nodes.
    pub source_nodes: Vec<SemanticNode>,
    /// Merge: target node.
    pub target_node: Option<SemanticNode>,
    /// Merge: labels of merged nodes.
    pub merged_from: Vec<String>,
    /// Split: source node.
    pub source_node: Option<SemanticNode>,
    /// Split: target nodes.
    pub target_nodes: Vec<SemanticNode>,
    /// Split: labels of split results.
    pub split_into: Vec<String>,
    /// Upgrade/downgrade: source depth.
    pub from_depth: Option<usize>,
    /// Upgrade/downgrade: target depth.
    pub to_depth: Option<usize>,
    /// Upgrade: depth delta.
    pub promoted_by: Option<usize>,
    /// Downgrade: depth delta.
    pub demoted_by: Option<usize>,
}

impl SemanticOperation {
    fn base(kind: OperationType) -> Self {
        SemanticOperation {
            kind,
            path: None,
            content: None,
            node: None,
            node1: None,
            node2: None,
            parent: None,
            old_parent: None,
            new_parent: None,
            position: None,
            old_position: None,
            new_position: None,
            old_path: None,
            new_path: None,
            changes: None,
            old_content: None,
            new_content: None,
            source_nodes: Vec::new(),
            target_node: None,
            merged_from: Vec::new(),
            source_node: None,
            target_nodes: Vec::new(),
            split_into: Vec::new(),
            from_depth: None,
            to_depth: None,
            promoted_by: None,
            demoted_by: None,
        }
    }
}

/// One difference produced by `OperationConverter` (Ruby `DiffNode`
/// serializable surface).
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticDifference {
    /// Canonical path (`PathBuilder` shape); `None` for merge/split
    /// conversions.
    pub path: Option<String>,
    /// Match dimension (`text_content`, `element_structure`,
    /// `attribute_values`, `attribute_order`, `comments`,
    /// `element_position`, `element_hierarchy`).
    pub dimension: String,
    /// Human-readable reason.
    pub reason: String,
    /// Whether the difference is normative.
    pub normative: bool,
    /// Serialized node before (XML/HTML source node; empty string for
    /// JSON/YAML tree nodes; `None` when that side is absent).
    pub serialized_before: Option<String>,
    /// Serialized node after.
    pub serialized_after: Option<String>,
    /// Attributes before (`None` when that side is absent).
    pub attributes_before: Option<Vec<(String, String)>>,
    /// Attributes after.
    pub attributes_after: Option<Vec<(String, String)>>,
}

impl SemanticDifference {
    /// Summary of this difference (`ComparisonResult#summary`
    /// fragment without the "Not equivalent:" prefix).
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        match &self.path {
            Some(path) => parts.push(format!("{} at {path}", self.reason)),
            None => parts.push(self.reason.clone()),
        }
        if let (Some(before), Some(after)) = (&self.serialized_before, &self.serialized_after) {
            parts.push(format!(
                "({} vs {})",
                truncate_preview(before),
                truncate_preview(after)
            ));
        }
        parts.join(" ")
    }
}

fn truncate_preview(text: &str) -> String {
    let stripped = text.trim_matches(|ch| {
        matches!(
            ch,
            ' ' | '\t' | '\n' | '\u{000b}' | '\u{000c}' | '\r' | '\0'
        )
    });
    let collapsed = collapse_without_trim(stripped);
    let length = collapsed.chars().count();
    if length > 40 {
        let head: String = collapsed.chars().take(37).collect();
        format!("{head}...")
    } else {
        collapsed
    }
}

fn collapse_without_trim(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending = false;
    for ch in text.chars() {
        if is_regex_space(ch) {
            pending = true;
        } else {
            if pending {
                out.push(' ');
                pending = false;
            }
            out.push(ch);
        }
    }
    out
}

/// Active internal operation with arena node ids.
#[derive(Debug, Clone)]
struct DetectedOp {
    id: usize,
    kind: OperationType,
    node: Option<usize>,
    node1: Option<usize>,
    node2: Option<usize>,
    parent: Option<usize>,
    old_parent: Option<usize>,
    new_parent: Option<usize>,
    position: Option<usize>,
    old_position: Option<usize>,
    new_position: Option<usize>,
    changes: Option<SemanticChanges>,
    source_nodes: Vec<usize>,
    target_node: Option<usize>,
    source_node: Option<usize>,
    target_nodes: Vec<usize>,
    from_depth: Option<usize>,
    to_depth: Option<usize>,
    promoted_by: Option<usize>,
    demoted_by: Option<usize>,
    merged_from: Vec<String>,
    split_into: Vec<String>,
}

impl DetectedOp {
    fn new(kind: OperationType) -> Self {
        DetectedOp {
            id: 0,
            kind,
            node: None,
            node1: None,
            node2: None,
            parent: None,
            old_parent: None,
            new_parent: None,
            position: None,
            old_position: None,
            new_position: None,
            changes: None,
            source_nodes: Vec::new(),
            target_node: None,
            source_node: None,
            target_nodes: Vec::new(),
            from_depth: None,
            to_depth: None,
            promoted_by: None,
            demoted_by: None,
            merged_from: Vec::new(),
            split_into: Vec::new(),
        }
    }
}

/// Operations plus the differences `OperationConverter` derives from
/// them.
pub(crate) struct OperationBatch {
    pub operations: Vec<SemanticOperation>,
    pub differences: Vec<SemanticDifference>,
}

/// Runs the operation detection cascade and converts the operations to
/// DiffNodes.
pub(crate) fn detect_and_convert(
    tree1: &Tree,
    tree2: &Tree,
    matching: &Matching,
    policy: &ResolvedPolicy,
    keyed_moves: &HashSet<(usize, usize)>,
    keyed_array_items: &HashSet<(usize, usize)>,
) -> OperationBatch {
    let mut detector = Detector {
        tree1,
        tree2,
        matching,
        policy,
        keyed_moves,
        keyed_array_items,
        operations: Vec::new(),
        next_id: 0,
    };
    detector.detect_inserts();
    detector.detect_deletes();
    detector.detect_updates();
    detector.detect_moves();
    detector.detect_merges();
    detector.detect_splits();
    detector.detect_upgrades();
    detector.detect_downgrades();

    let operations: Vec<SemanticOperation> = detector
        .operations
        .iter()
        .map(|op| detected_to_public(op, tree1, tree2))
        .collect();
    let differences = convert_detected(&detector.operations, tree1, tree2, policy);
    OperationBatch {
        operations,
        differences,
    }
}

struct Detector<'a> {
    tree1: &'a Tree,
    tree2: &'a Tree,
    matching: &'a Matching,
    policy: &'a ResolvedPolicy,
    keyed_moves: &'a HashSet<(usize, usize)>,
    keyed_array_items: &'a HashSet<(usize, usize)>,
    operations: Vec<DetectedOp>,
    next_id: usize,
}

impl Detector<'_> {
    fn push(&mut self, mut op: DetectedOp) {
        op.id = self.next_id;
        self.next_id += 1;
        self.operations.push(op);
    }

    fn detect_inserts(&mut self) {
        for node2 in self.tree2.preorder() {
            if self.matching.matched2(node2) {
                continue;
            }
            let parent2 = self.tree2.nodes[node2].parent;
            if let Some(parent) = parent2 {
                if !self.matching.matched2(parent) {
                    continue;
                }
            }
            let position = match parent2 {
                Some(parent) => self.tree2.nodes[parent]
                    .children
                    .iter()
                    .position(|child| *child == node2)
                    .unwrap_or(0),
                None => 0,
            };
            let mut op = DetectedOp::new(OperationType::Insert);
            op.node = Some(node2);
            op.parent = parent2;
            op.position = Some(position);
            self.push(op);
        }
    }

    fn detect_deletes(&mut self) {
        for node1 in self.tree1.preorder() {
            if self.matching.matched1(node1) {
                continue;
            }
            let parent1 = self.tree1.nodes[node1].parent;
            if let Some(parent) = parent1 {
                if !self.matching.matched1(parent) {
                    continue;
                }
            }
            let position = match parent1 {
                Some(parent) => self.tree1.nodes[parent]
                    .children
                    .iter()
                    .position(|child| *child == node1)
                    .unwrap_or(0),
                None => 0,
            };
            let mut op = DetectedOp::new(OperationType::Delete);
            op.node = Some(node1);
            op.parent = parent1;
            op.position = Some(position);
            self.push(op);
        }
    }

    fn detect_updates(&mut self) {
        for &(node1, node2) in &self.matching.pairs {
            let changes = self.detect_changes(node1, node2);
            if changes.is_empty() {
                continue;
            }
            let mut op = DetectedOp::new(OperationType::Update);
            op.node1 = Some(node1);
            op.node2 = Some(node2);
            op.changes = Some(changes);
            self.push(op);
        }
    }

    /// JSON/YAML array items carry a positional `key` attribute (the
    /// array index). Keyed array alignment pairs items by identity, so
    /// a shifted index is not a document attribute change.
    fn changes_pair_attributes(
        &self,
        node1: usize,
        node2: usize,
    ) -> (AttributePairs, AttributePairs) {
        let left = self.tree1.nodes[node1].attributes.clone();
        let right = self.tree2.nodes[node2].attributes.clone();
        if !self.keyed_array_items.contains(&(node1, node2)) {
            return (left, right);
        }
        let strip_key = |attributes: AttributePairs| -> AttributePairs {
            attributes
                .into_iter()
                .filter(|(key, _)| key != "key")
                .collect()
        };
        (strip_key(left), strip_key(right))
    }

    fn detect_changes(&self, node1: usize, node2: usize) -> SemanticChanges {
        let left = &self.tree1.nodes[node1];
        let right = &self.tree2.nodes[node2];
        let mut changes = SemanticChanges::default();
        if left.label != right.label {
            changes.label = Some(LabelChange {
                old: left.label.clone(),
                new: right.label.clone(),
            });
        }
        let whitespace_sensitive = left.ws_context || right.ws_context;
        if !text_equivalent_operation(
            left.value.as_deref(),
            right.value.as_deref(),
            whitespace_sensitive,
            self.policy.text_content,
        ) {
            changes.value = Some(ValueChange {
                old: left.value.clone(),
                new: right.value.clone(),
            });
        }
        let (compared_left, compared_right) = self.changes_pair_attributes(node1, node2);
        if !attribute_maps_equal(&compared_left, &compared_right) {
            changes.attributes = Some(AttributeChange {
                old: compared_left,
                new: compared_right,
            });
        }
        if self.policy.attribute_order == AttributeOrder::Strict {
            let keys1: Vec<String> = left.attributes.iter().map(|(k, _)| k.clone()).collect();
            let keys2: Vec<String> = right.attributes.iter().map(|(k, _)| k.clone()).collect();
            let mut sorted1 = keys1.clone();
            let mut sorted2 = keys2.clone();
            sorted1.sort();
            sorted2.sort();
            if sorted1 == sorted2 && keys1 != keys2 {
                changes.attribute_order = Some(AttributeOrderChange {
                    old: keys1,
                    new: keys2,
                });
            }
        }
        changes
    }

    fn detect_moves(&mut self) {
        for &(node1, node2) in &self.matching.pairs {
            let moved = self.moved(node1, node2) || self.keyed_moves.contains(&(node1, node2));
            if !moved {
                continue;
            }
            let mut op = DetectedOp::new(OperationType::Move);
            op.node1 = Some(node1);
            op.node2 = Some(node2);
            op.old_parent = self.tree1.nodes[node1].parent;
            op.new_parent = self.tree2.nodes[node2].parent;
            op.old_position = self.tree1.nodes[node1].parent.map(|parent| {
                self.tree1.nodes[parent]
                    .children
                    .iter()
                    .position(|child| *child == node1)
                    .unwrap_or(0)
            });
            op.new_position = self.tree2.nodes[node2].parent.map(|parent| {
                self.tree2.nodes[parent]
                    .children
                    .iter()
                    .position(|child| *child == node2)
                    .unwrap_or(0)
            });
            self.push(op);
        }
    }

    fn moved(&self, node1: usize, node2: usize) -> bool {
        let parent1 = self.tree1.nodes[node1].parent;
        let parent2 = self.tree2.nodes[node2].parent;
        match (parent1, parent2) {
            (None, None) => false,
            (None, Some(_)) | (Some(_), None) => true,
            (Some(left), Some(right)) => self.matching.match_for1(left) != Some(right),
        }
    }

    fn detect_merges(&mut self) {
        let deletes: Vec<(usize, usize, Option<usize>)> = self
            .operations
            .iter()
            .filter(|op| op.kind == OperationType::Delete)
            .filter_map(|op| op.node.map(|node| (op.id, node, op.parent)))
            .collect();
        let mut groups: ParentGroups = Vec::new();
        for (id, node, parent) in deletes {
            if let Some(entry) = groups.iter_mut().find(|(key, _)| *key == parent) {
                entry.1.push((id, node));
            } else {
                groups.push((parent, vec![(id, node)]));
            }
        }
        for (parent1, del_ops) in groups {
            if del_ops.len() < 2 {
                continue;
            }
            let Some(parent1) = parent1 else {
                continue;
            };
            let Some(parent2) = self.matching.match_for1(parent1) else {
                continue;
            };
            let updates: Vec<(usize, usize, usize)> = self
                .operations
                .iter()
                .filter(|op| op.kind == OperationType::Update)
                .filter_map(|op| match (op.id, op.node1, op.node2) {
                    (id, Some(node1), Some(node2))
                        if self.tree2.nodes[node2].parent == Some(parent2) =>
                    {
                        Some((id, node1, node2))
                    }
                    _ => None,
                })
                .collect();
            for (update_id, node1, node2) in updates {
                let source_nodes: Vec<usize> = del_ops.iter().map(|(_, node)| *node).collect();
                if !self.content_merged(&source_nodes, node1, node2) {
                    continue;
                }
                let remove: HashSet<usize> = del_ops
                    .iter()
                    .map(|(id, _)| *id)
                    .chain(std::iter::once(update_id))
                    .collect();
                self.operations.retain(|op| !remove.contains(&op.id));
                let mut op = DetectedOp::new(OperationType::Merge);
                op.source_nodes = source_nodes.clone();
                op.target_node = Some(node2);
                op.merged_from = source_nodes
                    .iter()
                    .map(|node| self.tree1.nodes[*node].label.clone())
                    .collect();
                self.push(op);
            }
        }
    }

    fn detect_splits(&mut self) {
        let deletes: Vec<(usize, usize, Option<usize>)> = self
            .operations
            .iter()
            .filter(|op| op.kind == OperationType::Delete)
            .filter_map(|op| op.node.map(|node| (op.id, node, op.parent)))
            .collect();
        let inserts: Vec<(usize, usize, Option<usize>)> = self
            .operations
            .iter()
            .filter(|op| op.kind == OperationType::Insert)
            .filter_map(|op| op.node.map(|node| (op.id, node, op.parent)))
            .collect();
        let mut inserts_by_parent: ParentGroups = Vec::new();
        for (id, node, parent) in inserts {
            if let Some(entry) = inserts_by_parent.iter_mut().find(|(key, _)| *key == parent) {
                entry.1.push((id, node));
            } else {
                inserts_by_parent.push((parent, vec![(id, node)]));
            }
        }
        for (delete_id, node1, parent1) in deletes {
            let Some(parent1) = parent1 else {
                continue;
            };
            let Some(parent2) = self.matching.match_for1(parent1) else {
                continue;
            };
            let Some((_, candidates)) = inserts_by_parent
                .iter()
                .find(|(key, _)| *key == Some(parent2))
            else {
                continue;
            };
            if candidates.len() < 2 {
                continue;
            }
            let target_nodes: Vec<usize> = candidates.iter().map(|(_, node)| *node).collect();
            if !self.content_split(node1, &target_nodes) {
                continue;
            }
            let mut remove: HashSet<usize> = candidates.iter().map(|(id, _)| *id).collect();
            remove.insert(delete_id);
            self.operations.retain(|op| !remove.contains(&op.id));
            let mut op = DetectedOp::new(OperationType::Split);
            op.source_node = Some(node1);
            op.target_nodes = target_nodes.clone();
            op.split_into = target_nodes
                .iter()
                .map(|node| self.tree2.nodes[*node].label.clone())
                .collect();
            self.push(op);
        }
    }

    fn detect_upgrades(&mut self) {
        self.detect_hierarchy(true);
    }

    fn detect_downgrades(&mut self) {
        self.detect_hierarchy(false);
    }

    fn detect_hierarchy(&mut self, upgrade: bool) {
        let deletes: Vec<(usize, usize)> = self
            .operations
            .iter()
            .filter(|op| op.kind == OperationType::Delete)
            .filter_map(|op| op.node.map(|node| (op.id, node)))
            .collect();
        // `nodes_similar_for_hierarchy_change?` requires equal labels;
        // bucket inserts by label so the scan stays near-linear.
        let mut inserts: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
        for op in &self.operations {
            if op.kind == OperationType::Insert {
                if let Some(node) = op.node {
                    inserts
                        .entry(self.tree2.nodes[node].label.as_str())
                        .or_default()
                        .push((op.id, node));
                }
            }
        }
        let mut removed: HashSet<usize> = HashSet::new();
        for (delete_id, node1) in deletes {
            let depth1 = self.tree1.nodes[node1].depth;
            let label = self.tree1.nodes[node1].label.as_str();
            let Some(candidates) = inserts.get(label) else {
                continue;
            };
            for &(insert_id, node2) in candidates {
                if removed.contains(&delete_id) || removed.contains(&insert_id) {
                    continue;
                }
                let depth2 = self.tree2.nodes[node2].depth;
                let direction_ok = if upgrade {
                    depth2 < depth1
                } else {
                    depth2 > depth1
                };
                if !direction_ok {
                    continue;
                }
                if !self.nodes_similar_for_hierarchy_change(node1, node2) {
                    continue;
                }
                removed.insert(delete_id);
                removed.insert(insert_id);
                let mut op = DetectedOp::new(if upgrade {
                    OperationType::Upgrade
                } else {
                    OperationType::Downgrade
                });
                op.node1 = Some(node1);
                op.node2 = Some(node2);
                op.from_depth = Some(depth1);
                op.to_depth = Some(depth2);
                if upgrade {
                    op.promoted_by = Some(depth1 - depth2);
                } else {
                    op.demoted_by = Some(depth2 - depth1);
                }
                self.push(op);
            }
        }
        if !removed.is_empty() {
            self.operations.retain(|op| !removed.contains(&op.id));
        }
    }

    fn content_merged(
        &self,
        source_nodes: &[usize],
        original_target: usize,
        merged_target: usize,
    ) -> bool {
        let source_text = source_nodes
            .iter()
            .map(|node| self.extract_text_content_1(*node))
            .collect::<Vec<_>>()
            .join(" ");
        let original_text = self.extract_text_content_1(original_target);
        let merged_text = self.extract_text_content_2(merged_target);
        if merged_text.is_empty() {
            return false;
        }
        let similarity = text_similarity(&format!("{source_text} {original_text}"), &merged_text);
        similarity >= 0.8
    }

    fn content_split(&self, source_node: usize, target_nodes: &[usize]) -> bool {
        let source_text = self.extract_text_content_1(source_node);
        let target_text = target_nodes
            .iter()
            .map(|node| self.extract_text_content_2(*node))
            .collect::<Vec<_>>()
            .join(" ");
        if source_text.is_empty() || target_text.is_empty() {
            return false;
        }
        text_similarity(&source_text, &target_text) >= 0.8
    }

    fn nodes_similar_for_hierarchy_change(&self, node1: usize, node2: usize) -> bool {
        let left = &self.tree1.nodes[node1];
        let right = &self.tree2.nodes[node2];
        if left.label != right.label {
            return false;
        }
        let text1 = self.extract_text_content_1(node1);
        let text2 = self.extract_text_content_2(node2);
        if text1.is_empty() && text2.is_empty() {
            return true;
        }
        if text1.is_empty() || text2.is_empty() {
            return false;
        }
        if text_similarity(&text1, &text2) < 0.9 {
            return false;
        }
        attribute_maps_equal(&left.attributes, &right.attributes)
    }

    fn extract_text_content_1(&self, node: usize) -> String {
        let mut texts = Vec::new();
        collect_texts(self.tree1, node, &mut texts);
        texts.join(" ").trim().to_string()
    }

    fn extract_text_content_2(&self, node: usize) -> String {
        let mut texts = Vec::new();
        collect_texts(self.tree2, node, &mut texts);
        texts.join(" ").trim().to_string()
    }
}

fn collect_texts(tree: &Tree, node: usize, texts: &mut Vec<String>) {
    let current = &tree.nodes[node];
    if let Some(value) = &current.value {
        if !value.is_empty() {
            texts.push(value.clone());
        }
    }
    for &child in &current.children {
        collect_texts(tree, child, texts);
    }
}

fn attribute_maps_equal(left: &[(String, String)], right: &[(String, String)]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter().all(|(key, value)| {
        right
            .iter()
            .find(|(other_key, _)| other_key == key)
            .is_some_and(|(_, other_value)| other_value == value)
    })
}

fn is_regex_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\u{000b}' | '\u{000c}' | '\r')
}

/// Ruby `text.downcase.split(/\s+/)`.
fn split_tokens(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    if lower.is_empty() || lower.chars().all(is_regex_space) {
        return Vec::new();
    }
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut started = false;
    if lower.chars().next().is_some_and(is_regex_space) {
        tokens.push(String::new());
    }
    for ch in lower.chars() {
        if is_regex_space(ch) {
            if started {
                tokens.push(std::mem::take(&mut current));
                started = false;
            }
        } else {
            started = true;
            current.push(ch);
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

fn text_similarity(left: &str, right: &str) -> f64 {
    let tokens1 = split_tokens(left);
    let tokens2 = split_tokens(right);
    if tokens1.is_empty() || tokens2.is_empty() {
        return 0.0;
    }
    let set1: HashSet<&String> = tokens1.iter().collect();
    let set2: HashSet<&String> = tokens2.iter().collect();
    let intersection = set1.intersection(&set2).count();
    let union = set1.union(&set2).count();
    intersection as f64 / union as f64
}

/// Ruby `OperationDetector#extract_node_content` summary string.
pub(crate) fn extract_node_content(tree: &Tree, node: usize) -> String {
    let current = &tree.nodes[node];
    let mut parts = Vec::new();
    parts.push(format!("<{}>", current.label));
    if !current.attributes.is_empty() {
        let attrs = current
            .attributes
            .iter()
            .map(|(key, value)| format!("{key}=\"{value}\""))
            .collect::<Vec<_>>()
            .join(" ");
        parts.push(format!("[{attrs}]"));
    }
    let has_value = current
        .value
        .as_deref()
        .is_some_and(|value| !value.is_empty());
    if has_value {
        let value = current.value.as_deref().unwrap_or("");
        let length = value.chars().count();
        let preview = if length > 50 {
            let head: String = value.chars().take(48).collect();
            format!("{head}...")
        } else {
            value.to_string()
        };
        parts.push(format!("\"{preview}\""));
    } else if !current.children.is_empty() {
        parts.push(format!("({} children)", current.children.len()));
    }
    parts.join(" ")
}

fn node_summary(tree: &Tree, node: usize) -> SemanticNode {
    let current = &tree.nodes[node];
    SemanticNode {
        label: current.label.clone(),
        value: current.value.clone(),
        attributes: current.attributes.clone(),
        path: current.xpath.clone(),
    }
}

fn detected_to_public(op: &DetectedOp, tree1: &Tree, tree2: &Tree) -> SemanticOperation {
    let mut public = SemanticOperation::base(op.kind);
    match op.kind {
        OperationType::Insert => {
            if let Some(node2) = op.node {
                public.path = Some(tree2.nodes[node2].xpath.clone());
                public.content = Some(extract_node_content(tree2, node2));
                public.node = Some(node_summary(tree2, node2));
            }
            public.parent = op.parent.map(|node| node_summary(tree2, node));
            public.position = op.position;
        }
        OperationType::Delete => {
            if let Some(node1) = op.node {
                public.path = Some(tree1.nodes[node1].xpath.clone());
                public.content = Some(extract_node_content(tree1, node1));
                public.node = Some(node_summary(tree1, node1));
            }
            public.parent = op.parent.map(|node| node_summary(tree1, node));
            public.position = op.position;
        }
        OperationType::Update => {
            if let Some(node2) = op.node2 {
                public.path = Some(tree2.nodes[node2].xpath.clone());
            }
            if let Some(node1) = op.node1 {
                public.old_content = Some(extract_node_content(tree1, node1));
                public.node1 = Some(node_summary(tree1, node1));
            }
            if let Some(node2) = op.node2 {
                public.new_content = Some(extract_node_content(tree2, node2));
                public.node2 = Some(node_summary(tree2, node2));
            }
            public.changes = op.changes.clone();
        }
        OperationType::Move => {
            if let Some(node1) = op.node1 {
                public.node1 = Some(node_summary(tree1, node1));
                public.old_path = Some(tree1.nodes[node1].xpath.clone());
            }
            if let Some(node2) = op.node2 {
                public.node2 = Some(node_summary(tree2, node2));
                public.new_path = Some(tree2.nodes[node2].xpath.clone());
            }
            public.old_parent = op.old_parent.map(|node| node_summary(tree1, node));
            public.new_parent = op.new_parent.map(|node| node_summary(tree2, node));
            public.old_position = op.old_position;
            public.new_position = op.new_position;
        }
        OperationType::Merge => {
            public.source_nodes = op
                .source_nodes
                .iter()
                .map(|node| node_summary(tree1, *node))
                .collect();
            public.target_node = op.target_node.map(|node| node_summary(tree2, node));
            public.merged_from = op.merged_from.clone();
        }
        OperationType::Split => {
            public.source_node = op.source_node.map(|node| node_summary(tree1, node));
            public.target_nodes = op
                .target_nodes
                .iter()
                .map(|node| node_summary(tree2, *node))
                .collect();
            public.split_into = op.split_into.clone();
        }
        OperationType::Upgrade | OperationType::Downgrade => {
            if let Some(node1) = op.node1 {
                public.node1 = Some(node_summary(tree1, node1));
            }
            if let Some(node2) = op.node2 {
                public.node2 = Some(node_summary(tree2, node2));
            }
            public.from_depth = op.from_depth;
            public.to_depth = op.to_depth;
            public.promoted_by = op.promoted_by;
            public.demoted_by = op.demoted_by;
        }
    }
    public
}

// ---------------------------------------------------------------------------
// OperationConverter: operations -> DiffNodes
// ---------------------------------------------------------------------------

/// Ruby `OperationConverter::METADATA_ELEMENTS`: elements classified as
/// informative presentation metadata.
const METADATA_ELEMENTS: [&str; 16] = [
    "semx",
    "fmt-concept",
    "fmt-name",
    "fmt-title",
    "fmt-xref",
    "fmt-eref",
    "fmt-termref",
    "fmt-element-name",
    "fmt-link",
    "autonum",
    "meta",
    "link",
    "base",
    "title",
    "style",
    "script",
];

fn is_metadata_element(tree: &Tree, node: usize) -> bool {
    tree.nodes[node]
        .element_name
        .as_deref()
        .is_some_and(|name| METADATA_ELEMENTS.contains(&name))
}

fn build_attribute_diff_details(old: &[(String, String)], new: &[(String, String)]) -> String {
    let old_keys: Vec<&str> = old.iter().map(|(key, _)| key.as_str()).collect();
    let new_keys: Vec<&str> = new.iter().map(|(key, _)| key.as_str()).collect();
    let missing: Vec<&str> = old_keys
        .iter()
        .copied()
        .filter(|key| !new_keys.contains(key))
        .collect();
    let extra: Vec<&str> = new_keys
        .iter()
        .copied()
        .filter(|key| !old_keys.contains(key))
        .collect();
    let changed: Vec<&str> = old_keys
        .iter()
        .copied()
        .filter(|key| {
            new_keys.contains(key)
                && old.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
                    != new.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
        })
        .collect();
    let mut parts = Vec::new();
    if !missing.is_empty() {
        parts.push(format!("Missing: {}", missing.join(", ")));
    }
    if !extra.is_empty() {
        parts.push(format!("Extra: {}", extra.join(", ")));
    }
    if !changed.is_empty() {
        let changes = changed
            .iter()
            .map(|key| {
                let old_value = old
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let new_value = new
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                format!(
                    "{key}=\"{}\" → \"{}\"",
                    truncate_reason(old_value, 20),
                    truncate_reason(new_value, 20)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("Changed: {changes}"));
    }
    if parts.is_empty() {
        "Attribute values differ".to_string()
    } else {
        format!("Attributes differ ({})", parts.join("; "))
    }
}

fn truncate_reason(text: &str, max_length: usize) -> String {
    let length = text.chars().count();
    if length <= max_length {
        return text.to_string();
    }
    let head: String = text.chars().take(max_length - 3).collect();
    format!("{head}...")
}

fn build_attribute_order_reason(change: &AttributeOrderChange) -> String {
    format!(
        "Attribute order changed: [{}] → [{}]",
        change.old.join(", "),
        change.new.join(", ")
    )
}

fn build_text_content_reason(change: &ValueChange) -> String {
    let old = change.old.as_deref().unwrap_or("");
    let new = change.new.as_deref().unwrap_or("");
    format!(
        "Text content changed: \"{}\" → \"{}\"",
        truncate_reason(old, 40),
        truncate_reason(new, 40)
    )
}

struct Enriched {
    path: Option<String>,
    serialized_before: Option<String>,
    serialized_after: Option<String>,
    attributes_before: Option<Vec<(String, String)>>,
    attributes_after: Option<Vec<(String, String)>>,
}

fn enrich(tree1: &Tree, node1: Option<usize>, tree2: &Tree, node2: Option<usize>) -> Enriched {
    Enriched {
        path: node1
            .map(|node| tree1.nodes[node].path.clone())
            .or_else(|| node2.map(|node| tree2.nodes[node].path.clone())),
        serialized_before: node1.map(|node| tree1.nodes[node].serialized.clone()),
        serialized_after: node2.map(|node| tree2.nodes[node].serialized.clone()),
        attributes_before: node1.map(|node| tree1.nodes[node].attributes.clone()),
        attributes_after: node2.map(|node| tree2.nodes[node].attributes.clone()),
    }
}

fn convert_detected(
    operations: &[DetectedOp],
    tree1: &Tree,
    tree2: &Tree,
    policy: &ResolvedPolicy,
) -> Vec<SemanticDifference> {
    let mut differences = Vec::new();
    for op in operations {
        match op.kind {
            OperationType::Insert => {
                let Some(node2) = op.node else { continue };
                let dimension = if tree2.nodes[node2].label == "comment" {
                    "comments"
                } else {
                    "element_structure"
                };
                let metadata = enrich(tree1, None, tree2, Some(node2));
                let reason = format!("Element inserted: {}", extract_node_content(tree2, node2));
                let normative = if is_metadata_element(tree2, node2) {
                    false
                } else {
                    policy.normative(dimension)
                };
                differences.push(SemanticDifference {
                    path: metadata.path,
                    dimension: dimension.to_string(),
                    reason,
                    normative,
                    serialized_before: metadata.serialized_before,
                    serialized_after: metadata.serialized_after,
                    attributes_before: metadata.attributes_before,
                    attributes_after: metadata.attributes_after,
                });
            }
            OperationType::Delete => {
                let Some(node1) = op.node else { continue };
                let dimension = if tree1.nodes[node1].label == "comment" {
                    "comments"
                } else {
                    "element_structure"
                };
                let metadata = enrich(tree1, Some(node1), tree2, None);
                let reason = format!("Element deleted: {}", extract_node_content(tree1, node1));
                let normative = if is_metadata_element(tree1, node1) {
                    false
                } else {
                    policy.normative(dimension)
                };
                differences.push(SemanticDifference {
                    path: metadata.path,
                    dimension: dimension.to_string(),
                    reason,
                    normative,
                    serialized_before: metadata.serialized_before,
                    serialized_after: metadata.serialized_after,
                    attributes_before: metadata.attributes_before,
                    attributes_after: metadata.attributes_after,
                });
            }
            OperationType::Update => {
                let (Some(node1), Some(node2)) = (op.node1, op.node2) else {
                    continue;
                };
                let metadata = enrich(tree1, Some(node1), tree2, Some(node2));
                let is_metadata =
                    is_metadata_element(tree1, node1) || is_metadata_element(tree2, node2);
                let Some(changes) = &op.changes else { continue };
                let mut made = 0usize;
                if let Some(change) = &changes.attributes {
                    let reason = build_attribute_diff_details(&change.old, &change.new);
                    let normative = if is_metadata {
                        false
                    } else {
                        policy.normative("attribute_values")
                    };
                    differences.push(SemanticDifference {
                        path: metadata.path.clone(),
                        dimension: "attribute_values".to_string(),
                        reason,
                        normative,
                        serialized_before: metadata.serialized_before.clone(),
                        serialized_after: metadata.serialized_after.clone(),
                        attributes_before: metadata.attributes_before.clone(),
                        attributes_after: metadata.attributes_after.clone(),
                    });
                    made += 1;
                }
                if let Some(change) = &changes.attribute_order {
                    let reason = build_attribute_order_reason(change);
                    let normative = if is_metadata {
                        false
                    } else {
                        policy.normative("attribute_order")
                    };
                    differences.push(SemanticDifference {
                        path: metadata.path.clone(),
                        dimension: "attribute_order".to_string(),
                        reason,
                        normative,
                        serialized_before: metadata.serialized_before.clone(),
                        serialized_after: metadata.serialized_after.clone(),
                        attributes_before: metadata.attributes_before.clone(),
                        attributes_after: metadata.attributes_after.clone(),
                    });
                    made += 1;
                }
                if let Some(change) = &changes.value {
                    let reason = build_text_content_reason(change);
                    let dimension = if tree1.nodes[node1].label == "comment"
                        || tree2.nodes[node2].label == "comment"
                    {
                        "comments"
                    } else {
                        "text_content"
                    };
                    let normative = if is_metadata {
                        false
                    } else {
                        policy.normative(dimension)
                    };
                    differences.push(SemanticDifference {
                        path: metadata.path.clone(),
                        dimension: dimension.to_string(),
                        reason,
                        normative,
                        serialized_before: metadata.serialized_before.clone(),
                        serialized_after: metadata.serialized_after.clone(),
                        attributes_before: metadata.attributes_before.clone(),
                        attributes_after: metadata.attributes_after.clone(),
                    });
                    made += 1;
                }
                if let Some(change) = &changes.label {
                    let reason =
                        format!("Element name changed: <{}> → <{}>", change.old, change.new);
                    let normative = if is_metadata {
                        false
                    } else {
                        policy.normative("element_structure")
                    };
                    differences.push(SemanticDifference {
                        path: metadata.path.clone(),
                        dimension: "element_structure".to_string(),
                        reason,
                        normative,
                        serialized_before: metadata.serialized_before.clone(),
                        serialized_after: metadata.serialized_after.clone(),
                        attributes_before: metadata.attributes_before.clone(),
                        attributes_after: metadata.attributes_after.clone(),
                    });
                    made += 1;
                }
                if made == 0 {
                    let normative = if is_metadata {
                        false
                    } else {
                        policy.normative("text_content")
                    };
                    differences.push(SemanticDifference {
                        path: metadata.path,
                        dimension: "text_content".to_string(),
                        reason: "content differs".to_string(),
                        normative,
                        serialized_before: metadata.serialized_before,
                        serialized_after: metadata.serialized_after,
                        attributes_before: metadata.attributes_before,
                        attributes_after: metadata.attributes_after,
                    });
                }
            }
            OperationType::Move => {
                let (Some(node1), Some(node2)) = (op.node1, op.node2) else {
                    continue;
                };
                let metadata = enrich(tree1, Some(node1), tree2, Some(node2));
                let is_metadata =
                    is_metadata_element(tree1, node1) || is_metadata_element(tree2, node2);
                let normative = if is_metadata {
                    false
                } else {
                    policy.normative("element_position")
                };
                differences.push(SemanticDifference {
                    path: metadata.path,
                    dimension: "element_position".to_string(),
                    // ReasonBuilder reads :from_position/:to_position,
                    // which detect_moves never sets (`old_position`/
                    // `new_position`), so Ruby always emits this text.
                    reason: "moved to different position".to_string(),
                    normative,
                    serialized_before: metadata.serialized_before,
                    serialized_after: metadata.serialized_after,
                    attributes_before: metadata.attributes_before,
                    attributes_after: metadata.attributes_after,
                });
            }
            OperationType::Merge => {
                // OperationConverter reads `operation[:nodes]` and
                // `operation[:result]` while detect_merges supplies
                // `source_nodes` / `target_node` — the converted node
                // is empty and the reason counts zero (Ruby parity).
                differences.push(SemanticDifference {
                    path: None,
                    dimension: "element_structure".to_string(),
                    reason: "merged 0 nodes".to_string(),
                    normative: true,
                    serialized_before: None,
                    serialized_after: None,
                    attributes_before: None,
                    attributes_after: None,
                });
            }
            OperationType::Split => {
                differences.push(SemanticDifference {
                    path: None,
                    dimension: "element_structure".to_string(),
                    reason: "split into 0 nodes".to_string(),
                    normative: true,
                    serialized_before: None,
                    serialized_after: None,
                    attributes_before: None,
                    attributes_after: None,
                });
            }
            OperationType::Upgrade | OperationType::Downgrade => {
                let (Some(node1), Some(node2)) = (op.node1, op.node2) else {
                    continue;
                };
                let metadata = enrich(tree1, Some(node1), tree2, Some(node2));
                let reason = if op.kind == OperationType::Upgrade {
                    "promoted to higher level"
                } else {
                    "demoted to lower level"
                };
                differences.push(SemanticDifference {
                    path: metadata.path,
                    dimension: "element_hierarchy".to_string(),
                    reason: reason.to_string(),
                    normative: policy.normative("element_hierarchy"),
                    serialized_before: metadata.serialized_before,
                    serialized_after: metadata.serialized_after,
                    attributes_before: metadata.attributes_before,
                    attributes_after: metadata.attributes_after,
                });
            }
        }
    }
    differences
}
