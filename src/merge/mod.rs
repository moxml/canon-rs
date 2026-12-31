//! Structural three-way merge (moxml/canon#442, moxml/canon-rs#41,
//! moxml/canon#478).
//!
//! [`merge`] combines two divergent edits of a common base document at
//! the data-model level — not textually, so reformatting, key
//! reordering, attribute reordering and other canonical-equivalent
//! differences are never conflicts.
//!
//! * JSON and YAML are merged over the same data model as the
//!   [`crate::patch`] layer ([`PatchValue`] with canon's canonical
//!   equality per format). Paths are RFC 6901 JSON Pointers.
//! * XML and HTML are merged over the XML/HTML tree model (the
//!   [`crate::patch::xml`] RFC 5261 model, [`xml`] module). Paths are
//!   XPath/selector paths (`doc/item[2]/@status`,
//!   `doc/item[2]/text()[1]`). Elements align by an identity attribute
//!   (`xml:id` for XML, `id` for HTML, or a caller-supplied attribute
//!   via [`MergeOptions`]) with a positional fallback, attributes merge
//!   as an expanded-name-keyed map, and their equality ignores
//!   formatting, attribute order and namespace-prefix spelling.
//!
//! [`Format::String`] has no structural merge and is refused with
//! [`Error::UnsupportedMergeFormat`].
//!
//! # Semantics
//!
//! For each pointer the merge compares the base, ours and theirs values
//! by the format's canonical equality:
//!
//! * ours and theirs agree — that value is taken once (identical edits
//!   merge cleanly, including identical deletions);
//! * only one side changed the value — the changed side wins (this
//!   covers a deletion accepted from one side);
//! * both sides changed the value differently:
//!   * mappings recurse key by key;
//!   * sequences are aligned by longest common subsequence, and each
//!     side's edits are expressed as hunks over base positions. Hunks
//!     from opposite sides that do not overlap compose; overlapping
//!     hunks whose results agree merge cleanly, an overlap whose base
//!     region, ours result and theirs result all have the same length
//!     recurses element-wise (so two sides editing different fields of
//!     the same record merge cleanly), and any other overlap is a
//!     [`ConflictReason::SequenceOverlap`] conflict. Past the array
//!     `base × side` cell budget the alignment is skipped and the whole
//!     array is one region ([`ARRAY_MERGE_CELL_BUDGET`]);
//!   * a key added on both sides with different values is an
//!     [`ConflictReason::AddAdd`] conflict;
//!   * a value modified on one side and deleted on the other is a
//!     [`ConflictReason::ModifyDelete`] conflict;
//!   * every other differing edit on the same pointer is a
//!     [`ConflictReason::Value`] conflict.
//!
//! # Conflict resolution policy
//!
//! A conflicted merge still emits a deterministic best-effort document:
//! at every conflict the `ours` value (including an `ours` deletion) is
//! kept, and every non-conflicting `theirs` change is applied. The
//! document is always valid and always rendered in the format's
//! canonical form (`canonical_form` — RFC 8785 JCS for JSON, canonical
//! key-sorted YAML for YAML, C14N 1.1 with comments for XML, the HTML
//! canonical form for HTML).
//!
//! Conflicts are reported in ascending path order (RFC 6901 pointer
//! order for JSON/YAML, selector-path order for XML/HTML). The
//! detection itself is symmetric: swapping `ours` and `theirs` yields
//! the same conflict paths and reasons (with the `ours`/`theirs` values
//! swapped). A conflict inside a sequence element carries the aligned
//! element's position in the base sequence as its index token; a
//! sequence-region conflict addresses the sequence itself and carries
//! the conflicting base/ours/theirs slices as sequences. For XML/HTML
//! the conflict values are strings (attribute values, text content,
//! serialized elements) and XPath/selector paths (`doc/item[2]/@id`);
//! see the [`xml`] module for the full grammar.
//!
//! # Example
//!
//! ```
//! use canon_rs::merge::{self, ConflictReason};
//! use canon_rs::Format;
//!
//! let base = r#"{"a":1,"b":{"c":2,"d":3}}"#;
//! let ours = r#"{"a":1,"b":{"c":9,"d":3}}"#;
//! let theirs = r#"{"a":1,"b":{"c":2,"d":4}}"#;
//! let result = merge::merge(Format::Json, base, ours, theirs)?;
//! assert!(result.clean);
//! assert_eq!(result.merged, r#"{"a":1,"b":{"c":9,"d":4}}"#);
//!
//! let result = merge::merge(Format::Json, r#"{"a":1}"#, r#"{"a":2}"#, r#"{"a":3}"#)?;
//! assert!(!result.clean);
//! assert_eq!(result.conflicts.len(), 1);
//! let conflict = &result.conflicts[0];
//! assert_eq!(conflict.path, "/a");
//! assert_eq!(conflict.reason, ConflictReason::Value);
//! assert_eq!(result.merged, r#"{"a":2}"#);
//!
//! // XML aligns elements by `xml:id` and merges attributes as a map.
//! let base = r#"<doc><item xml:id="a" status="old">1</item><item xml:id="b">2</item></doc>"#;
//! let ours = r#"<doc><item xml:id="a" status="new">1</item><item xml:id="b">2</item></doc>"#;
//! let theirs = r#"<doc><item xml:id="a" status="old">1</item><item xml:id="b">20</item></doc>"#;
//! let result = merge::merge(Format::Xml, base, ours, theirs)?;
//! assert!(result.clean);
//! assert_eq!(
//!     result.merged,
//!     r#"<doc><item status="new" xml:id="a">1</item><item xml:id="b">20</item></doc>"#
//! );
//! # Ok::<(), canon_rs::Error>(())
//! ```

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{Error, Result};
use crate::format::Format;
use crate::patch::{
    canonical_key, ensure_addressable, parse_document, pointer_encode, tree_format, PatchValue,
    TreeFormat,
};

mod xml;

/// Arrays whose base × side cell count exceeds this budget skip the
/// LCS alignment and are merged as one whole-array region (the same
/// guard the patch generator uses): a whole-array edit from one side
/// applies, and differing whole-array edits from both sides conflict.
/// The budget is measured per side: `base.len() * side.len()`.
pub const ARRAY_MERGE_CELL_BUDGET: usize = 4_000_000;

/// Options controlling the structural three-way merge.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MergeOptions {
    /// The element identity attribute used to align element children
    /// for XML and HTML (the `match_by`-style identity key of
    /// moxml/canon#443).
    ///
    /// * `None` (the default) selects the format default: `xml:id` for
    ///   XML, `id` for HTML.
    /// * `Some(name)` uses `name`: a bare local name (`"id"` matches the
    ///   no-namespace attribute), a prefix-qualified name (`"xml:id"`
    ///   resolves the `xml` prefix; other prefixes match by lexical
    ///   qualified name), or Clark notation (`"{urn:x}id"` matches the
    ///   expanded name).
    /// * `Some("")` disables identity alignment; children align by
    ///   canonical-subtree equality and position only.
    ///
    /// An element carrying the identity attribute matches its
    /// counterpart on another side by expanded element name and
    /// identity value even when its content changed or it moved among
    /// its siblings.
    pub identity_attribute: Option<String>,
}

impl MergeOptions {
    /// Options with a caller-supplied identity attribute name.
    #[must_use]
    pub fn with_identity_attribute(name: impl Into<String>) -> Self {
        MergeOptions {
            identity_attribute: Some(name.into()),
        }
    }
}

/// Why two edits of the same pointer conflicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictReason {
    /// Both sides changed the value at the pointer to different values.
    Value,
    /// Both sides added the same mapping key with different values.
    AddAdd,
    /// One side modified the value at the pointer while the other
    /// deleted it.
    ModifyDelete,
    /// Both sides changed overlapping regions of the same sequence.
    SequenceOverlap,
}

impl ConflictReason {
    /// The stable machine-readable name of the reason (`"value"`,
    /// `"add_add"`, `"modify_delete"`, `"sequence_overlap"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ConflictReason::Value => "value",
            ConflictReason::AddAdd => "add_add",
            ConflictReason::ModifyDelete => "modify_delete",
            ConflictReason::SequenceOverlap => "sequence_overlap",
        }
    }
}

impl fmt::Display for ConflictReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ConflictReason::Value => "both sides changed the value differently",
            ConflictReason::AddAdd => "both sides added the same key with different values",
            ConflictReason::ModifyDelete => {
                "one side modified the value while the other deleted it"
            }
            ConflictReason::SequenceOverlap => {
                "both sides changed overlapping regions of the sequence"
            }
        })
    }
}

/// One conflict reported by [`merge`].
#[derive(Debug, Clone, PartialEq)]
pub struct Conflict {
    /// Location of the conflicting edit. RFC 6901 JSON Pointer for
    /// JSON/YAML (empty for the document root); an XPath/selector path
    /// for XML/HTML (`doc/item[2]/@status`, `doc/a/text()[1]`; see the
    /// [`xml`] module for the grammar). A sequence region conflict
    /// addresses the sequence; a conflict inside a sequence element
    /// carries the element's position in the base sequence as its
    /// index token (or positional predicate).
    pub path: String,
    /// The base value, or `None` where the key does not exist in base
    /// (an add/add conflict) — or, for a sequence region conflict, the
    /// conflicting base slice as a sequence. For XML/HTML values are
    /// strings: attribute values, text/comment content, or serialized
    /// elements (sequence-region slices are sequences of those).
    pub base: Option<PatchValue>,
    /// Our value (`None` where ours deleted the key or element), or the
    /// conflicting ours slice for a sequence region conflict.
    pub ours: Option<PatchValue>,
    /// Their value (`None` where theirs deleted the key or element), or
    /// the conflicting theirs slice for a sequence region conflict.
    pub theirs: Option<PatchValue>,
    /// Why the edits conflict.
    pub reason: ConflictReason,
}

/// The result of a structural three-way merge.
#[derive(Debug, Clone, PartialEq)]
pub struct MergeResult {
    /// The merged document in the format's canonical form
    /// (`canonical_form`): RFC 8785 JCS for JSON, canonical key-sorted
    /// YAML for YAML, C14N 1.1 with comments for XML, the HTML
    /// canonical form for HTML. On a conflicted merge this is the
    /// best-effort document (ours wins at each conflict; every
    /// non-conflicting theirs change is applied).
    pub merged: String,
    /// Conflicts in ascending path order; empty when `clean`.
    pub conflicts: Vec<Conflict>,
    /// `true` when the merge had no conflicts.
    pub clean: bool,
}

/// Structurally merges `base`, `ours` and `theirs` in `format` with the
/// default [`MergeOptions`].
///
/// JSON, YAML and TOML are merged over the data model (RFC 6901
/// pointers, canonical equality per format). XML and HTML are merged
/// over the element/attribute/text tree model (selector paths,
/// identity-attribute element alignment, expanded-name equality — see
/// the [`xml`] module). [`Format::String`] is refused with
/// [`Error::UnsupportedMergeFormat`].
///
/// # Errors
///
/// Returns parse errors for malformed inputs,
/// [`Error::UnsupportedMergeFormat`] for formats without a merge,
/// [`Error::PatchUnrepresentable`] for a YAML mapping whose keys share
/// a pointer spelling, and rendering errors (JCS refusals for JSON,
/// C14N refusals for XML).
pub fn merge(format: Format, base: &str, ours: &str, theirs: &str) -> Result<MergeResult> {
    merge_with_options(format, base, ours, theirs, &MergeOptions::default())
}

/// Structurally merges `base`, `ours` and `theirs` in `format` under
/// explicit [`MergeOptions`].
///
/// # Errors
///
/// As [`merge`].
pub fn merge_with_options(
    format: Format,
    base: &str,
    ours: &str,
    theirs: &str,
    options: &MergeOptions,
) -> Result<MergeResult> {
    match format {
        Format::Json | Format::Yaml | Format::Toml => merge_tree(format, base, ours, theirs),
        Format::Xml | Format::Html | Format::Html4 | Format::Html5 => {
            xml::merge_documents(format, base, ours, theirs, options)
        }
        other => Err(Error::UnsupportedMergeFormat(other)),
    }
}

fn merge_tree(format: Format, base: &str, ours: &str, theirs: &str) -> Result<MergeResult> {
    let fmt = tree_format(format)?;
    let base_value = parse_document(base, fmt)?;
    let ours_value = parse_document(ours, fmt)?;
    let theirs_value = parse_document(theirs, fmt)?;
    let mut conflicts = Vec::new();
    let mut tokens = Vec::new();
    let merged = match merge_value(
        Some(&base_value),
        Some(&ours_value),
        Some(&theirs_value),
        &mut tokens,
        &mut conflicts,
        fmt,
    )? {
        Some(value) => value,
        None => unreachable!("a merge of three present roots always yields a value"),
    };
    conflicts.sort_by(|left, right| left.path.cmp(&right.path));
    let clean = conflicts.is_empty();
    let merged = render_canonical(&merged, fmt)?;
    Ok(MergeResult {
        merged,
        conflicts,
        clean,
    })
}

/// Canonical-form output for the merged value: RFC 8785 JCS for JSON
/// (matching `canonical_form(Format::Json, ..)`), canonical key-sorted
/// YAML for YAML, canonical TOML for TOML.
fn render_canonical(data: &PatchValue, fmt: TreeFormat) -> Result<String> {
    match fmt {
        TreeFormat::Json => crate::json::jcs_serialize(&data.to_json_value()),
        TreeFormat::Yaml => data.render_yaml(),
        TreeFormat::Toml => data.render_toml(),
    }
}

// -- three-way data-model merge --------------------------------------------

fn merge_value(
    base: Option<&PatchValue>,
    ours: Option<&PatchValue>,
    theirs: Option<&PatchValue>,
    tokens: &mut Vec<String>,
    conflicts: &mut Vec<Conflict>,
    fmt: TreeFormat,
) -> Result<Option<PatchValue>> {
    if option_eq(ours, theirs, fmt)? {
        return Ok(ours.cloned());
    }
    if option_eq(ours, base, fmt)? {
        return Ok(theirs.cloned());
    }
    if option_eq(theirs, base, fmt)? {
        return Ok(ours.cloned());
    }
    match (base, ours, theirs) {
        (
            Some(PatchValue::Mapping(base_entries)),
            Some(PatchValue::Mapping(ours_entries)),
            Some(PatchValue::Mapping(theirs_entries)),
        ) => {
            ensure_addressable(base_entries, tokens, fmt)?;
            ensure_addressable(ours_entries, tokens, fmt)?;
            ensure_addressable(theirs_entries, tokens, fmt)?;
            let merged = merge_mapping(
                base_entries,
                ours_entries,
                theirs_entries,
                tokens,
                conflicts,
                fmt,
            )?;
            Ok(Some(PatchValue::Mapping(merged)))
        }
        (
            Some(PatchValue::Sequence(base_items)),
            Some(PatchValue::Sequence(ours_items)),
            Some(PatchValue::Sequence(theirs_items)),
        ) => {
            let merged =
                merge_sequence(base_items, ours_items, theirs_items, tokens, conflicts, fmt)?;
            Ok(Some(PatchValue::Sequence(merged)))
        }
        (None, Some(_), Some(_)) => {
            push_conflict(
                tokens,
                base,
                ours,
                theirs,
                ConflictReason::AddAdd,
                conflicts,
            );
            Ok(ours.cloned())
        }
        (Some(_), None, Some(_)) | (Some(_), Some(_), None) => {
            push_conflict(
                tokens,
                base,
                ours,
                theirs,
                ConflictReason::ModifyDelete,
                conflicts,
            );
            Ok(ours.cloned())
        }
        _ => {
            push_conflict(tokens, base, ours, theirs, ConflictReason::Value, conflicts);
            Ok(ours.cloned())
        }
    }
}

fn merge_mapping(
    base: &[(PatchValue, PatchValue)],
    ours: &[(PatchValue, PatchValue)],
    theirs: &[(PatchValue, PatchValue)],
    tokens: &mut Vec<String>,
    conflicts: &mut Vec<Conflict>,
    fmt: TreeFormat,
) -> Result<Vec<(PatchValue, PatchValue)>> {
    let mut keys: Vec<PatchValue> = Vec::new();
    for entries in [base, ours, theirs] {
        for (key, _) in entries {
            if !keys.iter().any(|existing| existing == key) {
                keys.push(key.clone());
            }
        }
    }
    let mut merged = Vec::new();
    for key in keys {
        let base_value = mapping_get(base, &key);
        let ours_value = mapping_get(ours, &key);
        let theirs_value = mapping_get(theirs, &key);
        tokens.push(key.key_token());
        let value = merge_value(base_value, ours_value, theirs_value, tokens, conflicts, fmt)?;
        tokens.pop();
        if let Some(value) = value {
            merged.push((key, value));
        }
    }
    Ok(merged)
}

fn mapping_get<'a>(
    entries: &'a [(PatchValue, PatchValue)],
    key: &PatchValue,
) -> Option<&'a PatchValue> {
    entries
        .iter()
        .find(|(existing, _)| existing == key)
        .map(|(_, value)| value)
}

fn push_conflict(
    tokens: &[String],
    base: Option<&PatchValue>,
    ours: Option<&PatchValue>,
    theirs: Option<&PatchValue>,
    reason: ConflictReason,
    conflicts: &mut Vec<Conflict>,
) {
    conflicts.push(Conflict {
        path: pointer_encode(tokens),
        base: base.cloned(),
        ours: ours.cloned(),
        theirs: theirs.cloned(),
        reason,
    });
}

// -- canonical equality ----------------------------------------------------

fn canonical_eq(left: &PatchValue, right: &PatchValue, fmt: TreeFormat) -> Result<bool> {
    if left == right {
        return Ok(true);
    }
    Ok(canonical_key(left, fmt)? == canonical_key(right, fmt)?)
}

fn option_eq(
    left: Option<&PatchValue>,
    right: Option<&PatchValue>,
    fmt: TreeFormat,
) -> Result<bool> {
    match (left, right) {
        (None, None) => Ok(true),
        (Some(left), Some(right)) => canonical_eq(left, right, fmt),
        _ => Ok(false),
    }
}

fn seq_equals(left: &[PatchValue], right: &[PatchValue], fmt: TreeFormat) -> Result<bool> {
    if left.len() != right.len() {
        return Ok(false);
    }
    for (left_item, right_item) in left.iter().zip(right) {
        if !canonical_eq(left_item, right_item, fmt)? {
            return Ok(false);
        }
    }
    Ok(true)
}

// -- sequence merge --------------------------------------------------------

/// A side's edit against base: base items `[start, end)` are replaced by
/// `items` (a deletion has empty items, an insertion has `start == end`).
#[derive(Debug, Clone)]
struct Hunk {
    start: usize,
    end: usize,
    items: Vec<PatchValue>,
}

/// The final contribution of a resolved region to the merged sequence.
enum PlanEntry {
    Hunk(Hunk),
    /// A same-length changed region merged element-wise against base
    /// positions: the conflicts (if any) are reported at element and
    /// field paths, not as a whole-sequence conflict.
    Elementwise {
        start: usize,
        base: Vec<PatchValue>,
        ours: Vec<PatchValue>,
        theirs: Vec<PatchValue>,
    },
}

impl PlanEntry {
    fn sort_key(&self) -> (usize, usize) {
        match self {
            PlanEntry::Hunk(hunk) => (hunk.start, hunk.end),
            PlanEntry::Elementwise { start, base, .. } => (*start, start + base.len()),
        }
    }
}

#[derive(Default)]
struct ComponentGroup {
    ours: Vec<Hunk>,
    theirs: Vec<Hunk>,
}

/// The base span `[start, end)` covered by a component's hunks.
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

fn merge_sequence(
    base: &[PatchValue],
    ours: &[PatchValue],
    theirs: &[PatchValue],
    tokens: &mut Vec<String>,
    conflicts: &mut Vec<Conflict>,
    fmt: TreeFormat,
) -> Result<Vec<PatchValue>> {
    let ours_hunks = side_hunks(base, ours, fmt)?;
    let theirs_hunks = side_hunks(base, theirs, fmt)?;
    if ours_hunks.is_empty() && theirs_hunks.is_empty() {
        return Ok(base.to_vec());
    }

    let ours_count = ours_hunks.len();
    let total = ours_count + theirs_hunks.len();
    let mut union_find = UnionFind::new(total);
    let mut paired = vec![false; total];
    for (ours_index, ours_hunk) in ours_hunks.iter().enumerate() {
        for (theirs_index, theirs_hunk) in theirs_hunks.iter().enumerate() {
            if hunks_equal(ours_hunk, theirs_hunk, fmt)? {
                paired[ours_index] = true;
                paired[ours_count + theirs_index] = true;
                break;
            }
            if hunks_overlap(ours_hunk, theirs_hunk) {
                union_find.union(ours_index, ours_count + theirs_index);
            }
        }
    }

    let mut plan: Vec<PlanEntry> = Vec::new();
    for (index, hunk) in ours_hunks.iter().enumerate() {
        if paired[index] {
            plan.push(PlanEntry::Hunk(hunk.clone()));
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
    // Resolve components in base order so conflicts emitted at a shared
    // sequence pointer keep a stable, side-symmetric order.
    group_list.sort_by_key(group_span);
    for group in group_list {
        if group.ours.is_empty() {
            plan.extend(group.theirs.into_iter().map(PlanEntry::Hunk));
            continue;
        }
        if group.theirs.is_empty() {
            plan.extend(group.ours.into_iter().map(PlanEntry::Hunk));
            continue;
        }
        let (span_start, span_end) = group_span(&group);
        let ours_result = splice_component(base, span_start, span_end, &group.ours);
        let theirs_result = splice_component(base, span_start, span_end, &group.theirs);
        let base_slice = base[span_start..span_end].to_vec();
        if seq_equals(&ours_result, &theirs_result, fmt)? {
            plan.push(PlanEntry::Hunk(Hunk {
                start: span_start,
                end: span_end,
                items: ours_result,
            }));
        } else if !base_slice.is_empty()
            && ours_result.len() == base_slice.len()
            && theirs_result.len() == base_slice.len()
        {
            plan.push(PlanEntry::Elementwise {
                start: span_start,
                base: base_slice,
                ours: ours_result,
                theirs: theirs_result,
            });
        } else {
            push_conflict(
                tokens,
                Some(&PatchValue::Sequence(base_slice)),
                Some(&PatchValue::Sequence(ours_result.clone())),
                Some(&PatchValue::Sequence(theirs_result)),
                ConflictReason::SequenceOverlap,
                conflicts,
            );
            plan.push(PlanEntry::Hunk(Hunk {
                start: span_start,
                end: span_end,
                items: ours_result,
            }));
        }
    }

    plan.sort_by_key(PlanEntry::sort_key);
    let mut output: Vec<PatchValue> = Vec::new();
    let mut cursor = 0usize;
    for entry in plan {
        match entry {
            PlanEntry::Hunk(hunk) => {
                debug_assert!(cursor <= hunk.start, "non-overlapping sequence plan");
                output.extend(base[cursor..hunk.start].iter().cloned());
                output.extend(hunk.items);
                cursor = hunk.end;
            }
            PlanEntry::Elementwise {
                start,
                base: base_items,
                ours: ours_items,
                theirs: theirs_items,
            } => {
                let end = start + base_items.len();
                debug_assert!(cursor <= start, "non-overlapping sequence plan");
                output.extend(base[cursor..start].iter().cloned());
                for (index, ((base_item, ours_item), theirs_item)) in base_items
                    .iter()
                    .zip(&ours_items)
                    .zip(&theirs_items)
                    .enumerate()
                {
                    tokens.push((start + index).to_string());
                    let merged = merge_value(
                        Some(base_item),
                        Some(ours_item),
                        Some(theirs_item),
                        tokens,
                        conflicts,
                        fmt,
                    )?;
                    tokens.pop();
                    if let Some(value) = merged {
                        output.push(value);
                    }
                }
                cursor = end;
            }
        }
    }
    output.extend(base[cursor..].iter().cloned());
    Ok(output)
}

/// Expresses `side` against `base` as disjoint hunks in base order.
fn side_hunks(base: &[PatchValue], side: &[PatchValue], fmt: TreeFormat) -> Result<Vec<Hunk>> {
    if seq_equals(base, side, fmt)? {
        return Ok(Vec::new());
    }
    if base.is_empty() {
        return Ok(vec![Hunk {
            start: 0,
            end: 0,
            items: side.to_vec(),
        }]);
    }
    if side.is_empty() {
        return Ok(vec![Hunk {
            start: 0,
            end: base.len(),
            items: Vec::new(),
        }]);
    }
    if base.len().saturating_mul(side.len()) > ARRAY_MERGE_CELL_BUDGET {
        return Ok(vec![Hunk {
            start: 0,
            end: base.len(),
            items: side.to_vec(),
        }]);
    }
    let base_keys: Vec<String> = base
        .iter()
        .map(|value| canonical_key(value, fmt))
        .collect::<Result<_>>()?;
    let side_keys: Vec<String> = side
        .iter()
        .map(|value| canonical_key(value, fmt))
        .collect::<Result<_>>()?;
    let pairs = lcs_pairs(&base_keys, &side_keys);
    let mut hunks = Vec::new();
    let mut next_base = 0usize;
    let mut next_side = 0usize;
    for (base_index, side_index) in pairs {
        if next_base < base_index || next_side < side_index {
            hunks.push(Hunk {
                start: next_base,
                end: base_index,
                items: side[next_side..side_index].to_vec(),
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
    Ok(hunks)
}

/// Longest common subsequence match pairs `(base_index, side_index)`,
/// strictly increasing in both coordinates. Ties prefer advancing in
/// `base`, so the alignment is deterministic.
fn lcs_pairs(base_keys: &[String], side_keys: &[String]) -> Vec<(usize, usize)> {
    let base_len = base_keys.len();
    let side_len = side_keys.len();
    let width = side_len + 1;
    let mut table = vec![0u32; (base_len + 1) * width];
    for base_index in (0..base_len).rev() {
        for side_index in (0..side_len).rev() {
            let cell = base_index * width + side_index;
            table[cell] = if base_keys[base_index] == side_keys[side_index] {
                table[(base_index + 1) * width + side_index + 1] + 1
            } else {
                table[(base_index + 1) * width + side_index]
                    .max(table[base_index * width + side_index + 1])
            };
        }
    }
    let mut pairs = Vec::new();
    let mut base_index = 0usize;
    let mut side_index = 0usize;
    while base_index < base_len && side_index < side_len {
        if base_keys[base_index] == side_keys[side_index] {
            pairs.push((base_index, side_index));
            base_index += 1;
            side_index += 1;
        } else if table[(base_index + 1) * width + side_index]
            >= table[base_index * width + side_index + 1]
        {
            base_index += 1;
        } else {
            side_index += 1;
        }
    }
    pairs
}

fn hunks_equal(left: &Hunk, right: &Hunk, fmt: TreeFormat) -> Result<bool> {
    if left.start != right.start || left.end != right.end {
        return Ok(false);
    }
    seq_equals(&left.items, &right.items, fmt)
}

/// Two hunks conflict-relevant overlap:
/// * two non-empty base ranges overlap when they share a base index;
/// * an insertion conflicts with a non-empty range only strictly inside
///   it (at a boundary the insertion composes before or after);
/// * two insertions overlap only at the same base position.
fn hunks_overlap(left: &Hunk, right: &Hunk) -> bool {
    ranges_overlap(left.start, left.end, right.start, right.end)
}

/// The hunk-overlap rule on base ranges `[start, end)` (shared by the
/// tree and XML/HTML sequence merges).
fn ranges_overlap(
    left_start: usize,
    left_end: usize,
    right_start: usize,
    right_end: usize,
) -> bool {
    let left_insertion = left_start == left_end;
    let right_insertion = right_start == right_end;
    match (left_insertion, right_insertion) {
        (false, false) => left_start < right_end && right_start < left_end,
        (true, false) => right_start < left_start && left_start < right_end,
        (false, true) => left_start < right_start && right_start < left_end,
        (true, true) => left_start == right_start,
    }
}

/// Applies one side's hunks (all from the same side, so disjoint) to
/// `base[span_start..span_end]`.
fn splice_component(
    base: &[PatchValue],
    span_start: usize,
    span_end: usize,
    hunks: &[Hunk],
) -> Vec<PatchValue> {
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

struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
        }
    }

    fn find(&mut self, index: usize) -> usize {
        let mut root = index;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        let mut current = index;
        while self.parent[current] != root {
            let next = self.parent[current];
            self.parent[current] = root;
            current = next;
        }
        root
    }

    fn union(&mut self, left: usize, right: usize) {
        let left_root = self.find(left);
        let right_root = self.find(right);
        if left_root != right_root {
            if left_root < right_root {
                self.parent[right_root] = left_root;
            } else {
                self.parent[left_root] = right_root;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn lcs_pairs_is_deterministic_and_monotonic() {
        let pairs = lcs_pairs(&keys(&["a", "b", "c"]), &keys(&["x", "b", "c"]));
        assert_eq!(pairs, vec![(1, 1), (2, 2)]);

        let pairs = lcs_pairs(&keys(&["a", "b", "c"]), &keys(&["a", "c"]));
        assert_eq!(pairs, vec![(0, 0), (2, 1)]);

        let pairs = lcs_pairs(&keys(&["a", "b"]), &keys(&["b", "a"]));
        assert!(pairs.iter().all(|&(base, side)| base < 2 && side < 2));
        assert!(pairs
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0 && pair[0].1 < pair[1].1));
    }

    #[test]
    fn lcs_prefers_base_on_ties() {
        // Both [a, b] and [b, c] are longest; the tie-break advances
        // base first, matching (1, 0) = "b".
        let pairs = lcs_pairs(&keys(&["a", "b", "c"]), &keys(&["b", "a"]));
        assert_eq!(pairs, vec![(1, 0)]);
    }

    #[test]
    fn hunk_overlap_boundaries() {
        let insertion = |position: usize| Hunk {
            start: position,
            end: position,
            items: vec![],
        };
        let range = |start: usize, end: usize| Hunk {
            start,
            end,
            items: vec![],
        };
        assert!(hunks_overlap(&range(0, 2), &range(1, 3)));
        assert!(!hunks_overlap(&range(0, 2), &range(2, 3)));
        assert!(!hunks_overlap(&range(0, 2), &insertion(0)));
        assert!(hunks_overlap(&range(0, 2), &insertion(1)));
        assert!(!hunks_overlap(&range(0, 2), &insertion(2)));
        assert!(hunks_overlap(&insertion(1), &insertion(1)));
        assert!(!hunks_overlap(&insertion(1), &insertion(2)));
    }

    #[test]
    fn side_hunks_fall_back_to_whole_array_past_budget() {
        let base: Vec<PatchValue> = (0..=2000).map(PatchValue::Int).collect();
        let side: Vec<PatchValue> = (0..=2000)
            .map(|value| PatchValue::Int(value + 10_000))
            .collect();
        let hunks = side_hunks(&base, &side, TreeFormat::Json).unwrap();
        assert_eq!(hunks.len(), 1);
        assert_eq!(hunks[0].start, 0);
        assert_eq!(hunks[0].end, base.len());
        assert_eq!(hunks[0].items.len(), side.len());
    }

    #[test]
    fn side_hunks_reports_deletion_replacements_and_insertions() {
        let base = vec![
            PatchValue::String("a".to_string()),
            PatchValue::String("b".to_string()),
            PatchValue::String("c".to_string()),
        ];
        let side = vec![
            PatchValue::String("a".to_string()),
            PatchValue::String("x".to_string()),
            PatchValue::String("c".to_string()),
            PatchValue::String("d".to_string()),
        ];
        let hunks = side_hunks(&base, &side, TreeFormat::Json).unwrap();
        assert_eq!(hunks.len(), 2);
        assert_eq!((hunks[0].start, hunks[0].end), (1, 2));
        assert_eq!(hunks[0].items, vec![PatchValue::String("x".to_string())]);
        assert_eq!((hunks[1].start, hunks[1].end), (3, 3));
        assert_eq!(hunks[1].items, vec![PatchValue::String("d".to_string())]);

        let hunks = side_hunks(&base, &base[..1], TreeFormat::Json).unwrap();
        assert_eq!(hunks.len(), 1);
        assert_eq!((hunks[0].start, hunks[0].end), (1, 3));
        assert!(hunks[0].items.is_empty());
    }
}
