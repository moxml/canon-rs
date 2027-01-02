//! Standard patch formats over canon's canonical forms (moxml/canon#410).
//!
//! The comparison pipeline answers "are these equivalent?" and "what
//! differs?"; the patch layer answers "how do I turn one into the
//! other?". It emits the IETF and W3C patch formats — not a proprietary
//! format — so the result is consumable by the wider ecosystem:
//!
//! * RFC 6902 JSON Patch (with RFC 6901 JSON Pointers) for JSON, YAML
//!   and TOML, generated from canon's canonical data model (the
//!   sorted-key, canonical-scalar equality the formatters define: a
//!   value that canonicalizes identically is not patched).
//! * RFC 7396 JSON Merge Patch: apply plus a diff generator.
//! * RFC 5261 XML Patch ([`xml`]): a `<diff>` document of `<add>`,
//!   `<replace>` and `<remove>` operations located by XPath selectors.
//!
//! Every generated patch satisfies the round-trip property
//! `apply(a, generate(a, b)) == canonical_form(b)` and
//! `generate(a, a)` is empty.
//!
//! Example:
//! ```
//! use canon_rs::{patch, Format};
//!
//! let ops = patch::generate(r#"{"a":1,"b":2}"#, r#"{"b":2,"a":3}"#, Format::Json)?;
//! let text = ops.to_text(false)?;
//! assert_eq!(text, r#"[{"op":"replace","path":"/a","value":3}]"#);
//! let out = patch::apply(r#"{"a":1,"b":2}"#, &text, Format::Json)?;
//! assert_eq!(out, "{\n  \"a\": 3,\n  \"b\": 2\n}");
//! # Ok::<(), canon_rs::Error>(())
//! ```

pub mod xml;

mod value;

pub use value::PatchValue;

use crate::error::{Error, Result};
use crate::format::Format;
use crate::json::{JsonNumber, JsonValue};

/// RFC 6902 operation names.
const OPERATIONS: [&str; 6] = ["add", "remove", "replace", "move", "copy", "test"];

/// The array-diff walk is O(n*m) in element comparisons for the
/// position-anchored alignment. Past this many cells the diff emits a
/// single whole-array `replace` instead of walking: a patch the size
/// of the array is honest, a quadratic walk is not.
const ARRAY_DIFF_CELL_BUDGET: usize = 4_000_000;

/// The tree formats (JSON, YAML and TOML) whose data model is the
/// patch layer's object/array/scalar tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreeFormat {
    Json,
    Yaml,
    Toml,
}

/// One RFC 6902 operation.
#[derive(Debug, Clone, PartialEq)]
pub enum PatchOperation {
    /// `add` — insert or replace a value at `path`.
    Add {
        /// RFC 6901 pointer.
        path: String,
        /// Value to insert.
        value: PatchValue,
    },
    /// `remove` — remove the value at `path`.
    Remove {
        /// RFC 6901 pointer.
        path: String,
    },
    /// `replace` — replace the value at `path`.
    Replace {
        /// RFC 6901 pointer.
        path: String,
        /// Replacement value.
        value: PatchValue,
    },
    /// `move` — move the value at `from` to `path`.
    Move {
        /// Source RFC 6901 pointer.
        from: String,
        /// Destination RFC 6901 pointer.
        path: String,
    },
    /// `copy` — copy the value at `from` to `path`.
    Copy {
        /// Source RFC 6901 pointer.
        from: String,
        /// Destination RFC 6901 pointer.
        path: String,
    },
    /// `test` — assert the value at `path` is canonically equal to `value`.
    Test {
        /// RFC 6901 pointer.
        path: String,
        /// Expected value.
        value: PatchValue,
    },
}

impl PatchOperation {
    /// The operation name (`"add"`, `"remove"`, `"replace"`, `"move"`,
    /// `"copy"`, `"test"`).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            PatchOperation::Add { .. } => "add",
            PatchOperation::Remove { .. } => "remove",
            PatchOperation::Replace { .. } => "replace",
            PatchOperation::Move { .. } => "move",
            PatchOperation::Copy { .. } => "copy",
            PatchOperation::Test { .. } => "test",
        }
    }

    /// The operation's `path` pointer.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            PatchOperation::Add { path, .. }
            | PatchOperation::Remove { path }
            | PatchOperation::Replace { path, .. }
            | PatchOperation::Move { path, .. }
            | PatchOperation::Copy { path, .. }
            | PatchOperation::Test { path, .. } => path,
        }
    }

    /// The operation's `from` pointer (`move`/`copy` only).
    #[must_use]
    pub fn from(&self) -> Option<&str> {
        match self {
            PatchOperation::Move { from, .. } | PatchOperation::Copy { from, .. } => Some(from),
            _ => None,
        }
    }

    /// The operation's `value` (`add`/`replace`/`test` only).
    #[must_use]
    pub fn value(&self) -> Option<&PatchValue> {
        match self {
            PatchOperation::Add { value, .. }
            | PatchOperation::Replace { value, .. }
            | PatchOperation::Test { value, .. } => Some(value),
            _ => None,
        }
    }

    /// The operation's JSON value shape with Ruby's key order
    /// (`op`, `from`, `path`, `value` for `move`; `op`, `path`,
    /// `value` otherwise).
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let entry = |name: &str, value: String| (name.to_string(), JsonValue::String(value));
        let entries = match self {
            PatchOperation::Add { path, value } => vec![
                entry("op", "add".to_string()),
                entry("path", path.clone()),
                ("value".to_string(), value.to_json_value()),
            ],
            PatchOperation::Remove { path } => {
                vec![
                    entry("op", "remove".to_string()),
                    entry("path", path.clone()),
                ]
            }
            PatchOperation::Replace { path, value } => vec![
                entry("op", "replace".to_string()),
                entry("path", path.clone()),
                ("value".to_string(), value.to_json_value()),
            ],
            PatchOperation::Move { from, path } => vec![
                entry("op", "move".to_string()),
                entry("from", from.clone()),
                entry("path", path.clone()),
            ],
            PatchOperation::Copy { from, path } => vec![
                entry("op", "copy".to_string()),
                entry("from", from.clone()),
                entry("path", path.clone()),
            ],
            PatchOperation::Test { path, value } => vec![
                entry("op", "test".to_string()),
                entry("path", path.clone()),
                ("value".to_string(), value.to_json_value()),
            ],
        };
        JsonValue::Object(entries)
    }

    /// Compact JSON text of the operation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::JsonNumberOutOfRange`] for non-finite floats.
    pub fn to_json(&self) -> Result<String> {
        crate::json::generate_compact(&self.to_json_value())
    }
}

/// A generated patch document: RFC 6902 operations for JSON/YAML, an
/// RFC 5261 `<diff>` document for XML.
#[derive(Debug, Clone, PartialEq)]
pub enum GeneratedPatch {
    /// RFC 6902 operations, in application order.
    Operations(Vec<PatchOperation>),
    /// RFC 5261 `<diff>` document text.
    Xml(String),
}

impl GeneratedPatch {
    /// The patch as text: the serialized operations (pretty or compact
    /// JSON) for JSON/YAML, the `<diff>` document for XML.
    ///
    /// # Errors
    ///
    /// Returns [`Error::JsonNumberOutOfRange`] for non-finite floats.
    pub fn to_text(&self, pretty: bool) -> Result<String> {
        match self {
            GeneratedPatch::Operations(ops) => serialize(ops, pretty),
            GeneratedPatch::Xml(document) => Ok(document.clone()),
        }
    }
}

/// Generate a patch from `from` to `to` in `format`.
///
/// JSON, YAML and TOML return RFC 6902 operations; XML returns an RFC
/// 5261 `<diff>` document. A TOML date-time cannot be carried inside a
/// JSON Patch operation (operations are JSON documents): a patch that
/// would have to emit one is refused with
/// [`Error::PatchUnrepresentable`].
///
/// # Errors
///
/// Returns parse errors, [`Error::UnsupportedPatchFormat`], and
/// [`Error::PatchUnrepresentable`] for a YAML mapping whose keys share
/// a pointer spelling or a TOML date-time patch value.
pub fn generate(from: &str, to: &str, format: Format) -> Result<GeneratedPatch> {
    match format {
        Format::Xml => Ok(GeneratedPatch::Xml(xml::generate(from, to)?)),
        Format::Json | Format::Yaml | Format::Toml => {
            let fmt = tree_format(format)?;
            let source = parse_document(from, fmt)?;
            let target = parse_document(to, fmt)?;
            let mut ops = Vec::new();
            diff_value(&source, &target, &mut Vec::new(), &mut ops, fmt)?;
            Ok(GeneratedPatch::Operations(ops))
        }
        other => Err(Error::UnsupportedPatchFormat(other)),
    }
}

/// Apply a patch to `document` and return the patched document in the
/// format's canonical form.
///
/// `patch` is a JSON operations document for JSON/YAML/TOML, or an RFC
/// 5261 `<diff>` document for XML.
///
/// # Errors
///
/// Returns parse errors, [`Error::UnsupportedPatchFormat`], and
/// [`Error::PatchError`] naming the failing operation.
pub fn apply(document: &str, patch: &str, format: Format) -> Result<String> {
    match format {
        Format::Xml => xml::apply(document, patch),
        Format::Json | Format::Yaml | Format::Toml => {
            let fmt = tree_format(format)?;
            let data = parse_document(document, fmt)?;
            let ops = load_ops(patch)?;
            let patched = apply_data(&data, &ops, format)?;
            render(&patched, fmt)
        }
        other => Err(Error::UnsupportedPatchFormat(other)),
    }
}

/// Apply already-parsed operations to `document` and return the patched
/// document in the format's canonical form.
///
/// # Errors
///
/// Returns parse errors, [`Error::UnsupportedPatchFormat`], and
/// [`Error::PatchError`] naming the failing operation.
pub fn apply_ops(document: &str, ops: &[PatchOperation], format: Format) -> Result<String> {
    let fmt = tree_format(format)?;
    let data = parse_document(document, fmt)?;
    let patched = apply_data(&data, ops, format)?;
    render(&patched, fmt)
}

/// Apply operations to a document in data form. The input is not
/// mutated; the patched copy is returned.
///
/// # Errors
///
/// Returns [`Error::UnsupportedPatchFormat`] and [`Error::PatchError`]
/// naming the failing operation when a pointer does not resolve, an
/// index is out of range, or a `test` fails.
pub fn apply_data(
    document: &PatchValue,
    ops: &[PatchOperation],
    format: Format,
) -> Result<PatchValue> {
    let fmt = tree_format(format)?;
    let mut work = document.clone();
    for operation in ops {
        work = apply_op(work, operation, fmt)?;
    }
    Ok(work)
}

/// Apply an RFC 7396 JSON Merge Patch and return the canonical form of
/// the patched document.
///
/// # Errors
///
/// Returns parse errors, [`Error::UnsupportedPatchFormat`], and
/// rendering errors.
pub fn merge_patch(target: &str, patch: &str, format: Format) -> Result<String> {
    let fmt = tree_format(format)?;
    let target_value = parse_document(target, fmt)?;
    let patch_value = parse_document(patch, fmt)?;
    let result = merge_patch_data(&target_value, &patch_value);
    render(&result, fmt)
}

/// Apply an RFC 7396 merge patch to a document in data form: objects
/// merge recursively, a `null` member deletes, arrays replace
/// wholesale.
#[must_use]
pub fn merge_patch_data(target: &PatchValue, patch: &PatchValue) -> PatchValue {
    let PatchValue::Mapping(patch_entries) = patch else {
        return patch.clone();
    };
    let mut result = match target {
        PatchValue::Mapping(entries) => entries.clone(),
        _ => Vec::new(),
    };
    for (key, value) in patch_entries {
        if *value == PatchValue::Null {
            if let Some(index) = mapping_index_of_key(&result, key) {
                result.remove(index);
            }
        } else {
            let existing = mapping_get(&result, key)
                .cloned()
                .unwrap_or(PatchValue::Null);
            let merged = merge_patch_data(&existing, value);
            set_mapping_key(&mut result, key.clone(), merged);
        }
    }
    PatchValue::Mapping(result)
}

/// Generate the RFC 7396 merge patch taking `from` to `to`.
///
/// # Errors
///
/// Returns parse errors, [`Error::UnsupportedPatchFormat`], and
/// [`Error::PatchUnrepresentable`] when the target carries a `null`
/// member (RFC 7396 cannot represent it: `null` is the delete
/// operator).
pub fn merge_generate(from: &str, to: &str, format: Format) -> Result<PatchValue> {
    let fmt = tree_format(format)?;
    let source = parse_document(from, fmt)?;
    let target = parse_document(to, fmt)?;
    merge_diff(&source, &target, &mut Vec::new())
}

/// Parse a patch document (JSON operations text) into the operations.
///
/// # Errors
///
/// Returns parse errors and [`Error::PatchError`] for a document that
/// is not an array of valid operations.
pub fn load_ops(patch: &str) -> Result<Vec<PatchOperation>> {
    let value = crate::json::parse(patch)?;
    let JsonValue::Array(items) = value else {
        return Err(patch_error(
            "a patch document must be an array of operations",
        ));
    };
    let mut ops = Vec::with_capacity(items.len());
    for (index, raw) in items.iter().enumerate() {
        ops.push(normalize_op(raw, index)?);
    }
    Ok(ops)
}

/// Serialize a patch document (an RFC 6902 operations array) to its
/// JSON text, matching Ruby `Canon::Patch.serialize`.
///
/// # Errors
///
/// Returns [`Error::JsonNumberOutOfRange`] for non-finite floats.
pub fn serialize(ops: &[PatchOperation], pretty: bool) -> Result<String> {
    let value = JsonValue::Array(ops.iter().map(PatchOperation::to_json_value).collect());
    if pretty {
        crate::json::generate_pretty(&value)
    } else {
        crate::json::generate_compact(&value)
    }
}

// -- error helpers ---------------------------------------------------------

pub(crate) fn patch_error(message: impl Into<String>) -> Error {
    Error::PatchError {
        message: message.into(),
        operation: None,
    }
}

fn patch_op_error(message: impl Into<String>, operation: &PatchOperation) -> Error {
    Error::PatchError {
        message: message.into(),
        operation: operation.to_json().ok(),
    }
}

fn unrepresentable(message: impl Into<String>) -> Error {
    Error::PatchUnrepresentable(message.into())
}

// -- format dispatch -------------------------------------------------------

pub(crate) fn tree_format(format: Format) -> Result<TreeFormat> {
    match format {
        Format::Json => Ok(TreeFormat::Json),
        Format::Yaml => Ok(TreeFormat::Yaml),
        Format::Toml => Ok(TreeFormat::Toml),
        other => Err(Error::UnsupportedPatchFormat(other)),
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn parse_document(document: &str, fmt: TreeFormat) -> Result<PatchValue> {
    match fmt {
        TreeFormat::Json => Ok(PatchValue::from_json(&crate::json::parse(document)?)),
        TreeFormat::Yaml => Ok(PatchValue::from_yaml(&crate::yaml::parse(document)?)),
        TreeFormat::Toml => Ok(PatchValue::from_toml(&crate::toml::parse(document)?)),
    }
}

#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
pub(crate) fn parse_document(document: &str, fmt: TreeFormat) -> Result<PatchValue> {
    match fmt {
        TreeFormat::Json => Ok(PatchValue::from_json(&crate::json::parse(document)?)),
        TreeFormat::Yaml => Err(crate::yaml_unavailable_in_wasm()),
        TreeFormat::Toml => Ok(PatchValue::from_toml(&crate::toml::parse(document)?)),
    }
}

#[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
pub(crate) fn parse_document(document: &str, fmt: TreeFormat) -> Result<PatchValue> {
    match fmt {
        TreeFormat::Json => Ok(PatchValue::from_json(&crate::json::parse(document)?)),
        TreeFormat::Yaml => Err(crate::yaml_unavailable_in_wasm()),
        TreeFormat::Toml => Err(crate::toml_unavailable_in_wasm()),
    }
}

fn render(data: &PatchValue, fmt: TreeFormat) -> Result<String> {
    match fmt {
        TreeFormat::Json => data.render_json(),
        TreeFormat::Yaml => data.render_yaml(),
        TreeFormat::Toml => data.render_toml(),
    }
}

pub(crate) fn canonical_key(value: &PatchValue, fmt: TreeFormat) -> Result<String> {
    match fmt {
        TreeFormat::Json => value.canonical_key_json(),
        TreeFormat::Yaml => value.canonical_key_yaml(),
        TreeFormat::Toml => value.canonical_key_toml(),
    }
}

/// A TOML date-time cannot be carried inside an RFC 6902 operation
/// (operations serialize as JSON, where a date-time would degrade to a
/// plain string): refuse the patch instead of silently changing the
/// value's type.
fn ensure_operation_value(value: &PatchValue, fmt: TreeFormat, tokens: &[String]) -> Result<()> {
    if fmt != TreeFormat::Toml {
        return Ok(());
    }
    if let Some(text) = find_toml_datetime(value) {
        return Err(unrepresentable(format!(
            "a TOML date-time value ({text}) cannot be carried in a JSON Patch operation (at {})",
            pointer_encode(tokens)
        )));
    }
    Ok(())
}

fn find_toml_datetime(value: &PatchValue) -> Option<String> {
    match value {
        PatchValue::Datetime(text) => Some(text.clone()),
        PatchValue::Mapping(entries) => entries
            .iter()
            .find_map(|(_, item)| find_toml_datetime(item)),
        PatchValue::Sequence(items) => items.iter().find_map(find_toml_datetime),
        _ => None,
    }
}

// -- generation ------------------------------------------------------------

fn diff_value(
    source: &PatchValue,
    target: &PatchValue,
    tokens: &mut Vec<String>,
    ops: &mut Vec<PatchOperation>,
    fmt: TreeFormat,
) -> Result<()> {
    match (source, target) {
        (PatchValue::Mapping(source_entries), PatchValue::Mapping(target_entries)) => {
            diff_object(source_entries, target_entries, tokens, ops, fmt)
        }
        (PatchValue::Sequence(source_items), PatchValue::Sequence(target_items)) => {
            diff_array(source_items, target_items, tokens, ops, fmt)
        }
        _ => {
            if canonical_key(source, fmt)? != canonical_key(target, fmt)? {
                ensure_operation_value(target, fmt, tokens)?;
                ops.push(PatchOperation::Replace {
                    path: pointer_encode(tokens),
                    value: target.clone(),
                });
            }
            Ok(())
        }
    }
}

fn diff_object(
    source: &[(PatchValue, PatchValue)],
    target: &[(PatchValue, PatchValue)],
    tokens: &mut Vec<String>,
    ops: &mut Vec<PatchOperation>,
    fmt: TreeFormat,
) -> Result<()> {
    ensure_addressable(source, tokens, fmt)?;
    for (key, _) in source {
        if mapping_index_of_key(target, key).is_none() {
            tokens.push(key.key_token());
            ops.push(PatchOperation::Remove {
                path: pointer_encode(tokens),
            });
            tokens.pop();
        }
    }
    for (key, value) in target {
        tokens.push(key.key_token());
        if let Some(source_value) = mapping_get(source, key) {
            diff_value(source_value, value, tokens, ops, fmt)?;
        } else {
            ensure_operation_value(value, fmt, tokens)?;
            ops.push(PatchOperation::Add {
                path: pointer_encode(tokens),
                value: value.clone(),
            });
        }
        tokens.pop();
    }
    Ok(())
}

/// Position-anchored array alignment. The walk simulates RFC 6902's
/// sequential application on the working copy, so every op's index is
/// valid at the moment it is applied.
fn diff_array(
    source: &[PatchValue],
    target: &[PatchValue],
    tokens: &mut Vec<String>,
    ops: &mut Vec<PatchOperation>,
    fmt: TreeFormat,
) -> Result<()> {
    if source.is_empty() && target.is_empty() {
        return Ok(());
    }
    if source.len().saturating_mul(target.len()) > ARRAY_DIFF_CELL_BUDGET {
        ensure_operation_value(&PatchValue::Sequence(target.to_vec()), fmt, tokens)?;
        ops.push(PatchOperation::Replace {
            path: pointer_encode(tokens),
            value: PatchValue::Sequence(target.to_vec()),
        });
        return Ok(());
    }
    let source_keys: Vec<String> = source
        .iter()
        .map(|value| canonical_key(value, fmt))
        .collect::<Result<_>>()?;
    let target_keys: Vec<String> = target
        .iter()
        .map(|value| canonical_key(value, fmt))
        .collect::<Result<_>>()?;
    let mut work_keys = source_keys;
    let mut index = 0usize;
    while index < target.len() {
        if index < work_keys.len() && work_keys[index] == target_keys[index] {
            index += 1;
            continue;
        }
        emit_array_step(
            target,
            &target_keys,
            &mut work_keys,
            tokens,
            ops,
            index,
            fmt,
        )?;
        index += 1;
    }
    let mut surplus = work_keys.len() as isize - 1;
    while surplus >= target.len() as isize {
        tokens.push(surplus.to_string());
        ops.push(PatchOperation::Remove {
            path: pointer_encode(tokens),
        });
        tokens.pop();
        surplus -= 1;
    }
    Ok(())
}

fn emit_array_step(
    target: &[PatchValue],
    target_keys: &[String],
    work_keys: &mut Vec<String>,
    tokens: &mut Vec<String>,
    ops: &mut Vec<PatchOperation>,
    index: usize,
    fmt: TreeFormat,
) -> Result<()> {
    let wanted = &target_keys[index];
    let found = ((index + 1)..work_keys.len()).find(|&candidate| work_keys[candidate] == *wanted);
    if let Some(found) = found {
        tokens.push(found.to_string());
        let from = pointer_encode(tokens);
        tokens.pop();
        tokens.push(index.to_string());
        let path = pointer_encode(tokens);
        tokens.pop();
        ops.push(PatchOperation::Move { from, path });
        let value = work_keys.remove(found);
        work_keys.insert(index, value);
    } else if index < work_keys.len() && !target_keys[(index + 1)..].contains(&work_keys[index]) {
        tokens.push(index.to_string());
        ensure_operation_value(&target[index], fmt, tokens)?;
        ops.push(PatchOperation::Replace {
            path: pointer_encode(tokens),
            value: target[index].clone(),
        });
        tokens.pop();
        work_keys[index] = wanted.clone();
    } else {
        tokens.push(index.to_string());
        ensure_operation_value(&target[index], fmt, tokens)?;
        ops.push(PatchOperation::Add {
            path: pointer_encode(tokens),
            value: target[index].clone(),
        });
        tokens.pop();
        work_keys.insert(index, wanted.clone());
    }
    Ok(())
}

fn merge_diff(
    source: &PatchValue,
    target: &PatchValue,
    tokens: &mut Vec<String>,
) -> Result<PatchValue> {
    if let (PatchValue::Mapping(source_entries), PatchValue::Mapping(target_entries)) =
        (source, target)
    {
        let mut patch: Vec<(PatchValue, PatchValue)> = Vec::new();
        for (key, _) in source_entries {
            if mapping_index_of_key(target_entries, key).is_none() {
                patch.push((key.clone(), PatchValue::Null));
            }
        }
        for (key, value) in target_entries {
            tokens.push(key.key_token());
            let merged = if let Some(source_value) = mapping_get(source_entries, key) {
                merge_diff(source_value, value, tokens)?
            } else {
                reject_nulls(value, tokens)?;
                value.clone()
            };
            tokens.pop();
            if let Some(index) = mapping_index_of_key(&patch, key) {
                patch[index].1 = merged;
            } else {
                patch.push((key.clone(), merged));
            }
        }
        Ok(PatchValue::Mapping(patch))
    } else {
        reject_nulls(target, tokens)?;
        Ok(target.clone())
    }
}

fn reject_nulls(value: &PatchValue, tokens: &[String]) -> Result<()> {
    if contains_null(value) {
        return Err(unrepresentable(format!(
            "RFC 7396 cannot represent a null value (at {})",
            pointer_encode(tokens)
        )));
    }
    Ok(())
}

fn contains_null(value: &PatchValue) -> bool {
    match value {
        PatchValue::Null => true,
        PatchValue::Mapping(entries) => entries.iter().any(|(_, item)| contains_null(item)),
        PatchValue::Sequence(items) => items.iter().any(contains_null),
        _ => false,
    }
}

// -- application -----------------------------------------------------------

fn apply_op(doc: PatchValue, operation: &PatchOperation, fmt: TreeFormat) -> Result<PatchValue> {
    match operation {
        PatchOperation::Add { path, value } => {
            let tokens = pointer_decode(path)?;
            add_value(doc, &tokens, value, operation, fmt)
        }
        PatchOperation::Remove { path } => {
            let tokens = pointer_decode(path)?;
            remove_value(doc, &tokens, operation, fmt)
        }
        PatchOperation::Replace { path, value } => {
            let tokens = pointer_decode(path)?;
            replace_value(doc, &tokens, value, operation, fmt)
        }
        PatchOperation::Move { from, path } => {
            let from_tokens = pointer_decode(from)?;
            let tokens = pointer_decode(path)?;
            let value = fetch_value(&doc, &from_tokens, operation, fmt)?.clone();
            let doc = remove_value(doc, &from_tokens, operation, fmt)?;
            add_value(doc, &tokens, &value, operation, fmt)
        }
        PatchOperation::Copy { from, path } => {
            let from_tokens = pointer_decode(from)?;
            let tokens = pointer_decode(path)?;
            let value = fetch_value(&doc, &from_tokens, operation, fmt)?.clone();
            add_value(doc, &tokens, &value, operation, fmt)
        }
        PatchOperation::Test { path, value } => {
            let tokens = pointer_decode(path)?;
            let existing = fetch_value(&doc, &tokens, operation, fmt)?;
            if canonical_key(existing, fmt)? != canonical_key(value, fmt)? {
                return Err(patch_op_error(
                    format!("test operation failed at {}", operation.path()),
                    operation,
                ));
            }
            Ok(doc)
        }
    }
}

fn add_value(
    mut doc: PatchValue,
    tokens: &[String],
    value: &PatchValue,
    operation: &PatchOperation,
    fmt: TreeFormat,
) -> Result<PatchValue> {
    if tokens.is_empty() {
        return Ok(value.clone());
    }
    let (parent, token) = resolve_parent(&mut doc, tokens, operation, fmt)?;
    match parent {
        PatchValue::Mapping(entries) => {
            let key = match mapping_key_index(entries, &token, fmt) {
                Some(index) => entries[index].0.clone(),
                None => PatchValue::String(token),
            };
            set_mapping_key(entries, key, value.clone());
        }
        PatchValue::Sequence(items) => {
            if token == "-" {
                items.push(value.clone());
            } else {
                match array_index(&token) {
                    Some(index) if index <= items.len() => items.insert(index, value.clone()),
                    _ => {
                        return Err(patch_op_error(
                            format!("add index out of range at {}", operation.path()),
                            operation,
                        ))
                    }
                }
            }
        }
        _ => {
            return Err(patch_op_error(
                format!("cannot add into a scalar at {}", operation.path()),
                operation,
            ))
        }
    }
    Ok(doc)
}

fn remove_value(
    mut doc: PatchValue,
    tokens: &[String],
    operation: &PatchOperation,
    fmt: TreeFormat,
) -> Result<PatchValue> {
    if tokens.is_empty() {
        return Err(patch_op_error("cannot remove the document root", operation));
    }
    let (parent, token) = resolve_parent(&mut doc, tokens, operation, fmt)?;
    match parent {
        PatchValue::Mapping(entries) => {
            let Some(index) = mapping_key_index(entries, &token, fmt) else {
                return Err(patch_op_error(
                    format!("no member at {}", operation.path()),
                    operation,
                ));
            };
            entries.remove(index);
        }
        PatchValue::Sequence(items) => {
            let Some(index) = array_index(&token).filter(|&index| index < items.len()) else {
                return Err(patch_op_error(
                    format!("remove index out of range at {}", operation.path()),
                    operation,
                ));
            };
            items.remove(index);
        }
        _ => {
            return Err(patch_op_error(
                format!("cannot remove from a scalar at {}", operation.path()),
                operation,
            ))
        }
    }
    Ok(doc)
}

fn replace_value(
    mut doc: PatchValue,
    tokens: &[String],
    value: &PatchValue,
    operation: &PatchOperation,
    fmt: TreeFormat,
) -> Result<PatchValue> {
    if tokens.is_empty() {
        return Ok(value.clone());
    }
    let (parent, token) = resolve_parent(&mut doc, tokens, operation, fmt)?;
    match parent {
        PatchValue::Mapping(entries) => {
            let Some(index) = mapping_key_index(entries, &token, fmt) else {
                return Err(patch_op_error(
                    format!("no member at {}", operation.path()),
                    operation,
                ));
            };
            entries[index].1 = value.clone();
        }
        PatchValue::Sequence(items) => {
            let Some(index) = array_index(&token).filter(|&index| index < items.len()) else {
                return Err(patch_op_error(
                    format!("replace index out of range at {}", operation.path()),
                    operation,
                ));
            };
            items[index] = value.clone();
        }
        _ => {
            return Err(patch_op_error(
                format!("cannot replace inside a scalar at {}", operation.path()),
                operation,
            ))
        }
    }
    Ok(doc)
}

fn fetch_value<'a>(
    doc: &'a PatchValue,
    tokens: &[String],
    operation: &PatchOperation,
    fmt: TreeFormat,
) -> Result<&'a PatchValue> {
    if tokens.is_empty() {
        return Ok(doc);
    }
    let (parent, token) = resolve_parent_ref(doc, tokens, operation, fmt)?;
    match parent {
        PatchValue::Mapping(entries) => {
            let Some(index) = mapping_key_index(entries, &token, fmt) else {
                return Err(patch_op_error(
                    format!("no member at {}", operation.path()),
                    operation,
                ));
            };
            Ok(&entries[index].1)
        }
        PatchValue::Sequence(items) => {
            let Some(index) = array_index(&token).filter(|&index| index < items.len()) else {
                return Err(patch_op_error(
                    format!("index out of range at {}", operation.path()),
                    operation,
                ));
            };
            Ok(&items[index])
        }
        _ => Err(patch_op_error(
            format!("cannot descend into a scalar at {}", operation.path()),
            operation,
        )),
    }
}

fn resolve_parent<'a>(
    doc: &'a mut PatchValue,
    tokens: &[String],
    operation: &PatchOperation,
    fmt: TreeFormat,
) -> Result<(&'a mut PatchValue, String)> {
    let mut current: &mut PatchValue = doc;
    let Some((last, steps)) = tokens.split_last() else {
        return Ok((current, String::new()));
    };
    for token in steps {
        let next: &mut PatchValue = match current {
            PatchValue::Mapping(entries) => {
                let Some(index) = mapping_key_index(entries, token, fmt) else {
                    return Err(patch_op_error(
                        format!("pointer does not resolve at {}", operation.path()),
                        operation,
                    ));
                };
                &mut entries[index].1
            }
            PatchValue::Sequence(items) => {
                let Some(index) = array_index(token).filter(|&index| index < items.len()) else {
                    return Err(patch_op_error(
                        format!("pointer does not resolve at {}", operation.path()),
                        operation,
                    ));
                };
                &mut items[index]
            }
            _ => {
                return Err(patch_op_error(
                    format!("pointer does not resolve at {}", operation.path()),
                    operation,
                ))
            }
        };
        current = next;
    }
    Ok((current, last.clone()))
}

fn resolve_parent_ref<'a>(
    doc: &'a PatchValue,
    tokens: &[String],
    operation: &PatchOperation,
    fmt: TreeFormat,
) -> Result<(&'a PatchValue, String)> {
    let mut current: &PatchValue = doc;
    let Some((last, steps)) = tokens.split_last() else {
        return Ok((current, String::new()));
    };
    for token in steps {
        let next: &PatchValue = match current {
            PatchValue::Mapping(entries) => {
                let Some(index) = mapping_key_index(entries, token, fmt) else {
                    return Err(patch_op_error(
                        format!("pointer does not resolve at {}", operation.path()),
                        operation,
                    ));
                };
                &entries[index].1
            }
            PatchValue::Sequence(items) => {
                let Some(index) = array_index(token).filter(|&index| index < items.len()) else {
                    return Err(patch_op_error(
                        format!("pointer does not resolve at {}", operation.path()),
                        operation,
                    ));
                };
                &items[index]
            }
            _ => {
                return Err(patch_op_error(
                    format!("pointer does not resolve at {}", operation.path()),
                    operation,
                ))
            }
        };
        current = next;
    }
    Ok((current, last.clone()))
}

// -- RFC 6901 pointers -----------------------------------------------------

pub(crate) fn pointer_encode(tokens: &[String]) -> String {
    if tokens.is_empty() {
        return String::new();
    }
    let escaped: Vec<String> = tokens.iter().map(|token| escape_token(token)).collect();
    format!("/{}", escaped.join("/"))
}

fn pointer_decode(pointer: &str) -> Result<Vec<String>> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(patch_error(format!(
            "invalid pointer {pointer:?} (must start with /)"
        )));
    }
    Ok(pointer[1..].split('/').map(unescape_token).collect())
}

fn escape_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    for c in token.chars() {
        match c {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

fn array_index(token: &str) -> Option<usize> {
    if token == "0" {
        return Some(0);
    }
    let bytes = token.as_bytes();
    if bytes.is_empty()
        || !(b'1'..=b'9').contains(&bytes[0])
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    token.parse::<usize>().ok()
}

// -- mapping helpers -------------------------------------------------------

fn mapping_index_of_key(entries: &[(PatchValue, PatchValue)], key: &PatchValue) -> Option<usize> {
    entries.iter().position(|(existing, _)| existing == key)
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

fn set_mapping_key(
    entries: &mut Vec<(PatchValue, PatchValue)>,
    key: PatchValue,
    value: PatchValue,
) {
    if let Some(index) = mapping_index_of_key(entries, &key) {
        entries[index].1 = value;
    } else {
        entries.push((key, value));
    }
}

/// Mapping keys are addressed by their pointer spelling. A string key
/// is addressed exactly; a non-string scalar key (YAML symbols,
/// integers, nil) by its `to_s` spelling whenever that is unambiguous.
fn mapping_key_index(
    entries: &[(PatchValue, PatchValue)],
    token: &str,
    fmt: TreeFormat,
) -> Option<usize> {
    let string_key = PatchValue::String(token.to_string());
    if let Some(index) = mapping_index_of_key(entries, &string_key) {
        return Some(index);
    }
    if fmt == TreeFormat::Yaml {
        return entries.iter().position(|(key, _)| {
            !matches!(key, PatchValue::String(_)) && key.ruby_to_s() == token
        });
    }
    None
}

pub(crate) fn ensure_addressable(
    entries: &[(PatchValue, PatchValue)],
    tokens: &[String],
    fmt: TreeFormat,
) -> Result<()> {
    if fmt != TreeFormat::Yaml {
        return Ok(());
    }
    let mut seen: Vec<String> = Vec::new();
    for (key, _) in entries {
        let token = key.key_token();
        if !seen.contains(&token) {
            seen.push(token);
        }
    }
    for token in seen {
        let keys: Vec<&PatchValue> = entries
            .iter()
            .filter(|(key, _)| key.key_token() == token)
            .map(|(key, _)| key)
            .collect();
        if keys.len() > 1 {
            let inspected: Vec<String> = keys.iter().map(|key| key.inspect_ruby()).collect();
            let mut path_tokens = tokens.to_vec();
            path_tokens.push(token);
            return Err(unrepresentable(format!(
                "YAML mapping keys {} share the pointer spelling {}",
                inspected.join(" / "),
                pointer_encode(&path_tokens)
            )));
        }
    }
    Ok(())
}

// -- operation normalization -----------------------------------------------

fn normalize_op(raw: &JsonValue, index: usize) -> Result<PatchOperation> {
    let JsonValue::Object(entries) = raw else {
        return Err(patch_error(format!("operation {index} is not an object")));
    };
    let entry = |key: &str| {
        entries
            .iter()
            .find(|(existing, _)| existing == key)
            .map(|(_, value)| value)
    };
    let name_value = entry("op");
    let name = match name_value {
        Some(JsonValue::String(text)) => text.as_str(),
        other => {
            return Err(patch_error(format!(
                "operation {index}: unknown op {}",
                json_inspect(other)
            )))
        }
    };
    if !OPERATIONS.contains(&name) {
        return Err(patch_error(format!(
            "operation {index}: unknown op {name:?}"
        )));
    }
    let Some(path_value) = entry("path") else {
        return Err(patch_error(format!("operation {index}: missing path")));
    };
    match name {
        "move" | "copy" => {
            let Some(from_value) = entry("from") else {
                return Err(patch_error(format!("operation {index}: {name} needs from")));
            };
            let path = pointer_string(path_value)?;
            let from = pointer_string(from_value)?;
            if name == "move" {
                Ok(PatchOperation::Move { from, path })
            } else {
                Ok(PatchOperation::Copy { from, path })
            }
        }
        "add" | "replace" | "test" => {
            let Some(value) = entry("value") else {
                return Err(patch_error(format!(
                    "operation {index}: {name} needs value"
                )));
            };
            let path = pointer_string(path_value)?;
            let value = PatchValue::from_json(value);
            match name {
                "add" => Ok(PatchOperation::Add { path, value }),
                "replace" => Ok(PatchOperation::Replace { path, value }),
                _ => Ok(PatchOperation::Test { path, value }),
            }
        }
        _ => {
            let path = pointer_string(path_value)?;
            Ok(PatchOperation::Remove { path })
        }
    }
}

fn pointer_string(value: &JsonValue) -> Result<String> {
    match value {
        JsonValue::String(text) => Ok(text.clone()),
        other => Err(patch_error(format!(
            "a pointer must be a string, got {}",
            json_inspect(Some(other))
        ))),
    }
}

fn json_inspect(value: Option<&JsonValue>) -> String {
    match value {
        None | Some(JsonValue::Null) => "nil".to_string(),
        Some(JsonValue::Bool(flag)) => flag.to_string(),
        Some(JsonValue::Number(JsonNumber::Int(number))) => number.to_string(),
        Some(JsonValue::Number(JsonNumber::Float(number))) => crate::util::ruby_float_to_s(*number),
        Some(JsonValue::String(text)) => format!("{text:?}"),
        Some(other) => other.inspect_ruby(),
    }
}
