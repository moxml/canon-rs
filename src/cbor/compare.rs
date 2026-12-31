//! Data-model comparison and structured diff for CBOR documents.

use crate::error::Result;

use super::value::{float_eq, keyed_entries, CborValue};

/// Kind of a single CBOR difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborDifferenceKind {
    /// The item is present in `first` and absent in `second`.
    MissingNode,
    /// The item is absent in `first` and present in `second`.
    ExtraNode,
    /// The two items have different CBOR data-model types.
    TypeMismatch,
    /// The two items have the same type but different values.
    ValueMismatch,
}

impl CborDifferenceKind {
    /// Stable snake_case identifier used in JSON renderings.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CborDifferenceKind::MissingNode => "missing_node",
            CborDifferenceKind::ExtraNode => "extra_node",
            CborDifferenceKind::TypeMismatch => "type_mismatch",
            CborDifferenceKind::ValueMismatch => "value_mismatch",
        }
    }
}

/// One difference between two CBOR documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CborDifference {
    /// Path to the differing item: `""` for the root, `/0` for array
    /// index 0, `/key` for a text map key (RFC 6901 escaping), and
    /// `/<diagnostic>` for a map key of any other type.
    pub path: String,
    /// Difference kind.
    pub kind: CborDifferenceKind,
    /// Human-readable explanation.
    pub message: String,
    /// Diagnostic notation of the item in `first`, when present.
    pub value_a: Option<String>,
    /// Diagnostic notation of the item in `second`, when present.
    pub value_b: Option<String>,
}

/// Result of comparing two CBOR documents over the data model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CborDiffResult {
    /// True when the two documents have the same canonical form.
    pub equivalent: bool,
    /// Differences, in deterministic document order.
    pub differences: Vec<CborDifference>,
}

impl CborDiffResult {
    /// True when the two documents have the same canonical form.
    #[must_use]
    pub fn is_equivalent(&self) -> bool {
        self.equivalent
    }
}

/// Compares two CBOR documents over the data model: maps compare
/// order-insensitively by canonical key, all NaNs are equal, `-0.0` and
/// `+0.0` are distinct, integers and floats are different types.
///
/// # Errors
///
/// Returns a typed [`crate::Error`] for malformed CBOR input.
pub fn diff(first: &[u8], second: &[u8]) -> Result<CborDiffResult> {
    let left = super::parse(first)?;
    let right = super::parse(second)?;
    let mut differences = Vec::new();
    compare_values(&left, &right, "", &mut differences);
    Ok(CborDiffResult {
        equivalent: differences.is_empty(),
        differences,
    })
}

/// True when two CBOR documents have the same canonical form.
///
/// # Errors
///
/// Returns a typed [`crate::Error`] for malformed CBOR input.
pub fn equivalent(first: &[u8], second: &[u8]) -> Result<bool> {
    Ok(super::canonical_form(first)? == super::canonical_form(second)?)
}

fn compare_values(a: &CborValue, b: &CborValue, path: &str, out: &mut Vec<CborDifference>) {
    if a == b {
        return;
    }
    match (a, b) {
        (CborValue::Unsigned(x), CborValue::Unsigned(y)) => {
            if x != y {
                push_value_mismatch(a, b, path, "unsigned integers differ", out);
            }
        }
        (CborValue::Negative(x), CborValue::Negative(y)) => {
            if x != y {
                push_value_mismatch(a, b, path, "negative integers differ", out);
            }
        }
        (CborValue::Bytes(x), CborValue::Bytes(y)) => {
            if x != y {
                push_value_mismatch(a, b, path, "byte strings differ", out);
            }
        }
        (CborValue::Text(x), CborValue::Text(y)) => {
            if x != y {
                push_value_mismatch(a, b, path, "text strings differ", out);
            }
        }
        (CborValue::Float(x), CborValue::Float(y)) => {
            if !float_eq(*x, *y) {
                push_value_mismatch(a, b, path, "floating-point values differ", out);
            }
        }
        (CborValue::Simple(x), CborValue::Simple(y)) => {
            if x != y {
                push_value_mismatch(a, b, path, "simple values differ", out);
            }
        }
        (CborValue::Bool(x), CborValue::Bool(y)) => {
            if x != y {
                push_value_mismatch(a, b, path, "boolean values differ", out);
            }
        }
        (CborValue::Null, CborValue::Null) | (CborValue::Undefined, CborValue::Undefined) => {}
        (CborValue::Tag(tag_a, inner_a), CborValue::Tag(tag_b, inner_b)) => {
            if tag_a != tag_b {
                push_value_mismatch(
                    a,
                    b,
                    path,
                    &format!("tag numbers differ: {tag_a} vs {tag_b}"),
                    out,
                );
            } else {
                compare_values(inner_a, inner_b, path, out);
            }
        }
        (CborValue::Array(left), CborValue::Array(right)) => {
            let length = left.len().max(right.len());
            for index in 0..length {
                let child = format!("{path}/{index}");
                match (left.get(index), right.get(index)) {
                    (Some(x), Some(y)) => compare_values(x, y, &child, out),
                    (Some(x), None) => out.push(CborDifference {
                        path: child,
                        kind: CborDifferenceKind::MissingNode,
                        message: "item present only in the first document".to_string(),
                        value_a: Some(x.to_string()),
                        value_b: None,
                    }),
                    (None, Some(y)) => out.push(CborDifference {
                        path: child,
                        kind: CborDifferenceKind::ExtraNode,
                        message: "item present only in the second document".to_string(),
                        value_a: None,
                        value_b: Some(y.to_string()),
                    }),
                    (None, None) => unreachable!("index below max length"),
                }
            }
        }
        (CborValue::Map(left), CborValue::Map(right)) => compare_maps(left, right, path, out),
        _ => {
            if a.type_name() != b.type_name() {
                out.push(CborDifference {
                    path: path.to_string(),
                    kind: CborDifferenceKind::TypeMismatch,
                    message: format!("type mismatch: {} vs {}", a.type_name(), b.type_name()),
                    value_a: Some(a.to_string()),
                    value_b: Some(b.to_string()),
                });
            } else {
                push_value_mismatch(a, b, path, "values differ", out);
            }
        }
    }
}

fn compare_maps(
    left: &[(CborValue, CborValue)],
    right: &[(CborValue, CborValue)],
    path: &str,
    out: &mut Vec<CborDifference>,
) {
    let (Some(left_map), Some(right_map)) = (keyed_entries(left), keyed_entries(right)) else {
        push_value_mismatch(
            &CborValue::Map(left.to_vec()),
            &CborValue::Map(right.to_vec()),
            path,
            "maps differ",
            out,
        );
        return;
    };
    for (key_bytes, (key, value)) in &left_map {
        let child = map_child_path(path, key);
        match right_map.get(key_bytes) {
            Some((_, other)) => compare_values(value, other, &child, out),
            None => out.push(CborDifference {
                path: child,
                kind: CborDifferenceKind::MissingNode,
                message: format!("map key {key} present only in the first document"),
                value_a: Some(value.to_string()),
                value_b: None,
            }),
        }
    }
    for (key_bytes, (key, value)) in &right_map {
        if left_map.contains_key(key_bytes) {
            continue;
        }
        out.push(CborDifference {
            path: map_child_path(path, key),
            kind: CborDifferenceKind::ExtraNode,
            message: format!("map key {key} present only in the second document"),
            value_a: None,
            value_b: Some(value.to_string()),
        });
    }
}

fn push_value_mismatch(
    a: &CborValue,
    b: &CborValue,
    path: &str,
    message: &str,
    out: &mut Vec<CborDifference>,
) {
    out.push(CborDifference {
        path: path.to_string(),
        kind: CborDifferenceKind::ValueMismatch,
        message: message.to_string(),
        value_a: Some(a.to_string()),
        value_b: Some(b.to_string()),
    });
}

fn map_child_path(path: &str, key: &CborValue) -> String {
    match key {
        CborValue::Text(text) => {
            let escaped = text.replace('~', "~0").replace('/', "~1");
            format!("{path}/{escaped}")
        }
        other => format!("{path}/{other}"),
    }
}
