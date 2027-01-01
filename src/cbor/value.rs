//! The CBOR data model (RFC 8949 Section 3) and diagnostic notation.

use std::collections::BTreeMap;
use std::fmt;

use crate::util::hex_encode;

/// A decoded CBOR data item.
///
/// Values compare by their canonical data-model semantics: map key order
/// is insignificant, all NaNs are equal, `-0.0` and `+0.0` are distinct,
/// and integers and floating-point numbers are different types.
#[derive(Debug, Clone)]
pub enum CborValue {
    /// Major type 0: unsigned integer.
    Unsigned(u64),
    /// Major type 1: negative integer `-1 - argument`.
    Negative(u64),
    /// Major type 2: byte string.
    Bytes(Vec<u8>),
    /// Major type 3: text string (always valid UTF-8).
    Text(String),
    /// Major type 4: array.
    Array(Vec<CborValue>),
    /// Major type 5: map, as source-ordered (key, value) entries.
    Map(Vec<(CborValue, CborValue)>),
    /// Major type 6: tagged item (tag number, content).
    Tag(u64, Box<CborValue>),
    /// Major type 7, simple value 20 / 21: `false` / `true`.
    Bool(bool),
    /// Major type 7, simple value 22: `null`.
    Null,
    /// Major type 7, simple value 23: `undefined`.
    Undefined,
    /// Major type 7: any other simple value (0..=19 or 32..=255).
    Simple(u8),
    /// Major type 7: IEEE 754 floating-point number.
    ///
    /// The decoder widens every half, single and double to `f64`; the
    /// deterministic encoder re-selects the shortest exact representation.
    Float(f64),
}

impl CborValue {
    /// Builds the CBOR integer for a signed Rust integer.
    #[must_use]
    pub fn int(value: i64) -> Self {
        if value >= 0 {
            CborValue::Unsigned(value as u64)
        } else {
            CborValue::Negative((-1i128 - i128::from(value)) as u64)
        }
    }

    /// Builds a CBOR text string.
    #[must_use]
    pub fn text(value: impl Into<String>) -> Self {
        CborValue::Text(value.into())
    }

    /// Builds a CBOR byte string.
    #[must_use]
    pub fn bytes(value: impl Into<Vec<u8>>) -> Self {
        CborValue::Bytes(value.into())
    }

    /// Builds a CBOR array.
    #[must_use]
    pub fn array(items: Vec<CborValue>) -> Self {
        CborValue::Array(items)
    }

    /// Builds a CBOR map from its entries.
    #[must_use]
    pub fn map(entries: Vec<(CborValue, CborValue)>) -> Self {
        CborValue::Map(entries)
    }

    /// The CBOR data-model type name used in diff messages.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            CborValue::Unsigned(_) => "unsigned integer",
            CborValue::Negative(_) => "negative integer",
            CborValue::Bytes(_) => "byte string",
            CborValue::Text(_) => "text string",
            CborValue::Array(_) => "array",
            CborValue::Map(_) => "map",
            CborValue::Tag(_, _) => "tag",
            CborValue::Bool(_) => "boolean",
            CborValue::Null => "null",
            CborValue::Undefined => "undefined",
            CborValue::Simple(_) => "simple value",
            CborValue::Float(_) => "floating-point number",
        }
    }
}

/// NaN equals NaN; other floats compare by bits so `-0.0 != +0.0`.
#[must_use]
pub(crate) fn float_eq(a: f64, b: f64) -> bool {
    (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits()
}

impl PartialEq for CborValue {
    fn eq(&self, other: &Self) -> bool {
        // For every encodable value, canonical-byte equality is exactly
        // data-model equality (map order, NaN payloads and float width
        // are already normalized by the deterministic encoder).
        if let (Ok(a), Ok(b)) = (
            crate::cbor::encode_deterministic(self),
            crate::cbor::encode_deterministic(other),
        ) {
            return a == b;
        }
        structural_eq(self, other)
    }
}

impl Eq for CborValue {}

/// Fallback equality for hand-built models the deterministic encoder
/// refuses (reserved simple values, duplicate map keys).
fn structural_eq(a: &CborValue, b: &CborValue) -> bool {
    match (a, b) {
        (CborValue::Unsigned(x), CborValue::Unsigned(y)) => x == y,
        (CborValue::Negative(x), CborValue::Negative(y)) => x == y,
        (CborValue::Bytes(x), CborValue::Bytes(y)) => x == y,
        (CborValue::Text(x), CborValue::Text(y)) => x == y,
        (CborValue::Array(x), CborValue::Array(y)) => x == y,
        (CborValue::Map(x), CborValue::Map(y)) => {
            x.len() == y.len()
                && x.iter().all(|(key, value)| {
                    y.iter()
                        .any(|(other_key, other_value)| key == other_key && value == other_value)
                })
        }
        (CborValue::Tag(t1, v1), CborValue::Tag(t2, v2)) => t1 == t2 && v1 == v2,
        (CborValue::Bool(x), CborValue::Bool(y)) => x == y,
        (CborValue::Null, CborValue::Null) | (CborValue::Undefined, CborValue::Undefined) => true,
        (CborValue::Simple(x), CborValue::Simple(y)) => x == y,
        (CborValue::Float(x), CborValue::Float(y)) => float_eq(*x, *y),
        _ => false,
    }
}

/// Canonical-encoding key bytes for every entry of a parsed map (parsed
/// maps have unique keys; a hand-built map with an unencodable key yields
/// `None`).
pub(crate) fn keyed_entries(
    entries: &[(CborValue, CborValue)],
) -> Option<BTreeMap<Vec<u8>, (&CborValue, &CborValue)>> {
    let mut map = BTreeMap::new();
    for (key, value) in entries {
        let bytes = crate::cbor::encode_deterministic(key).ok()?;
        map.insert(bytes, (key, value));
    }
    Some(map)
}

fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn display_float(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value.is_sign_negative() {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        }
    } else if value == 0.0 {
        if value.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        }
    } else {
        format!("{value:?}")
    }
}

/// RFC 8949 Section 8 diagnostic notation.
impl fmt::Display for CborValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CborValue::Unsigned(value) => write!(f, "{value}"),
            CborValue::Negative(value) => {
                if *value == u64::MAX {
                    f.write_str("-18446744073709551616")
                } else {
                    write!(f, "{}", -1 - (*value as i128))
                }
            }
            CborValue::Bytes(bytes) => write!(f, "h'{}'", hex_encode(bytes)),
            CborValue::Text(text) => f.write_str(&escape_text(text)),
            CborValue::Array(items) => {
                f.write_str("[")?;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str("]")
            }
            CborValue::Map(entries) => {
                f.write_str("{")?;
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{key}: {value}")?;
                }
                f.write_str("}")
            }
            CborValue::Tag(tag, inner) => write!(f, "{tag}({inner})"),
            CborValue::Bool(flag) => write!(f, "{flag}"),
            CborValue::Null => f.write_str("null"),
            CborValue::Undefined => f.write_str("undefined"),
            CborValue::Simple(value) => write!(f, "simple({value})"),
            CborValue::Float(value) => f.write_str(&display_float(*value)),
        }
    }
}
