//! The CBOR-LD internal representation and its CBOR wire form.
//!
//! The specification extends the JSON-LD internal representation
//! (arrays, maps, strings, numbers, booleans, null) with byte
//! sequences. [`Value`] is that representation: text strings are
//! [`Value::Text`], byte sequences (decoded CBOR byte strings and
//! codec-produced bytes) are [`Value::Bytes`], numbers are
//! [`Value::Integer`] / [`Value::Float`], maps are ordered
//! `(key, value)` pairs whose keys may be integers before
//! decompression, and arrays are [`Value::Array`]. Map equality is
//! structural with `Integer` and `Float` distinct keys (Ruby `eql?`
//! semantics), matching the reference implementation's Hash lookups.
//!
//! Serialization follows the specification's CBOR rules: null and
//! booleans in major type 7, safe integers (no fractional part,
//! `|n| <= 2^53-1`) as shortest-form CBOR integers, other numbers as
//! CBOR floating-point values, strings as UTF-8 text strings, byte
//! sequences as byte strings, arrays and maps recursively. Output is
//! encoded through [`crate::cbor::encode_deterministic`] (RFC 8949
//! Section 4.2.1 deterministic CBOR).

use crate::cbor::CborValue;
use crate::error::{Error, Result};
use crate::json::{JsonNumber, JsonValue};
use crate::util::ruby_float_to_s;

use super::{codes, err, MAX_SAFE_INTEGER, TAG};

/// The CBOR-LD internal representation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    /// JSON `null` / CBOR null.
    Null,
    /// JSON boolean / CBOR simple 20/21.
    Bool(bool),
    /// JSON integer (also CBOR-LD term identifiers and dictionary codes).
    Integer(i128),
    /// JSON floating-point number.
    Float(f64),
    /// UTF-8 text string (always valid UTF-8).
    Text(String),
    /// CBOR byte sequence.
    Bytes(Vec<u8>),
    /// Array.
    Array(Vec<Value>),
    /// Ordered map; keys may be text, integers or (from crafted CBOR)
    /// any other value before validation.
    Map(Vec<(Value, Value)>),
}

impl Value {
    /// True for `null`.
    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// The Ruby class name the reference implementation reports in
    /// diagnostics.
    pub(crate) fn type_name_ruby(&self) -> &'static str {
        match self {
            Value::Null => "NilClass",
            Value::Bool(true) => "TrueClass",
            Value::Bool(false) => "FalseClass",
            Value::Integer(_) => "Integer",
            Value::Float(_) => "Float",
            Value::Text(_) => "String",
            Value::Bytes(_) => "Canon::Cborld::ByteString",
            Value::Array(_) => "Array",
            Value::Map(_) => "Hash",
        }
    }

    /// Ruby `inspect` rendering for diagnostics.
    pub(crate) fn inspect_ruby(&self) -> String {
        match self {
            Value::Null => "nil".to_string(),
            Value::Bool(value) => value.to_string(),
            Value::Integer(value) => value.to_string(),
            Value::Float(value) => ruby_float_to_s(*value),
            Value::Text(text) => format!("{text:?}"),
            Value::Bytes(bytes) => format!(
                "#<Canon::Cborld::ByteString {}>",
                crate::util::hex_encode(bytes)
            ),
            Value::Array(items) => {
                let parts: Vec<String> = items.iter().map(Value::inspect_ruby).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Map(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(key, item)| format!("{} => {}", key.inspect_ruby(), item.inspect_ruby()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }

    /// Ruby `to_s` rendering (interpolation and type-scoped sorting).
    pub(crate) fn ruby_to_s(&self) -> String {
        match self {
            Value::Null => String::new(),
            Value::Bool(value) => value.to_string(),
            Value::Integer(value) => value.to_string(),
            Value::Float(value) => ruby_float_to_s(*value),
            Value::Text(text) => text.clone(),
            other => other.inspect_ruby(),
        }
    }

    /// Converts a validated document value to [`JsonValue`]. Byte
    /// sequences become `null` (validated documents never contain
    /// them).
    pub(crate) fn to_json_value(&self) -> JsonValue {
        match self {
            Value::Null => JsonValue::Null,
            Value::Bool(value) => JsonValue::Bool(*value),
            Value::Integer(value) => JsonValue::Number(JsonNumber::Int(*value)),
            Value::Float(value) => JsonValue::Number(JsonNumber::Float(*value)),
            Value::Text(text) => JsonValue::String(text.clone()),
            Value::Bytes(_) => JsonValue::Null,
            Value::Array(items) => {
                JsonValue::Array(items.iter().map(Value::to_json_value).collect())
            }
            Value::Map(entries) => JsonValue::Object(
                entries
                    .iter()
                    .map(|(key, item)| {
                        let key = match key {
                            Value::Text(text) => text.clone(),
                            other => other.ruby_to_s(),
                        };
                        (key, item.to_json_value())
                    })
                    .collect(),
            ),
        }
    }

    /// Compact JSON text in Ruby `JSON.generate` shape (preserving map
    /// order).
    pub(crate) fn to_json_compact(&self) -> Result<String> {
        crate::json::generate_compact(&self.to_json_value()).map_err(|error| {
            err(
                codes::ERR_INVALID_PAYLOAD_STRUCTURE,
                format!("cannot serialize CBOR-LD document as JSON: {error}"),
            )
        })
    }
}

/// Ruby `eql?`-style map-key equality: structural equality where
/// `Integer` and `Float` are distinct (f64 `==` semantics for floats).
impl Value {
    /// Ruby `==` equality used when comparing term definitions and
    /// context values: numeric cross-type equality (`1 == 1.0`), maps
    /// compared key-order-insensitively with `eql?` keys and `==`
    /// values.
    pub(crate) fn ruby_eq(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Integer(left), Value::Float(right)) => int_float_eq(*left, *right),
            (Value::Float(left), Value::Integer(right)) => int_float_eq(*right, *left),
            (Value::Float(left), Value::Float(right)) => left == right,
            (Value::Integer(left), Value::Integer(right)) => left == right,
            (Value::Array(left), Value::Array(right)) => {
                left.len() == right.len()
                    && left.iter().zip(right.iter()).all(|(a, b)| a.ruby_eq(b))
            }
            (Value::Map(left), Value::Map(right)) => {
                left.len() == right.len()
                    && left.iter().all(|(key, value)| {
                        right.iter().any(|(other_key, other_value)| {
                            key == other_key && value.ruby_eq(other_value)
                        })
                    })
            }
            _ => self == other,
        }
    }
}

fn int_float_eq(integer: i128, float: f64) -> bool {
    if !float.is_finite() || float.fract() != 0.0 {
        return false;
    }
    // 2^127, the exclusive upper bound of i128 as an f64.
    if float.abs() >= 170_141_183_460_469_231_731_687_303_715_884_105_728.0 {
        return false;
    }
    (float as i128) == integer && (integer as f64) == float
}

// -- map helpers -----------------------------------------------------------

/// Looks up a string-keyed map entry.
pub(crate) fn map_get<'a>(map: &'a Value, key: &str) -> Option<&'a Value> {
    match map {
        Value::Map(entries) => entries
            .iter()
            .find_map(|(candidate, value)| match candidate {
                Value::Text(text) if text == key => Some(value),
                _ => None,
            }),
        _ => None,
    }
}

/// Looks up a map entry by any value key (Ruby `eql?` key equality).
pub(crate) fn map_get_value<'a>(map: &'a Value, key: &Value) -> Option<&'a Value> {
    match map {
        Value::Map(entries) => entries
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value),
        _ => None,
    }
}

/// True when a map contains `key`.
pub(crate) fn map_contains_key(map: &Value, key: &Value) -> bool {
    map_get_value(map, key).is_some()
}

/// Ruby `Hash#[]=`: replaces an existing equal key in place or appends.
pub(crate) fn map_set(map: &mut Value, key: Value, value: Value) {
    if let Value::Map(entries) = map {
        if let Some(pair) = entries.iter_mut().find(|(candidate, _)| candidate == &key) {
            pair.1 = value;
        } else {
            entries.push((key, value));
        }
    }
}

/// Ruby `Hash#merge` over two map values: `over` wins on equal keys,
/// keeping `base`'s position for existing keys.
pub(crate) fn map_merge(base: &Value, over: &Value) -> Value {
    let mut result = base.clone();
    if let (Value::Map(result_entries), Value::Map(over_entries)) = (&mut result, over) {
        for (key, value) in over_entries {
            if let Some(pair) = result_entries
                .iter_mut()
                .find(|(candidate, _)| candidate == key)
            {
                pair.1 = value.clone();
            } else {
                result_entries.push((key.clone(), value.clone()));
            }
        }
    }
    result
}

/// The entries of a map value, or an empty slice.
pub(crate) fn map_entries(value: &Value) -> &[(Value, Value)] {
    match value {
        Value::Map(entries) => entries,
        _ => &[],
    }
}

// -- JSON conversions ------------------------------------------------------

/// Normalizes a JSON-LD document supplied to [`super::encode`].
///
/// JSON text is parsed with strict duplicate-key checking; the value
/// tree is deep-copied and validated against the JSON data model.
pub(crate) fn normalize_document(input: &str) -> Result<Value> {
    let parsed = match crate::json::parse(input) {
        Ok(value) => value,
        Err(Error::JsonParse(message)) => {
            return Err(err(
                codes::ERR_INVALID_DOCUMENT,
                format!("invalid JSON-LD document: {message}"),
            ));
        }
        Err(Error::JsonDuplicateKey(key)) => {
            return Err(err(
                codes::ERR_INVALID_DOCUMENT,
                format!("invalid JSON-LD document: duplicate key {key:?}"),
            ));
        }
        Err(other) => {
            return Err(err(
                codes::ERR_INVALID_DOCUMENT,
                format!("invalid JSON-LD document: {other}"),
            ));
        }
    };
    if !matches!(parsed, JsonValue::Object(_) | JsonValue::Array(_)) {
        return Err(err(
            codes::ERR_INVALID_DOCUMENT,
            format!(
                "JSON-LD document must be a map or an array, got {}",
                json_type_name_ruby(&parsed)
            ),
        ));
    }
    normalize_json_value(&parsed, "$")
}

/// Converts a [`JsonValue`] to the internal representation, rejecting
/// non-finite numbers and duplicate object keys.
pub(crate) fn normalize_json_value(value: &JsonValue, path: &str) -> Result<Value> {
    match value {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(flag) => Ok(Value::Bool(*flag)),
        JsonValue::String(text) => Ok(Value::Text(text.clone())),
        JsonValue::Number(JsonNumber::Int(number)) => Ok(Value::Integer(*number)),
        JsonValue::Number(JsonNumber::Float(number)) => {
            if !number.is_finite() {
                return Err(err(
                    codes::ERR_INVALID_DOCUMENT,
                    format!("non-finite number at {path} is not representable in JSON-LD"),
                ));
            }
            Ok(Value::Float(*number))
        }
        JsonValue::Array(items) => {
            let mut result = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                result.push(normalize_json_value(item, &format!("{path}[{index}]"))?);
            }
            Ok(Value::Array(result))
        }
        JsonValue::Object(entries) => {
            let mut result: Vec<(Value, Value)> = Vec::with_capacity(entries.len());
            for (key, item) in entries {
                let normalized_key = Value::Text(key.clone());
                if result
                    .iter()
                    .any(|(candidate, _)| candidate == &normalized_key)
                {
                    return Err(err(
                        codes::ERR_INVALID_DOCUMENT,
                        format!("duplicate JSON object key {key:?} at {path}"),
                    ));
                }
                let child = normalize_json_value(item, &format!("{path}.{key}"))?;
                result.push((normalized_key, child));
            }
            Ok(Value::Map(result))
        }
    }
}

fn json_type_name_ruby(value: &JsonValue) -> &'static str {
    match value {
        JsonValue::Null => "NilClass",
        JsonValue::Bool(true) => "TrueClass",
        JsonValue::Bool(false) => "FalseClass",
        JsonValue::Number(JsonNumber::Int(_)) => "Integer",
        JsonValue::Number(JsonNumber::Float(_)) => "Float",
        JsonValue::String(_) => "String",
        JsonValue::Array(_) => "Array",
        JsonValue::Object(_) => "Hash",
    }
}

// -- CBOR conversions ------------------------------------------------------

/// Serializes a document as a deterministic CBOR-LD payload: CBOR tag
/// 51997 whose content is `[registry_entry_id, document]`.
pub(crate) fn encode_payload(registry_entry_id: u64, document: &Value) -> Result<Vec<u8>> {
    let document = to_cbor_value(document)?;
    let wire = CborValue::Tag(
        TAG,
        Box::new(CborValue::Array(vec![
            CborValue::Unsigned(registry_entry_id),
            document,
        ])),
    );
    match crate::cbor::encode_deterministic(&wire) {
        Ok(bytes) => Ok(bytes),
        Err(Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        }) => Err(Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        }),
        Err(error) => Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            format!("cannot encode CBOR-LD payload: {error}"),
        )),
    }
}

/// Parses a CBOR-LD payload into its registry entry ID and document.
pub(crate) fn parse_payload(payload: &[u8]) -> Result<(u64, Value)> {
    let parsed = match crate::cbor::parse(payload) {
        Ok(value) => value,
        Err(Error::CborParse(message)) | Err(Error::CborDuplicateKey(message)) => {
            return Err(err(
                codes::ERR_INVALID_PAYLOAD_STRUCTURE,
                format!("malformed CBOR-LD payload: {message}"),
            ));
        }
        Err(other) => return Err(other),
    };
    let CborValue::Tag(tag, content) = parsed else {
        return Err(err(
            codes::ERR_NON_CBOR_LD_TAG,
            "CBOR-LD payload is not tagged with CBOR tag 51997 (0xCB1D)",
        ));
    };
    if tag != TAG {
        return Err(err(
            codes::ERR_NON_CBOR_LD_TAG,
            format!("CBOR-LD payload uses CBOR tag {tag}; CBOR-LD 1.0 requires tag 51997 (0xCB1D)"),
        ));
    }
    let CborValue::Array(mut items) = *content else {
        return Err(tag_content_error());
    };
    if items.len() != 2 || !matches!(items[0], CborValue::Unsigned(_)) {
        return Err(tag_content_error());
    }
    let registry_entry_id = match items.first() {
        Some(CborValue::Unsigned(id)) => *id,
        _ => return Err(tag_content_error()),
    };
    let document = from_cbor_value(items.pop().expect("two elements"))?;
    Ok((registry_entry_id, document))
}

fn tag_content_error() -> Error {
    err(
        codes::ERR_INVALID_PAYLOAD_STRUCTURE,
        "CBOR-LD tag content must be a two-element array whose first element is an unsigned integer registry entry ID",
    )
}

/// Converts an internal representation value to a [`CborValue`] tree
/// following the specification's CBOR serialization rules.
pub(crate) fn to_cbor_value(value: &Value) -> Result<CborValue> {
    match value {
        Value::Null => Ok(CborValue::Null),
        Value::Bool(flag) => Ok(CborValue::Bool(*flag)),
        Value::Bytes(bytes) => Ok(CborValue::Bytes(bytes.clone())),
        Value::Text(text) => Ok(CborValue::Text(text.clone())),
        Value::Integer(number) => integer_to_cbor(*number),
        Value::Float(number) => float_to_cbor(*number),
        Value::Array(items) => {
            let mut result = Vec::with_capacity(items.len());
            for item in items {
                result.push(to_cbor_value(item)?);
            }
            Ok(CborValue::Array(result))
        }
        Value::Map(entries) => {
            let mut result = Vec::with_capacity(entries.len());
            for (key, item) in entries {
                result.push((to_cbor_value(key)?, to_cbor_value(item)?));
            }
            Ok(CborValue::Map(result))
        }
    }
}

fn integer_to_cbor(number: i128) -> Result<CborValue> {
    if number.abs() <= MAX_SAFE_INTEGER {
        return Ok(signed_cbor_integer(number));
    }
    let converted = number as f64;
    if !converted.is_finite() {
        return Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            format!("number {number} is outside the floating-point range"),
        ));
    }
    Ok(CborValue::Float(converted))
}

fn float_to_cbor(number: f64) -> Result<CborValue> {
    if number.is_finite() && number == number.trunc() && number.abs() <= MAX_SAFE_INTEGER as f64 {
        return Ok(signed_cbor_integer(number as i128));
    }
    if !number.is_finite() {
        return Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            "non-finite number cannot be serialized as CBOR-LD",
        ));
    }
    Ok(CborValue::Float(number))
}

fn signed_cbor_integer(number: i128) -> CborValue {
    if number >= 0 {
        CborValue::Unsigned(number as u64)
    } else {
        CborValue::Negative((-number - 1) as u64)
    }
}

/// Converts a [`CborValue`] tree parsed from a CBOR-LD payload to the
/// internal representation.
pub(crate) fn from_cbor_value(value: CborValue) -> Result<Value> {
    match value {
        CborValue::Unsigned(argument) => Ok(Value::Integer(i128::from(argument))),
        CborValue::Negative(argument) => Ok(Value::Integer(-1 - i128::from(argument))),
        CborValue::Bytes(bytes) => Ok(Value::Bytes(bytes)),
        CborValue::Text(text) => Ok(Value::Text(text)),
        CborValue::Array(items) => {
            let mut result = Vec::with_capacity(items.len());
            for item in items {
                result.push(from_cbor_value(item)?);
            }
            Ok(Value::Array(result))
        }
        CborValue::Map(entries) => {
            let mut result: Vec<(Value, Value)> = Vec::with_capacity(entries.len());
            for (key, item) in entries {
                let key = from_cbor_value(key)?;
                let item = from_cbor_value(item)?;
                // Ruby Hash assignment: a repeated key replaces the value.
                if let Some(pair) = result.iter_mut().find(|(candidate, _)| candidate == &key) {
                    pair.1 = item;
                } else {
                    result.push((key, item));
                }
            }
            Ok(Value::Map(result))
        }
        CborValue::Bool(flag) => Ok(Value::Bool(flag)),
        CborValue::Null => Ok(Value::Null),
        CborValue::Float(number) => {
            if !number.is_finite() {
                return Err(err(
                    codes::ERR_INVALID_PAYLOAD_STRUCTURE,
                    "CBOR-LD payload contains a non-finite floating-point number",
                ));
            }
            Ok(Value::Float(number))
        }
        CborValue::Tag(tag, _) => Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            format!("nested CBOR tag {tag} is not allowed in a CBOR-LD payload"),
        )),
        CborValue::Undefined => Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            "CBOR undefined is not representable in CBOR-LD",
        )),
        CborValue::Simple(value) => Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            format!("CBOR simple value {value} is not representable in CBOR-LD"),
        )),
    }
}

/// Validates a decoded document against the JSON-LD data model: map
/// keys must be strings and no CBOR-LD byte sequence may remain.
pub(crate) fn validate_document(value: &Value) -> Result<()> {
    match value {
        Value::Map(entries) => {
            for (key, item) in entries {
                match key {
                    Value::Text(_) => validate_document(item)?,
                    _ => {
                        return Err(err(
                            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
                            format!(
                                "decoded CBOR-LD document contains a non-string map key ({})",
                                key.type_name_ruby()
                            ),
                        ));
                    }
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_document(item)?;
            }
            Ok(())
        }
        Value::Text(_) | Value::Integer(_) | Value::Bool(_) | Value::Null => Ok(()),
        Value::Float(number) => {
            if !number.is_finite() {
                return Err(err(
                    codes::ERR_INVALID_PAYLOAD_STRUCTURE,
                    "decoded CBOR-LD document contains a non-finite number",
                ));
            }
            Ok(())
        }
        Value::Bytes(_) => Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            "decoded CBOR-LD document contains a byte sequence, which has no JSON-LD representation",
        )),
    }
}
