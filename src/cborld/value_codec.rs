//! The Value Codec: registry-dictionary lookup, typed-value encoding
//! and decoding, and the integer <-> byte-sequence conversion used by
//! the tables encoded as bytes.
//!
//! The integer byte-sequence width selection mirrors the reference
//! implementation (1, 2, 4 or 8 bytes, big-endian; signed values use
//! two's complement); decoders accept any of those widths.

use crate::error::Result;

use super::registry::TableKey;
use super::state::{State, TermInfo};
use super::value::Value;
use super::{codes, err, types_encoded_as_bytes, MAX_SAFE_INTEGER};

/// The table type for a term and its JSON-LD type (the URL binding
/// takes precedence over the declared type).
pub(crate) fn table_type(term_info: &TermInfo, term_type: Option<&str>) -> String {
    let definition_id = term_info
        .definition
        .get("@id")
        .and_then(|value| match value {
            Value::Text(text) => Some(text.as_str()),
            _ => None,
        });
    let is_url = term_info.term == "@id"
        || term_info.term == "@type"
        || matches!(definition_id, Some("@id") | Some("@type"))
        || matches!(term_type, Some("@id") | Some("@vocab"));
    if is_url {
        "url".to_string()
    } else {
        term_type.unwrap_or("none").to_string()
    }
}

/// True when `value` is an integer number in the CBOR-LD / ECMAScript
/// sense (an integer, or a finite integral float).
pub(crate) fn integer_value(value: &Value) -> bool {
    match value {
        Value::Integer(_) => true,
        Value::Float(number) => number.is_finite() && *number == number.trunc(),
        _ => false,
    }
}

/// The integer value of an integer or integral float.
pub(crate) fn to_i128(value: &Value) -> Option<i128> {
    match value {
        Value::Integer(number) => Some(*number),
        Value::Float(number) if integer_value(value) => Some(*number as i128),
        _ => None,
    }
}

/// Encode Value algorithm.
pub(crate) fn encode_value(
    state: &State,
    term_info: &TermInfo,
    term_type: Option<&str>,
    value: &Value,
) -> Result<Value> {
    let table_type = table_type(term_info, term_type);
    if table_type == "url" && !matches!(value, Value::Text(_)) {
        return Err(err(
            codes::ERR_UNSUPPORTED_JSON_TYPE,
            format!(
                "invalid value type {} for URL; expected String",
                value.type_name_ruby()
            ),
        ));
    }

    if let Some(encoded) = encode_from_table(state, &table_type, value)? {
        return Ok(encoded);
    }

    if let Some(codec) = state.type_encoder(&table_type) {
        if let Some(encoded) = codec.encode(state, term_info, value)? {
            if !state.semantic_compression
                && !term_info.plural
                && matches!(encoded, Value::Array(_))
            {
                return Ok(value.clone());
            }
            return Ok(encoded);
        }
    }

    Ok(value.clone())
}

/// Registry-dictionary lookup (the first part of Encode Value).
fn encode_from_table(state: &State, table_type: &str, value: &Value) -> Result<Option<Value>> {
    let Some(sub_table) = state.type_table.get(table_type) else {
        return Ok(None);
    };
    let Some(lookup) = table_lookup_key(value) else {
        return Ok(None);
    };
    if let Some(code) = sub_table.get(&lookup) {
        if types_encoded_as_bytes(table_type) {
            return Ok(Some(bytes_from_integer(i128::from(*code), false)?));
        }
        return Ok(Some(Value::Integer(i128::from(*code))));
    }
    if table_type != "none" && integer_value(value) {
        let int_value = to_i128(value).expect("integer value");
        return Ok(Some(bytes_from_integer(int_value, true)?));
    }
    Ok(None)
}

/// Table lookups treat integral floats and integers as the same
/// ECMAScript number.
fn table_lookup_key(value: &Value) -> Option<TableKey> {
    if let Value::Float(number) = value {
        if integer_value(value) {
            return Some(TableKey::Integer(*number as i128));
        }
    }
    match value {
        Value::Text(text) => Some(TableKey::String(text.clone())),
        Value::Integer(number) => Some(TableKey::Integer(*number)),
        Value::Float(number) => Some(TableKey::float(*number)),
        Value::Bool(flag) => Some(TableKey::Bool(*flag)),
        _ => None,
    }
}

/// Create Value Decoder + Decode Value algorithms.
///
/// Returns `Ok(None)` when the value is an unhandled array requiring
/// structural conversion (Ruby's `NO_DECODER`).
pub(crate) fn create_value_decoder(
    state: &State,
    term_info: &TermInfo,
    value: &Value,
    term_type: Option<&str>,
) -> Result<Option<Value>> {
    let table_type = table_type(term_info, term_type);

    if state.reverse_type_table.contains_key(&table_type) {
        if let Some(decoded) = decode_from_table(state, &table_type, value)? {
            return Ok(Some(decoded));
        }
    }

    if let Some(codec) = state.type_decoder(&table_type) {
        if let Some(decoded) = codec.decode(state, term_info, value)? {
            return Ok(Some(decoded));
        }
    }

    if matches!(value, Value::Array(_)) {
        return Ok(None);
    }
    Ok(Some(value.clone()))
}

/// Registry-dictionary decoding (steps 8.1-8.8 of Create Value
/// Decoder).
fn decode_from_table(state: &State, table_type: &str, value: &Value) -> Result<Option<Value>> {
    let sub_table = state
        .reverse_type_table
        .get(table_type)
        .expect("caller checked the reverse table");
    let encoded_as_bytes = types_encoded_as_bytes(table_type);
    let mut use_table = false;
    let mut int_value: Option<i128> = None;

    match value {
        Value::Bytes(bytes) if encoded_as_bytes => {
            use_table = true;
            int_value = Some(unsigned_from_bytes(bytes)?);
        }
        _ if !encoded_as_bytes && integer_value(value) => {
            use_table = true;
            int_value = to_i128(value);
        }
        _ => {}
    }

    if use_table {
        let int_value = int_value.expect("table lookup value");
        let found = if (0..=i128::from(u64::MAX)).contains(&int_value) {
            sub_table.get(&(int_value as u64))
        } else {
            None
        };
        return match found {
            Some(key) => Ok(Some(key.to_value())),
            None => Err(err(
                codes::ERR_UNKNOWN_COMPRESSED_VALUE,
                format!("unknown compressed value {int_value} for table {table_type:?}"),
            )),
        };
    }

    if let Value::Bytes(bytes) = value {
        if table_type != "none" {
            return Ok(Some(Value::Integer(signed_from_bytes(bytes)?)));
        }
    }

    Ok(None)
}

/// Converts an integer to big-endian bytes (width 1/2/4/8).
pub(crate) fn bytes_from_integer(int_value: i128, signed: bool) -> Result<Value> {
    let raw = if signed {
        signed_bytes(int_value)?
    } else {
        unsigned_bytes(int_value)?
    };
    Ok(Value::Bytes(raw))
}

fn unsigned_bytes(value: i128) -> Result<Vec<u8>> {
    if value < 0 {
        Err(err(
            codes::ERR_COMPRESSION_VALUE_TOO_LARGE,
            format!("negative value {value} cannot be encoded as unsigned bytes"),
        ))
    } else if value < 0xFF {
        Ok(vec![value as u8])
    } else if value < 0xFFFF {
        Ok((value as u16).to_be_bytes().to_vec())
    } else if value < 0xFFFF_FFFF {
        Ok((value as u32).to_be_bytes().to_vec())
    } else if value < MAX_SAFE_INTEGER {
        Ok((value as u64).to_be_bytes().to_vec())
    } else {
        Err(err(
            codes::ERR_COMPRESSION_VALUE_TOO_LARGE,
            format!("compression value {value} is too large for bytes"),
        ))
    }
}

fn signed_bytes(value: i128) -> Result<Vec<u8>> {
    if (-0x80..0x7F).contains(&value) {
        Ok(vec![value as i8 as u8])
    } else if (-0x8000..0x7FFF).contains(&value) {
        Ok((value as i16).to_be_bytes().to_vec())
    } else if (-0x8000_0000..0x7FFF_FFFF).contains(&value) {
        Ok((value as i32).to_be_bytes().to_vec())
    } else if (-0x8000_0000_0000_0000..MAX_SAFE_INTEGER).contains(&value) {
        Ok((value as i64).to_be_bytes().to_vec())
    } else {
        Err(err(
            codes::ERR_COMPRESSION_VALUE_TOO_LARGE,
            format!("compression value {value} is too large for bytes"),
        ))
    }
}

/// Unsigned big-endian integer conversion of a byte sequence.
pub(crate) fn unsigned_from_bytes(bytes: &[u8]) -> Result<i128> {
    let value = match bytes.len() {
        1 => u64::from(bytes[0]),
        2 => u64::from(u16::from_be_bytes([bytes[0], bytes[1]])),
        4 => u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
        8 => u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        len => {
            return Err(err(
                codes::ERR_UNKNOWN_COMPRESSED_VALUE,
                format!("improperly formatted compressed integer bytes ({len} bytes)"),
            ));
        }
    };
    Ok(i128::from(value))
}

/// Signed two's-complement big-endian integer conversion of a byte
/// sequence.
pub(crate) fn signed_from_bytes(bytes: &[u8]) -> Result<i128> {
    match bytes.len() {
        1 => Ok(i128::from(bytes[0] as i8)),
        2 => Ok(i128::from(i16::from_be_bytes([bytes[0], bytes[1]]))),
        4 => Ok(i128::from(i32::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        8 => Ok(i128::from(i64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))),
        len => Err(err(
            codes::ERR_UNKNOWN_COMPRESSED_VALUE,
            format!("improperly formatted compressed integer bytes ({len} bytes)"),
        )),
    }
}
