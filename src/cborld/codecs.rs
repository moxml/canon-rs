//! The CBOR-LD codecs: URL family (http/https, `urn:uuid:`, `data:`,
//! base58btc DID URLs), XSD date/dateTime, multibase, plus the Context
//! Codec helpers.

use std::collections::BTreeMap;

use crate::error::Result;

use super::base58::{
    base58_decode, base58_encode, base64_decode, base64_encode, base64url_nopad_decode,
    base64url_nopad_encode,
};
use super::registry::{TableKey, TypeTables};
use super::state::{State, TermInfo};
use super::timestamp;
use super::value::Value;
use super::value_codec;
use super::{codes, err, url_prefix_id, url_prefix_name};

/// A codec implementation bound by a processing model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodecId {
    Url,
    XsdDate,
    XsdDateTime,
    Multibase,
}

impl CodecId {
    /// Maps a processing-model codec identifier to its implementation.
    pub(crate) fn from_identifier(identifier: &str) -> Option<CodecId> {
        match identifier {
            "url" => Some(CodecId::Url),
            "xsd-date" => Some(CodecId::XsdDate),
            "xsd-date-time" => Some(CodecId::XsdDateTime),
            "multibase" => Some(CodecId::Multibase),
            _ => None,
        }
    }

    /// Encodes a scalar value, returning `Ok(None)` when the codec does
    /// not apply (`NO_VALUE`).
    pub(crate) fn encode(
        self,
        state: &State,
        term_info: &TermInfo,
        value: &Value,
    ) -> Result<Option<Value>> {
        match self {
            CodecId::Url => url_encode(state, term_info, value),
            CodecId::XsdDate => Ok(xsd_date_encode(value)),
            CodecId::XsdDateTime => Ok(xsd_date_time_encode(value)),
            CodecId::Multibase => multibase_encode(value),
        }
    }

    /// Decodes an encoded value, returning `Ok(None)` when the codec
    /// does not apply (`NO_VALUE`).
    pub(crate) fn decode(
        self,
        state: &State,
        term_info: &TermInfo,
        value: &Value,
    ) -> Result<Option<Value>> {
        match self {
            CodecId::Url => url_decode(state, term_info, value),
            CodecId::XsdDate => Ok(xsd_date_decode(value)),
            CodecId::XsdDateTime => Ok(xsd_date_time_decode(value)),
            CodecId::Multibase => Ok(multibase_decode(value)),
        }
    }
}

// -- Context Codec ---------------------------------------------------------

/// Encode Context algorithm.
pub(crate) fn context_encode(type_table: &TypeTables, value: &Value) -> Option<u64> {
    let Value::Text(text) = value else {
        return None;
    };
    let table = type_table.get("context")?;
    table.get(&TableKey::String(text.clone())).copied()
}

/// Decode Context algorithm.
pub(crate) fn context_decode(
    reverse_context_table: &BTreeMap<u64, TableKey>,
    value: &Value,
) -> Result<Value> {
    if !matches!(value, Value::Integer(_) | Value::Float(_)) {
        return Ok(value.clone());
    }
    let key = match value {
        Value::Integer(number) => Some(*number),
        Value::Float(number) if value_codec::integer_value(value) => Some(*number as i128),
        _ => None,
    };
    if let Some(key) = key {
        if (0..=i128::from(u64::MAX)).contains(&key) {
            if let Some(found) = reverse_context_table.get(&(key as u64)) {
                return Ok(found.to_value());
            }
        }
    }
    Err(err(
        codes::ERR_UNDEFINED_COMPRESSED_CONTEXT,
        format!("undefined compressed context {}", value.inspect_ruby()),
    ))
}

// -- URL Codec -------------------------------------------------------------

/// The URL Prefix Table.
fn url_encode(state: &State, _term_info: &TermInfo, value: &Value) -> Result<Option<Value>> {
    let Value::Text(text) = value else {
        return Err(err(
            codes::ERR_UNSUPPORTED_JSON_TYPE,
            format!(
                "invalid value type {} for URL; expected String",
                value.type_name_ruby()
            ),
        ));
    };

    if state.semantic_compression {
        if let Some(term_id) = state.loader().term_to_id.get(text) {
            return Ok(Some(Value::Integer(i128::from(*term_id))));
        }
    }

    if !valid_url(text) {
        return Ok(None);
    }
    let Some(prefix) = matching_prefix(text) else {
        return Ok(None);
    };
    let encoded = match prefix {
        "http://" | "https://" => {
            let prefix_id = url_prefix_id(prefix).expect("prefix table entry");
            let rest = &text[prefix.len()..];
            Value::Array(vec![
                Value::Integer(i128::from(prefix_id)),
                Value::Text(rest.to_string()),
            ])
        }
        "urn:uuid:" => encode_uuid_urn(text)?,
        "data:" => encode_data_url(text),
        "did:v1:nym:" | "did:key:" => encode_base58_did_url(text, prefix),
        _ => return Ok(None),
    };
    Ok(Some(encoded))
}

fn valid_url(value: &str) -> bool {
    if !has_scheme(value) {
        return false;
    }
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    if value.starts_with("http://") || value.starts_with("https://") {
        let Some((_, rest)) = value.split_once("://") else {
            return false;
        };
        if rest.is_empty() {
            return false;
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return false;
        }
    }
    true
}

fn has_scheme(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for ch in chars {
        if ch == ':' {
            return true;
        }
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '-')) {
            return false;
        }
    }
    false
}

/// The URL Prefix Table entry matching `value`: the value starts with
/// the prefix and the remainder contains no colon.
fn matching_prefix(value: &str) -> Option<&'static str> {
    for (prefix, _) in super::URL_PREFIX_TABLE {
        if let Some(remainder) = value.strip_prefix(prefix) {
            if !remainder.contains(':') {
                return Some(prefix);
            }
        }
    }
    None
}

fn encode_uuid_urn(value: &str) -> Result<Value> {
    let rest = value.strip_prefix("urn:uuid:").expect("checked prefix");
    if rest == rest.to_lowercase() {
        let Some(bytes) = parse_uuid(rest) else {
            return Err(err(
                codes::ERR_INVALID_UUID,
                format!("invalid UUID {rest:?} in {value:?}"),
            ));
        };
        Ok(Value::Array(vec![Value::Integer(3), Value::Bytes(bytes)]))
    } else {
        Ok(Value::Array(vec![
            Value::Integer(3),
            Value::Text(rest.to_string()),
        ]))
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn parse_uuid(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if raw.len() != 36 {
        return None;
    }
    let mut bytes = Vec::with_capacity(16);
    let mut index = 0;
    while index < raw.len() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if raw[index] != b'-' {
                return None;
            }
            index += 1;
            continue;
        }
        if index + 1 >= raw.len() {
            return None;
        }
        let high = hex_value(raw[index])?;
        let low = hex_value(raw[index + 1])?;
        bytes.push((high << 4) | low);
        index += 2;
    }
    Some(bytes)
}

fn decode_uuid_urn(value: &Value) -> Option<Value> {
    let Value::Array(items) = value else {
        return None;
    };
    if items.len() != 2 {
        return None;
    }
    match &items[1] {
        Value::Text(tail) => Some(Value::Text(format!("urn:uuid:{tail}"))),
        Value::Bytes(bytes) if bytes.len() == 16 => {
            let hex = crate::util::hex_encode(bytes);
            Some(Value::Text(format!(
                "urn:uuid:{}-{}-{}-{}-{}",
                &hex[0..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..32]
            )))
        }
        _ => None,
    }
}

fn split_base64_data_url(value: &str) -> Option<(&str, &str)> {
    let rest = value.strip_prefix("data:")?;
    let marker = rest.rfind(";base64,")?;
    Some((&rest[..marker], &rest[marker + ";base64,".len()..]))
}

fn encode_data_url(value: &str) -> Value {
    if let Some((mediatype, data)) = split_base64_data_url(value) {
        if let Some(bytes) = base64_decode(data) {
            if base64_encode(&bytes) == data {
                return Value::Array(vec![
                    Value::Integer(4),
                    Value::Text(mediatype.to_string()),
                    Value::Bytes(bytes),
                ]);
            }
        }
    }
    Value::Array(vec![
        Value::Integer(4),
        Value::Text(value["data:".len()..].to_string()),
    ])
}

fn decode_data_url(value: &Value) -> Option<Value> {
    let Value::Array(items) = value else {
        return None;
    };
    if items.len() == 3 {
        let (Value::Text(mediatype), Value::Bytes(data)) = (&items[1], &items[2]) else {
            return None;
        };
        Some(Value::Text(format!(
            "data:{mediatype};base64,{}",
            base64_encode(data)
        )))
    } else if items.len() == 2 {
        let Value::Text(rest) = &items[1] else {
            return None;
        };
        Some(Value::Text(format!("data:{rest}")))
    } else {
        None
    }
}

fn encode_base58_did_url(value: &str, prefix: &str) -> Value {
    let prefix_id = url_prefix_id(prefix).expect("prefix table entry");
    let suffix = &value[prefix.len()..];
    let (authority, fragment) = match suffix.find('#') {
        Some(index) => (&suffix[..index], Some(&suffix[index + 1..])),
        None => (suffix, None),
    };
    let mut encoded = vec![
        Value::Integer(i128::from(prefix_id)),
        multibase_base58_token(authority),
    ];
    if let Some(fragment) = fragment {
        encoded.push(multibase_base58_token(fragment));
    }
    Value::Array(encoded)
}

fn multibase_base58_token(text: &str) -> Value {
    if let Some(rest) = text.strip_prefix('z') {
        if let Some(decoded) = base58_decode(rest) {
            return Value::Bytes(decoded);
        }
    }
    Value::Text(text.to_string())
}

fn decode_base58_did_url(value: &Value, prefix: &str) -> Option<Value> {
    let Value::Array(items) = value else {
        return None;
    };
    if items.len() != 2 && items.len() != 3 {
        return None;
    }
    let authority = did_url_component(&items[1])?;
    let mut url = format!("{prefix}{authority}");
    if items.len() == 3 {
        let fragment = did_url_component(&items[2])?;
        url.push('#');
        url.push_str(&fragment);
    }
    Some(Value::Text(url))
}

fn did_url_component(component: &Value) -> Option<String> {
    match component {
        Value::Bytes(bytes) => Some(format!("z{}", base58_encode(bytes))),
        Value::Text(text) => Some(text.clone()),
        _ => None,
    }
}

fn decode_http(value: &Value, prefix: &str) -> Option<Value> {
    let Value::Array(items) = value else {
        return None;
    };
    if items.len() != 2 {
        return None;
    }
    let Value::Text(rest) = &items[1] else {
        return None;
    };
    Some(Value::Text(format!("{prefix}{rest}")))
}

fn url_decode(state: &State, _term_info: &TermInfo, value: &Value) -> Result<Option<Value>> {
    if matches!(value, Value::Text(_)) {
        return Ok(None);
    }
    if let Value::Array(items) = value {
        let prefix = match items.first() {
            Some(Value::Integer(id)) if (0..=i128::from(u64::MAX)).contains(id) => {
                url_prefix_name(*id as u64)
            }
            _ => None,
        };
        let decoded = match prefix {
            Some("http://") => decode_http(value, "http://"),
            Some("https://") => decode_http(value, "https://"),
            Some("urn:uuid:") => decode_uuid_urn(value),
            Some("data:") => decode_data_url(value),
            Some("did:v1:nym:") => decode_base58_did_url(value, "did:v1:nym:"),
            Some("did:key:") => decode_base58_did_url(value, "did:key:"),
            _ => None,
        };
        return match decoded {
            Some(decoded) => Ok(Some(decoded)),
            None => Err(err(
                codes::ERR_UNKNOWN_COMPRESSED_VALUE,
                format!("unknown compressed URL {}", value.inspect_ruby()),
            )),
        };
    }

    if value_codec::integer_value(value) {
        if !state.semantic_compression {
            return Err(err(
                codes::ERR_UNKNOWN_COMPRESSED_VALUE,
                format!(
                    "compressed URL term identifier {} is not allowed without semantic compression",
                    value.ruby_to_s()
                ),
            ));
        }
        let id = value_codec::to_i128(value).expect("integer value");
        let term = if (0..=i128::from(u64::MAX)).contains(&id) {
            state.loader().id_to_term.get(&(id as u64))
        } else {
            None
        };
        return match term {
            Some(term) => Ok(Some(Value::Text(term.clone()))),
            None => Err(err(
                codes::ERR_UNKNOWN_CBORLD_TERM_ID,
                format!("unknown CBOR-LD term identifier {}", value.ruby_to_s()),
            )),
        };
    }

    Ok(None)
}

// -- XSD Date and XSD DateTime codecs --------------------------------------

fn xsd_date_encode(value: &Value) -> Option<Value> {
    let Value::Text(text) = value else {
        return None;
    };
    if text.contains('T') {
        return None;
    }
    let parsed = timestamp::parse_milliseconds(text)?;
    let seconds = parsed.div_euclid(1000);
    let expected = timestamp::format_date(seconds * 1000);
    if text != &expected {
        return None;
    }
    Some(Value::Integer(i128::from(seconds)))
}

fn xsd_date_decode(value: &Value) -> Option<Value> {
    if !value_codec::integer_value(value) {
        return None;
    }
    let seconds = value_codec::to_i128(value)?;
    let millis = seconds.checked_mul(1000)?;
    let millis = i64::try_from(millis).ok()?;
    Some(Value::Text(timestamp::format_date(millis)))
}

fn xsd_date_time_encode(value: &Value) -> Option<Value> {
    let Value::Text(text) = value else {
        return None;
    };
    if !text.contains('T') {
        return None;
    }
    let parsed = timestamp::parse_milliseconds(text)?;
    let seconds = parsed.div_euclid(1000);
    let Some(dot) = text.find('.') else {
        let expected = timestamp::format_iso8601(seconds * 1000).replace(".000Z", "Z");
        if text != &expected {
            return None;
        }
        return Some(Value::Integer(i128::from(seconds)));
    };
    let fraction = &text[dot + 1..];
    let mut milliseconds: i128 = 0;
    for byte in fraction.bytes() {
        if !byte.is_ascii_digit() {
            break;
        }
        milliseconds = milliseconds
            .saturating_mul(10)
            .saturating_add(i128::from(byte - b'0'));
    }
    let instant = i128::from(seconds)
        .checked_mul(1000)?
        .checked_add(milliseconds)?;
    let instant = i64::try_from(instant).ok()?;
    let expected = timestamp::format_iso8601(instant);
    if text != &expected {
        return None;
    }
    Some(Value::Array(vec![
        Value::Integer(i128::from(seconds)),
        Value::Integer(milliseconds),
    ]))
}

fn xsd_date_time_decode(value: &Value) -> Option<Value> {
    if value_codec::integer_value(value) {
        let seconds = value_codec::to_i128(value)?;
        let instant = i64::try_from(seconds.checked_mul(1000)?).ok()?;
        return Some(Value::Text(
            timestamp::format_iso8601(instant).replace(".000Z", "Z"),
        ));
    }
    if let Value::Array(items) = value {
        if items.len() == 2
            && value_codec::integer_value(&items[0])
            && value_codec::integer_value(&items[1])
        {
            let seconds = value_codec::to_i128(&items[0])?;
            let millis = value_codec::to_i128(&items[1])?;
            let instant = i64::try_from(seconds.checked_mul(1000)?.checked_add(millis)?).ok()?;
            return Some(Value::Text(timestamp::format_iso8601(instant)));
        }
    }
    None
}

// -- Multibase Codec -------------------------------------------------------

fn multibase_encode(value: &Value) -> Result<Option<Value>> {
    let Value::Text(text) = value else {
        return Ok(None);
    };
    if text.is_empty() {
        return Ok(None);
    }
    let mut chars = text.chars();
    let prefix_char = chars.next().expect("non-empty");
    let prefix_byte = match prefix_char {
        'z' => 0x7au8,
        'u' => 0x75,
        'M' => 0x4d,
        _ => return Ok(None),
    };
    let content = chars.as_str();
    let suffix = match prefix_char {
        'z' => match base58_decode(content) {
            Some(bytes) => bytes,
            None => {
                return Err(err(
                    codes::ERR_INVALID_MULTIBASE,
                    format!("invalid base58btc multibase value {text:?}"),
                ));
            }
        },
        'u' => {
            let decoded = base64url_nopad_decode(content);
            match decoded {
                Some(bytes) if base64url_nopad_encode(&bytes) == content => bytes,
                _ => {
                    return Err(err(
                        codes::ERR_INVALID_MULTIBASE,
                        format!("invalid base64url multibase value {text:?}"),
                    ));
                }
            }
        }
        'M' => {
            let decoded = base64_decode(content);
            match decoded {
                Some(bytes) if base64_encode(&bytes) == content => bytes,
                _ => {
                    return Err(err(
                        codes::ERR_INVALID_MULTIBASE,
                        format!("invalid base64pad multibase value {text:?}"),
                    ));
                }
            }
        }
        _ => return Ok(None),
    };
    let mut bytes = Vec::with_capacity(1 + suffix.len());
    bytes.push(prefix_byte);
    bytes.extend_from_slice(&suffix);
    Ok(Some(Value::Bytes(bytes)))
}

fn multibase_decode(value: &Value) -> Option<Value> {
    let Value::Bytes(bytes) = value else {
        return None;
    };
    if bytes.is_empty() {
        return None;
    }
    let prefix_byte = bytes[0];
    let prefix_char = match prefix_byte {
        0x7a => 'z',
        0x75 => 'u',
        0x4d => 'M',
        _ => return None,
    };
    let suffix = &bytes[1..];
    let encoded = match prefix_char {
        'z' => base58_encode(suffix),
        'u' => base64url_nopad_encode(suffix),
        'M' => base64_encode(suffix),
        _ => unreachable!(),
    };
    Some(Value::Text(format!("{prefix_char}{encoded}")))
}
