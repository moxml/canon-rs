//! RFC 8785 — the I-JSON Canonicalization Scheme (JCS), matching
//! Ruby `Canon::Json::JCS` semantics.

use std::cmp::Ordering;

use crate::error::{Error, Result};
use crate::json::{JsonNumber, JsonValue};
use crate::util::shortest_digits;

/// Reusable JCS canonicalizer scratch pool (per-record callers).
pub(crate) type JsonCanonicalScratch = super::canonical::Scratch;

/// Canonicalizes JSON text to its RFC 8785 JCS form.
///
/// # Errors
///
/// Returns [`Error::JsonParse`] for malformed input (including
/// duplicate keys and lone surrogates), [`Error::JcsIntegerOutOfRange`]
/// for integers beyond the IEEE 754 double exact-integer range, and
/// [`Error::JcsNonFiniteNumber`] for non-finite numbers.
pub fn canonicalize(json: &str) -> Result<String> {
    let mut out = String::with_capacity(json.len());
    canonicalize_into(json, &mut out)?;
    Ok(out)
}

/// Canonicalizes JSON text into a caller-owned buffer (cleared first),
/// letting per-record callers such as JSON Lines reuse one allocation.
///
/// # Errors
///
/// As [`canonicalize`].
pub(crate) fn canonicalize_into(json: &str, out: &mut String) -> Result<()> {
    super::canonical::canonicalize_into(json, out)
}

/// [`canonicalize_into`] with a reusable scratch pool (per-record
/// callers such as JSON Lines).
pub(crate) fn canonicalize_into_with_scratch(
    json: &str,
    out: &mut String,
    scratch: &mut super::canonical::Scratch,
) -> Result<()> {
    super::canonical::canonicalize_into_with(json, out, scratch)
}

/// Serializes a [`JsonValue`] to its RFC 8785 JCS canonical form.
///
/// # Errors
///
/// Returns [`Error::JcsIntegerOutOfRange`] for `2^53 < |n|` integers,
/// [`Error::JcsNonFiniteNumber`] for NaN/infinities, and
/// [`Error::JsonDuplicateKey`] if an object repeats a key.
pub fn serialize(value: &JsonValue) -> Result<String> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

fn write_value(value: &JsonValue, out: &mut String) -> Result<()> {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(number) => write_number(number, out)?,
        JsonValue::String(text) => write_string(text, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        JsonValue::Object(entries) => write_object(entries, out)?,
    }
    Ok(())
}

fn write_object(entries: &[(String, JsonValue)], out: &mut String) -> Result<()> {
    let len = entries.len();
    out.push('{');
    if len == 0 {
        out.push('}');
        return Ok(());
    }
    if len <= 16 {
        // Small objects (the overwhelmingly common case) sort their
        // member indices in a stack array without heap allocation.
        let mut order = [0u16; 16];
        for (slot, index) in order.iter_mut().take(len).enumerate() {
            *index = slot as u16;
        }
        insertion_sort_indices(&mut order[..len], entries);
        for pair in order[..len].windows(2) {
            if entries[pair[0] as usize].0 == entries[pair[1] as usize].0 {
                return Err(Error::JsonDuplicateKey(entries[pair[1] as usize].0.clone()));
            }
        }
        for (position, &index) in order[..len].iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            let (key, value) = &entries[index as usize];
            write_string(key, out);
            out.push(':');
            write_value(value, out)?;
        }
    } else {
        let mut order: Vec<usize> = (0..len).collect();
        order.sort_by(|&left, &right| cmp_utf16(&entries[left].0, &entries[right].0));
        for pair in order.windows(2) {
            if entries[pair[0]].0 == entries[pair[1]].0 {
                return Err(Error::JsonDuplicateKey(entries[pair[1]].0.clone()));
            }
        }
        for (position, &index) in order.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            let (key, value) = &entries[index];
            write_string(key, out);
            out.push(':');
            write_value(value, out)?;
        }
    }
    out.push('}');
    Ok(())
}

/// Insertion-sorts member indices by UTF-16 code-unit key order. Used
/// for small objects (at most 16 members) so the common case never
/// allocates a sort buffer.
fn insertion_sort_indices(order: &mut [u16], entries: &[(String, JsonValue)]) {
    for i in 1..order.len() {
        let index = order[i];
        let key = &entries[index as usize].0;
        let mut j = i;
        while j > 0 && cmp_utf16(&entries[order[j - 1] as usize].0, key) == Ordering::Greater {
            order[j] = order[j - 1];
            j -= 1;
        }
        order[j] = index;
    }
}

fn write_number(number: &JsonNumber, out: &mut String) -> Result<()> {
    match number {
        JsonNumber::Int(value) => {
            if value.unsigned_abs() > 9_007_199_254_740_992 {
                return Err(Error::JcsIntegerOutOfRange(value.to_string()));
            }
            write_i128(*value, out);
        }
        JsonNumber::Float(value) => {
            write_es6_number(*value, out)?;
        }
    }
    Ok(())
}

/// Appends a decimal signed integer without allocating an intermediate
/// `String`.
pub(crate) fn write_i128(value: i128, out: &mut String) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buffer = [0u8; 40];
    let negative = value < 0;
    let mut magnitude = value.unsigned_abs();
    let mut position = buffer.len();
    while magnitude > 0 {
        position -= 1;
        buffer[position] = b'0' + (magnitude % 10) as u8;
        magnitude /= 10;
    }
    if negative {
        out.push('-');
    }
    let digits = std::str::from_utf8(&buffer[position..]).expect("ASCII decimal digits");
    out.push_str(digits);
}

pub(crate) fn write_es6_number(value: f64, out: &mut String) -> Result<()> {
    if value.is_nan() || value.is_infinite() {
        return Err(Error::JcsNonFiniteNumber);
    }
    if value == 0.0 {
        out.push('0');
        return Ok(());
    }
    if value.is_sign_negative() {
        out.push('-');
    }
    let (digits, exponent) = shortest_digits(value.abs());
    let digit_count = digits.len() as i32;
    let k = exponent + 1;
    write_es6_digits(&digits, digit_count, k, out);
    Ok(())
}

fn write_es6_digits(digits: &str, n: i32, k: i32, out: &mut String) {
    if k <= 0 {
        if k <= -6 {
            write_exp_form(digits, k, out);
            return;
        }
        out.push_str("0.");
        for _ in 0..(-k) {
            out.push('0');
        }
        out.push_str(digits);
    } else if k >= n {
        if k == n {
            out.push_str(digits);
            return;
        }
        if k > 21 {
            write_exp_form(digits, k, out);
            return;
        }
        out.push_str(digits);
        for _ in 0..(k - n) {
            out.push('0');
        }
    } else {
        let (head, tail) = digits.split_at(k as usize);
        out.push_str(head);
        out.push('.');
        out.push_str(tail);
    }
}

fn write_exp_form(digits: &str, k: i32, out: &mut String) {
    if digits.len() == 1 {
        out.push_str(digits);
    } else {
        let (head, tail) = digits.split_at(1);
        out.push_str(head);
        out.push('.');
        out.push_str(tail);
    }
    out.push('e');
    let e = k - 1;
    if e < 0 {
        out.push('-');
        write_positive_i32(-e, out);
    } else {
        out.push('+');
        write_positive_i32(e, out);
    }
}

fn write_positive_i32(value: i32, out: &mut String) {
    let mut buffer = [0u8; 10];
    let mut magnitude = value as u32;
    let mut position = buffer.len();
    loop {
        position -= 1;
        buffer[position] = b'0' + (magnitude % 10) as u8;
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    out.push_str(std::str::from_utf8(&buffer[position..]).expect("ASCII decimal digits"));
}

/// RFC 8785 §3.2.2.2 — the `JSON.stringify` escaping set: short
/// forms for `\b \t \n \f \r`, two-hex lowercase `\u00xx` for the
/// remaining C0 controls, `\"` and `\\`; every other code point is
/// emitted verbatim as UTF-8 (DEL U+007F is NOT escaped).
pub(crate) fn write_string(string: &str, out: &mut String) {
    out.push('"');
    let bytes = string.as_bytes();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let short = match byte {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x09 => Some("\\t"),
            0x0a => Some("\\n"),
            0x0c => Some("\\f"),
            0x0d => Some("\\r"),
            _ => None,
        };
        if let Some(replacement) = short {
            out.push_str(&string[start..index]);
            out.push_str(replacement);
            start = index + 1;
        } else if byte < 0x20 {
            out.push_str(&string[start..index]);
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push_str("\\u00");
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
            start = index + 1;
        }
        index += 1;
    }
    out.push_str(&string[start..]);
    out.push('"');
}

/// Appends one character under the RFC 8785 §3.2.2.2 escaping rules.
pub(crate) fn push_escaped(out: &mut String, c: char) {
    match c {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{0008}' => out.push_str("\\b"),
        '\t' => out.push_str("\\t"),
        '\n' => out.push_str("\\n"),
        '\u{000c}' => out.push_str("\\f"),
        '\r' => out.push_str("\\r"),
        c if (c as u32) < 0x20 => {
            use std::fmt::Write as _;
            let _ = write!(out, "\\u{:04x}", c as u32);
        }
        c => out.push(c),
    }
}

/// RFC 8785 §3.2.3: keys sort by their UTF-16 code units (the
/// ECMAScript array sort).
pub(crate) fn cmp_utf16(left: &str, right: &str) -> Ordering {
    // ASCII keys are the common case and byte order is UTF-16 code
    // unit order for them; the general path compares the UTF-16 code
    // units lazily without allocating intermediate vectors.
    if left.is_ascii() && right.is_ascii() {
        return left.as_bytes().cmp(right.as_bytes());
    }
    left.encode_utf16().cmp(right.encode_utf16())
}

/// ECMA-262 `Number::toString` (the `JSON.stringify` number shape).
pub(crate) fn es6_number(value: f64) -> Result<String> {
    let mut out = String::new();
    write_es6_number(value, &mut out)?;
    Ok(out)
}
