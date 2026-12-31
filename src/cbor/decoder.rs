//! Strict CBOR decoder (RFC 8949 Section 3): every well-formed data item
//! is accepted, indefinite lengths included; a second `strict` mode
//! enforces the Section 4.2.1 deterministic encoding on the input.

use std::collections::HashSet;

use crate::error::{Error, Result};

use super::encoder::{encode_deterministic, encode_float};
use super::value::CborValue;
use super::{MAX_DEPTH, MAX_NODES};

/// Parses any well-formed CBOR data item (definite or indefinite length,
/// preferred or non-preferred serialization). Indefinite-length strings,
/// arrays and maps are normalized into their definite-length data model.
///
/// # Errors
///
/// Returns [`Error::CborParse`] for malformed input, invalid UTF-8 in a
/// text string, reserved additional information, reserved simple values
/// (`24..=31`), a break stop code outside an indefinite-length item, or
/// trailing bytes; [`Error::CborDuplicateKey`] for a map whose keys have
/// identical deterministic encodings; [`Error::SizeLimitExceeded`] when
/// the nesting depth or node count limit is exceeded.
pub fn parse(input: &[u8]) -> Result<CborValue> {
    parse_with(input, false)
}

/// Parses input that already satisfies the RFC 8949 Section 4.2.1 core
/// deterministic encoding requirements.
///
/// Every input accepted here is byte-identical to its canonical form.
/// Indefinite-length items, non-preferred argument encodings, non-preferred
/// floating-point widths (including non-canonical NaN payloads) and map
/// keys out of bytewise-lexicographic order are refused with
/// [`Error::CborNotDeterministic`].
///
/// # Errors
///
/// As [`parse`], plus [`Error::CborNotDeterministic`] for a valid CBOR
/// item that is not deterministically encoded.
pub fn parse_strict(input: &[u8]) -> Result<CborValue> {
    parse_with(input, true)
}

fn parse_with(input: &[u8], strict: bool) -> Result<CborValue> {
    let mut decoder = Decoder {
        input,
        pos: 0,
        strict,
        depth: 0,
        nodes: 0,
    };
    let value = decoder.parse_item()?;
    if decoder.pos != input.len() {
        return Err(decoder.error(format!(
            "trailing bytes after CBOR data item ({} left)",
            input.len() - decoder.pos
        )));
    }
    Ok(value)
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    strict: bool,
    depth: usize,
    nodes: usize,
}

impl<'a> Decoder<'a> {
    fn error(&self, message: impl Into<String>) -> Error {
        Error::CborParse(format!("{} at byte {}", message.into(), self.pos))
    }

    fn not_deterministic(&self, message: impl Into<String>, at: usize) -> Error {
        Error::CborNotDeterministic(format!("{} at byte {at}", message.into()))
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn read_u8(&mut self) -> Result<u8> {
        let byte = self
            .peek()
            .ok_or_else(|| self.error("unexpected end of input"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_be(&mut self, count: usize) -> Result<u64> {
        if self.input.len() - self.pos < count {
            return Err(self.error("unexpected end of input"));
        }
        let mut value = 0u64;
        for _ in 0..count {
            value = (value << 8) | u64::from(self.input[self.pos]);
            self.pos += 1;
        }
        Ok(value)
    }

    fn count_node(&mut self) -> Result<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(Error::SizeLimitExceeded {
                kind: "cbor_nodes".to_string(),
                actual: self.nodes,
                limit: MAX_NODES,
            });
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<()> {
        if self.depth >= MAX_DEPTH {
            return Err(Error::SizeLimitExceeded {
                kind: "cbor_depth".to_string(),
                actual: self.depth + 1,
                limit: MAX_DEPTH,
            });
        }
        self.depth += 1;
        Ok(())
    }

    /// Reads an unsigned argument for additional information `ai` in
    /// `0..=27`; `28..=30` are reserved and `31` never reaches this
    /// function (callers treat it as indefinite length or break).
    fn read_argument(&mut self, ai: u8, start: usize, what: &str) -> Result<u64> {
        let value = match ai {
            0..=23 => u64::from(ai),
            24 => self.read_u8()? as u64,
            25 => self.read_be(2)?,
            26 => self.read_be(4)?,
            27 => self.read_be(8)?,
            28..=30 => {
                return Err(Error::CborParse(format!(
                    "reserved additional information {ai} for {what} at byte {start}"
                )));
            }
            _ => {
                return Err(Error::CborParse(format!(
                    "invalid additional information {ai} for {what} at byte {start}"
                )));
            }
        };
        if self.strict {
            let minimal = minimal_additional_info(value);
            if ai != minimal {
                return Err(self.not_deterministic(
                    format!(
                        "non-preferred argument encoding for {what}: additional information {ai} used for value {value}, which needs {minimal}"
                    ),
                    start,
                ));
            }
        }
        Ok(value)
    }

    fn parse_item(&mut self) -> Result<CborValue> {
        let start = self.pos;
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let ai = initial & 0x1f;
        match major {
            0 | 1 => {
                if ai == 31 {
                    return Err(self.error(format!(
                        "indefinite length is not valid for major type {major}"
                    )));
                }
                let argument = self.read_argument(ai, start, "integer")?;
                self.count_node()?;
                if major == 0 {
                    Ok(CborValue::Unsigned(argument))
                } else {
                    Ok(CborValue::Negative(argument))
                }
            }
            2 => self.parse_bytes(ai, start),
            3 => self.parse_text(ai, start),
            4 => self.parse_array(ai, start),
            5 => self.parse_map(ai, start),
            6 => {
                if ai == 31 {
                    return Err(self.error("indefinite length is not valid for a tag"));
                }
                let tag = self.read_argument(ai, start, "tag")?;
                self.count_node()?;
                self.enter_depth()?;
                let inner = self.parse_item();
                self.depth -= 1;
                Ok(CborValue::Tag(tag, Box::new(inner?)))
            }
            7 => self.parse_simple_or_float(ai, start),
            _ => unreachable!("major type is 3 bits"),
        }
    }

    fn take_bytes(&mut self, length: u64, what: &str) -> Result<&'a [u8]> {
        let remaining = (self.input.len() - self.pos) as u64;
        if length > remaining {
            return Err(self.error(format!(
                "truncated {what}: {length} bytes declared, {remaining} available"
            )));
        }
        let length = length as usize;
        let bytes = &self.input[self.pos..self.pos + length];
        self.pos += length;
        Ok(bytes)
    }

    fn parse_bytes(&mut self, ai: u8, start: usize) -> Result<CborValue> {
        self.count_node()?;
        if ai == 31 {
            if self.strict {
                return Err(self.not_deterministic(
                    "indefinite-length byte string is not allowed in deterministic encoding",
                    start,
                ));
            }
            let mut out = Vec::new();
            loop {
                match self.peek() {
                    None => return Err(self.error("unterminated indefinite-length byte string")),
                    Some(0xff) => {
                        self.pos += 1;
                        return Ok(CborValue::Bytes(out));
                    }
                    Some(_) => {}
                }
                let chunk_start = self.pos;
                let initial = self.read_u8()?;
                let major = initial >> 5;
                let chunk_ai = initial & 0x1f;
                if major != 2 {
                    return Err(Error::CborParse(format!(
                        "indefinite-length byte string chunk must be a definite-length byte string, found major type {major} at byte {chunk_start}"
                    )));
                }
                if chunk_ai == 31 {
                    return Err(Error::CborParse(format!(
                        "chunk of an indefinite-length byte string must be definite-length at byte {chunk_start}"
                    )));
                }
                let length = self.read_argument(chunk_ai, chunk_start, "byte string chunk")?;
                let chunk = self.take_bytes(length, "byte string chunk")?;
                out.extend_from_slice(chunk);
            }
        }
        let length = self.read_argument(ai, start, "byte string length")?;
        let bytes = self.take_bytes(length, "byte string")?;
        Ok(CborValue::Bytes(bytes.to_vec()))
    }

    fn parse_text(&mut self, ai: u8, start: usize) -> Result<CborValue> {
        self.count_node()?;
        if ai == 31 {
            if self.strict {
                return Err(self.not_deterministic(
                    "indefinite-length text string is not allowed in deterministic encoding",
                    start,
                ));
            }
            let mut out = String::new();
            loop {
                match self.peek() {
                    None => return Err(self.error("unterminated indefinite-length text string")),
                    Some(0xff) => {
                        self.pos += 1;
                        return Ok(CborValue::Text(out));
                    }
                    Some(_) => {}
                }
                let chunk_start = self.pos;
                let initial = self.read_u8()?;
                let major = initial >> 5;
                let chunk_ai = initial & 0x1f;
                if major != 3 {
                    return Err(Error::CborParse(format!(
                        "indefinite-length text string chunk must be a definite-length text string, found major type {major} at byte {chunk_start}"
                    )));
                }
                if chunk_ai == 31 {
                    return Err(Error::CborParse(format!(
                        "chunk of an indefinite-length text string must be definite-length at byte {chunk_start}"
                    )));
                }
                let length = self.read_argument(chunk_ai, chunk_start, "text string chunk")?;
                let text_start = self.pos;
                let bytes = self.take_bytes(length, "text string chunk")?;
                let chunk = std::str::from_utf8(bytes).map_err(|_| {
                    Error::CborParse(format!(
                        "invalid UTF-8 in text string chunk at byte {text_start}"
                    ))
                })?;
                out.push_str(chunk);
            }
        }
        let length = self.read_argument(ai, start, "text string length")?;
        let text_start = self.pos;
        let bytes = self.take_bytes(length, "text string")?;
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::CborParse(format!("invalid UTF-8 in text string at byte {text_start}"))
        })?;
        Ok(CborValue::Text(text.to_string()))
    }

    fn parse_array(&mut self, ai: u8, start: usize) -> Result<CborValue> {
        self.count_node()?;
        self.enter_depth()?;
        let result = if ai == 31 {
            if self.strict {
                self.depth -= 1;
                return Err(self.not_deterministic(
                    "indefinite-length array is not allowed in deterministic encoding",
                    start,
                ));
            }
            let mut items = Vec::new();
            loop {
                match self.peek() {
                    None => return Err(self.error("unterminated indefinite-length array")),
                    Some(0xff) => {
                        self.pos += 1;
                        break;
                    }
                    Some(_) => items.push(self.parse_item()?),
                }
            }
            Ok(CborValue::Array(items))
        } else {
            let length = self.read_argument(ai, start, "array length")?;
            let mut items = Vec::new();
            if length <= 1024 {
                items.reserve(length as usize);
            }
            for _ in 0..length {
                items.push(self.parse_item()?);
            }
            Ok(CborValue::Array(items))
        };
        self.depth -= 1;
        result
    }

    fn parse_map(&mut self, ai: u8, start: usize) -> Result<CborValue> {
        self.count_node()?;
        self.enter_depth()?;
        let result = self.parse_map_body(ai, start);
        self.depth -= 1;
        result
    }

    fn parse_map_body(&mut self, ai: u8, start: usize) -> Result<CborValue> {
        let indefinite = ai == 31;
        let length = if indefinite {
            if self.strict {
                return Err(self.not_deterministic(
                    "indefinite-length map is not allowed in deterministic encoding",
                    start,
                ));
            }
            0
        } else {
            self.read_argument(ai, start, "map length")?
        };
        let mut entries: Vec<(CborValue, CborValue)> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut last_key: Option<Vec<u8>> = None;
        let mut index = 0u64;
        loop {
            if indefinite {
                match self.peek() {
                    None => return Err(self.error("unterminated indefinite-length map")),
                    Some(0xff) => {
                        self.pos += 1;
                        break;
                    }
                    Some(_) => {}
                }
            } else if index == length {
                break;
            }
            let key_start = self.pos;
            let key = self.parse_item()?;
            if indefinite {
                match self.peek() {
                    None => return Err(self.error("unterminated indefinite-length map")),
                    Some(0xff) => {
                        return Err(self.error(
                            "indefinite-length map terminated after a key without a value",
                        ));
                    }
                    Some(_) => {}
                }
            }
            let value = self.parse_item()?;
            let key_bytes = encode_deterministic(&key)?;
            if self.strict {
                if let Some(previous) = &last_key {
                    if &key_bytes == previous {
                        return Err(Error::CborDuplicateKey(format!(
                            "duplicate map key {key} at byte {key_start}"
                        )));
                    }
                    if &key_bytes < previous {
                        return Err(self.not_deterministic(
                            format!(
                                "map keys are not in bytewise-lexicographic order: {key} at byte {key_start} sorts before the previous key"
                            ),
                            key_start,
                        ));
                    }
                }
            }
            if !seen.insert(key_bytes.clone()) {
                return Err(Error::CborDuplicateKey(format!(
                    "duplicate map key {key} at byte {key_start}"
                )));
            }
            last_key = Some(key_bytes);
            entries.push((key, value));
            index += 1;
        }
        Ok(CborValue::Map(entries))
    }

    fn parse_simple_or_float(&mut self, ai: u8, start: usize) -> Result<CborValue> {
        match ai {
            0..=19 => {
                self.count_node()?;
                Ok(CborValue::Simple(ai))
            }
            20 => {
                self.count_node()?;
                Ok(CborValue::Bool(false))
            }
            21 => {
                self.count_node()?;
                Ok(CborValue::Bool(true))
            }
            22 => {
                self.count_node()?;
                Ok(CborValue::Null)
            }
            23 => {
                self.count_node()?;
                Ok(CborValue::Undefined)
            }
            24 => {
                let value = self.read_u8()?;
                if value < 32 {
                    return Err(self.error(format!(
                        "invalid simple value {value}: simple values 24..=31 are reserved and 0..=23 are encoded in the initial byte"
                    )));
                }
                self.count_node()?;
                Ok(CborValue::Simple(value))
            }
            25 => {
                let bits = self.read_be(2)? as u16;
                let value = super::encoder::f16_to_f64(bits);
                self.check_float(&value, start)?;
                self.count_node()?;
                Ok(CborValue::Float(value))
            }
            26 => {
                let bits = self.read_be(4)? as u32;
                let value = f64::from(f32::from_bits(bits));
                self.check_float(&value, start)?;
                self.count_node()?;
                Ok(CborValue::Float(value))
            }
            27 => {
                let bits = self.read_be(8)?;
                let value = f64::from_bits(bits);
                self.check_float(&value, start)?;
                self.count_node()?;
                Ok(CborValue::Float(value))
            }
            28..=30 => Err(self.error(format!(
                "reserved additional information {ai} in major type 7"
            ))),
            31 => Err(self.error("unexpected break stop code (0xff)")),
            _ => unreachable!("additional information is 5 bits"),
        }
    }

    fn check_float(&self, value: &f64, start: usize) -> Result<()> {
        if !self.strict {
            return Ok(());
        }
        let mut canonical = Vec::with_capacity(9);
        encode_float(*value, &mut canonical);
        if self.input[start..self.pos] != canonical[..] {
            return Err(self.not_deterministic(
                format!(
                    "non-preferred floating-point encoding for {}: must be encoded as {}",
                    CborValue::Float(*value),
                    crate::util::hex_encode(&canonical)
                ),
                start,
            ));
        }
        Ok(())
    }
}

fn minimal_additional_info(value: u64) -> u8 {
    if value < 24 {
        value as u8
    } else if value <= 0xff {
        24
    } else if value <= 0xffff {
        25
    } else if value <= 0xffff_ffff {
        26
    } else {
        27
    }
}
