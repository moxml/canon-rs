//! Fused CBOR parse + RFC 8949 Section 4.2.1 deterministic re-encode.
//!
//! The public [`super::canonical_form`] lane used to decode the whole
//! document into a [`super::CborValue`] tree and re-encode it, which
//! allocated an entry vector, a key buffer and a value tree per map.
//! This module emits the canonical bytes directly while parsing:
//! arrays and scalars stream straight to the output buffer, map entries
//! record canonical key/value byte ranges in reusable scratch buffers
//! (one set per nesting level, taken out and returned to the pool as
//! maps finish), and the entries are reordered by sorting those ranges.
//!
//! The decoder's validation contract is unchanged: the same accepted
//! language, preferred argument/float/simple normalization, duplicate
//! key detection (identical deterministic key encodings), node count
//! and depth limits, and the same typed errors.

use crate::error::{Error, Result};

use super::encoder::{encode_float, encode_head, f16_to_f64};
use super::{MAX_DEPTH, MAX_NODES};

/// Canonicalizes any well-formed CBOR input directly into its RFC 8949
/// Section 4.2.1 deterministic encoding.
pub(crate) fn canonical_form(input: &[u8]) -> Result<Vec<u8>> {
    let mut canonicalizer = Canonicalizer {
        input,
        pos: 0,
        depth: 0,
        nodes: 0,
        scratch: Scratch::default(),
    };
    let mut out = Vec::with_capacity(input.len() + 16);
    canonicalizer.write_item(&mut out)?;
    if canonicalizer.pos != input.len() {
        return Err(canonicalizer.error(format!(
            "trailing bytes after CBOR data item ({} left)",
            input.len() - canonicalizer.pos
        )));
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct Entry {
    key_start: usize,
    key_end: usize,
    value_start: usize,
    value_end: usize,
    input_pos: usize,
}

/// Reusable per-nesting-level buffers, so repeated maps (the common
/// shape in large CBOR arrays) do not allocate their key arena, value
/// arena, entry table or temporary container buffer per item.
#[derive(Default)]
struct Scratch {
    keys: Vec<Vec<u8>>,
    values: Vec<Vec<u8>>,
    entries: Vec<Vec<Entry>>,
    temp: Vec<Vec<u8>>,
}

impl Scratch {
    fn take_byte_buffer(slots: &mut Vec<Vec<u8>>, level: usize) -> Vec<u8> {
        if slots.len() <= level {
            slots.resize_with(level + 1, Vec::new);
        }
        std::mem::take(&mut slots[level])
    }

    fn take_entry_buffer(slots: &mut Vec<Vec<Entry>>, level: usize) -> Vec<Entry> {
        if slots.len() <= level {
            slots.resize_with(level + 1, Vec::new);
        }
        std::mem::take(&mut slots[level])
    }

    fn take_keys(&mut self, level: usize) -> Vec<u8> {
        Self::take_byte_buffer(&mut self.keys, level)
    }

    fn put_keys(&mut self, level: usize, buffer: Vec<u8>) {
        self.keys[level] = buffer;
    }

    fn take_values(&mut self, level: usize) -> Vec<u8> {
        Self::take_byte_buffer(&mut self.values, level)
    }

    fn put_values(&mut self, level: usize, buffer: Vec<u8>) {
        self.values[level] = buffer;
    }

    fn take_entries(&mut self, level: usize) -> Vec<Entry> {
        Self::take_entry_buffer(&mut self.entries, level)
    }

    fn put_entries(&mut self, level: usize, buffer: Vec<Entry>) {
        self.entries[level] = buffer;
    }

    fn take_temp(&mut self, level: usize) -> Vec<u8> {
        Self::take_byte_buffer(&mut self.temp, level)
    }

    fn put_temp(&mut self, level: usize, buffer: Vec<u8>) {
        self.temp[level] = buffer;
    }
}

struct Canonicalizer<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
    nodes: usize,
    scratch: Scratch,
}

impl Canonicalizer<'_> {
    fn error(&self, message: impl Into<String>) -> Error {
        Error::CborParse(format!("{} at byte {}", message.into(), self.pos))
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

    fn read_argument(&mut self, ai: u8, start: usize, what: &str) -> Result<u64> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => Ok(self.read_u8()? as u64),
            25 => self.read_be(2),
            26 => self.read_be(4),
            27 => self.read_be(8),
            28..=30 => Err(Error::CborParse(format!(
                "reserved additional information {ai} for {what} at byte {start}"
            ))),
            _ => Err(Error::CborParse(format!(
                "invalid additional information {ai} for {what} at byte {start}"
            ))),
        }
    }

    fn take_bytes(&mut self, length: u64, what: &str) -> Result<&[u8]> {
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

    fn write_item(&mut self, out: &mut Vec<u8>) -> Result<()> {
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
                encode_head(out, major, argument);
                Ok(())
            }
            2 => self.write_bytes(ai, start, out),
            3 => self.write_text(ai, start, out),
            4 => self.write_array(ai, start, out),
            5 => self.write_map(ai, start, out),
            6 => {
                if ai == 31 {
                    return Err(self.error("indefinite length is not valid for a tag"));
                }
                let tag = self.read_argument(ai, start, "tag")?;
                self.count_node()?;
                self.enter_depth()?;
                encode_head(out, 6, tag);
                let result = self.write_item(out);
                self.depth -= 1;
                result
            }
            7 => self.write_simple_or_float(ai, out),
            _ => unreachable!("major type is 3 bits"),
        }
    }

    fn write_bytes(&mut self, ai: u8, start: usize, out: &mut Vec<u8>) -> Result<()> {
        self.count_node()?;
        if ai == 31 {
            let level = self.depth;
            let mut buffer = self.scratch.take_temp(level);
            buffer.clear();
            loop {
                match self.peek() {
                    None => {
                        return Err(self.error("unterminated indefinite-length byte string"));
                    }
                    Some(0xff) => {
                        self.pos += 1;
                        break;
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
                buffer.extend_from_slice(chunk);
            }
            encode_head(out, 2, buffer.len() as u64);
            out.extend_from_slice(&buffer);
            self.scratch.put_temp(level, buffer);
            return Ok(());
        }
        let length = self.read_argument(ai, start, "byte string length")?;
        let bytes = self.take_bytes(length, "byte string")?;
        encode_head(out, 2, bytes.len() as u64);
        out.extend_from_slice(bytes);
        Ok(())
    }

    fn write_text(&mut self, ai: u8, start: usize, out: &mut Vec<u8>) -> Result<()> {
        self.count_node()?;
        if ai == 31 {
            let level = self.depth;
            let mut buffer = self.scratch.take_temp(level);
            buffer.clear();
            loop {
                match self.peek() {
                    None => {
                        return Err(self.error("unterminated indefinite-length text string"));
                    }
                    Some(0xff) => {
                        self.pos += 1;
                        break;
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
                if std::str::from_utf8(bytes).is_err() {
                    return Err(Error::CborParse(format!(
                        "invalid UTF-8 in text string chunk at byte {text_start}"
                    )));
                }
                buffer.extend_from_slice(bytes);
            }
            encode_head(out, 3, buffer.len() as u64);
            out.extend_from_slice(&buffer);
            self.scratch.put_temp(level, buffer);
            return Ok(());
        }
        let length = self.read_argument(ai, start, "text string length")?;
        let text_start = self.pos;
        let bytes = self.take_bytes(length, "text string")?;
        if std::str::from_utf8(bytes).is_err() {
            return Err(Error::CborParse(format!(
                "invalid UTF-8 in text string at byte {text_start}"
            )));
        }
        encode_head(out, 3, bytes.len() as u64);
        out.extend_from_slice(bytes);
        Ok(())
    }

    fn write_array(&mut self, ai: u8, start: usize, out: &mut Vec<u8>) -> Result<()> {
        self.count_node()?;
        self.enter_depth()?;
        if ai == 31 {
            let level = self.depth;
            let mut buffer = self.scratch.take_temp(level);
            buffer.clear();
            let mut count = 0u64;
            loop {
                match self.peek() {
                    None => return Err(self.error("unterminated indefinite-length array")),
                    Some(0xff) => {
                        self.pos += 1;
                        break;
                    }
                    Some(_) => {
                        self.write_item(&mut buffer)?;
                        count += 1;
                    }
                }
            }
            encode_head(out, 4, count);
            out.extend_from_slice(&buffer);
            self.scratch.put_temp(level, buffer);
            self.depth -= 1;
            return Ok(());
        }
        let length = self.read_argument(ai, start, "array length")?;
        encode_head(out, 4, length);
        for _ in 0..length {
            self.write_item(out)?;
        }
        self.depth -= 1;
        Ok(())
    }

    fn write_map(&mut self, ai: u8, start: usize, out: &mut Vec<u8>) -> Result<()> {
        self.count_node()?;
        self.enter_depth()?;
        let level = self.depth;
        let indefinite = ai == 31;
        let length = if indefinite {
            0
        } else {
            self.read_argument(ai, start, "map length")?
        };
        let mut keys = self.scratch.take_keys(level);
        let mut values = self.scratch.take_values(level);
        let mut entries = self.scratch.take_entries(level);
        keys.clear();
        values.clear();
        entries.clear();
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
            let key_offset = keys.len();
            self.write_item(&mut keys)?;
            let key_end = keys.len();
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
            let value_start = values.len();
            self.write_item(&mut values)?;
            let value_end = values.len();
            entries.push(Entry {
                key_start: key_offset,
                key_end,
                value_start,
                value_end,
                input_pos: key_start,
            });
            index += 1;
        }
        entries.sort_unstable_by(|left, right| {
            keys[left.key_start..left.key_end].cmp(&keys[right.key_start..right.key_end])
        });
        for pair in entries.windows(2) {
            let previous = &keys[pair[0].key_start..pair[0].key_end];
            let current = &keys[pair[1].key_start..pair[1].key_end];
            if previous == current {
                let key_display = super::decoder::parse(current)
                    .map_or_else(|_| format!("{current:?}"), |key| key.to_string());
                return Err(Error::CborDuplicateKey(format!(
                    "duplicate map key {key_display} at byte {}",
                    pair[1].input_pos
                )));
            }
        }
        encode_head(out, 5, entries.len() as u64);
        for entry in &entries {
            out.extend_from_slice(&keys[entry.key_start..entry.key_end]);
            out.extend_from_slice(&values[entry.value_start..entry.value_end]);
        }
        self.scratch.put_keys(level, keys);
        self.scratch.put_values(level, values);
        self.scratch.put_entries(level, entries);
        self.depth -= 1;
        Ok(())
    }

    fn write_simple_or_float(&mut self, ai: u8, out: &mut Vec<u8>) -> Result<()> {
        match ai {
            0..=23 => {
                self.count_node()?;
                // Simple 0..=19 and false/true/null/undefined encode in
                // the initial byte itself.
                out.push(0xe0 | ai);
                Ok(())
            }
            24 => {
                let value = self.read_u8()?;
                if value < 32 {
                    return Err(self.error(format!(
                        "invalid simple value {value}: simple values 24..=31 are reserved and 0..=23 are encoded in the initial byte"
                    )));
                }
                self.count_node()?;
                out.push(0xf8);
                out.push(value);
                Ok(())
            }
            25 => {
                let bits = self.read_be(2)? as u16;
                let value = f16_to_f64(bits);
                self.count_node()?;
                encode_float(value, out);
                Ok(())
            }
            26 => {
                let bits = self.read_be(4)? as u32;
                let value = f64::from(f32::from_bits(bits));
                self.count_node()?;
                encode_float(value, out);
                Ok(())
            }
            27 => {
                let bits = self.read_be(8)?;
                let value = f64::from_bits(bits);
                self.count_node()?;
                encode_float(value, out);
                Ok(())
            }
            28..=30 => Err(self.error(format!(
                "reserved additional information {ai} in major type 7"
            ))),
            31 => Err(self.error("unexpected break stop code (0xff)")),
            _ => unreachable!("additional information is 5 bits"),
        }
    }
}
