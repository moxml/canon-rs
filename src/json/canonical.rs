//! Single-pass RFC 8785 JCS canonicalization.
//!
//! The tree-building parser plus serializer path allocated a
//! `JsonValue` tree (a `String` per key and string value, a `Vec` per
//! object/array) and then walked it again to emit the canonical bytes.
//! This module parses and emits in one pass: scalars, arrays and
//! string values stream straight into the output buffer; object members
//! stage their decoded key and canonical value bytes in reusable
//! per-nesting-level scratch buffers (taken out of the pool and returned
//! as objects close), sort by UTF-16 code-unit order, and copy the
//! sorted members into the output.
//!
//! The accepted language and refusals match [`crate::json::parser`] and
//! [`super::jcs`]: RFC 8259 syntax (duplicate object keys refused at the
//! key, lone surrogates and control characters refused), integers
//! beyond 2^53 refused, non-finite numbers refused, trailing content
//! refused.

use crate::error::{Error, Result};

use super::jcs::{push_escaped, write_es6_number, write_i128, write_string};

const MAX_SAFE_INTEGER: u128 = 9_007_199_254_740_992;

/// Canonicalizes JSON text into a caller-owned buffer (cleared first).
pub(crate) fn canonicalize_into(json: &str, out: &mut String) -> Result<()> {
    let mut scratch = Scratch::default();
    canonicalize_into_with(json, out, &mut scratch)
}

/// Canonicalizes JSON text into `out` using a reusable scratch pool, so
/// per-record callers (JSON Lines) allocate their member buffers once.
pub(crate) fn canonicalize_into_with(
    json: &str,
    out: &mut String,
    scratch: &mut Scratch,
) -> Result<()> {
    let mut canonicalizer = Canonicalizer {
        json,
        bytes: json.as_bytes(),
        pos: 0,
        depth: 0,
        scratch: std::mem::take(scratch),
    };
    let result = (|| {
        out.clear();
        canonicalizer.skip_whitespace();
        canonicalizer.parse_value(out)?;
        canonicalizer.skip_whitespace();
        if canonicalizer.pos != canonicalizer.bytes.len() {
            return Err(canonicalizer.error("trailing characters after JSON value"));
        }
        Ok(())
    })();
    *scratch = canonicalizer.scratch;
    result
}

#[derive(Clone, Copy)]
struct Member {
    key_start: usize,
    key_end: usize,
    value_start: usize,
    value_end: usize,
}

/// Reusable per-nesting-level buffers: repeated object elements in a
/// large array do not allocate their decoded-key arena, canonical-value
/// arena or member table on every item.
#[derive(Default)]
pub(crate) struct Scratch {
    keys: Vec<String>,
    values: Vec<String>,
    members: Vec<Vec<Member>>,
}

impl Scratch {
    fn take_string(slots: &mut Vec<String>, level: usize) -> String {
        if slots.len() <= level {
            slots.resize_with(level + 1, String::new);
        }
        std::mem::take(&mut slots[level])
    }

    fn take_members(slots: &mut Vec<Vec<Member>>, level: usize) -> Vec<Member> {
        if slots.len() <= level {
            slots.resize_with(level + 1, Vec::new);
        }
        std::mem::take(&mut slots[level])
    }

    fn take_keys(&mut self, level: usize) -> String {
        Self::take_string(&mut self.keys, level)
    }

    fn put_keys(&mut self, level: usize, buffer: String) {
        self.keys[level] = buffer;
    }

    fn take_values(&mut self, level: usize) -> String {
        Self::take_string(&mut self.values, level)
    }

    fn put_values(&mut self, level: usize, buffer: String) {
        self.values[level] = buffer;
    }

    fn take_member_buffer(&mut self, level: usize) -> Vec<Member> {
        Self::take_members(&mut self.members, level)
    }

    fn put_member_buffer(&mut self, level: usize, buffer: Vec<Member>) {
        self.members[level] = buffer;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringMode {
    /// Write the decoded string in RFC 8785 escaped form, including the
    /// surrounding quotes.
    Escaped,
    /// Append only the decoded UTF-8 characters (object keys).
    Decoded,
}

struct Canonicalizer<'a> {
    json: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    scratch: Scratch,
}

impl Canonicalizer<'_> {
    fn error(&self, message: &str) -> Error {
        Error::JsonParse(format!("{message} at byte {}", self.pos))
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, out: &mut String) -> Result<()> {
        self.skip_whitespace();
        match self.peek() {
            Some(b'{') => self.parse_object(out),
            Some(b'[') => self.parse_array(out),
            Some(b'"') => self.parse_string(out, StringMode::Escaped),
            Some(b't') => self.parse_literal("true", out),
            Some(b'f') => self.parse_literal("false", out),
            Some(b'n') => self.parse_literal("null", out),
            Some(b'-' | b'0'..=b'9') => self.parse_number(out),
            Some(_) => Err(self.error("unexpected token")),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn parse_literal(&mut self, literal: &str, out: &mut String) -> Result<()> {
        if self.json[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            out.push_str(literal);
            Ok(())
        } else {
            Err(self.error("unexpected token"))
        }
    }

    #[allow(clippy::too_many_lines)]
    fn parse_object(&mut self, out: &mut String) -> Result<()> {
        let level = self.depth;
        self.depth += 1;
        let mut keys = self.scratch.take_keys(level);
        let mut values = self.scratch.take_values(level);
        let mut members = self.scratch.take_member_buffer(level);
        keys.clear();
        values.clear();
        members.clear();
        self.pos += 1; // '{'
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            out.push_str("{}");
            self.scratch.put_keys(level, keys);
            self.scratch.put_values(level, values);
            self.scratch.put_member_buffer(level, members);
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected object key"));
            }
            let key_start = keys.len();
            self.parse_string(&mut keys, StringMode::Decoded)?;
            let key_end = keys.len();
            for member in &members {
                if keys[member.key_start..member.key_end] == keys[key_start..key_end] {
                    return Err(Error::JsonDuplicateKey(
                        keys[key_start..key_end].to_string(),
                    ));
                }
            }
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return Err(self.error("expected ':' after object key"));
            }
            self.pos += 1;
            let value_start = values.len();
            self.parse_value(&mut values)?;
            let value_end = values.len();
            members.push(Member {
                key_start,
                key_end,
                value_start,
                value_end,
            });
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error("expected ',' or '}' in object")),
            }
        }
        members.sort_unstable_by(|left, right| {
            super::jcs::cmp_utf16(
                &keys[left.key_start..left.key_end],
                &keys[right.key_start..right.key_end],
            )
        });
        out.push('{');
        for (position, member) in members.iter().enumerate() {
            if position > 0 {
                out.push(',');
            }
            write_string(&keys[member.key_start..member.key_end], out);
            out.push(':');
            out.push_str(&values[member.value_start..member.value_end]);
        }
        out.push('}');
        self.scratch.put_keys(level, keys);
        self.scratch.put_values(level, values);
        self.scratch.put_member_buffer(level, members);
        self.depth -= 1;
        Ok(())
    }

    fn parse_array(&mut self, out: &mut String) -> Result<()> {
        self.depth += 1;
        self.pos += 1; // '['
        out.push('[');
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            out.push(']');
            self.depth -= 1;
            return Ok(());
        }
        let mut first = true;
        loop {
            if !first {
                out.push(',');
            }
            first = false;
            self.parse_value(out)?;
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error("expected ',' or ']' in array")),
            }
        }
        out.push(']');
        self.depth -= 1;
        Ok(())
    }

    fn parse_string(&mut self, target: &mut String, mode: StringMode) -> Result<()> {
        let json = self.json;
        let bytes = self.bytes;
        let mut index = self.pos + 1;
        let mut run_start = index;
        if mode == StringMode::Escaped {
            target.push('"');
        }
        loop {
            if index >= bytes.len() {
                self.pos = index;
                return Err(self.error("unterminated string"));
            }
            let byte = bytes[index];
            match byte {
                b'"' => {
                    target.push_str(&json[run_start..index]);
                    self.pos = index + 1;
                    if mode == StringMode::Escaped {
                        target.push('"');
                    }
                    return Ok(());
                }
                b'\\' => {
                    target.push_str(&json[run_start..index]);
                    self.pos = index + 1;
                    let decoded = self.parse_escape()?;
                    match mode {
                        StringMode::Escaped => push_escaped(target, decoded),
                        StringMode::Decoded => target.push(decoded),
                    }
                    index = self.pos;
                    run_start = index;
                }
                0x00..=0x1f => {
                    self.pos = index;
                    return Err(self.error("control character in string"));
                }
                _ => index += 1,
            }
        }
    }

    fn parse_escape(&mut self) -> Result<char> {
        let Some(byte) = self.peek() else {
            return Err(self.error("unterminated escape"));
        };
        self.pos += 1;
        match byte {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000c}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => self.parse_unicode_escape(),
            _ => Err(self.error("invalid escape")),
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char> {
        let first = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&first) {
            if self.peek() != Some(b'\\') || self.bytes.get(self.pos + 1) != Some(&b'u') {
                return Err(self.error("incomplete surrogate pair"));
            }
            self.pos += 2;
            let second = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return Err(self.error("incomplete surrogate pair"));
            }
            let code = 0x10000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00);
            char::from_u32(code).ok_or_else(|| self.error("invalid code point"))
        } else if (0xDC00..=0xDFFF).contains(&first) {
            Err(self.error("incomplete surrogate pair"))
        } else {
            char::from_u32(u32::from(first)).ok_or_else(|| self.error("invalid code point"))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.error("incomplete unicode escape"));
        }
        let mut value = 0u16;
        for &byte in &self.bytes[self.pos..self.pos + 4] {
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(self.error("invalid unicode escape")),
            };
            value = value * 16 + u16::from(digit);
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_number(&mut self, out: &mut String) -> Result<()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.error("invalid number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.error("invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = &self.json[start..self.pos];
        if is_float {
            let value: f64 = raw
                .parse()
                .map_err(|_| Error::JsonNumberOutOfRange(raw.to_string()))?;
            write_es6_number(value, out)?;
        } else {
            let value: i128 = raw
                .parse()
                .map_err(|_| Error::JsonNumberOutOfRange(raw.to_string()))?;
            if value.unsigned_abs() > MAX_SAFE_INTEGER {
                return Err(Error::JcsIntegerOutOfRange(value.to_string()));
            }
            write_i128(value, out);
        }
        Ok(())
    }
}
