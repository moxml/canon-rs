//! Chunked JSON tokenizer emitting the RFC 8785 JCS canonical form.
//!
//! The tokenizer is the Rust counterpart of Ruby canon's
//! `Canon::Digest::JsonStream` — a byte-at-a-time state machine that
//! suspends at any chunk boundary and resumes — but it emits canon-rs's
//! canonical JSON form ([`crate::canonical_form`] for
//! [`Format::Json`](crate::Format::Json), RFC 8785 JCS): keys sorted by
//! UTF-16 code units, compact separators, ES6 numbers and JCS string
//! escaping. The refusals match the in-memory JCS lane: duplicate
//! object keys ([`Error::JsonDuplicateKey`]), lone surrogates
//! ([`Error::JsonParse`]), non-finite numbers ([`Error::JcsNonFiniteNumber`]),
//! integers beyond 2^53 ([`Error::JcsIntegerOutOfRange`]), trailing
//! content, and the engine's nesting guard (`MAX_DEPTH`).
//!
//! Memory is bounded by the largest object whose keys must be sorted
//! (its members are buffered until the closing brace); arrays and
//! scalars stream straight to the sink.

use crate::error::{Error, Result};
use crate::json::jcs;
use crate::stream::{Sink, StreamEngine};

/// The JSON engine's nesting guard: a value enclosed by this many
/// containers is refused (the same bound as Ruby's streaming writer
/// and the yeptris JSON engine).
const MAX_DEPTH: usize = 1000;
/// Root-output threshold at which produced bytes are handed to the sink.
const FLUSH_SIZE: usize = 65_536;
/// `2^53`: the largest IEEE 754 double exact integer (RFC 8785 I-JSON).
const MAX_SAFE_INTEGER: u128 = 9_007_199_254_740_992;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LiteralKind {
    True,
    False,
    Null,
}

impl LiteralKind {
    fn bytes(self) -> &'static [u8] {
        match self {
            LiteralKind::True => b"true",
            LiteralKind::False => b"false",
            LiteralKind::Null => b"null",
        }
    }

    fn text(self) -> &'static str {
        match self {
            LiteralKind::True => "true",
            LiteralKind::False => "false",
            LiteralKind::Null => "null",
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    /// Expecting the start of a value (root, array item or member value).
    Value,
    /// Just consumed `[`: either an empty array or the first item.
    ArrayStart,
    /// Just consumed `{`: either an empty object or the first key.
    ObjectStart,
    /// Expecting an object key (after `{` or a comma).
    ObjectKey,
    /// Expecting `:` after an object key.
    ObjectColon,
    /// A value completed; unwind into the enclosing container.
    AfterValue,
    /// Expecting `,` or `]` after an array item.
    ArrayCommaOrEnd,
    /// Expecting `,` or `}` after a member value.
    ObjectCommaOrEnd,
    /// Root value completed; only whitespace may follow.
    Trailing,
    /// The document completed.
    Done,
    /// Scanning a string body (`key` selects decoded key capture vs
    /// JCS-escaped value emission).
    String { key: bool },
    /// Just consumed a backslash inside a string.
    Escape { key: bool },
    /// Scanning the 4 hex digits of a `\uXXXX` escape.
    Unicode { key: bool, value: u16, digits: u8 },
    /// Saw a high surrogate; expecting `\`.
    ExpectLowBackslash { key: bool },
    /// Saw the high surrogate's `\`; expecting `u`.
    ExpectLowU { key: bool },
    /// Scanning the 4 hex digits of the low surrogate escape.
    LowUnicode { key: bool, value: u16, digits: u8 },
    /// Scanning a `true` / `false` / `null` literal.
    Literal { kind: LiteralKind, matched: u8 },
    /// Scanning a number token up to its delimiter.
    Number,
}

enum Frame {
    Array,
    Object {
        /// Index in the output stack where the rendered object goes.
        out_slot: usize,
        members: Vec<(String, String)>,
        key: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Continue,
    NeedMore,
    Done,
}

#[derive(Clone, Copy)]
enum Peek {
    Byte(u8),
    Eof,
    NeedMore,
}

fn syntax(message: &str) -> Error {
    Error::JsonParse(message.to_string())
}

/// The streaming JSON canonicalizer state machine.
pub(crate) struct JsonStream {
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    finished: bool,
    phase: Phase,
    stack: Vec<Frame>,
    /// Output buffers; index 0 is the root (flushed incrementally to
    /// the sink), each open object member value owns a fresh top buffer.
    outputs: Vec<String>,
    key_buf: String,
    token: Vec<u8>,
    high_surrogate: u16,
}

impl JsonStream {
    pub(crate) fn new() -> Self {
        JsonStream {
            buf: Vec::new(),
            pos: 0,
            eof: false,
            finished: false,
            phase: Phase::Value,
            stack: Vec::new(),
            outputs: vec![String::new()],
            key_buf: String::new(),
            token: Vec::new(),
            high_surrogate: 0,
        }
    }

    fn advance(&mut self, sink: &mut dyn Sink) -> Result<Step> {
        loop {
            let step = self.step()?;
            self.flush_root(sink);
            match step {
                Step::Continue => {}
                Step::NeedMore => {
                    self.compact();
                    return Ok(Step::NeedMore);
                }
                Step::Done => {
                    self.compact();
                    return Ok(Step::Done);
                }
            }
        }
    }

    fn flush_root(&mut self, sink: &mut dyn Sink) {
        if self.outputs[0].len() >= FLUSH_SIZE {
            sink.write(self.outputs[0].as_bytes());
            self.outputs[0].clear();
        }
    }

    fn compact(&mut self) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn peek_nonspace(&mut self) -> Peek {
        while self.pos < self.buf.len() && is_whitespace(self.buf[self.pos]) {
            self.pos += 1;
        }
        if self.pos < self.buf.len() {
            Peek::Byte(self.buf[self.pos])
        } else if self.eof {
            Peek::Eof
        } else {
            Peek::NeedMore
        }
    }

    fn current_out(&mut self) -> &mut String {
        self.outputs
            .last_mut()
            .expect("the output stack is never empty")
    }

    #[allow(clippy::too_many_lines)]
    fn step(&mut self) -> Result<Step> {
        match self.phase {
            Phase::Value => self.step_value(),
            Phase::ArrayStart => self.step_array_start(),
            Phase::ObjectStart => self.step_object_start(),
            Phase::ObjectKey => match self.peek_nonspace() {
                Peek::NeedMore => Ok(Step::NeedMore),
                Peek::Byte(b'"') => {
                    self.pos += 1;
                    self.key_buf.clear();
                    self.phase = Phase::String { key: true };
                    Ok(Step::Continue)
                }
                Peek::Eof | Peek::Byte(_) => Err(syntax("expected string key in object")),
            },
            Phase::ObjectColon => match self.peek_nonspace() {
                Peek::NeedMore => Ok(Step::NeedMore),
                Peek::Byte(b':') => {
                    self.pos += 1;
                    self.outputs.push(String::new());
                    self.phase = Phase::Value;
                    Ok(Step::Continue)
                }
                Peek::Eof | Peek::Byte(_) => Err(syntax("expected ':' after object key")),
            },
            Phase::AfterValue => self.step_after_value(),
            Phase::ArrayCommaOrEnd => match self.peek_nonspace() {
                Peek::NeedMore => Ok(Step::NeedMore),
                Peek::Byte(b',') => {
                    self.pos += 1;
                    self.current_out().push(',');
                    self.phase = Phase::Value;
                    Ok(Step::Continue)
                }
                Peek::Byte(b']') => {
                    self.pos += 1;
                    self.current_out().push(']');
                    match self.stack.pop() {
                        Some(Frame::Array) => {
                            self.phase = Phase::AfterValue;
                            Ok(Step::Continue)
                        }
                        _ => Err(syntax("unbalanced array")),
                    }
                }
                Peek::Eof | Peek::Byte(_) => Err(syntax("expected ',' or ']' in array")),
            },
            Phase::ObjectCommaOrEnd => match self.peek_nonspace() {
                Peek::NeedMore => Ok(Step::NeedMore),
                Peek::Byte(b',') => {
                    self.pos += 1;
                    self.phase = Phase::ObjectKey;
                    Ok(Step::Continue)
                }
                Peek::Byte(b'}') => {
                    self.pos += 1;
                    self.close_object()?;
                    self.phase = Phase::AfterValue;
                    Ok(Step::Continue)
                }
                Peek::Eof | Peek::Byte(_) => Err(syntax("expected ',' or '}' in object")),
            },
            Phase::Trailing => match self.peek_nonspace() {
                Peek::NeedMore => Ok(Step::NeedMore),
                Peek::Eof => {
                    self.phase = Phase::Done;
                    Ok(Step::Done)
                }
                Peek::Byte(_) => Err(syntax("trailing characters after JSON value")),
            },
            Phase::Done => Ok(Step::Done),
            Phase::String { key } => self.step_string(key),
            Phase::Escape { key } => self.step_escape(key),
            Phase::Unicode { key, value, digits } => self.step_unicode(key, value, digits),
            Phase::ExpectLowBackslash { key } => {
                if self.pos >= self.buf.len() {
                    if self.eof {
                        return Err(syntax("incomplete surrogate pair"));
                    }
                    return Ok(Step::NeedMore);
                }
                let byte = self.buf[self.pos];
                self.pos += 1;
                if byte != b'\\' {
                    return Err(syntax("incomplete surrogate pair"));
                }
                self.phase = Phase::ExpectLowU { key };
                Ok(Step::Continue)
            }
            Phase::ExpectLowU { key } => {
                if self.pos >= self.buf.len() {
                    if self.eof {
                        return Err(syntax("incomplete surrogate pair"));
                    }
                    return Ok(Step::NeedMore);
                }
                let byte = self.buf[self.pos];
                self.pos += 1;
                if byte != b'u' {
                    return Err(syntax("incomplete surrogate pair"));
                }
                self.phase = Phase::LowUnicode {
                    key,
                    value: 0,
                    digits: 0,
                };
                Ok(Step::Continue)
            }
            Phase::LowUnicode { key, value, digits } => self.step_low_unicode(key, value, digits),
            Phase::Literal { kind, matched } => self.step_literal(kind, matched),
            Phase::Number => self.step_number(),
        }
    }

    fn step_value(&mut self) -> Result<Step> {
        match self.peek_nonspace() {
            Peek::NeedMore => Ok(Step::NeedMore),
            Peek::Eof => Err(syntax("unexpected end of input")),
            Peek::Byte(byte) => {
                if self.stack.len() >= MAX_DEPTH {
                    return Err(syntax("maximum nesting depth exceeded"));
                }
                match byte {
                    b'{' => {
                        self.pos += 1;
                        self.phase = Phase::ObjectStart;
                    }
                    b'[' => {
                        self.pos += 1;
                        self.phase = Phase::ArrayStart;
                    }
                    b'"' => {
                        self.pos += 1;
                        self.current_out().push('"');
                        self.phase = Phase::String { key: false };
                    }
                    b't' => {
                        self.pos += 1;
                        self.phase = Phase::Literal {
                            kind: LiteralKind::True,
                            matched: 1,
                        };
                    }
                    b'f' => {
                        self.pos += 1;
                        self.phase = Phase::Literal {
                            kind: LiteralKind::False,
                            matched: 1,
                        };
                    }
                    b'n' => {
                        self.pos += 1;
                        self.phase = Phase::Literal {
                            kind: LiteralKind::Null,
                            matched: 1,
                        };
                    }
                    b'-' | b'0'..=b'9' => {
                        self.token.clear();
                        self.phase = Phase::Number;
                    }
                    _ => return Err(syntax("unexpected token")),
                }
                Ok(Step::Continue)
            }
        }
    }

    fn step_array_start(&mut self) -> Result<Step> {
        match self.peek_nonspace() {
            Peek::NeedMore => Ok(Step::NeedMore),
            Peek::Byte(b']') => {
                self.pos += 1;
                self.current_out().push_str("[]");
                self.phase = Phase::AfterValue;
                Ok(Step::Continue)
            }
            _ => {
                self.stack.push(Frame::Array);
                self.current_out().push('[');
                self.phase = Phase::Value;
                Ok(Step::Continue)
            }
        }
    }

    fn step_object_start(&mut self) -> Result<Step> {
        match self.peek_nonspace() {
            Peek::NeedMore => Ok(Step::NeedMore),
            Peek::Byte(b'}') => {
                self.pos += 1;
                self.current_out().push_str("{}");
                self.phase = Phase::AfterValue;
                Ok(Step::Continue)
            }
            _ => {
                let out_slot = self.outputs.len() - 1;
                self.stack.push(Frame::Object {
                    out_slot,
                    members: Vec::new(),
                    key: String::new(),
                });
                self.phase = Phase::ObjectKey;
                Ok(Step::Continue)
            }
        }
    }

    fn step_after_value(&mut self) -> Result<Step> {
        let Some(frame) = self.stack.last_mut() else {
            self.phase = Phase::Trailing;
            return Ok(Step::Continue);
        };
        match frame {
            Frame::Array => {
                self.phase = Phase::ArrayCommaOrEnd;
            }
            Frame::Object { members, key, .. } => {
                let value = self
                    .outputs
                    .pop()
                    .expect("an open object member owns its value buffer");
                members.push((std::mem::take(key), value));
                self.phase = Phase::ObjectCommaOrEnd;
            }
        }
        Ok(Step::Continue)
    }

    fn close_object(&mut self) -> Result<()> {
        let Some(Frame::Object {
            out_slot,
            mut members,
            ..
        }) = self.stack.pop()
        else {
            return Err(syntax("unbalanced object"));
        };
        members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        let out = &mut self.outputs[out_slot];
        out.push('{');
        for (index, (key, value)) in members.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            jcs::write_string(key, out);
            out.push(':');
            out.push_str(value);
        }
        out.push('}');
        Ok(())
    }

    fn emit_char(&mut self, c: char, key: bool) {
        if key {
            self.key_buf.push(c);
        } else {
            jcs::push_escaped(self.current_out(), c);
        }
    }

    fn finish_string(&mut self, key: bool) -> Result<Step> {
        if key {
            let key = std::mem::take(&mut self.key_buf);
            let duplicate = match self.stack.last() {
                Some(Frame::Object { members, .. }) => members.iter().any(|(k, _)| k == &key),
                _ => return Err(syntax("unexpected string key")),
            };
            if duplicate {
                return Err(Error::JsonDuplicateKey(key));
            }
            if let Some(Frame::Object { key: slot, .. }) = self.stack.last_mut() {
                *slot = key;
            }
            self.phase = Phase::ObjectColon;
        } else {
            self.current_out().push('"');
            self.phase = Phase::AfterValue;
        }
        Ok(Step::Continue)
    }

    fn step_string(&mut self, key: bool) -> Result<Step> {
        loop {
            if self.pos >= self.buf.len() {
                if self.eof {
                    return Err(syntax("unterminated string"));
                }
                return Ok(Step::NeedMore);
            }
            let start = self.pos;
            let mut end = start;
            while end < self.buf.len() {
                let byte = self.buf[end];
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                end += 1;
            }
            if end > start {
                let raw = &self.buf[start..end];
                match std::str::from_utf8(raw) {
                    Ok(valid) => {
                        let out = self
                            .outputs
                            .last_mut()
                            .expect("the output stack is never empty");
                        append_raw(&mut self.key_buf, out, valid, key);
                        self.pos = end;
                    }
                    Err(error) => {
                        let valid_len = error.valid_up_to();
                        let incomplete_at_buffer_end =
                            error.error_len().is_none() && end == self.buf.len();
                        if !incomplete_at_buffer_end || self.eof {
                            return Err(syntax("invalid UTF-8 in string"));
                        }
                        if valid_len > 0 {
                            let valid = std::str::from_utf8(&self.buf[start..start + valid_len])
                                .expect("from_utf8 reported this prefix valid");
                            let out = self
                                .outputs
                                .last_mut()
                                .expect("the output stack is never empty");
                            append_raw(&mut self.key_buf, out, valid, key);
                            self.pos = start + valid_len;
                        }
                        return Ok(Step::NeedMore);
                    }
                }
            }
            if self.pos < self.buf.len() {
                let byte = self.buf[self.pos];
                match byte {
                    b'"' => {
                        self.pos += 1;
                        return self.finish_string(key);
                    }
                    b'\\' => {
                        self.pos += 1;
                        self.phase = Phase::Escape { key };
                        return Ok(Step::Continue);
                    }
                    _ => return Err(syntax("control character in string")),
                }
            }
            // The raw run reached the buffer end: loop to re-check EOF.
        }
    }

    fn step_escape(&mut self, key: bool) -> Result<Step> {
        if self.pos >= self.buf.len() {
            if self.eof {
                return Err(syntax("unterminated string"));
            }
            return Ok(Step::NeedMore);
        }
        let byte = self.buf[self.pos];
        self.pos += 1;
        let decoded = match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{0008}',
            b'f' => '\u{000c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                self.phase = Phase::Unicode {
                    key,
                    value: 0,
                    digits: 0,
                };
                return Ok(Step::Continue);
            }
            _ => return Err(syntax("invalid escape")),
        };
        self.emit_char(decoded, key);
        self.phase = Phase::String { key };
        Ok(Step::Continue)
    }

    fn step_unicode(&mut self, key: bool, value: u16, digits: u8) -> Result<Step> {
        let mut value = value;
        let mut digits = digits;
        while digits < 4 {
            if self.pos >= self.buf.len() {
                if self.eof {
                    return Err(syntax("incomplete unicode escape"));
                }
                self.phase = Phase::Unicode { key, value, digits };
                return Ok(Step::NeedMore);
            }
            let byte = self.buf[self.pos];
            let Some(digit) = hex_digit(byte) else {
                return Err(syntax("invalid unicode escape"));
            };
            self.pos += 1;
            value = (value << 4) | u16::from(digit);
            digits += 1;
        }
        if (0xD800..=0xDBFF).contains(&value) {
            self.high_surrogate = value;
            self.phase = Phase::ExpectLowBackslash { key };
        } else if (0xDC00..=0xDFFF).contains(&value) {
            return Err(syntax("incomplete surrogate pair"));
        } else {
            let c = char::from_u32(u32::from(value)).ok_or_else(|| syntax("invalid code point"))?;
            self.emit_char(c, key);
            self.phase = Phase::String { key };
        }
        Ok(Step::Continue)
    }

    fn step_low_unicode(&mut self, key: bool, value: u16, digits: u8) -> Result<Step> {
        let mut value = value;
        let mut digits = digits;
        while digits < 4 {
            if self.pos >= self.buf.len() {
                if self.eof {
                    return Err(syntax("incomplete surrogate pair"));
                }
                self.phase = Phase::LowUnicode { key, value, digits };
                return Ok(Step::NeedMore);
            }
            let byte = self.buf[self.pos];
            let Some(digit) = hex_digit(byte) else {
                return Err(syntax("incomplete surrogate pair"));
            };
            self.pos += 1;
            value = (value << 4) | u16::from(digit);
            digits += 1;
        }
        if !(0xDC00..=0xDFFF).contains(&value) {
            return Err(syntax("incomplete surrogate pair"));
        }
        let code = 0x10000
            + ((u32::from(self.high_surrogate) - 0xD800) << 10)
            + (u32::from(value) - 0xDC00);
        let c = char::from_u32(code).ok_or_else(|| syntax("invalid code point"))?;
        self.emit_char(c, key);
        self.phase = Phase::String { key };
        Ok(Step::Continue)
    }

    fn step_literal(&mut self, kind: LiteralKind, matched: u8) -> Result<Step> {
        let expected = kind.bytes();
        if self.pos >= self.buf.len() {
            if self.eof {
                return Err(syntax("unexpected end of input"));
            }
            return Ok(Step::NeedMore);
        }
        let byte = self.buf[self.pos];
        if byte != expected[usize::from(matched)] {
            return Err(syntax("unexpected token"));
        }
        self.pos += 1;
        let matched = matched + 1;
        if usize::from(matched) == expected.len() {
            self.current_out().push_str(kind.text());
            self.phase = Phase::AfterValue;
        } else {
            self.phase = Phase::Literal { kind, matched };
        }
        Ok(Step::Continue)
    }

    fn step_number(&mut self) -> Result<Step> {
        loop {
            if self.pos < self.buf.len() {
                let byte = self.buf[self.pos];
                if is_token_delimiter(byte) {
                    break;
                }
                self.token.push(byte);
                self.pos += 1;
                continue;
            }
            if self.eof {
                break;
            }
            return Ok(Step::NeedMore);
        }
        if self.token.is_empty() {
            return Err(syntax("unexpected end of input"));
        }
        let canonical = {
            let text = std::str::from_utf8(&self.token).map_err(|_| syntax("not strict JSON"))?;
            canonical_number(text)?
        };
        self.token.clear();
        self.current_out().push_str(&canonical);
        self.phase = Phase::AfterValue;
        Ok(Step::Continue)
    }
}

impl StreamEngine for JsonStream {
    fn update(&mut self, chunk: &[u8], sink: &mut dyn Sink) -> Result<()> {
        if self.finished || matches!(self.phase, Phase::Done) {
            return Ok(());
        }
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
        self.advance(sink)?;
        Ok(())
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.eof = true;
        match self.advance(sink)? {
            Step::Done => {
                if !self.outputs[0].is_empty() {
                    sink.write(self.outputs[0].as_bytes());
                    self.outputs[0].clear();
                }
                Ok(())
            }
            _ => Err(syntax("unexpected end of input")),
        }
    }
}

/// Appends a validated raw string run to the current key or value buffer.
fn append_raw(key_buf: &mut String, out: &mut String, valid: &str, key: bool) {
    if key {
        key_buf.push_str(valid);
    } else {
        out.push_str(valid);
    }
}

fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_token_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}' | b':' | b'['
    )
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Canonicalizes one JSON number token per the in-memory JCS lane:
/// integers stay exact (refused beyond 2^53), floats ride ES6's
/// shortest round-trip spelling (refused when non-finite).
fn canonical_number(text: &str) -> Result<String> {
    let Some(is_float) = number_kind(text.as_bytes()) else {
        return Err(syntax("not strict JSON"));
    };
    if is_float {
        let value: f64 = text
            .parse()
            .map_err(|_| Error::JsonNumberOutOfRange(text.to_string()))?;
        if !value.is_finite() {
            return Err(Error::JcsNonFiniteNumber);
        }
        jcs::es6_number(value)
    } else {
        let value: i128 = text
            .parse()
            .map_err(|_| Error::JsonNumberOutOfRange(text.to_string()))?;
        if value.unsigned_abs() > MAX_SAFE_INTEGER {
            return Err(Error::JcsIntegerOutOfRange(value.to_string()));
        }
        Ok(value.to_string())
    }
}

/// Validates the strict RFC 8259 number grammar and reports whether
/// the token carries a fraction or exponent.
fn number_kind(bytes: &[u8]) -> Option<bool> {
    let mut index = 0;
    if bytes.get(index) == Some(&b'-') {
        index += 1;
    }
    match bytes.get(index) {
        Some(b'0') => {
            index += 1;
            if matches!(bytes.get(index), Some(b'0'..=b'9')) {
                return None;
            }
        }
        Some(b'1'..=b'9') => {
            index += 1;
            while matches!(bytes.get(index), Some(b'0'..=b'9')) {
                index += 1;
            }
        }
        _ => return None,
    }
    let mut is_float = false;
    if bytes.get(index) == Some(&b'.') {
        is_float = true;
        index += 1;
        if !matches!(bytes.get(index), Some(b'0'..=b'9')) {
            return None;
        }
        while matches!(bytes.get(index), Some(b'0'..=b'9')) {
            index += 1;
        }
    }
    if matches!(bytes.get(index), Some(b'e' | b'E')) {
        is_float = true;
        index += 1;
        if matches!(bytes.get(index), Some(b'+' | b'-')) {
            index += 1;
        }
        if !matches!(bytes.get(index), Some(b'0'..=b'9')) {
            return None;
        }
        while matches!(bytes.get(index), Some(b'0'..=b'9')) {
            index += 1;
        }
    }
    (index == bytes.len()).then_some(is_float)
}
