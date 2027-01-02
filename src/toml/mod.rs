//! TOML 1.1 value model, canonical form, digest, equivalence and
//! structured diff over the teptris engine.
//!
//! TOML is the configuration format of the Rust/Python/JS ecosystems,
//! and a genuine canonicalization problem: the same data has many
//! surface forms — dotted keys vs `[table]` headers, inline tables vs
//! standard tables, literal vs basic strings, integer/float lexical
//! forms. Canon defines one deterministic canonical TOML byte sequence
//! (specified in the Ruby canon repository's
//! `docs/_references/toml-canonical-form.adoc`, shared with
//! `Canon::Toml`):
//!
//! * every table's keys sort in Unicode code point order;
//! * table-valued members are `[dotted.path]` sections (an empty table
//!   included); non-empty arrays whose every element is a table are
//!   `[[array-of-tables]]` sections; every other member is a
//!   `key = value` line; tables inside arrays and inline tables are
//!   written inline (`{k = v}`, keys sorted);
//! * sections are separated by one blank line; the document ends with
//!   exactly one newline; the empty document is the empty string;
//! * keys are bare when they match `[A-Za-z0-9_-]+`, otherwise basic
//!   strings;
//! * strings are basic strings with canonical escapes (`\b \t \n \f
//!   \r \" \\`, other C0 controls and U+007F as uppercase `\uXXXX`);
//! * integers are decimal; floats are ECMAScript `Number::toString`
//!   (the RFC 8785 JCS rule) with `.0` appended when the result has no
//!   fraction or exponent; `nan`, `inf`, `-inf` for non-finite values;
//!   `-0.0` normalizes to `0.0`;
//! * date-times use the [`TomlDatetime`] `Display` spelling: uppercase
//!   `T`, always-present seconds, fractional seconds trimmed of
//!   trailing zeros, `Z` for a zero offset.
//!
//! Comments and source formatting are discarded. Two documents are
//! equivalent exactly when their canonical forms are equal: tables
//! compare key-order-insensitively, arrays positionally, integers and
//! floats are different types, all NaNs are equal, and date-times
//! compare by kind and fields (`Z` equals `+00:00`; an instant written
//! in two different offsets is two different values).
//!
//! # Engine
//!
//! Parsing runs on the `teptris` crate (libteptris, the TOML 1.1
//! parser/emitter), the same engine the Ruby gem `teptris` binds for
//! [`crate::toml_canonical_form`]. The engine's default grammar is the
//! permissive TOML 1.1 superset (`\e` and `\xNN` escapes, optional
//! seconds in times, newlines/comments/trailing commas inside inline
//! tables); the canonical form uses only TOML 1.0-compatible syntax, so
//! a canonical document is portable to every TOML 1.0 parser.
//!
//! # Hazard limits
//!
//! Nesting deeper than [`MAX_DEPTH`] (512, the engine's parse-depth
//! limit) and documents with more than [`MAX_NODES`] (1,000,000) values
//! are refused with [`Error::SizeLimitExceeded`] (`toml_depth` /
//! `toml_nodes`), so the recursive walk and emitter cannot be driven
//! into stack exhaustion or pathological allocation by hostile input.

mod compare;
mod emitter;

pub use compare::{compare, compare_with, compare_with_options, TomlComparison};
pub use emitter::{canonical_form, emit_table, value_text, write_canonical};

use std::fmt;

use crate::error::{Error, Result};

/// Maximum nesting depth of tables and arrays accepted in a document
/// (the teptris engine's own parse-depth limit).
pub const MAX_DEPTH: usize = 512;

/// Maximum number of values (tables, arrays and scalars) accepted in
/// one document.
pub const MAX_NODES: usize = 1_000_000;

/// One of the four TOML date/time shapes. Fields not meaningful for
/// the shape are zero (matching the engine's struct contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TomlDatetime {
    /// The TOML shape (offset date-time, local date-time, local date or
    /// local time).
    pub kind: TomlDatetimeKind,
    /// Year (`Offset`, `LocalDateTime`, `Date`).
    pub year: i32,
    /// Month 1..=12 (`Offset`, `LocalDateTime`, `Date`).
    pub month: u8,
    /// Day 1..=31 (`Offset`, `LocalDateTime`, `Date`).
    pub day: u8,
    /// Hour 0..=23 (`Offset`, `LocalDateTime`, `LocalTime`).
    pub hour: u8,
    /// Minute 0..=59 (`Offset`, `LocalDateTime`, `LocalTime`).
    pub minute: u8,
    /// Second 0..=60 (`Offset`, `LocalDateTime`, `LocalTime`).
    pub second: u8,
    /// Fractional second in nanoseconds 0..=999_999_999.
    pub nanosecond: u32,
    /// UTC offset in seconds (`Offset` only; 0 otherwise).
    pub offset_seconds: i32,
}

/// The four TOML date/time shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TomlDatetimeKind {
    /// Offset date-time (`1979-05-27T07:32:00Z`).
    Offset,
    /// Local date-time (`1979-05-27T07:32:00`).
    LocalDateTime,
    /// Local date (`1979-05-27`).
    Date,
    /// Local time (`07:32:00`).
    LocalTime,
}

impl fmt::Display for TomlDatetime {
    /// The canonical TOML spelling: uppercase `T` separator,
    /// always-present seconds, fractional seconds trimmed of trailing
    /// zeros (omitted when zero), and `Z` for a zero offset (otherwise
    /// `+HH:MM` / `-HH:MM`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use std::fmt::Write as _;
        let mut out = String::new();
        match self.kind {
            TomlDatetimeKind::Date => {
                let _ = write!(out, "{:04}-{:02}-{:02}", self.year, self.month, self.day);
            }
            TomlDatetimeKind::LocalTime => {
                let _ = write!(
                    out,
                    "{:02}:{:02}:{:02}",
                    self.hour, self.minute, self.second
                );
                push_fraction(self.nanosecond, &mut out);
            }
            TomlDatetimeKind::LocalDateTime | TomlDatetimeKind::Offset => {
                let _ = write!(
                    out,
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                    self.year, self.month, self.day, self.hour, self.minute, self.second
                );
                push_fraction(self.nanosecond, &mut out);
                if self.kind == TomlDatetimeKind::Offset {
                    if self.offset_seconds == 0 {
                        out.push('Z');
                    } else {
                        let sign = if self.offset_seconds < 0 { '-' } else { '+' };
                        let magnitude = self.offset_seconds.abs();
                        let _ = write!(
                            out,
                            "{sign}{:02}:{:02}",
                            magnitude / 3600,
                            (magnitude % 3600) / 60
                        );
                    }
                }
            }
        }
        f.write_str(&out)
    }
}

fn push_fraction(nanosecond: u32, out: &mut String) {
    if nanosecond == 0 {
        return;
    }
    let digits = format!("{nanosecond:09}");
    out.push('.');
    out.push_str(digits.trim_end_matches('0'));
}

/// A TOML value. Tables preserve source/document order; the canonical
/// emitter sorts keys on output.
#[derive(Debug, Clone, PartialEq)]
pub enum TomlValue {
    /// A string value.
    String(String),
    /// A 64-bit signed integer.
    Integer(i64),
    /// An IEEE 754 double.
    Float(f64),
    /// `true` / `false`.
    Boolean(bool),
    /// A date, time or date-time value.
    Datetime(TomlDatetime),
    /// An array.
    Array(Vec<TomlValue>),
    /// A table as insertion-ordered `(key, value)` entries.
    Table(Vec<(String, TomlValue)>),
}

impl TomlValue {
    /// Looks up a table entry by key (`None` for non-tables and absent
    /// keys).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&TomlValue> {
        match self {
            TomlValue::Table(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }
}

/// Parses TOML text into a [`TomlValue`] tree (the root is a table).
///
/// The teptris engine's permissive TOML 1.1 grammar is used; comments
/// are dropped and the document order of every table is preserved in
/// the returned tree.
///
/// # Errors
///
/// Returns [`Error::TomlParse`] for malformed input (the engine
/// diagnostic carries its 1-based line and column) and
/// [`Error::SizeLimitExceeded`] for `toml_depth` (past [`MAX_DEPTH`])
/// or `toml_nodes` (past [`MAX_NODES`]).
pub fn parse(source: &str) -> Result<TomlValue> {
    let value = teptris::loads(source.as_bytes()).map_err(parse_error)?;
    let mut nodes = 0usize;
    convert(&value, &mut nodes)
}

fn parse_error(error: teptris::ParseError) -> Error {
    if error.status == teptris::TEPTRIS_ERR_DEPTH {
        Error::SizeLimitExceeded {
            kind: "toml_depth".to_string(),
            actual: MAX_DEPTH + 1,
            limit: MAX_DEPTH,
        }
    } else {
        Error::TomlParse(format!(
            "{} (line {}, column {})",
            error.message, error.line, error.column
        ))
    }
}

fn convert(value: &teptris::Value, nodes: &mut usize) -> Result<TomlValue> {
    *nodes += 1;
    if *nodes > MAX_NODES {
        return Err(Error::SizeLimitExceeded {
            kind: "toml_nodes".to_string(),
            actual: *nodes,
            limit: MAX_NODES,
        });
    }
    Ok(match value {
        teptris::Value::String(text) => TomlValue::String(text.clone()),
        teptris::Value::Integer(number) => TomlValue::Integer(*number),
        teptris::Value::Float(number) => TomlValue::Float(*number),
        // RawNumber is the writer-side verbatim lexeme (teptris-rs#127);
        // teptris::loads never produces it, so a parsed value tree cannot
        // carry one — refuse it defensively if an engine ever surfaces it.
        teptris::Value::RawNumber(lexeme) => {
            return Err(Error::TomlParse(format!(
                "raw TOML number {lexeme:?} is not a parsed value"
            )));
        }
        teptris::Value::Boolean(flag) => TomlValue::Boolean(*flag),
        teptris::Value::Datetime(datetime) => TomlValue::Datetime(convert_datetime(datetime)),
        teptris::Value::Array(items) => TomlValue::Array(
            items
                .iter()
                .map(|item| convert(item, nodes))
                .collect::<Result<Vec<_>>>()?,
        ),
        teptris::Value::Table(table) => TomlValue::Table(
            table
                .iter()
                .map(|(key, item)| Ok((key.to_string(), convert(item, nodes)?)))
                .collect::<Result<Vec<_>>>()?,
        ),
    })
}

fn convert_datetime(datetime: &teptris::Datetime) -> TomlDatetime {
    TomlDatetime {
        kind: match datetime.kind {
            teptris::DatetimeKind::Offset => TomlDatetimeKind::Offset,
            teptris::DatetimeKind::LocalDateTime => TomlDatetimeKind::LocalDateTime,
            teptris::DatetimeKind::Date => TomlDatetimeKind::Date,
            teptris::DatetimeKind::Time => TomlDatetimeKind::LocalTime,
        },
        year: datetime.year,
        month: datetime.month,
        day: datetime.day,
        hour: datetime.hour,
        minute: datetime.minute,
        second: datetime.second,
        nanosecond: datetime.nanosecond,
        offset_seconds: datetime.offset_seconds.unwrap_or(0),
    }
}

/// Parses the canonical spelling [`TomlDatetime`] emits back into a
/// value (used to carry a date-time through the patch layer's string
/// form).
pub(crate) fn parse_datetime_text(text: &str) -> Option<TomlDatetime> {
    let (date_part, rest) = match text.split_once('T') {
        Some((date, time)) => (Some(date), Some(time)),
        None if text.contains(':') => (None, Some(text)),
        None => (Some(text), None),
    };
    let (year, month, day) = match date_part {
        Some(date) => {
            let mut parts = date.split('-');
            let year: i32 = parts.next()?.parse().ok()?;
            let month: u8 = parts.next()?.parse().ok()?;
            let day: u8 = parts.next()?.parse().ok()?;
            if parts.next().is_some() {
                return None;
            }
            (year, month, day)
        }
        None => (0, 0, 0),
    };
    let (hour, minute, second, nanosecond, offset_seconds, has_offset) = match rest {
        Some(time) => {
            let (time_part, offset) = split_offset(time);
            let (clock, fraction) = match time_part.split_once('.') {
                Some((clock, fraction)) => (clock, Some(fraction)),
                None => (time_part, None),
            };
            let mut parts = clock.split(':');
            let hour: u8 = parts.next()?.parse().ok()?;
            let minute: u8 = parts.next()?.parse().ok()?;
            let second: u8 = parts.next()?.parse().ok()?;
            if parts.next().is_some() {
                return None;
            }
            let nanosecond = match fraction {
                Some(fraction) => {
                    let mut padded = fraction.to_string();
                    if padded.len() > 9 {
                        padded.truncate(9);
                    }
                    while padded.len() < 9 {
                        padded.push('0');
                    }
                    padded.parse::<u32>().ok()?
                }
                None => 0,
            };
            let (offset_seconds, has_offset) = match offset {
                Some("Z") => (0, true),
                Some(offset) => {
                    let sign = if offset.starts_with('-') { -1 } else { 1 };
                    let mut parts = offset[1..].split(':');
                    let hours: i32 = parts.next()?.parse().ok()?;
                    let minutes: i32 = parts.next()?.parse().ok()?;
                    (sign * (hours * 3600 + minutes * 60), true)
                }
                None => (0, false),
            };
            (hour, minute, second, nanosecond, offset_seconds, has_offset)
        }
        None => (0, 0, 0, 0, 0, false),
    };
    let kind = match (date_part.is_some(), rest.is_some(), has_offset) {
        (true, true, true) => TomlDatetimeKind::Offset,
        (true, true, false) => TomlDatetimeKind::LocalDateTime,
        (true, false, _) => TomlDatetimeKind::Date,
        (false, true, _) => TomlDatetimeKind::LocalTime,
        (false, false, _) => return None,
    };
    Some(TomlDatetime {
        kind,
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond,
        offset_seconds,
    })
}

fn split_offset(time: &str) -> (&str, Option<&str>) {
    if let Some(stripped) = time.strip_suffix('Z') {
        return (stripped, Some("Z"));
    }
    if let Some(index) = time.rfind(['+', '-']) {
        return (&time[..index], Some(&time[index..]));
    }
    (time, None)
}

// -- patch-layer bridge -----------------------------------------------------

/// Canonical TOML value text of a patch-layer value (the equality key
/// the patch lane shares with the TOML canonical form).
pub(crate) fn patch_value_text(value: &crate::patch::PatchValue) -> Result<String> {
    let toml = toml_from_patch(value)?;
    Ok(value_text(&toml))
}

/// Canonical TOML document text of a patch-layer value (the root must
/// be a table).
pub(crate) fn render_patch_value(value: &crate::patch::PatchValue) -> Result<String> {
    let toml = toml_from_patch(value)?;
    match &toml {
        TomlValue::Table(entries) => Ok(emit_table(entries)),
        _ => Err(Error::PatchUnrepresentable(
            "a TOML document root must be a table".to_string(),
        )),
    }
}

fn toml_from_patch(value: &crate::patch::PatchValue) -> Result<TomlValue> {
    use crate::patch::PatchValue;
    Ok(match value {
        PatchValue::Null => {
            return Err(Error::PatchUnrepresentable(
                "TOML has no null value".to_string(),
            ));
        }
        PatchValue::Bool(flag) => TomlValue::Boolean(*flag),
        PatchValue::Int(number) => {
            let integer = i64::try_from(*number).map_err(|_| {
                Error::PatchUnrepresentable(format!(
                    "TOML integers are 64-bit; {number} is out of range"
                ))
            })?;
            TomlValue::Integer(integer)
        }
        PatchValue::Float(number) => TomlValue::Float(*number),
        PatchValue::String(text) | PatchValue::Date(text) | PatchValue::Symbol(text) => {
            TomlValue::String(text.clone())
        }
        PatchValue::Datetime(text) => {
            TomlValue::Datetime(parse_datetime_text(text).ok_or_else(|| {
                Error::PatchUnrepresentable(format!("invalid TOML date-time value: {text:?}"))
            })?)
        }
        PatchValue::Sequence(items) => TomlValue::Array(
            items
                .iter()
                .map(toml_from_patch)
                .collect::<Result<Vec<_>>>()?,
        ),
        PatchValue::Mapping(entries) => TomlValue::Table(
            entries
                .iter()
                .map(|(key, item)| {
                    let key = match key {
                        PatchValue::String(text) => text.clone(),
                        other => {
                            return Err(Error::PatchUnrepresentable(format!(
                                "TOML table keys must be strings, got {}",
                                other.ruby_to_s()
                            )));
                        }
                    };
                    Ok((key, toml_from_patch(item)?))
                })
                .collect::<Result<Vec<_>>>()?,
        ),
    })
}
