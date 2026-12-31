//! Canonical TOML emission (shared with Ruby `Canon::Toml::Emitter`).

use crate::error::Result;
use crate::json::jcs::es6_number;
use crate::toml::{parse, TomlDatetime, TomlValue};

/// Canonical TOML form of a document.
///
/// # Errors
///
/// Returns parse errors, hazard-limit refusals, or
/// [`crate::Error::TomlParse`] when the root is not a table.
pub fn canonical_form(source: &str) -> Result<String> {
    let value = parse(source)?;
    write_canonical(&value)
}

/// Canonical TOML text of a parsed document value (the root must be a
/// table).
///
/// # Errors
///
/// Returns [`crate::Error::TomlParse`] when the root is not a table.
pub fn write_canonical(value: &TomlValue) -> Result<String> {
    match value {
        TomlValue::Table(entries) => Ok(emit_table(entries)),
        _ => Err(crate::Error::TomlParse(
            "a TOML document root must be a table".to_string(),
        )),
    }
}

/// Canonical TOML text of a root table's entries: own `key = value`
/// lines sorted by key, then `[table]` / `[[array-of-tables]]`
/// sections sorted by key, each header preceded by a blank line unless
/// the output is still empty. The empty table emits the empty string.
#[must_use]
pub fn emit_table(entries: &[(String, TomlValue)]) -> String {
    let mut out = String::new();
    emit_table_body(entries, &mut Vec::new(), &mut out);
    out
}

/// Canonical spelling of one TOML value (tables and arrays inline,
/// table keys sorted).
#[must_use]
pub fn value_text(value: &TomlValue) -> String {
    let mut out = String::new();
    emit_value(value, &mut out);
    out
}

/// A non-empty array whose elements are all tables.
fn is_array_of_tables(value: &TomlValue) -> bool {
    match value {
        TomlValue::Array(items) => {
            !items.is_empty() && items.iter().all(|item| matches!(item, TomlValue::Table(_)))
        }
        _ => false,
    }
}

fn emit_table_body(entries: &[(String, TomlValue)], path: &mut Vec<String>, out: &mut String) {
    let mut values: Vec<&(String, TomlValue)> = Vec::new();
    let mut sections: Vec<&(String, TomlValue)> = Vec::new();
    for entry in entries {
        if matches!(entry.1, TomlValue::Table(_)) || is_array_of_tables(&entry.1) {
            sections.push(entry);
        } else {
            values.push(entry);
        }
    }
    values.sort_by(|left, right| left.0.cmp(&right.0));
    for (key, value) in values {
        out.push_str(&encode_key(key));
        out.push_str(" = ");
        emit_value(value, out);
        out.push('\n');
    }
    sections.sort_by(|left, right| left.0.cmp(&right.0));
    for (key, value) in sections {
        path.push(key.clone());
        match value {
            TomlValue::Table(inner) => {
                emit_header(path, false, out);
                emit_table_body(inner, path, out);
            }
            TomlValue::Array(items) => {
                for element in items {
                    if let TomlValue::Table(inner) = element {
                        emit_header(path, true, out);
                        emit_table_body(inner, path, out);
                    }
                }
            }
            _ => {}
        }
        path.pop();
    }
}

fn emit_header(path: &[String], array: bool, out: &mut String) {
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(if array { "[[" } else { "[" });
    for (index, component) in path.iter().enumerate() {
        if index > 0 {
            out.push('.');
        }
        out.push_str(&encode_key(component));
    }
    out.push_str(if array { "]]" } else { "]" });
    out.push('\n');
}

fn emit_value(value: &TomlValue, out: &mut String) {
    match value {
        TomlValue::Table(entries) => {
            let mut sorted: Vec<&(String, TomlValue)> = entries.iter().collect();
            sorted.sort_by(|left, right| left.0.cmp(&right.0));
            out.push('{');
            for (index, (key, item)) in sorted.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                out.push_str(&encode_key(key));
                out.push_str(" = ");
                emit_value(item, out);
            }
            out.push('}');
        }
        TomlValue::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                emit_value(item, out);
            }
            out.push(']');
        }
        TomlValue::String(text) => quote_string(text, out),
        TomlValue::Integer(number) => out.push_str(&number.to_string()),
        TomlValue::Float(number) => emit_float(*number, out),
        TomlValue::Boolean(true) => out.push_str("true"),
        TomlValue::Boolean(false) => out.push_str("false"),
        TomlValue::Datetime(datetime) => {
            use std::fmt::Write as _;
            let _ = write!(out, "{datetime}");
        }
    }
}

/// Bare key when it matches `[A-Za-z0-9_-]+`, otherwise a basic string.
fn encode_key(key: &str) -> String {
    let bare = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if bare {
        key.to_string()
    } else {
        let mut out = String::new();
        quote_string(key, &mut out);
        out
    }
}

/// Basic-string spelling with canon's canonical escapes.
fn quote_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            character if (character as u32) < 0x20 || character as u32 == 0x7f => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04X}", character as u32);
            }
            character => out.push(character),
        }
    }
    out.push('"');
}

/// Canonical float spelling: `nan`, `inf`, `-inf`; finite values use
/// ECMAScript `Number::toString` (the RFC 8785 JCS rule, so the Rust
/// and Ruby runtimes share one float law) with `.0` appended when the
/// spelling has neither a fraction nor an exponent.
fn emit_float(value: f64, out: &mut String) {
    if value.is_nan() {
        out.push_str("nan");
        return;
    }
    if value.is_infinite() {
        out.push_str(if value < 0.0 { "-inf" } else { "inf" });
        return;
    }
    let text = es6_number(value).unwrap_or_else(|_| "0".to_string());
    out.push_str(&text);
    if !text.contains('.') && !text.contains('e') && !text.contains('E') {
        out.push_str(".0");
    }
}

impl TomlDatetime {
    /// Canonical TOML spelling (the [`std::fmt::Display`] output).
    #[must_use]
    pub fn canonical_string(&self) -> String {
        self.to_string()
    }
}
