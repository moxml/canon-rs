//! Strict RDF 1.1 N-Quads parser and canonical N-Quads serializer.
//!
//! Parsing follows the [N-Quads](https://www.w3.org/TR/n-quads/) grammar
//! and term constructors: IRIs are `<...>` with `\u`/`\U` escapes and must
//! be absolute; literals are `"..."` with `ECHAR`/`UCHAR` escapes,
//! optional `@langtag` (datatype `rdf:langString`) or `^^<datatype>`
//! (datatype `xsd:string` when absent); blank node labels follow the
//! Turtle `BLANK_NODE_LABEL` productions; the optional fourth term names
//! the graph (absent = default graph). Comments (`#` outside an IRI or
//! literal to end of line) and horizontal whitespace are treated as
//! tokens; statements are line-terminated (`LF`, `CR` or `CRLF`).
//!
//! Serialization follows Appendix A of the RDF Dataset Canonicalization
//! 1.0 specification ("A Canonical form of N-Quads"): one statement per
//! line, single spaces, `ECHAR` for `BS HT LF FF CR " \`, `UCHAR` with
//! uppercase hex for `U+0000..=U+0007`, `U+000B`, `U+000E..=U+001F`,
//! `U+007F` and the XML 1.1 non-characters `U+FFFE`/`U+FFFF`, and native
//! characters everywhere else; `xsd:string` literals omit the datatype
//! IRI; every statement ends with ` .\n`.

use std::collections::HashSet;

use crate::error::{Error, Result};

use super::MAX_QUADS;

/// Datatype IRI of a plain literal without a language tag.
pub const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// Datatype IRI of a language-tagged literal.
pub const RDF_LANGSTRING: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";

/// An RDF term.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Term {
    /// An IRI (the unescaped character string).
    Iri(String),
    /// A blank node (the label without the `_:` prefix).
    BlankNode(String),
    /// A literal.
    Literal(Literal),
}

/// An RDF literal: lexical form, datatype IRI and optional language tag.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Literal {
    /// The lexical form (the unescaped characters between the quotes).
    pub lexical_form: String,
    /// The datatype IRI: [`XSD_STRING`] for a plain literal,
    /// [`RDF_LANGSTRING`] for a language-tagged literal, or the explicit
    /// datatype IRI.
    pub datatype: String,
    /// The language tag without `@` for a language-tagged literal.
    pub language: Option<String>,
}

/// One RDF quad: a triple plus its graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Quad {
    /// Subject: an IRI or a blank node.
    pub subject: Term,
    /// Predicate: an IRI (the unescaped character string).
    pub predicate: String,
    /// Object: an IRI, a blank node or a literal.
    pub object: Term,
    /// Graph label: an IRI or a blank node; `None` is the default graph.
    pub graph: Option<Term>,
}

/// An RDF dataset: a set of quads (identical quads are stored once).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dataset {
    /// The quads, in first-appearance order.
    pub quads: Vec<Quad>,
}

impl Dataset {
    /// Parses a strict N-Quads document into a dataset.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NQuadsParse`] for malformed input and
    /// [`Error::SizeLimitExceeded`] (`kind: "rdfc_quads"`) past
    /// [`MAX_QUADS`].
    pub fn parse(input: &str) -> Result<Self> {
        parse_dataset(input)
    }

    /// Number of quads in the dataset.
    #[must_use]
    pub fn len(&self) -> usize {
        self.quads.len()
    }

    /// True when the dataset has no quads.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.quads.is_empty()
    }
}

/// The N-Quads syntax surface: parser and canonical serializer.
pub struct NQuads;

impl NQuads {
    /// Parses a strict N-Quads document into a dataset.
    ///
    /// # Errors
    ///
    /// As [`Dataset::parse`].
    pub fn parse(input: &str) -> Result<Dataset> {
        parse_dataset(input)
    }

    /// Serializes a dataset to canonical N-Quads, sorting the statements
    /// into code point order and joining them (each ends with ` .\n`).
    /// Blank nodes keep their current labels; callers relabel them with
    /// the issued identifiers map first.
    #[must_use]
    pub fn serialize(dataset: &Dataset) -> String {
        let mut statements: Vec<String> = dataset.quads.iter().map(serialize_quad).collect();
        statements.sort();
        statements.concat()
    }

    /// Serializes one quad to a canonical N-Quads statement ending in
    /// ` .\n`.
    #[must_use]
    pub fn serialize_quad(quad: &Quad) -> String {
        serialize_quad(quad)
    }

    /// Serializes one term in canonical N-Quads form (no trailing space).
    #[must_use]
    pub fn serialize_term(term: &Term) -> String {
        let mut out = String::new();
        write_term(term, &mut out);
        out
    }
}

/// Serializes a quad in canonical N-Quads form with blank node labels
/// resolved by `resolve` (the returned label replaces the input label
/// after `_:`). Used by the canonicalization hash algorithms to emit
/// `_:a`/`_:z` placeholders.
pub(super) fn serialize_quad_with(quad: &Quad, resolve: &dyn Fn(&str) -> String) -> String {
    let mut out = String::new();
    write_term_with(&quad.subject, resolve, &mut out);
    out.push(' ');
    write_iri(&quad.predicate, &mut out);
    out.push(' ');
    write_term_with(&quad.object, resolve, &mut out);
    if let Some(graph) = &quad.graph {
        out.push(' ');
        write_term_with(graph, resolve, &mut out);
    }
    out.push_str(" .\n");
    out
}

/// Serializes a quad in canonical N-Quads form keeping its labels.
#[must_use]
pub fn serialize_quad(quad: &Quad) -> String {
    serialize_quad_with(quad, &|label: &str| label.to_string())
}

fn write_term(term: &Term, out: &mut String) {
    write_term_with(term, &|label: &str| label.to_string(), out);
}

fn write_term_with(term: &Term, resolve: &dyn Fn(&str) -> String, out: &mut String) {
    match term {
        Term::Iri(iri) => write_iri(iri, out),
        Term::BlankNode(label) => {
            out.push_str("_:");
            out.push_str(&resolve(label));
        }
        Term::Literal(literal) => {
            out.push('"');
            write_literal_lexical(&literal.lexical_form, out);
            out.push('"');
            if let Some(language) = &literal.language {
                out.push('@');
                out.push_str(language);
            } else if literal.datatype != XSD_STRING {
                out.push_str("^^");
                write_iri(&literal.datatype, out);
            }
        }
    }
}

/// Writes an IRI in canonical N-Quads `IRIREF` form: characters outside
/// the `IRIREF` production (`U+0000..=U+0020`, `<`, `>`, `"`, `{`, `}`,
/// `|`, `^`, `` ` ``, `\`) become uppercase `\uXXXX` escapes; every
/// other character is native.
fn write_iri(iri: &str, out: &mut String) {
    out.push('<');
    for ch in iri.chars() {
        if is_iri_forbidden(ch) {
            out.push_str(&format!("\\u{:04X}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out.push('>');
}

/// Writes a literal lexical form in canonical N-Quads
/// `STRING_LITERAL_QUOTE` form (RDFC-1.0 Appendix A).
fn write_literal_lexical(lexical: &str, out: &mut String) {
    for ch in lexical.chars() {
        match ch {
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ch if must_uchar(ch) => out.push_str(&format!("\\u{:04X}", ch as u32)),
            ch => out.push(ch),
        }
    }
}

/// True for characters that must be written as `UCHAR` inside a literal:
/// `U+0000..=U+0007`, `U+000B`, `U+000E..=U+001F`, `U+007F` and the
/// XML 1.1 non-characters `U+FFFE`/`U+FFFF`.
fn must_uchar(ch: char) -> bool {
    let code = ch as u32;
    code <= 0x07
        || code == 0x0B
        || (0x0E..=0x1F).contains(&code)
        || code == 0x7F
        || code == 0xFFFE
        || code == 0xFFFF
}

/// True for characters not allowed literally in an `IRIREF`.
fn is_iri_forbidden(ch: char) -> bool {
    (ch as u32) <= 0x20 || matches!(ch, '<' | '>' | '"' | '{' | '}' | '|' | '^' | '`' | '\\')
}

fn parse_dataset(input: &str) -> Result<Dataset> {
    let mut quads: Vec<Quad> = Vec::new();
    let mut seen: HashSet<Quad> = HashSet::new();
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut line_number = 0usize;
    while pos < bytes.len() {
        let mut end = pos;
        while end < bytes.len() && bytes[end] != b'\r' && bytes[end] != b'\n' {
            end += 1;
        }
        let line = &input[pos..end];
        line_number += 1;
        if let Some(quad) = parse_line(line, line_number)? {
            if seen.insert(quad.clone()) {
                if quads.len() >= MAX_QUADS {
                    return Err(Error::SizeLimitExceeded {
                        kind: "rdfc_quads".to_string(),
                        actual: MAX_QUADS + 1,
                        limit: MAX_QUADS,
                    });
                }
                quads.push(quad);
            }
        }
        if end >= bytes.len() {
            break;
        }
        // CRLF is one EOL; a lone CR or LF is one EOL.
        pos = end + 1;
        if bytes[end] == b'\r' && pos < bytes.len() && bytes[pos] == b'\n' {
            pos += 1;
        }
    }
    Ok(Dataset { quads })
}

fn parse_line(line: &str, line_number: usize) -> Result<Option<Quad>> {
    let mut parser = LineParser {
        line,
        line_number,
        pos: 0,
    };
    parser.skip_ws_and_comment();
    if parser.at_end() {
        return Ok(None);
    }
    let quad = parser.parse_statement()?;
    parser.skip_ws_and_comment();
    if !parser.at_end() {
        return Err(parser.error("unexpected content after statement terminator"));
    }
    Ok(Some(quad))
}

struct LineParser<'a> {
    line: &'a str,
    line_number: usize,
    pos: usize,
}

impl<'a> LineParser<'a> {
    fn error(&self, message: impl AsRef<str>) -> Error {
        let column = self.line[..self.pos].chars().count() + 1;
        Error::NQuadsParse(format!(
            "line {}, column {}: {}",
            self.line_number,
            column,
            message.as_ref()
        ))
    }

    fn at_end(&self) -> bool {
        self.pos >= self.line.len()
    }

    fn rest(&self) -> &'a str {
        &self.line[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    /// Skips spaces, tabs and a trailing `#` comment (which consumes the
    /// rest of the line).
    fn skip_ws_and_comment(&mut self) {
        loop {
            match self.peek() {
                Some(' ') | Some('\t') => {
                    self.pos += 1;
                }
                Some('#') => {
                    self.pos = self.line.len();
                    return;
                }
                _ => return,
            }
        }
    }

    fn skip_horizontal_ws(&mut self) {
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.pos += 1;
        }
    }

    fn parse_statement(&mut self) -> Result<Quad> {
        let subject = self.parse_subject()?;
        self.skip_ws_and_comment();
        let predicate = self.parse_predicate()?;
        self.skip_ws_and_comment();
        let object = self.parse_object()?;
        self.skip_horizontal_ws();
        let graph = match self.peek() {
            Some('.') => {
                self.pos += 1;
                None
            }
            None => return Err(self.error("expected '.' terminator")),
            Some(_) => {
                let graph = self.parse_graph_label()?;
                self.skip_ws_and_comment();
                match self.peek() {
                    Some('.') => {
                        self.pos += 1;
                    }
                    _ => return Err(self.error("expected '.' terminator")),
                }
                Some(graph)
            }
        };
        Ok(Quad {
            subject,
            predicate,
            object,
            graph,
        })
    }

    fn parse_subject(&mut self) -> Result<Term> {
        match self.peek() {
            Some('<') => Ok(Term::Iri(self.parse_iri_ref()?)),
            Some('_') if self.rest().starts_with("_:") => {
                Ok(Term::BlankNode(self.parse_blank_node_label()?))
            }
            Some('"') => Err(self.error("a literal is not allowed as subject")),
            Some(other) => Err(self.error(format!(
                "unexpected character {other:?} where an IRI or blank node subject is required"
            ))),
            None => Err(self.error("expected subject")),
        }
    }

    fn parse_predicate(&mut self) -> Result<String> {
        match self.peek() {
            Some('<') => self.parse_iri_ref(),
            Some(other) => Err(self.error(format!(
                "unexpected character {other:?} where an IRI predicate is required"
            ))),
            None => Err(self.error("expected predicate")),
        }
    }

    fn parse_object(&mut self) -> Result<Term> {
        match self.peek() {
            Some('<') => Ok(Term::Iri(self.parse_iri_ref()?)),
            Some('_') if self.rest().starts_with("_:") => {
                Ok(Term::BlankNode(self.parse_blank_node_label()?))
            }
            Some('"') => Ok(Term::Literal(self.parse_literal()?)),
            Some(other) => Err(self.error(format!(
                "unexpected character {other:?} where an IRI, blank node or literal object is required"
            ))),
            None => Err(self.error("expected object")),
        }
    }

    fn parse_graph_label(&mut self) -> Result<Term> {
        match self.peek() {
            Some('<') => Ok(Term::Iri(self.parse_iri_ref()?)),
            Some('_') if self.rest().starts_with("_:") => {
                Ok(Term::BlankNode(self.parse_blank_node_label()?))
            }
            Some(other) => Err(self.error(format!(
                "unexpected character {other:?} where an IRI or blank node graph label is required"
            ))),
            None => Err(self.error("expected graph label or '.' terminator")),
        }
    }

    fn parse_iri_ref(&mut self) -> Result<String> {
        debug_assert_eq!(self.peek(), Some('<'));
        self.pos += 1;
        let mut iri = String::new();
        loop {
            let Some(ch) = self.peek() else {
                return Err(self.error("unterminated IRI: expected '>'"));
            };
            match ch {
                '>' => {
                    self.pos += 1;
                    break;
                }
                '\\' => {
                    self.pos += 1;
                    let decoded = self.parse_uchar_escape()?;
                    iri.push(decoded);
                }
                ch if is_iri_forbidden(ch) => {
                    return Err(self.error(format!(
                        "invalid character U+{:04X} in IRI (use a \\u escape)",
                        ch as u32
                    )));
                }
                ch => {
                    self.pos += ch.len_utf8();
                    iri.push(ch);
                }
            }
        }
        if let Some(reason) = absolute_iri_problem(&iri) {
            return Err(self.error(format!("invalid IRI <{iri}>: {reason}")));
        }
        Ok(iri)
    }

    /// Parses the `uXXXX` or `UXXXXXXXX` part of a `UCHAR` escape (the
    /// backslash has already been consumed).
    fn parse_uchar_escape(&mut self) -> Result<char> {
        let digits = match self.peek() {
            Some('u') => 4,
            Some('U') => 8,
            Some(other) => {
                return Err(self.error(format!(
                    "invalid escape '\\{other}' (expected \\uXXXX, \\UXXXXXXXX or an ECHAR)"
                )));
            }
            None => return Err(self.error("unterminated escape sequence")),
        };
        self.pos += 1;
        let mut code: u32 = 0;
        for _ in 0..digits {
            let Some(ch) = self.peek() else {
                return Err(self.error("truncated \\u escape sequence"));
            };
            let Some(value) = ch.to_digit(16) else {
                return Err(self.error(format!("invalid hex digit {ch:?} in \\u escape sequence")));
            };
            self.pos += 1;
            code = code * 16 + value;
        }
        char::from_u32(code)
            .ok_or_else(|| self.error(format!("escape \\u{code:X} is not a Unicode scalar value")))
    }

    fn parse_literal(&mut self) -> Result<Literal> {
        debug_assert_eq!(self.peek(), Some('"'));
        self.pos += 1;
        let mut lexical_form = String::new();
        loop {
            let Some(ch) = self.peek() else {
                return Err(self.error("unterminated string literal: expected '\"'"));
            };
            match ch {
                '"' => {
                    self.pos += 1;
                    break;
                }
                '\\' => {
                    self.pos += 1;
                    match self.peek() {
                        Some('t') => {
                            self.pos += 1;
                            lexical_form.push('\t');
                        }
                        Some('b') => {
                            self.pos += 1;
                            lexical_form.push('\u{0008}');
                        }
                        Some('n') => {
                            self.pos += 1;
                            lexical_form.push('\n');
                        }
                        Some('r') => {
                            self.pos += 1;
                            lexical_form.push('\r');
                        }
                        Some('f') => {
                            self.pos += 1;
                            lexical_form.push('\u{000C}');
                        }
                        Some('"') => {
                            self.pos += 1;
                            lexical_form.push('"');
                        }
                        Some('\'') => {
                            self.pos += 1;
                            lexical_form.push('\'');
                        }
                        Some('\\') => {
                            self.pos += 1;
                            lexical_form.push('\\');
                        }
                        Some('u') | Some('U') => {
                            lexical_form.push(self.parse_uchar_escape()?);
                        }
                        Some(other) => {
                            return Err(
                                self.error(format!("invalid escape '\\{other}' in string literal"))
                            );
                        }
                        None => return Err(self.error("unterminated escape sequence")),
                    }
                }
                ch => {
                    self.pos += ch.len_utf8();
                    lexical_form.push(ch);
                }
            }
        }
        let after_quote = self.pos;
        self.skip_horizontal_ws();
        if self.peek() == Some('@') {
            let language = self.parse_language_tag()?;
            return Ok(Literal {
                lexical_form,
                datatype: RDF_LANGSTRING.to_string(),
                language: Some(language),
            });
        }
        if self.rest().starts_with("^^") {
            self.pos += 2;
            self.skip_horizontal_ws();
            if self.peek() != Some('<') {
                return Err(self.error("expected an IRI after '^^'"));
            }
            let datatype = self.parse_iri_ref()?;
            return Ok(Literal {
                lexical_form,
                datatype,
                language: None,
            });
        }
        self.pos = after_quote;
        Ok(Literal {
            lexical_form,
            datatype: XSD_STRING.to_string(),
            language: None,
        })
    }

    fn parse_language_tag(&mut self) -> Result<String> {
        debug_assert_eq!(self.peek(), Some('@'));
        self.pos += 1;
        let start = self.pos;
        while matches!(self.peek(), Some(ch) if ch.is_ascii_alphabetic()) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.error("invalid language tag: expected [A-Za-z]+ after '@'"));
        }
        loop {
            if self.peek() != Some('-') {
                break;
            }
            self.pos += 1;
            let subtag_start = self.pos;
            while matches!(self.peek(), Some(ch) if ch.is_ascii_alphanumeric()) {
                self.pos += 1;
            }
            if self.pos == subtag_start {
                return Err(self.error("invalid language tag: empty subtag after '-'"));
            }
        }
        Ok(self.line[start..self.pos].to_string())
    }

    fn parse_blank_node_label(&mut self) -> Result<String> {
        debug_assert!(self.rest().starts_with("_:"));
        self.pos += 2;
        let rest = &self.line[self.pos..];
        let mut chars = rest.char_indices();
        let Some((_, first)) = chars.next() else {
            return Err(self.error("expected a blank node label after '_:'"));
        };
        if !(is_pn_chars_u(first) || first.is_ascii_digit()) {
            return Err(self.error(format!(
                "invalid blank node label: {first:?} cannot start a label"
            )));
        }
        let mut last_valid_end = first.len_utf8();
        for (index, ch) in chars {
            if is_pn_chars(ch) {
                last_valid_end = index + ch.len_utf8();
            } else if ch != '.' {
                break;
            }
        }
        let label = &rest[..last_valid_end];
        self.pos += last_valid_end;
        Ok(label.to_string())
    }
}

/// Returns why `iri` is not an absolute IRI (an RFC 3987 IRI followed by
/// a scheme), or `None` when it is.
fn absolute_iri_problem(iri: &str) -> Option<&'static str> {
    let mut chars = iri.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        Some(_) => return Some("an IRI scheme must start with an ASCII letter"),
        None => return Some("an IRI must not be empty"),
    }
    for ch in chars {
        match ch {
            ':' => return None,
            ch if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.') => {}
            _ => return Some("an IRI must begin with an absolute scheme (scheme ':')"),
        }
    }
    Some("an IRI must begin with an absolute scheme (scheme ':')")
}

fn is_pn_chars_base(ch: char) -> bool {
    matches!(
        ch,
        'A'..='Z'
            | 'a'..='z'
            | '\u{00C0}'..='\u{00D6}'
            | '\u{00D8}'..='\u{00F6}'
            | '\u{00F8}'..='\u{02FF}'
            | '\u{0370}'..='\u{037D}'
            | '\u{037F}'..='\u{1FFF}'
            | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}'
            | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}'
            | '\u{10000}'..='\u{EFFFF}'
    )
}

fn is_pn_chars_u(ch: char) -> bool {
    is_pn_chars_base(ch) || ch == '_' || ch == ':'
}

fn is_pn_chars(ch: char) -> bool {
    is_pn_chars_u(ch)
        || ch == '-'
        || ch.is_ascii_digit()
        || ch == '\u{00B7}'
        || ('\u{0300}'..='\u{036F}').contains(&ch)
        || ('\u{203F}'..='\u{2040}').contains(&ch)
}
