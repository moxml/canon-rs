//! The streaming inclusive C14N writer: leptris SAX events in, canonical
//! bytes out.
//!
//! The writer is the Rust counterpart of Ruby canon's
//! `Canon::Digest::C14nStream`: inclusive C14N (W3C xml-c14n §2)
//! rendered straight from SAX events — every in-scope namespace binding
//! on the element where it first comes into scope and omitted where it
//! repeats the nearest rendered ancestor's value, attributes sorted by
//! (namespace URI, local name), character data coalesced across parser
//! chunks, whitespace-only runs classified per element exactly like the
//! in-memory lane (`prune_ignorable_blanks`: libxml2 areBlanks — a
//! blank run survives as an element's only child, after a text sibling,
//! or when the element's first kept child is text; `xml:space="preserve"`
//! suspends the drop until `xml:space="default"`), comments dropped (or rendered under
//! `with_comments`), and document-level processing instructions emitted
//! in document order separated by LF.
//!
//! The whole-document form is byte-identical to the in-memory C14N 1.1
//! lane outside the ledgered SAX-seam cases (`tests/streaming.rs`): the
//! SAX transport cannot tell a literal attribute newline from one a
//! character reference produced, so attribute whitespace normalizes
//! either way, and the engine's streaming and DOM parsers can disagree
//! on malformed or entity-bearing input.

use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::stream::engine::{
    LeptrisRecorder, SAX_CDATA, SAX_CHARACTERS, SAX_COMMENT, SAX_END_ELEMENT, SAX_ERROR, SAX_PI,
    SAX_START_ELEMENT,
};
use crate::stream::{Sink, StreamEngine};

const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const WRITE_BUFFER: usize = 65_536;
const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

/// Strips a leading UTF-8 BOM and applies XML 1.0 §2.11 line-end
/// normalization (CRLF and lone CR → LF) across chunk boundaries,
/// holding a trailing CR until the next chunk says whether an LF
/// follows (the Rust counterpart of Ruby `Canon::Xml::Sax::NormalizingIO`).
#[derive(Default)]
struct NormalizingInput {
    /// True once the BOM decision is made.
    started: bool,
    /// Bytes held while the first up-to-3-byte prefix may still be a BOM.
    probe: Vec<u8>,
    /// A CR ended the last chunk; emitted as an LF (or merged with the
    /// next chunk's leading LF) when more input arrives.
    carry_cr: bool,
    finished: bool,
}

impl NormalizingInput {
    fn filter(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        let held: Vec<u8>;
        let data: &[u8] = if self.started {
            chunk
        } else {
            self.probe.extend_from_slice(chunk);
            if self.probe.starts_with(UTF8_BOM) {
                self.probe.drain(..UTF8_BOM.len());
                self.started = true;
            } else if self.probe.len() < UTF8_BOM.len() && UTF8_BOM.starts_with(&self.probe[..]) {
                // Still ambiguous: a BOM split across chunks.
                return;
            } else {
                self.started = true;
            }
            held = std::mem::take(&mut self.probe);
            &held
        };
        let mut buffer = Vec::with_capacity(data.len() + 1);
        if self.carry_cr {
            buffer.push(b'\r');
            self.carry_cr = false;
        }
        buffer.extend_from_slice(data);
        if buffer.last() == Some(&b'\r') {
            self.carry_cr = true;
            buffer.pop();
        }
        let mut index = 0;
        while index < buffer.len() {
            if buffer[index] == b'\r' {
                out.push(b'\n');
                if buffer.get(index + 1) == Some(&b'\n') {
                    index += 2;
                    continue;
                }
            } else {
                out.push(buffer[index]);
            }
            index += 1;
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        if self.finished {
            return;
        }
        self.finished = true;
        if !self.started {
            let held = std::mem::take(&mut self.probe);
            let data = held.strip_prefix(UTF8_BOM).unwrap_or(&held);
            out.extend_from_slice(data);
            self.started = true;
        }
        if self.carry_cr {
            self.carry_cr = false;
            out.push(b'\n');
        }
    }
}

/// The open character-data node's state: closed (no pending run),
/// writing through (the node attached and is non-blank), or a pending
/// whitespace-only run awaiting the boundary classification.
enum TextNode {
    Closed,
    Attached,
    Pending(Vec<u8>),
}

/// Saved outer scope state and the bindings this element changed, so
/// closing the element can restore the in-scope namespace map in place
/// without cloning it per element.
struct ScopeFrame {
    previous_depth: usize,
    undo: Vec<(String, Option<String>)>,
}

struct C14nWriter {
    with_comments: bool,
    scope: HashMap<String, String>,
    scope_depth: usize,
    scope_frames: Vec<ScopeFrame>,
    depth: usize,
    first_text: Vec<bool>,
    prev_text: Vec<bool>,
    has_children: Vec<bool>,
    space_preserve: Vec<bool>,
    root_seen: bool,
    output_started: bool,
    text: TextNode,
    out: Vec<u8>,
    fatal: Option<Error>,
}

impl C14nWriter {
    fn new(with_comments: bool) -> Self {
        let mut scope = HashMap::new();
        scope.insert("xml".to_string(), XML_NAMESPACE.to_string());
        C14nWriter {
            with_comments,
            scope,
            scope_depth: 0,
            scope_frames: Vec::new(),
            depth: 0,
            first_text: Vec::new(),
            prev_text: Vec::new(),
            has_children: Vec::new(),
            space_preserve: Vec::new(),
            root_seen: false,
            output_started: false,
            text: TextNode::Closed,
            out: Vec::new(),
            fatal: None,
        }
    }

    fn flush_if_large(&mut self, sink: &mut dyn Sink) {
        if self.out.len() >= WRITE_BUFFER {
            sink.write(&self.out);
            self.out.clear();
        }
    }

    fn start_element(&mut self, name: &str, attributes: &[(&str, &str)], sink: &mut dyn Sink) {
        if self.fatal.is_some() {
            return;
        }
        self.close_text(false);
        if !self.root_seen && self.depth == 0 {
            if self.output_started {
                self.out.push(b'\n');
            }
            self.root_seen = true;
            self.output_started = true;
        } else if self.depth > 0 {
            self.has_children[self.depth - 1] = true;
            self.prev_text[self.depth - 1] = false;
        }
        self.depth += 1;
        self.first_text.push(false);
        self.prev_text.push(false);
        self.has_children.push(false);
        if attributes.is_empty() {
            let inherited = self.space_preserve.last().copied().unwrap_or(false);
            self.space_preserve.push(inherited);
            self.out.push(b'<');
            self.out.extend_from_slice(name.as_bytes());
            self.out.push(b'>');
        } else {
            self.write_attributed_tag(name, attributes);
            let preserve = self.xml_space_preserve(attributes);
            self.space_preserve.push(preserve);
        }
        self.flush_if_large(sink);
    }

    fn end_element(&mut self, name: &str, sink: &mut dyn Sink) {
        if self.fatal.is_some() {
            return;
        }
        self.close_text(true);
        self.first_text.pop();
        self.prev_text.pop();
        self.has_children.pop();
        self.space_preserve.pop();
        if self.scope_depth == self.depth {
            if let Some(frame) = self.scope_frames.pop() {
                for (prefix, previous) in frame.undo.into_iter().rev() {
                    match previous {
                        Some(value) => {
                            self.scope.insert(prefix, value);
                        }
                        None => {
                            self.scope.remove(&prefix);
                        }
                    }
                }
                self.scope_depth = frame.previous_depth;
            }
        }
        self.depth -= 1;
        self.out.extend_from_slice(b"</");
        self.out.extend_from_slice(name.as_bytes());
        self.out.push(b'>');
        self.flush_if_large(sink);
    }

    fn characters(&mut self, text: &str, sink: &mut dyn Sink) {
        if self.fatal.is_some() || text.is_empty() || self.depth == 0 {
            return;
        }
        match &mut self.text {
            TextNode::Closed => {
                if is_blank(text) {
                    self.text = TextNode::Pending(text.as_bytes().to_vec());
                    return;
                }
                self.text = TextNode::Attached;
                self.attach_text();
                write_text_escaped(&mut self.out, text);
            }
            TextNode::Attached => {
                write_text_escaped(&mut self.out, text);
            }
            TextNode::Pending(pending) => {
                if is_blank(text) {
                    pending.extend_from_slice(text.as_bytes());
                    return;
                }
                let mut buffer = std::mem::take(pending);
                buffer.extend_from_slice(text.as_bytes());
                self.text = TextNode::Attached;
                self.attach_text();
                match std::str::from_utf8(&buffer) {
                    Ok(decoded) => write_text_escaped(&mut self.out, decoded),
                    Err(_) => write_text_escaped(&mut self.out, &String::from_utf8_lossy(&buffer)),
                }
            }
        }
        self.flush_if_large(sink);
    }

    fn cdata(&mut self, text: &str, sink: &mut dyn Sink) {
        if self.fatal.is_some() {
            return;
        }
        self.close_text(false);
        self.mark_child();
        if text.is_empty() || self.depth == 0 {
            return;
        }
        write_text_escaped(&mut self.out, text);
        self.flush_if_large(sink);
    }

    fn comment(&mut self, text: &str, sink: &mut dyn Sink) {
        if self.fatal.is_some() {
            return;
        }
        self.close_text(false);
        self.mark_child();
        if !self.with_comments {
            return;
        }
        if self.depth == 0 {
            if self.output_started {
                self.out.push(b'\n');
            }
            self.output_started = true;
        }
        self.out.extend_from_slice(b"<!--");
        self.out.extend_from_slice(text.as_bytes());
        self.out.extend_from_slice(b"-->");
        self.flush_if_large(sink);
    }

    fn processing_instruction(&mut self, name: &str, data: &str, sink: &mut dyn Sink) {
        if self.fatal.is_some() {
            return;
        }
        self.close_text(false);
        self.mark_child();
        let payload = data.trim_start_matches([' ', '\t', '\r', '\n']);
        if self.depth == 0 {
            if self.output_started {
                self.out.push(b'\n');
            }
            self.output_started = true;
        }
        self.out.extend_from_slice(b"<?");
        self.out.extend_from_slice(name.as_bytes());
        if !payload.is_empty() {
            self.out.push(b' ');
            self.out.extend_from_slice(payload.as_bytes());
        }
        self.out.extend_from_slice(b"?>");
        self.flush_if_large(sink);
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        if let Some(error) = self.fatal.take() {
            return Err(error);
        }
        if !self.out.is_empty() {
            sink.write(&self.out);
            self.out.clear();
        }
        Ok(())
    }

    fn attach_text(&mut self) {
        let depth = self.depth - 1;
        if !self.has_children[depth] {
            self.first_text[depth] = true;
        }
        self.has_children[depth] = true;
        self.prev_text[depth] = true;
    }

    fn mark_child(&mut self) {
        if self.depth > 0 {
            let depth = self.depth - 1;
            self.has_children[depth] = true;
            self.prev_text[depth] = false;
        }
    }

    /// Closes the pending character-data node at a markup boundary and
    /// classifies a whitespace-only run the way the in-memory lane does.
    fn close_text(&mut self, before_end_tag: bool) {
        let state = std::mem::replace(&mut self.text, TextNode::Closed);
        let TextNode::Pending(pending) = state else {
            return;
        };
        if self.depth == 0 {
            return;
        }
        let depth = self.depth - 1;
        if self.space_preserve[depth]
            || self.prev_text[depth]
            || self.first_text[depth]
            || (before_end_tag && !self.has_children[depth])
        {
            if !self.has_children[depth] {
                self.first_text[depth] = true;
            }
            self.has_children[depth] = true;
            self.prev_text[depth] = true;
            match std::str::from_utf8(&pending) {
                Ok(text) => write_text_escaped(&mut self.out, text),
                Err(_) => {
                    write_text_escaped(&mut self.out, &String::from_utf8_lossy(&pending));
                }
            }
        }
    }

    fn validate_namespace(&mut self, uri: &str) {
        if uri.is_empty() || has_uri_scheme(uri) || self.fatal.is_some() {
            return;
        }
        self.fatal = Some(Error::XmlRelativeNamespaceUri(uri.to_string()));
    }

    fn xml_space_preserve(&self, attributes: &[(&str, &str)]) -> bool {
        let inherited = self.space_preserve.last().copied().unwrap_or(false);
        for &(attr_name, value) in attributes {
            let Some(colon) = attr_name.find(':') else {
                continue;
            };
            if &attr_name[colon + 1..] != "space" {
                continue;
            }
            if self.scope.get(&attr_name[..colon]).map(String::as_str) != Some(XML_NAMESPACE) {
                continue;
            }
            return match value {
                "preserve" => true,
                "default" => false,
                _ => inherited,
            };
        }
        inherited
    }

    #[allow(clippy::too_many_lines)]
    fn write_attributed_tag(&mut self, name: &str, attributes: &[(&str, &str)]) {
        // The common element has a handful of unqualified attributes and
        // no namespace declarations: keep both lists on the stack and
        // never clone the in-scope namespace map.
        const INLINE_ATTRS: usize = 8;
        let mut decl_small = [("", ""); INLINE_ATTRS];
        let mut decl_len = 0usize;
        let mut decl_overflow: Vec<(&str, &str)> = Vec::new();
        let mut reg_small = [("", ""); INLINE_ATTRS];
        let mut reg_len = 0usize;
        let mut reg_overflow: Vec<(&str, &str)> = Vec::new();
        let mut plain = true;
        let mut sorted = true;
        let mut previous: Option<&str> = None;
        for &(attr_name, value) in attributes {
            if is_namespace_declaration(attr_name) {
                let prefix = if attr_name.len() == 5 {
                    ""
                } else {
                    &attr_name[6..]
                };
                let mut updated = false;
                for slot in &mut decl_small[..decl_len] {
                    if slot.0 == prefix {
                        slot.1 = value;
                        updated = true;
                        break;
                    }
                }
                if !updated {
                    for slot in &mut decl_overflow {
                        if slot.0 == prefix {
                            slot.1 = value;
                            updated = true;
                            break;
                        }
                    }
                }
                if !updated {
                    if decl_len < INLINE_ATTRS {
                        decl_small[decl_len] = (prefix, value);
                        decl_len += 1;
                    } else {
                        decl_overflow.push((prefix, value));
                    }
                }
            } else {
                if plain {
                    match attr_name.find(':') {
                        Some(colon) if colon < attr_name.len() - 1 => plain = false,
                        _ => {
                            if previous.is_some_and(|prev| attr_name < prev) {
                                sorted = false;
                            }
                            previous = Some(attr_name);
                        }
                    }
                }
                if reg_len < INLINE_ATTRS {
                    reg_small[reg_len] = (attr_name, value);
                    reg_len += 1;
                } else {
                    reg_overflow.push((attr_name, value));
                }
            }
        }
        let merged_declarations;
        let declarations: &[(&str, &str)] = if decl_overflow.is_empty() {
            &decl_small[..decl_len]
        } else {
            let mut merged = Vec::with_capacity(decl_len + decl_overflow.len());
            merged.extend_from_slice(&decl_small[..decl_len]);
            merged.extend_from_slice(&decl_overflow);
            merged_declarations = merged;
            &merged_declarations
        };
        let mut rendered: Vec<(&str, &str)> = Vec::new();
        if !declarations.is_empty() {
            for &(_, uri) in declarations {
                self.validate_namespace(uri);
            }
            if self.fatal.is_some() {
                return;
            }
            let mut undo: Vec<(String, Option<String>)> = Vec::new();
            for &(prefix, uri) in declarations {
                let inherited_uri = self.scope.get(prefix).map(String::as_str).unwrap_or("");
                if uri != inherited_uri {
                    if prefix != "xml" {
                        rendered.push((prefix, uri));
                    }
                    let previous_value = self.scope.get(prefix).cloned();
                    undo.push((prefix.to_string(), previous_value));
                    self.scope.insert(prefix.to_string(), uri.to_string());
                }
            }
            if !undo.is_empty() {
                self.scope_frames.push(ScopeFrame {
                    previous_depth: self.scope_depth,
                    undo,
                });
                self.scope_depth = self.depth;
            }
            // The default namespace sorts before prefixed declarations
            // ("xmlns" < "xmlns:<prefix>"); "" < any prefix.
            rendered.sort_by(|left, right| left.0.cmp(right.0));
        }
        let mut regular_merged: Vec<(&str, &str)> = Vec::new();
        let regular: &mut [(&str, &str)] = if reg_overflow.is_empty() {
            &mut reg_small[..reg_len]
        } else {
            regular_merged.extend_from_slice(&reg_small[..reg_len]);
            regular_merged.extend_from_slice(&reg_overflow);
            &mut regular_merged
        };
        self.out.push(b'<');
        self.out.extend_from_slice(name.as_bytes());
        for (prefix, uri) in rendered {
            self.out.push(b' ');
            if prefix.is_empty() {
                self.out.extend_from_slice(b"xmlns");
            } else {
                self.out.extend_from_slice(b"xmlns:");
                self.out.extend_from_slice(prefix.as_bytes());
            }
            self.out.extend_from_slice(b"=\"");
            write_attribute_escaped(&mut self.out, uri, false);
            self.out.push(b'"');
        }
        if plain {
            if !sorted {
                regular.sort_by(|a, b| a.0.cmp(b.0));
            }
            self.emit_attributes(regular);
        } else {
            emit_namespaced_attributes(&mut self.out, regular, &self.scope);
        }
        self.out.push(b'>');
    }

    fn emit_attributes(&mut self, pairs: &[(&str, &str)]) {
        for &(attr_name, value) in pairs {
            self.out.push(b' ');
            self.out.extend_from_slice(attr_name.as_bytes());
            self.out.extend_from_slice(b"=\"");
            write_attribute_escaped(&mut self.out, value, true);
            self.out.push(b'"');
        }
    }
}

/// Writes attributes sorted by (namespace URI, local name, source
/// index), resolving each prefix through `scope`.
fn emit_namespaced_attributes(
    out: &mut Vec<u8>,
    regular: &[(&str, &str)],
    scope: &HashMap<String, String>,
) {
    let mut entries: Vec<(String, String, usize, &str, &str)> = regular
        .iter()
        .enumerate()
        .map(|(index, &(attr_name, value))| match attr_name.find(':') {
            Some(colon) => (
                scope.get(&attr_name[..colon]).cloned().unwrap_or_default(),
                attr_name[colon + 1..].to_string(),
                index,
                attr_name,
                value,
            ),
            None => (
                String::new(),
                attr_name.to_string(),
                index,
                attr_name,
                value,
            ),
        })
        .collect();
    entries
        .sort_by(|a, b| (a.0.as_str(), a.1.as_str(), a.2).cmp(&(b.0.as_str(), b.1.as_str(), b.2)));
    for (_, _, _, attr_name, value) in entries {
        out.push(b' ');
        out.extend_from_slice(attr_name.as_bytes());
        out.extend_from_slice(b"=\"");
        write_attribute_escaped(out, value, true);
        out.push(b'"');
    }
}

fn is_namespace_declaration(attr_name: &str) -> bool {
    attr_name.starts_with("xmlns")
        && (attr_name.len() == 5 || (attr_name.len() > 6 && attr_name.as_bytes()[5] == b':'))
}

/// Writes text-node content escaped per C14N 1.1: `&`, `<`, `>`, and CR
/// as `&#xD;` (a CR survives only from a character reference; literal
/// line ends were normalized to LF on input).
fn write_text_escaped(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let mut start = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        let replacement: &[u8] = match byte {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            b'\r' => b"&#xD;",
            _ => continue,
        };
        if start < index {
            out.extend_from_slice(&bytes[start..index]);
        }
        out.extend_from_slice(replacement);
        start = index + 1;
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
}

/// Writes an attribute value escaped per C14N 1.1. `normalize`
/// applies XML 1.0 §3.3.3 attribute-value normalization (literal
/// whitespace → space) first — the SAX transport delivers character
/// references expanded, so at this seam a literal newline and one from a
/// reference are indistinguishable; namespace URIs are written without
/// normalization (the in-memory serializer escapes their whitespace as
/// character references).
fn write_attribute_escaped(out: &mut Vec<u8>, value: &str, normalize: bool) {
    let bytes = value.as_bytes();
    let mut start = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        let replacement: &[u8] = match byte {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'"' => b"&quot;",
            b'\t' | b'\n' | b'\r' => {
                let replacement: &[u8] = match (normalize, byte) {
                    (true, _) => b" ",
                    (false, b'\t') => b"&#x9;",
                    (false, b'\n') => b"&#xA;",
                    (false, _) => b"&#xD;",
                };
                replacement
            }
            _ => continue,
        };
        if start < index {
            out.extend_from_slice(&bytes[start..index]);
        }
        out.extend_from_slice(replacement);
        start = index + 1;
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
}

fn is_blank(text: &str) -> bool {
    text.bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn has_uri_scheme(uri: &str) -> bool {
    let Some(colon) = uri.find(':') else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    let mut chars = uri[..colon].chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Emits one CHARACTERS event, rejoining a UTF-8 sequence the engine's
/// chunk boundary split (the tail is held until the next CHARACTERS
/// event completes it). Invalid bytes inside a single event degrade to
/// the replacement character rather than panicking.
fn emit_characters(writer: &mut C14nWriter, tail: &mut Vec<u8>, bytes: &[u8], sink: &mut dyn Sink) {
    if tail.is_empty() {
        if bytes.is_empty() {
            return;
        }
        match std::str::from_utf8(bytes) {
            Ok(text) => writer.characters(text, sink),
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    if let Ok(text) = std::str::from_utf8(&bytes[..valid]) {
                        writer.characters(text, sink);
                    }
                }
                match error.error_len() {
                    Some(_) => {
                        let rest = String::from_utf8_lossy(&bytes[valid..]).into_owned();
                        writer.characters(&rest, sink);
                    }
                    None => tail.extend_from_slice(&bytes[valid..]),
                }
            }
        }
        return;
    }
    tail.extend_from_slice(bytes);
    match std::str::from_utf8(tail) {
        Ok(text) => {
            writer.characters(text, sink);
            tail.clear();
        }
        Err(error) => {
            let valid = error.valid_up_to();
            if valid > 0 {
                if let Ok(text) = std::str::from_utf8(&tail[..valid]) {
                    writer.characters(text, sink);
                }
            }
            match error.error_len() {
                Some(_) => {
                    let rest = String::from_utf8_lossy(&tail[valid..]).into_owned();
                    writer.characters(&rest, sink);
                    tail.clear();
                }
                None => {
                    let remainder = tail[valid..].to_vec();
                    *tail = remainder;
                }
            }
        }
    }
}

fn lossy(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// The streaming XML canonicalizer: normalizes the byte stream, feeds
/// the leptris chunked SAX recorder, and drives the C14N writer.
pub(crate) struct XmlStream {
    recorder: LeptrisRecorder,
    writer: C14nWriter,
    input: NormalizingInput,
    /// Trailing bytes of a character-data run whose UTF-8 sequence a
    /// parser chunk boundary split (the engine's streaming text state
    /// emits raw chunk tails, so a multi-byte character can arrive in
    /// two CHARACTERS events; they are rejoined here).
    text_tail: Vec<u8>,
    parse_error: Option<String>,
    done: bool,
}

impl XmlStream {
    pub(crate) fn new(with_comments: bool) -> Result<Self> {
        Ok(XmlStream {
            recorder: LeptrisRecorder::new()?,
            writer: C14nWriter::new(with_comments),
            input: NormalizingInput::default(),
            text_tail: Vec::new(),
            parse_error: None,
            done: false,
        })
    }

    fn feed(&mut self, data: &[u8], last: bool, sink: &mut dyn Sink) -> Result<()> {
        let XmlStream {
            recorder,
            writer,
            text_tail,
            parse_error,
            ..
        } = self;
        let ok = recorder.feed(data, last);
        let (records, arena) = recorder.records();
        let mut fatal: Option<Error> = None;
        let mut raw_attrs: Vec<(&[u8], &[u8])> = Vec::new();
        let mut attr_refs: Vec<(&str, &str)> = Vec::new();
        for record in records {
            if record.kind != SAX_CHARACTERS && !text_tail.is_empty() {
                // A malformed document ended a text run mid-UTF-8: emit
                // the held bytes lossily before the boundary event.
                let bytes = std::mem::take(text_tail);
                writer.characters(&String::from_utf8_lossy(&bytes), sink);
            }
            match record.kind {
                SAX_START_ELEMENT => {
                    let name_bytes = record.name(arena);
                    record.attributes(arena, &mut raw_attrs);
                    // SAX names and attribute text are UTF-8 for every
                    // accepted document: keep borrowed slices and only
                    // fall back to lossy Cows for invalid bytes.
                    let all_valid = std::str::from_utf8(name_bytes).is_ok()
                        && raw_attrs.iter().all(|(name, value)| {
                            std::str::from_utf8(name).is_ok() && std::str::from_utf8(value).is_ok()
                        });
                    if all_valid {
                        let name = std::str::from_utf8(name_bytes).expect("validated UTF-8");
                        attr_refs.clear();
                        for &(name_bytes, value_bytes) in &raw_attrs {
                            attr_refs.push((
                                std::str::from_utf8(name_bytes).expect("validated UTF-8"),
                                std::str::from_utf8(value_bytes).expect("validated UTF-8"),
                            ));
                        }
                        writer.start_element(name, &attr_refs, sink);
                    } else {
                        let name = lossy(name_bytes);
                        let cow_attrs: Vec<(std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)> =
                            raw_attrs
                                .iter()
                                .map(|&(n, v)| (lossy(n), lossy(v)))
                                .collect();
                        let cow_refs: Vec<(&str, &str)> = cow_attrs
                            .iter()
                            .map(|(n, v)| (n.as_ref(), v.as_ref()))
                            .collect();
                        writer.start_element(name.as_ref(), &cow_refs, sink);
                    }
                }
                SAX_END_ELEMENT => {
                    writer.end_element(lossy(record.name(arena)).as_ref(), sink);
                }
                SAX_CHARACTERS => {
                    emit_characters(writer, text_tail, record.text(arena), sink);
                }
                SAX_CDATA => {
                    writer.cdata(lossy(record.text(arena)).as_ref(), sink);
                }
                SAX_COMMENT => {
                    writer.comment(lossy(record.text(arena)).as_ref(), sink);
                }
                SAX_PI => {
                    writer.processing_instruction(
                        lossy(record.name(arena)).as_ref(),
                        lossy(record.text(arena)).as_ref(),
                        sink,
                    );
                }
                SAX_ERROR if parse_error.is_none() => {
                    let message = lossy(record.text(arena));
                    *parse_error = Some(if record.line > 0 {
                        format!("{message} (line {}, column {})", record.line, record.column)
                    } else {
                        message.into_owned()
                    });
                }
                _ => {}
            }
            if writer.fatal.is_some() {
                fatal = writer.fatal.take();
                break;
            }
        }
        if let Some(error) = fatal {
            return Err(error);
        }
        if !ok {
            let message = parse_error
                .take()
                .unwrap_or_else(|| "XML parse error".to_string());
            return Err(Error::XmlParse(message));
        }
        if let Some(message) = parse_error.take() {
            return Err(Error::XmlParse(message));
        }
        Ok(())
    }
}

impl StreamEngine for XmlStream {
    fn update(&mut self, chunk: &[u8], sink: &mut dyn Sink) -> Result<()> {
        if self.done {
            return Ok(());
        }
        // Fast path: once the BOM decision is settled and no CR is
        // pending or present, line-end normalization is a no-op and the
        // chunk can go straight to the recorder without a copy.
        if self.input.started && !self.input.carry_cr && !chunk.contains(&b'\r') {
            return self.feed(chunk, false, sink);
        }
        let mut normalized = Vec::new();
        self.input.filter(chunk, &mut normalized);
        if normalized.is_empty() {
            return Ok(());
        }
        self.feed(&normalized, false, sink)
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        let mut tail = Vec::new();
        self.input.finish(&mut tail);
        self.feed(&tail, true, sink)?;
        if !self.text_tail.is_empty() {
            let bytes = std::mem::take(&mut self.text_tail);
            self.writer
                .characters(&String::from_utf8_lossy(&bytes), sink);
        }
        self.writer.finish(sink)
    }
}
