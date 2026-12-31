//! Streaming canonical YAML: the yeptris chunked event recorder feeds
//! canon's canonical YAML emitter one value at a time.
//!
//! The builder is the Rust counterpart of Ruby canon's
//! `Canon::Digest::YamlStream`: a top-level block sequence streams item
//! by item — each item is canonicalized and emitted the moment it
//! completes; any other document shape (mapping, scalar, empty) is
//! held as one root value and emitted at document end (one container,
//! never the whole stream). The single-document lane reads only the
//! first document of a stream (matching `YAML.safe_load`); the
//! multi-document lane (`YamlStream::new_multidoc`, used by the
//! `yaml_multidoc_*` IO functions) keeps emitting one canonical form
//! per document, resetting anchors and root state at every document
//! boundary, and emits nothing for a document-less stream. Anchors,
//! aliases and merge keys (`<<`) resolve with the same rules as the
//! in-memory lane: explicit keys win over merged ones, earlier merge
//! sources win over later, and duplicate keys are last-wins.
//!
//! The engine's chunked recorder steps document-at-a-time (its pending
//! buffer holds the current document until the closing `---` / `...`
//! marker or end of input), so the streaming lane's memory is bounded
//! by one document rather than by the engine's full event store.

use std::collections::HashMap;

use yeptris::Style;

use crate::error::{Error, Result};
use crate::stream::engine::{
    YeptrisEventRecord, YeptrisRecorder, YEPTRIS_ERROR_ENCODING, YEPTRIS_EV_ALIAS,
    YEPTRIS_EV_DOCUMENT_END, YEPTRIS_EV_DOCUMENT_START, YEPTRIS_EV_MAPPING_END,
    YEPTRIS_EV_MAPPING_START, YEPTRIS_EV_SCALAR, YEPTRIS_EV_SEQUENCE_END,
    YEPTRIS_EV_SEQUENCE_START,
};
use crate::stream::{Sink, StreamEngine};
use crate::yaml::canonical_dump;
use crate::yaml::resolve_scalar;
use crate::yaml::YamlValue;

/// The yeptris status value for a parse failure (`YEPTRIS_ERROR_PARSE`).
const YEPTRIS_ERROR_PARSE: i32 = 1;
/// `YEPTRIS_ERROR_MEMORY`.
const YEPTRIS_ERROR_MEMORY: i32 = 2;

enum Frame {
    Sequence {
        items: Vec<YamlValue>,
        anchor: Option<String>,
        /// The root value is a sequence: items stream straight to the sink.
        root: bool,
    },
    Mapping {
        entries: Vec<(YamlValue, YamlValue)>,
        pending_key: Option<YamlValue>,
        merge_key: bool,
        merges: Vec<YamlValue>,
        anchor: Option<String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootState {
    /// No document start seen yet.
    None,
    /// A document started; no root value yet.
    Pending,
    /// The root value is a sequence streaming item by item.
    Streaming,
    /// The root value is held as one value until document end.
    Buffered,
}

#[derive(Default)]
struct YamlBuilder {
    stack: Vec<Frame>,
    anchors: HashMap<String, YamlValue>,
    root_state: Option<RootState>,
    root_value: Option<YamlValue>,
    header_emitted: bool,
    finalized: bool,
    done: bool,
    /// Multi-document mode: keep reading past the first document's
    /// `DOCUMENT_END`, emitting one canonical form per document (the
    /// `yaml_multidoc_*` stream lane). Single-document mode stops at
    /// the first document, matching `YAML.safe_load`.
    multidoc: bool,
    /// A `DOCUMENT_START` was seen and its `DOCUMENT_END` has not been
    /// processed yet.
    in_document: bool,
    /// Documents closed so far (multi-document hazard count).
    documents: usize,
}

impl YamlBuilder {
    fn state(&self) -> RootState {
        self.root_state.unwrap_or(RootState::None)
    }

    fn process(
        &mut self,
        records: &[YeptrisEventRecord],
        arena: &[u8],
        sink: &mut dyn Sink,
    ) -> Result<()> {
        for record in records {
            if self.done {
                break;
            }
            match record.type_ {
                YEPTRIS_EV_DOCUMENT_START => {
                    if self.multidoc {
                        self.reset_document();
                    }
                    self.in_document = true;
                    self.root_state = Some(RootState::Pending);
                }
                YEPTRIS_EV_DOCUMENT_END => {
                    self.documents += 1;
                    if self.multidoc && self.documents > crate::multidoc::MAX_DOCUMENTS {
                        return Err(Error::SizeLimitExceeded {
                            kind: "multidoc_documents".to_string(),
                            actual: self.documents,
                            limit: crate::multidoc::MAX_DOCUMENTS,
                        });
                    }
                    self.finalize_document(sink);
                    self.in_document = false;
                    if self.multidoc {
                        self.reset_document();
                    } else {
                        self.done = true;
                    }
                }
                YEPTRIS_EV_SEQUENCE_START => {
                    let anchor = anchor_name(record, arena);
                    if self.stack.is_empty() && self.state() == RootState::Pending {
                        self.root_state = Some(RootState::Streaming);
                        self.stack.push(Frame::Sequence {
                            items: Vec::new(),
                            anchor: None,
                            root: true,
                        });
                    } else {
                        self.stack.push(Frame::Sequence {
                            items: Vec::new(),
                            anchor,
                            root: false,
                        });
                    }
                }
                YEPTRIS_EV_SEQUENCE_END => match self.stack.pop() {
                    Some(Frame::Sequence {
                        items,
                        anchor,
                        root: true,
                    }) => {
                        let _ = (items, anchor);
                    }
                    Some(Frame::Sequence {
                        items,
                        anchor,
                        root: false,
                    }) => {
                        let value = YamlValue::Sequence(items);
                        if let Some(name) = anchor {
                            self.anchors.insert(name, value.clone());
                        }
                        self.deliver(value, false, sink);
                    }
                    _ => {
                        return Err(Error::YamlParse("unbalanced YAML sequence".to_string()));
                    }
                },
                YEPTRIS_EV_MAPPING_START => {
                    let anchor = anchor_name(record, arena);
                    self.stack.push(Frame::Mapping {
                        entries: Vec::new(),
                        pending_key: None,
                        merge_key: false,
                        merges: Vec::new(),
                        anchor,
                    });
                }
                YEPTRIS_EV_MAPPING_END => match self.stack.pop() {
                    Some(Frame::Mapping {
                        mut entries,
                        merges,
                        anchor,
                        ..
                    }) => {
                        apply_merges(&mut entries, merges);
                        let value = YamlValue::Mapping(entries);
                        if let Some(name) = anchor {
                            self.anchors.insert(name, value.clone());
                        }
                        self.deliver(value, false, sink);
                    }
                    _ => {
                        return Err(Error::YamlParse("unbalanced YAML mapping".to_string()));
                    }
                },
                YEPTRIS_EV_SCALAR => {
                    let style = style_from_raw(record.style);
                    let tag = record.tag(arena).map(lossy);
                    let raw = lossy(record.value(arena));
                    let value = resolve_scalar(raw, style, tag.as_deref())?;
                    if let Some(name) = anchor_name(record, arena) {
                        self.anchors.insert(name, value.clone());
                    }
                    let merge = style == Style::Plain
                        && matches!(&value, YamlValue::String(text) if text == "<<");
                    self.deliver(value, merge, sink);
                }
                YEPTRIS_EV_ALIAS => {
                    let name = lossy(record.value(arena));
                    let value =
                        self.anchors.get(&name).cloned().ok_or_else(|| {
                            Error::YamlParse(format!("unknown anchor alias *{name}"))
                        })?;
                    self.deliver(value, false, sink);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn deliver(&mut self, value: YamlValue, merge_key: bool, sink: &mut dyn Sink) {
        if matches!(self.stack.last(), Some(Frame::Sequence { root: true, .. })) {
            self.emit_item(&value, sink);
            return;
        }
        let Some(frame) = self.stack.last_mut() else {
            self.root_state = Some(RootState::Buffered);
            self.root_value = Some(value);
            return;
        };
        match frame {
            Frame::Sequence { items, .. } => items.push(value),
            Frame::Mapping {
                entries,
                pending_key,
                merge_key: frame_merge,
                merges,
                ..
            } => {
                if pending_key.is_none() {
                    *pending_key = Some(value);
                    *frame_merge = merge_key;
                    return;
                }
                let key = pending_key.take().expect("pending key checked above");
                if *frame_merge {
                    *frame_merge = false;
                    match &value {
                        YamlValue::Mapping(_) => {
                            merges.push(value);
                            return;
                        }
                        YamlValue::Sequence(items)
                            if items
                                .iter()
                                .all(|item| matches!(item, YamlValue::Mapping(_))) =>
                        {
                            merges.extend(items.iter().cloned());
                            return;
                        }
                        _ => {}
                    }
                }
                assign_entry(entries, key, value);
            }
        }
    }

    fn emit_item(&mut self, item: &YamlValue, sink: &mut dyn Sink) {
        if !self.header_emitted {
            sink.write(b"---\n");
            self.header_emitted = true;
        }
        let rendered = transform_item(item);
        sink.write(rendered.as_bytes());
    }

    fn emit_canonical(&self, value: &YamlValue, sink: &mut dyn Sink) {
        let dumped = canonical_dump(value);
        sink.write(dumped.as_bytes());
    }

    fn finalize_document(&mut self, sink: &mut dyn Sink) {
        if self.finalized {
            return;
        }
        self.finalized = true;
        match self.state() {
            RootState::None | RootState::Pending => {
                self.emit_canonical(&YamlValue::Null, sink);
            }
            RootState::Streaming => {
                if !self.header_emitted {
                    self.emit_canonical(&YamlValue::Sequence(Vec::new()), sink);
                }
            }
            RootState::Buffered => {
                let value = self.root_value.take().unwrap_or(YamlValue::Null);
                self.emit_canonical(&value, sink);
            }
        }
    }

    /// Clears the per-document state after a document closed so the
    /// next document of a multi-document stream starts clean (anchors
    /// are document-scoped).
    fn reset_document(&mut self) {
        self.stack.clear();
        self.anchors.clear();
        self.root_state = None;
        self.root_value = None;
        self.header_emitted = false;
        self.finalized = false;
    }
}

fn assign_entry(entries: &mut Vec<(YamlValue, YamlValue)>, key: YamlValue, value: YamlValue) {
    for (existing_key, existing_value) in entries.iter_mut().rev() {
        if *existing_key == key {
            *existing_value = value;
            return;
        }
    }
    entries.push((key, value));
}

fn apply_merges(entries: &mut Vec<(YamlValue, YamlValue)>, merges: Vec<YamlValue>) {
    for source in merges {
        if let YamlValue::Mapping(pairs) = source {
            for (key, value) in pairs {
                if !entries.iter().any(|(existing, _)| *existing == key) {
                    entries.push((key, value));
                }
            }
        }
    }
}

/// One top-level sequence item rendered as canonical YAML spells it:
/// the item's whole-document dump re-indented under a `- ` marker.
fn transform_item(item: &YamlValue) -> String {
    let dumped = canonical_dump(item);
    let body = match dumped.strip_prefix("---") {
        Some(rest) => rest.strip_prefix([' ', '\t']).unwrap_or(rest),
        None => dumped.as_str(),
    };
    if body.is_empty() || body == "\n" {
        return "-\n".to_string();
    }
    if !body.starts_with('\n') {
        return format!("- {body}");
    }
    let rest = &body[1..];
    let mut lines = rest.split_inclusive('\n');
    let Some(first) = lines.next() else {
        return "-\n".to_string();
    };
    let mut out = format!("- {first}");
    for line in lines {
        if line == "\n" {
            out.push('\n');
        } else {
            out.push_str("  ");
            out.push_str(line);
        }
    }
    out
}

fn anchor_name(record: &YeptrisEventRecord, arena: &[u8]) -> Option<String> {
    record
        .anchor(arena)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn style_from_raw(raw: u8) -> Style {
    match raw {
        1 => Style::Plain,
        2 => Style::SingleQuoted,
        3 => Style::DoubleQuoted,
        4 => Style::Literal,
        5 => Style::Folded,
        _ => Style::Any,
    }
}

/// The streaming YAML canonicalizer: feeds the yeptris chunked event
/// recorder and builds/emits values through [`YamlBuilder`].
pub(crate) struct YamlStream {
    recorder: YeptrisRecorder,
    builder: YamlBuilder,
}

impl YamlStream {
    pub(crate) fn new() -> Result<Self> {
        Self::with_multidoc(false)
    }

    /// Multi-document lane: every document of the stream is emitted
    /// (the single-document lane stops at the first document). A
    /// document-less stream emits nothing.
    pub(crate) fn new_multidoc() -> Result<Self> {
        Self::with_multidoc(true)
    }

    fn with_multidoc(multidoc: bool) -> Result<Self> {
        let builder = YamlBuilder {
            multidoc,
            ..YamlBuilder::default()
        };
        Ok(YamlStream {
            recorder: YeptrisRecorder::new()?,
            builder,
        })
    }

    fn drain(&mut self, status: i32, sink: &mut dyn Sink) -> Result<()> {
        let YamlStream { recorder, builder } = self;
        let (records, arena) = recorder.records();
        // Process whatever events the feed captured first: a failed
        // feed still exposes everything parsed before the failure.
        builder.process(records, arena, sink)?;
        if status != 0 {
            return Err(status_error(status, recorder));
        }
        Ok(())
    }
}

impl StreamEngine for YamlStream {
    fn update(&mut self, chunk: &[u8], sink: &mut dyn Sink) -> Result<()> {
        if self.builder.done {
            return Ok(());
        }
        let status = self.recorder.feed(chunk, false);
        self.drain(status, sink)
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        if self.builder.done {
            return Ok(());
        }
        let status = self.recorder.feed(&[], true);
        self.drain(status, sink)?;
        if self.builder.multidoc {
            // Only an open document (one that saw DOCUMENT_START without
            // DOCUMENT_END) is finalized; a document-less stream is
            // zero documents and emits nothing.
            if self.builder.in_document && !self.builder.finalized {
                self.builder.finalize_document(sink);
            }
        } else if !self.builder.finalized {
            // A document-less stream (empty or comment-only input) closes
            // without a DocumentEnd event: finalize it as nil.
            self.builder.finalize_document(sink);
        }
        self.builder.done = true;
        Ok(())
    }
}

fn status_error(status: i32, recorder: &YeptrisRecorder) -> Error {
    let (line, column) = recorder.error_position();
    let detail = match status {
        YEPTRIS_ERROR_PARSE => "YAML parse error".to_string(),
        YEPTRIS_ERROR_ENCODING => "invalid UTF-8 in YAML input".to_string(),
        YEPTRIS_ERROR_MEMORY => "YAML parser allocation failed".to_string(),
        other => format!("YAML parser error (status {other})"),
    };
    if line > 0 {
        Error::YamlParse(format!("{detail} (line {line}, column {column})"))
    } else {
        Error::YamlParse(detail)
    }
}
