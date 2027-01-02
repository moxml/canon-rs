//! Streaming canonicalization and canonical digests: the canonical
//! form (and its SHA-256 digest) computed while the document is read
//! in bounded-size chunks, never held in memory as a whole.
//!
//! The streaming lane mirrors the in-memory contract byte for byte on
//! the shared conformance corpus, outside a small, ledgered set of
//! engine-level divergences (documented in `tests/streaming.rs`):
//!
//! * **XML** — the leptris streaming SAX recorder feeds the inclusive
//!   C14N writer (the same per-element blank-run classification,
//!   namespace rendering, attribute sort and escaping as the in-memory
//!   canonical form). Memory is bounded by the parser depth and one
//!   chunk's events.
//! * **JSON** — a chunked RFC 8259 tokenizer emitting the RFC 8785
//!   JCS form (`canonical_form(Format::Json)`): UTF-16 code-unit key
//!   sort, ES6 numbers, JCS string escaping, and the duplicate-key,
//!   lone-surrogate, non-finite-number, `> 2^53` integer and nesting
//!   guard refusals. Memory is bounded by the largest object whose
//!   keys must be sorted; arrays and scalars stream.
//! * **YAML** — the yeptris chunked event recorder feeds canon's
//!   canonical YAML emitter (key-sorted Psych-format bytes), streaming
//!   top-level sequence items one at a time and reading only the first
//!   document. The engine steps document-at-a-time, so memory is
//!   bounded by one document.
//! * **HTML** — no streaming lane: the input is read whole and the
//!   in-memory canonical form is produced at finish (matching Ruby
//!   `Canon::Digest.digest_io`'s HTML fallback).
//! * **TOML** — no streaming lane: the teptris engine parses a whole
//!   document, so the input is read whole and the in-memory canonical
//!   form is produced at finish (as HTML).
//!
//! Three surfaces share one implementation:
//!
//! * [`digest_io`] / [`canonicalize_io`] — `std::io::Read` in,
//!   digest string / `std::io::Write` out.
//! * [`DigestStream`] / [`CanonicalStream`] — the chunk-fed state
//!   machines the I/O functions are built on (the wasm face exports
//!   them to TypeScript, and bindings with file-like objects feed
//!   them chunk by chunk).
//!
//! # Example
//!
//! ```
//! use canon_rs::{canonical_digest, canonicalize_io, digest_io, Format};
//!
//! let xml = "<r b=\"2\" a=\"1\"/>";
//! assert_eq!(digest_io(xml.as_bytes(), Format::Xml)?, canonical_digest(Format::Xml, xml)?);
//!
//! let mut out = Vec::new();
//! canonicalize_io(xml.as_bytes(), &mut out, Format::Xml)?;
//! assert_eq!(String::from_utf8(out)?, "<r a=\"1\" b=\"2\"></r>");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod engine;
mod json;
mod xml;
#[cfg(not(target_arch = "wasm32"))]
mod yaml;

use std::io::{Read, Write};

use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};
use crate::format::Format;
use crate::util::hex_encode;
use crate::{canonical_form_with, CanonicalizeOptions};

/// Chunk size of the `digest_io` / `canonicalize_io` read loop.
const READ_CHUNK: usize = 65_536;
/// Buffer threshold at which the digest sink hashes and clears.
const HASH_BUFFER: usize = 65_536;

/// Destination of the canonical bytes a streaming engine produces.
pub(crate) trait Sink {
    fn write(&mut self, bytes: &[u8]);
}

struct VecSink<'a> {
    out: &'a mut Vec<u8>,
}

impl Sink for VecSink<'_> {
    fn write(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
}

struct HashSink<'a> {
    hasher: &'a mut Sha256,
    buffer: &'a mut Vec<u8>,
}

impl HashSink<'_> {
    fn flush(&mut self) {
        if !self.buffer.is_empty() {
            self.hasher.update(&self.buffer);
            self.buffer.clear();
        }
    }
}

impl Sink for HashSink<'_> {
    fn write(&mut self, bytes: &[u8]) {
        if self.buffer.is_empty() && bytes.len() >= HASH_BUFFER {
            self.hasher.update(bytes);
            return;
        }
        self.buffer.extend_from_slice(bytes);
        if self.buffer.len() >= HASH_BUFFER {
            self.flush();
        }
    }
}

/// One format's chunk-fed canonical writer (`Send`: each engine owns
/// its state outright, so a stream can move between threads).
pub(crate) trait StreamEngine: Send {
    /// Consumes one input chunk, writing whatever canonical bytes it
    /// completed to `sink`.
    fn update(&mut self, chunk: &[u8], sink: &mut dyn Sink) -> Result<()>;
    /// Signals end of input: flushes the trailing bytes and validates
    /// the finished document.
    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()>;
}

/// HTML (and its flavours) has no streaming lane: the whole input is
/// buffered and canonicalized by the in-memory formatter at finish —
/// the same fallback Ruby `Canon::Digest.digest_io` takes.
struct WholeStream {
    format: Format,
    options: CanonicalizeOptions,
    buffer: Vec<u8>,
}

impl StreamEngine for WholeStream {
    fn update(&mut self, chunk: &[u8], _sink: &mut dyn Sink) -> Result<()> {
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        let text = std::str::from_utf8(&self.buffer)
            .map_err(|_| Error::HtmlParse("invalid UTF-8 in HTML input".to_string()))?;
        let canonical = canonical_form_with(self.format, text, &self.options)?;
        sink.write(canonical.as_bytes());
        Ok(())
    }
}

fn create_engine(format: Format, options: &CanonicalizeOptions) -> Result<Box<dyn StreamEngine>> {
    match format {
        Format::Xml => Ok(Box::new(xml::XmlStream::new(options.with_comments)?)),
        Format::Json => Ok(Box::new(json::JsonStream::new())),
        Format::Yaml => create_yaml_engine(),
        Format::Toml => create_toml_engine(),
        Format::Html | Format::Html4 | Format::Html5 => Ok(Box::new(WholeStream {
            format,
            options: *options,
            buffer: Vec::new(),
        })),
        Format::String => Err(Error::UnsupportedFormat(
            "string is a comparison-only format with no canonical form".to_string(),
        )),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn create_yaml_engine() -> Result<Box<dyn StreamEngine>> {
    Ok(Box::new(yaml::YamlStream::new()?))
}

/// The multi-document YAML streaming engine: emits the canonical form
/// of every document in the stream (the `yaml_multidoc_*` IO lanes).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn yaml_multidoc_engine() -> Result<Box<dyn StreamEngine>> {
    Ok(Box::new(yaml::YamlStream::new_multidoc()?))
}

#[cfg(target_arch = "wasm32")]
fn create_yaml_engine() -> Result<Box<dyn StreamEngine>> {
    Err(crate::yaml_unavailable_in_wasm())
}

/// TOML (and its variants): no streaming lane. The teptris engine
/// parses a whole document, so the input is buffered and the in-memory
/// canonical form is produced at finish.
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
struct TomlStream {
    buffer: Vec<u8>,
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
impl StreamEngine for TomlStream {
    fn update(&mut self, chunk: &[u8], _sink: &mut dyn Sink) -> Result<()> {
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        let text = std::str::from_utf8(&self.buffer)
            .map_err(|_| Error::TomlParse("invalid UTF-8 in TOML input".to_string()))?;
        let canonical = crate::toml::canonical_form(text)?;
        sink.write(canonical.as_bytes());
        Ok(())
    }
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn create_toml_engine() -> Result<Box<dyn StreamEngine>> {
    Ok(Box::new(TomlStream { buffer: Vec::new() }))
}

#[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
fn create_toml_engine() -> Result<Box<dyn StreamEngine>> {
    Err(crate::toml_unavailable_in_wasm())
}

impl std::fmt::Debug for DigestStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestStream").finish_non_exhaustive()
    }
}

/// The streaming SHA-256 digest state machine: feed the document in
/// chunks with [`DigestStream::update`], then call
/// [`DigestStream::finish`] for the lowercase SHA-256 hex digest of
/// the canonical form — the same value [`crate::canonical_digest`]
/// returns for the concatenated input.
///
/// Every `update` returns as soon as the chunk is consumed; the
/// canonical bytes are hashed as they are produced.
pub struct DigestStream {
    engine: Box<dyn StreamEngine>,
    hasher: Sha256,
    buffer: Vec<u8>,
    error: Option<Error>,
}

impl DigestStream {
    /// Starts a digest stream for `format`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedFormat`] for `Format::String` (no
    /// canonical form) and the wasm bundle's YAML refusal.
    pub fn new(format: Format) -> Result<Self> {
        let engine = create_engine(format, &CanonicalizeOptions::default())?;
        Ok(Self::from_engine(engine))
    }

    /// Wraps a crate-internal streaming engine (the multi-document
    /// lanes: `yaml_multidoc_*` and `jsonl_*`).
    pub(crate) fn from_engine(engine: Box<dyn StreamEngine>) -> Self {
        DigestStream {
            engine,
            hasher: Sha256::new(),
            buffer: Vec::new(),
            error: None,
        }
    }

    /// Feeds the next chunk of input.
    ///
    /// # Errors
    ///
    /// Returns the format's typed refusal (parse error, relative
    /// namespace URI, JCS refusal, unsupported YAML construct) on the
    /// chunk that triggers it; later calls repeat that error.
    pub fn update(&mut self, chunk: &[u8]) -> Result<()> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let result = {
            let DigestStream {
                engine,
                hasher,
                buffer,
                ..
            } = self;
            let mut sink = HashSink { hasher, buffer };
            engine.update(chunk, &mut sink)
        };
        if let Err(error) = result {
            self.error = Some(error.clone());
            return Err(error);
        }
        Ok(())
    }

    /// Completes the stream and returns the lowercase SHA-256 hex
    /// digest of the canonical form.
    ///
    /// # Errors
    ///
    /// Returns the format's typed refusal for malformed or refused
    /// input (including any error already raised by `update`).
    pub fn finish(mut self) -> Result<String> {
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        let result = {
            let DigestStream {
                engine,
                hasher,
                buffer,
                ..
            } = &mut self;
            let mut sink = HashSink { hasher, buffer };
            let result = engine.finish(&mut sink);
            sink.flush();
            result
        };
        result?;
        Ok(hex_encode(&self.hasher.finalize()))
    }
}

impl std::fmt::Debug for CanonicalStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CanonicalStream").finish_non_exhaustive()
    }
}

/// The streaming canonical-form writer state machine: feed the
/// document in chunks with [`CanonicalStream::update`], writing out
/// the canonical bytes each chunk completed, then call
/// [`CanonicalStream::finish`] for the trailing bytes. The
/// concatenation of every returned buffer is byte-identical to
/// [`crate::canonical_form`] for the concatenated input.
pub struct CanonicalStream {
    engine: Box<dyn StreamEngine>,
    output: Vec<u8>,
    error: Option<Error>,
}

impl CanonicalStream {
    /// Starts a canonical stream for `format` with the default options
    /// (XML comments dropped).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedFormat`] for `Format::String` (no
    /// canonical form) and the wasm bundle's YAML refusal.
    pub fn new(format: Format) -> Result<Self> {
        Self::new_with(format, &CanonicalizeOptions::default())
    }

    /// Starts a canonical stream for `format` with explicit options
    /// ([`CanonicalizeOptions::with_comments`] retains XML comments).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedFormat`] for `Format::String` (no
    /// canonical form) and the wasm bundle's YAML refusal.
    pub fn new_with(format: Format, options: &CanonicalizeOptions) -> Result<Self> {
        let engine = create_engine(format, options)?;
        Ok(Self::from_engine(engine))
    }

    /// Wraps a crate-internal streaming engine (the multi-document
    /// lanes: `yaml_multidoc_*` and `jsonl_*`).
    pub(crate) fn from_engine(engine: Box<dyn StreamEngine>) -> Self {
        CanonicalStream {
            engine,
            output: Vec::new(),
            error: None,
        }
    }

    /// Feeds the next chunk of input and returns the canonical bytes
    /// it completed (empty when the chunk completed none).
    ///
    /// # Errors
    ///
    /// Returns the format's typed refusal on the chunk that triggers
    /// it; later calls repeat that error. Bytes returned by earlier
    /// chunks are a valid prefix of the canonical form and stay
    /// unretracted.
    pub fn update(&mut self, chunk: &[u8]) -> Result<Vec<u8>> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let result = {
            let CanonicalStream { engine, output, .. } = self;
            let mut sink = VecSink { out: output };
            engine.update(chunk, &mut sink)
        };
        if let Err(error) = result {
            self.error = Some(error.clone());
            return Err(error);
        }
        Ok(std::mem::take(&mut self.output))
    }

    /// Completes the stream and returns the remaining canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns the format's typed refusal for malformed or refused
    /// input (including any error already raised by `update`).
    pub fn finish(mut self) -> Result<Vec<u8>> {
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        let result = {
            let CanonicalStream { engine, output, .. } = &mut self;
            let mut sink = VecSink { out: output };
            engine.finish(&mut sink)
        };
        result?;
        Ok(std::mem::take(&mut self.output))
    }
}

/// Streams `reader` through the format's canonical writer and returns
/// the lowercase SHA-256 hex digest of the canonical form — the same
/// value [`crate::canonical_digest`] returns for the concatenated
/// input, computed with memory bounded by the streaming lane's
/// working set instead of the document.
///
/// # Errors
///
/// Returns the format's typed refusal for malformed or refused input,
/// [`Error::Io`] when reading fails, [`Error::UnsupportedFormat`] for
/// `Format::String`, and the wasm bundle's YAML refusal.
pub fn digest_io<R: Read>(reader: R, format: Format) -> Result<String> {
    let stream = DigestStream::new(format)?;
    digest_stream_io(reader, stream)
}

/// Drives a pre-built [`DigestStream`] over `reader` (the multi-document
/// lanes share this read loop).
pub(crate) fn digest_stream_io<R: Read>(mut reader: R, mut stream: DigestStream) -> Result<String> {
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|error| Error::Io(error.to_string()))?;
        if read == 0 {
            break;
        }
        stream.update(&chunk[..read])?;
    }
    stream.finish()
}

/// Streams `reader` through the format's canonical writer into
/// `writer` — the canonical bytes are byte-identical to
/// [`crate::canonical_form`] for the concatenated input, written in
/// bounded chunks.
///
/// # Errors
///
/// Returns the format's typed refusal for malformed or refused input,
/// [`Error::Io`] when reading or writing fails, and
/// [`Error::UnsupportedFormat`] for `Format::String`.
pub fn canonicalize_io<R: Read, W: Write>(reader: R, writer: W, format: Format) -> Result<()> {
    canonicalize_io_with(reader, writer, format, &CanonicalizeOptions::default())
}

/// [`canonicalize_io`] with explicit canonicalization options
/// ([`CanonicalizeOptions::with_comments`] retains XML comments).
///
/// # Errors
///
/// As [`canonicalize_io`].
pub fn canonicalize_io_with<R: Read, W: Write>(
    reader: R,
    writer: W,
    format: Format,
    options: &CanonicalizeOptions,
) -> Result<()> {
    let stream = CanonicalStream::new_with(format, options)?;
    canonicalize_stream_io(reader, writer, stream)
}

/// Drives a pre-built [`CanonicalStream`] from `reader` into `writer`
/// (the multi-document lanes share this copy loop).
pub(crate) fn canonicalize_stream_io<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    mut stream: CanonicalStream,
) -> Result<()> {
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|error| Error::Io(error.to_string()))?;
        if read == 0 {
            break;
        }
        let out = stream.update(&chunk[..read])?;
        if !out.is_empty() {
            writer
                .write_all(&out)
                .map_err(|error| Error::Io(error.to_string()))?;
        }
    }
    let tail = stream.finish()?;
    if !tail.is_empty() {
        writer
            .write_all(&tail)
            .map_err(|error| Error::Io(error.to_string()))?;
    }
    writer
        .flush()
        .map_err(|error| Error::Io(error.to_string()))?;
    Ok(())
}
