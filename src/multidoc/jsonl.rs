//! JSON Lines (NDJSON) canonicalization: RFC 8785 JCS per record.

use std::io::{Read, Write};

use crate::error::{Error, Result};
use crate::json::jcs;
use crate::multidoc::{MAX_RECORDS, MAX_RECORD_BYTES};
use crate::stream::{
    canonicalize_stream_io, digest_stream_io, CanonicalStream, DigestStream, Sink, StreamEngine,
};
use crate::util::sha256_hex;

/// Options controlling JSON Lines canonicalization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JsonlOptions {
    /// Sorted-set dataset mode: canonical records are sorted bytewise
    /// before emission, hashing and comparison, so record order is not
    /// significant (duplicate records are preserved: a sorted
    /// multiset). The default (`false`) is order-sensitive.
    pub sorted: bool,
}

impl JsonlOptions {
    /// Options with the sorted-set dataset mode enabled.
    #[must_use]
    pub const fn sorted() -> Self {
        JsonlOptions { sorted: true }
    }
}

/// Wraps a per-record refusal with the 1-based record line number.
fn record_error(line: usize, error: Error) -> Error {
    Error::JsonlParse {
        line,
        message: error.to_string(),
    }
}

/// Canonicalizes one raw record (no line terminator). A trailing `\r`
/// (the `\r` of a CRLF line ending) is stripped before parsing.
fn canonicalize_record(raw: &[u8], line: usize) -> Result<String> {
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    let text = std::str::from_utf8(raw).map_err(|_| Error::JsonlParse {
        line,
        message: "invalid UTF-8 in JSON Lines input".to_string(),
    })?;
    jcs::canonicalize(text).map_err(|error| record_error(line, error))
}

/// Canonicalizes every record of `input` (one per line) into its JCS
/// form, in canonical order (input order, or bytewise sorted when
/// `options.sorted`).
fn canonical_records(input: &str, options: &JsonlOptions) -> Result<Vec<String>> {
    let mut records = Vec::new();
    for (index, piece) in input.split_inclusive('\n').enumerate() {
        let line = index + 1;
        if line > MAX_RECORDS {
            return Err(Error::SizeLimitExceeded {
                kind: "jsonl_lines".to_string(),
                actual: line,
                limit: MAX_RECORDS,
            });
        }
        let raw = piece.strip_suffix('\n').unwrap_or(piece);
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        records.push(jcs::canonicalize(raw).map_err(|error| record_error(line, error))?);
    }
    if options.sorted {
        records.sort();
    }
    Ok(records)
}

/// SHA-256 hex of the canonical records joined by `\n` without the
/// final terminator (a one-record stream hashes the bare canonical
/// JSON, matching the single-document digest).
fn digest_records(records: &[String]) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    for (index, record) in records.iter().enumerate() {
        if index > 0 {
            hasher.update(b"\n");
        }
        hasher.update(record.as_bytes());
    }
    crate::util::hex_encode(&hasher.finalize())
}

/// Canonical JSON Lines form: one canonical JSON record per line, each
/// terminated with `\n` (`""` for zero records).
///
/// # Errors
///
/// Returns [`Error::JsonlParse`] for a malformed, blank or
/// non-UTF-8 record, and [`Error::SizeLimitExceeded`] past
/// [`MAX_RECORDS`].
pub fn canonical_form(input: &str) -> Result<String> {
    canonical_form_with(input, &JsonlOptions::default())
}

/// [`canonical_form`] with explicit options.
///
/// # Errors
///
/// As [`canonical_form`].
pub fn canonical_form_with(input: &str, options: &JsonlOptions) -> Result<String> {
    let records = canonical_records(input, options)?;
    let mut out = String::new();
    for record in &records {
        out.push_str(record);
        out.push('\n');
    }
    Ok(out)
}

/// Lowercase SHA-256 hex digest of the canonical JSON Lines stream:
/// the canonical records joined by `\n` without the final terminator.
/// For a one-record input this equals the single-document
/// `canonical_digest(Format::Json, record)`; for zero
/// records it is SHA-256 of the empty input.
///
/// # Errors
///
/// As [`canonical_form`].
pub fn canonical_digest(input: &str) -> Result<String> {
    canonical_digest_with(input, &JsonlOptions::default())
}

/// [`canonical_digest`] with explicit options.
///
/// # Errors
///
/// As [`canonical_form`].
pub fn canonical_digest_with(input: &str, options: &JsonlOptions) -> Result<String> {
    Ok(digest_records(&canonical_records(input, options)?))
}

/// Per-record SHA-256 hex digests of the canonical JSON records (no
/// line terminator), in canonical order. Each digest equals
/// `canonical_digest(Format::Json, record)` for the record's
/// JSON text. For a one-record input the single element equals
/// [`canonical_digest`] as well.
///
/// # Errors
///
/// As [`canonical_form`].
pub fn digests(input: &str) -> Result<Vec<String>> {
    digests_with(input, &JsonlOptions::default())
}

/// [`digests`] with explicit options (sorted order in sorted-set mode).
///
/// # Errors
///
/// As [`canonical_form`].
pub fn digests_with(input: &str, options: &JsonlOptions) -> Result<Vec<String>> {
    Ok(canonical_records(input, options)?
        .iter()
        .map(|record| sha256_hex(record.as_bytes()))
        .collect())
}

/// True when two JSON Lines streams are equivalent: the same canonical
/// records (order-sensitive by default; as a sorted multiset with
/// `JsonlOptions::sorted`).
///
/// # Errors
///
/// Returns [`Error::JsonlParse`] / [`Error::SizeLimitExceeded`] for
/// malformed input in either stream.
pub fn equivalent(first: &str, second: &str) -> Result<bool> {
    equivalent_with(first, second, &JsonlOptions::default())
}

/// [`equivalent`] with explicit options.
///
/// # Errors
///
/// As [`equivalent`].
pub fn equivalent_with(first: &str, second: &str, options: &JsonlOptions) -> Result<bool> {
    Ok(canonical_records(first, options)? == canonical_records(second, options)?)
}

/// What the streaming JSON Lines engine writes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonlOutput {
    /// Canonical form: every record terminated with `\n`.
    Canonical,
    /// Digest lane: records joined by `\n` without the final
    /// terminator (so the hashed bytes equal the in-memory digest
    /// stream, and a one-record stream hashes the bare canonical JSON).
    Digest,
}

/// The chunk-fed JSON Lines engine: splits the byte stream on `\n`,
/// canonicalizes one record at a time and writes the record (or
/// buffers the records in sorted-set mode until `finish`).
struct JsonlEngine {
    sorted: bool,
    output: JsonlOutput,
    pending: Vec<u8>,
    line: usize,
    emitted: usize,
    records: Vec<String>,
}

impl JsonlEngine {
    fn new(options: &JsonlOptions, output: JsonlOutput) -> Self {
        JsonlEngine {
            sorted: options.sorted,
            output,
            pending: Vec::new(),
            line: 0,
            emitted: 0,
            records: Vec::new(),
        }
    }

    fn push_pending(&mut self, bytes: &[u8]) -> Result<()> {
        let total = self.pending.len().saturating_add(bytes.len());
        if total > MAX_RECORD_BYTES {
            return Err(Error::SizeLimitExceeded {
                kind: "jsonl_record_bytes".to_string(),
                actual: total,
                limit: MAX_RECORD_BYTES,
            });
        }
        self.pending.extend_from_slice(bytes);
        Ok(())
    }

    fn emit(&mut self, record: &str, sink: &mut dyn Sink) {
        match self.output {
            JsonlOutput::Canonical => {
                sink.write(record.as_bytes());
                sink.write(b"\n");
            }
            JsonlOutput::Digest => {
                if self.emitted > 0 {
                    sink.write(b"\n");
                }
                sink.write(record.as_bytes());
            }
        }
        self.emitted += 1;
    }

    fn process_line(&mut self, raw: &[u8], sink: &mut dyn Sink) -> Result<()> {
        self.line += 1;
        if self.line > MAX_RECORDS {
            return Err(Error::SizeLimitExceeded {
                kind: "jsonl_lines".to_string(),
                actual: self.line,
                limit: MAX_RECORDS,
            });
        }
        let record = canonicalize_record(raw, self.line)?;
        if self.sorted {
            self.records.push(record);
        } else {
            self.emit(&record, sink);
        }
        Ok(())
    }
}

impl StreamEngine for JsonlEngine {
    fn update(&mut self, chunk: &[u8], sink: &mut dyn Sink) -> Result<()> {
        let mut rest = chunk;
        while let Some(position) = rest.iter().position(|&byte| byte == b'\n') {
            let (segment, after) = rest.split_at(position);
            self.push_pending(segment)?;
            let line = std::mem::take(&mut self.pending);
            self.process_line(&line, sink)?;
            rest = &after[1..];
        }
        self.push_pending(rest)
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.process_line(&line, sink)?;
        }
        if self.sorted {
            let mut records = std::mem::take(&mut self.records);
            records.sort();
            for record in &records {
                self.emit(record, sink);
            }
        }
        Ok(())
    }
}

/// Streams JSON Lines from `reader` and returns the canonical digest
/// (see [`canonical_digest`]); order-sensitive mode is bounded by the
/// longest record.
///
/// # Errors
///
/// As [`canonical_form`], plus [`Error::Io`] when reading fails.
pub fn digest_io<R: Read>(reader: R) -> Result<String> {
    digest_io_with(reader, &JsonlOptions::default())
}

/// [`digest_io`] with explicit options. Sorted-set mode buffers all
/// canonical records to sort them.
///
/// # Errors
///
/// As [`digest_io`].
pub fn digest_io_with<R: Read>(reader: R, options: &JsonlOptions) -> Result<String> {
    let stream =
        DigestStream::from_engine(Box::new(JsonlEngine::new(options, JsonlOutput::Digest)));
    digest_stream_io(reader, stream)
}

/// Streams JSON Lines from `reader` to `writer` producing the
/// canonical form (see [`canonical_form`]).
///
/// # Errors
///
/// As [`canonical_form`], plus [`Error::Io`] when reading or writing
/// fails.
pub fn canonicalize_io<R: Read, W: Write>(reader: R, writer: W) -> Result<()> {
    canonicalize_io_with(reader, writer, &JsonlOptions::default())
}

/// [`canonicalize_io`] with explicit options. Sorted-set mode buffers
/// all canonical records to sort them before writing.
///
/// # Errors
///
/// As [`canonicalize_io`].
pub fn canonicalize_io_with<R: Read, W: Write>(
    reader: R,
    writer: W,
    options: &JsonlOptions,
) -> Result<()> {
    let stream =
        CanonicalStream::from_engine(Box::new(JsonlEngine::new(options, JsonlOutput::Canonical)));
    canonicalize_stream_io(reader, writer, stream)
}
