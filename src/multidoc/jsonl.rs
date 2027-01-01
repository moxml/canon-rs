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

/// Enforces the record-count ceiling for a 1-based line number.
fn check_record_limit(line: usize) -> Result<()> {
    if line > MAX_RECORDS {
        return Err(Error::SizeLimitExceeded {
            kind: "jsonl_lines".to_string(),
            actual: line,
            limit: MAX_RECORDS,
        });
    }
    Ok(())
}

/// Canonicalizes one raw record (no line terminator) into a reusable
/// buffer. A trailing `\r` (the `\r` of a CRLF line ending) is stripped
/// before parsing.
fn canonicalize_record_into(
    raw: &[u8],
    line: usize,
    out: &mut String,
    scratch: &mut jcs::JsonCanonicalScratch,
) -> Result<()> {
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    let text = std::str::from_utf8(raw).map_err(|_| Error::JsonlParse {
        line,
        message: "invalid UTF-8 in JSON Lines input".to_string(),
    })?;
    jcs::canonicalize_into_with_scratch(text, out, scratch)
        .map_err(|error| record_error(line, error))
}

/// Iterates the input's lines as `(1-based line number, raw record
/// without the line terminator)`.
fn records(input: &str) -> impl Iterator<Item = (usize, &str)> {
    input
        .split_inclusive('\n')
        .enumerate()
        .map(|(index, piece)| {
            let raw = piece.strip_suffix('\n').unwrap_or(piece);
            (index + 1, raw)
        })
}

/// Canonicalizes every record of `input` (one per line) into its JCS
/// form, in canonical order (input order, or bytewise sorted when
/// `options.sorted`).
fn canonical_records(
    input: &str,
    options: &JsonlOptions,
    scratch: &mut jcs::JsonCanonicalScratch,
) -> Result<Vec<String>> {
    let mut records_out = Vec::new();
    let mut record = String::new();
    for (line, raw) in records(input) {
        check_record_limit(line)?;
        canonicalize_record_into(raw.as_bytes(), line, &mut record, scratch)?;
        records_out.push(std::mem::take(&mut record));
    }
    if options.sorted {
        records_out.sort();
    }
    Ok(records_out)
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
    let mut out = String::with_capacity(input.len());
    let mut scratch = jcs::JsonCanonicalScratch::default();
    if options.sorted {
        for record in &canonical_records(input, options, &mut scratch)? {
            out.push_str(record);
            out.push('\n');
        }
        return Ok(out);
    }
    let mut record = String::new();
    for (line, raw) in records(input) {
        check_record_limit(line)?;
        canonicalize_record_into(raw.as_bytes(), line, &mut record, &mut scratch)?;
        out.push_str(&record);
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
    let mut scratch = jcs::JsonCanonicalScratch::default();
    if options.sorted {
        return Ok(digest_records(&canonical_records(
            input,
            options,
            &mut scratch,
        )?));
    }
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    let mut record = String::new();
    for (index, (line, raw)) in records(input).enumerate() {
        check_record_limit(line)?;
        canonicalize_record_into(raw.as_bytes(), line, &mut record, &mut scratch)?;
        if index > 0 {
            hasher.update(b"\n");
        }
        hasher.update(record.as_bytes());
    }
    Ok(crate::util::hex_encode(&hasher.finalize()))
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
    let mut scratch = jcs::JsonCanonicalScratch::default();
    if options.sorted {
        return Ok(canonical_records(input, options, &mut scratch)?
            .iter()
            .map(|record| sha256_hex(record.as_bytes()))
            .collect());
    }
    let mut out = Vec::new();
    let mut record = String::new();
    for (line, raw) in records(input) {
        check_record_limit(line)?;
        canonicalize_record_into(raw.as_bytes(), line, &mut record, &mut scratch)?;
        out.push(sha256_hex(record.as_bytes()));
    }
    Ok(out)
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
    let mut scratch = jcs::JsonCanonicalScratch::default();
    Ok(canonical_records(first, options, &mut scratch)?
        == canonical_records(second, options, &mut scratch)?)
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
    record: String,
    scratch: jcs::JsonCanonicalScratch,
    line: usize,
    emitted: usize,
    records: Vec<String>,
}

fn emit_record(output: JsonlOutput, emitted: &mut usize, record: &str, sink: &mut dyn Sink) {
    match output {
        JsonlOutput::Canonical => {
            sink.write(record.as_bytes());
            sink.write(b"\n");
        }
        JsonlOutput::Digest => {
            if *emitted > 0 {
                sink.write(b"\n");
            }
            sink.write(record.as_bytes());
        }
    }
    *emitted += 1;
}

impl JsonlEngine {
    fn new(options: &JsonlOptions, output: JsonlOutput) -> Self {
        JsonlEngine {
            sorted: options.sorted,
            output,
            pending: Vec::new(),
            record: String::new(),
            scratch: jcs::JsonCanonicalScratch::default(),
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

    fn process_line(&mut self, raw: &[u8], sink: &mut dyn Sink) -> Result<()> {
        self.line += 1;
        check_record_limit(self.line)?;
        canonicalize_record_into(raw, self.line, &mut self.record, &mut self.scratch)?;
        if self.sorted {
            self.records.push(self.record.clone());
        } else {
            emit_record(self.output, &mut self.emitted, &self.record, sink);
        }
        Ok(())
    }
}

impl StreamEngine for JsonlEngine {
    fn update(&mut self, chunk: &[u8], sink: &mut dyn Sink) -> Result<()> {
        let mut rest = chunk;
        while let Some(position) = rest.iter().position(|&byte| byte == b'\n') {
            let (segment, after) = rest.split_at(position);
            if self.pending.is_empty() {
                // The whole record lies inside this chunk: canonicalize
                // it straight from the input slice, no line copy.
                self.process_line(segment, sink)?;
            } else {
                self.push_pending(segment)?;
                let mut line = std::mem::take(&mut self.pending);
                let result = self.process_line(&line, sink);
                line.clear();
                self.pending = line;
                result?;
            }
            rest = &after[1..];
        }
        self.push_pending(rest)
    }

    fn finish(&mut self, sink: &mut dyn Sink) -> Result<()> {
        if !self.pending.is_empty() {
            let mut line = std::mem::take(&mut self.pending);
            let result = self.process_line(&line, sink);
            line.clear();
            self.pending = line;
            result?;
        }
        if self.sorted {
            let mut records = std::mem::take(&mut self.records);
            records.sort();
            for record in &records {
                emit_record(self.output, &mut self.emitted, record, sink);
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
