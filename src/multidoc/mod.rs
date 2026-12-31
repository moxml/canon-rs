//! Multi-document stream canonicalization: YAML multi-document streams
//! (`---` separated) and JSON Lines / NDJSON (moxml/canon#447).
//!
//! Neither stream is a new format: every document (or record) is
//! canonicalized by the existing single-document canonicalizer
//! ([`crate::canonical_form`]), and the stream canonical form is the
//! deterministic framing of those canonical documents.
//!
//! # YAML multi-document streams
//!
//! The input is parsed on the `yeptris` DOM with the same document
//! boundaries as Ruby `Psych.parse_stream`:
//!
//! * a document-less stream (empty, whitespace-only, or comments only)
//!   yields **zero** documents and the empty canonical stream (`""`);
//! * a bare `---` (or `...`-terminated empty document) is one null
//!   document (`--- \n`);
//! * a trailing `---` opens one more null document;
//! * every document is canonicalized with the single-document YAML
//!   canonicalizer (key sort + Psych-compatible bytes), whose output
//!   already starts with `---` and ends with `\n`.
//!
//! The canonical stream is the concatenation of the per-document
//! canonical forms, so a one-document stream is byte-identical to
//! `canonical_form(Format::Yaml, input)`.
//! Document-end markers (`...`) are input syntax only and never appear
//! in the canonical stream.
//!
//! * [`yaml_multidoc_canonical_form`] — the canonical stream.
//! * [`yaml_multidoc_canonical_digest`] — SHA-256 hex of the canonical
//!   stream bytes.
//! * [`yaml_multidoc_digests`] — SHA-256 hex of each document's
//!   canonical form, in stream order (for one document, equal to
//!   `canonical_digest(Format::Yaml, input)`).
//! * [`yaml_multidoc_equivalent`] — document-count-aware equivalence:
//!   true when both streams have the same number of documents and each
//!   corresponding document has the same canonical form. A stream with
//!   two documents is never equivalent to a stream with one document,
//!   even when the concatenated texts match.
//! * [`yaml_multidoc_canonicalize_io`] / [`yaml_multidoc_digest_io`] —
//!   the same bytes/digest read from a `std::io::Read` in bounded chunks.
//!   The yeptris event recorder steps document-at-a-time, so memory is
//!   bounded by one document plus one input chunk.
//!
//! # JSON Lines (NDJSON)
//!
//! Every line is one RFC 8259 JSON text, canonicalized with RFC 8785
//! JCS (`canonical_form(Format::Json, line)`):
//!
//! * Lines are separated by `\n`; a `\r\n` line ending is accepted and
//!   normalized to `\n`. A trailing `\n` terminates the last record
//!   (it does not open an empty record).
//! * The canonical form is one canonical JSON value per line, each
//!   terminated with `\n` (`""` for zero records).
//! * The canonical digest is SHA-256 hex over the canonical records
//!   joined by `\n` **without** the final line terminator. This makes
//!   a one-record stream's digest equal to
//!   `canonical_digest(Format::Json, record)`, and makes the digest
//!   independent of whether the input ends with a newline. For zero
//!   records the digest is SHA-256 of the empty input.
//! * [`jsonl_digests`] returns the per-record SHA-256 hex digests (of
//!   each canonical JSON record, no newline) in canonical order.
//! * Order-sensitive by default: record order is significant for the
//!   canonical form, digest and equivalence. `JsonlOptions::sorted`
//!   selects the sorted-set dataset mode: canonical records are sorted
//!   bytewise before emission/hashing/comparison, so two streams with
//!   the same records in a different order are equivalent (a sorted
//!   multiset — duplicate records are preserved).
//! * A blank line is not a JSON record and is refused
//!   ([`crate::Error::JsonlParse`] carrying the 1-based line number).
//! * [`jsonl_canonicalize_io`] / [`jsonl_digest_io`] read from a
//!   `std::io::Read` one line at a time: order-sensitive mode is
//!   bounded by the longest record; sorted mode buffers all canonical
//!   records to sort them.
//!
//! # Hazard limits
//!
//! * A YAML stream with more than [`MAX_DOCUMENTS`] (1,000,000)
//!   documents is refused with [`crate::Error::SizeLimitExceeded`]
//!   (`kind: "multidoc_documents"`).
//! * A JSON Lines stream with more than [`MAX_RECORDS`] (1,000,000)
//!   records is refused with `kind: "jsonl_lines"`.
//! * The streaming JSON Lines reader refuses a record longer than
//!   [`MAX_RECORD_BYTES`] (64 MiB) with `kind: "jsonl_record_bytes"`.

mod jsonl;
#[cfg(not(target_arch = "wasm32"))]
mod yaml;

pub use jsonl::{
    canonical_digest as jsonl_canonical_digest,
    canonical_digest_with as jsonl_canonical_digest_with, canonical_form as jsonl_canonical_form,
    canonical_form_with as jsonl_canonical_form_with, canonicalize_io as jsonl_canonicalize_io,
    canonicalize_io_with as jsonl_canonicalize_io_with, digest_io as jsonl_digest_io,
    digest_io_with as jsonl_digest_io_with, digests as jsonl_digests,
    digests_with as jsonl_digests_with, equivalent as jsonl_equivalent,
    equivalent_with as jsonl_equivalent_with, JsonlOptions,
};

/// Maximum number of documents accepted in one YAML multi-document
/// stream (`Error::SizeLimitExceeded` kind `"multidoc_documents"`).
pub const MAX_DOCUMENTS: usize = 1_000_000;

/// Maximum number of records accepted in one JSON Lines stream
/// (`Error::SizeLimitExceeded` kind `"jsonl_lines"`).
pub const MAX_RECORDS: usize = 1_000_000;

/// Maximum byte length of one JSON Lines record accepted by the
/// streaming reader (`Error::SizeLimitExceeded` kind
/// `"jsonl_record_bytes"`).
pub const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;

#[cfg(not(target_arch = "wasm32"))]
pub use yaml::{
    canonical_digest as yaml_multidoc_canonical_digest,
    canonical_form as yaml_multidoc_canonical_form,
    canonicalize_io as yaml_multidoc_canonicalize_io, digest_io as yaml_multidoc_digest_io,
    digests as yaml_multidoc_digests, equivalent as yaml_multidoc_equivalent,
};

/// YAML is not available in the wasm bundle (the yeptris engine has no
/// freestanding wasm build): every YAML multi-document surface refuses
/// explicitly, like every other YAML surface.
#[cfg(target_arch = "wasm32")]
pub fn yaml_multidoc_canonical_form(_input: &str) -> crate::Result<String> {
    Err(crate::yaml_unavailable_in_wasm())
}

/// YAML is not available in the wasm bundle.
#[cfg(target_arch = "wasm32")]
pub fn yaml_multidoc_canonical_digest(_input: &str) -> crate::Result<String> {
    Err(crate::yaml_unavailable_in_wasm())
}

/// YAML is not available in the wasm bundle.
#[cfg(target_arch = "wasm32")]
pub fn yaml_multidoc_digests(_input: &str) -> crate::Result<Vec<String>> {
    Err(crate::yaml_unavailable_in_wasm())
}

/// YAML is not available in the wasm bundle.
#[cfg(target_arch = "wasm32")]
pub fn yaml_multidoc_equivalent(_first: &str, _second: &str) -> crate::Result<bool> {
    Err(crate::yaml_unavailable_in_wasm())
}

/// YAML is not available in the wasm bundle.
#[cfg(target_arch = "wasm32")]
pub fn yaml_multidoc_digest_io<R: std::io::Read>(_reader: R) -> crate::Result<String> {
    Err(crate::yaml_unavailable_in_wasm())
}

/// YAML is not available in the wasm bundle.
#[cfg(target_arch = "wasm32")]
pub fn yaml_multidoc_canonicalize_io<R: std::io::Read, W: std::io::Write>(
    _reader: R,
    _writer: W,
) -> crate::Result<()> {
    Err(crate::yaml_unavailable_in_wasm())
}
