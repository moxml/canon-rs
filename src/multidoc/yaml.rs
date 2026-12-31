//! YAML multi-document stream canonicalization: every document of a
//! `---`-separated stream canonicalized by the single-document YAML
//! canonicalizer.

use std::io::{Read, Write};

use crate::error::Result;
use crate::stream::{canonicalize_stream_io, digest_stream_io, yaml_multidoc_engine};
use crate::util::{normalize_line_endings, sha256_hex};
use crate::{CanonicalStream, DigestStream};

/// The canonical form of every document of `input`, in stream order.
fn canonical_documents(input: &str) -> Result<Vec<String>> {
    let normalized = normalize_line_endings(input);
    let documents = crate::yaml::parse_documents(&normalized)?;
    Ok(documents.iter().map(crate::yaml::canonical_dump).collect())
}

/// Canonical YAML multi-document stream: the concatenation of every
/// document's single-document canonical form (each starts with `---`
/// and ends with `\n`). A document-less stream canonicalizes to `""`;
/// a one-document stream is byte-identical to
/// `canonical_form(Format::Yaml, input)`.
///
/// # Errors
///
/// Returns [`crate::Error::YamlParse`] for syntax errors,
/// [`crate::Error::YamlUnsupported`] for constructs outside the
/// supported YAML subset, and [`crate::Error::SizeLimitExceeded`]
/// (`kind: "multidoc_documents"`) past
/// [`crate::multidoc::MAX_DOCUMENTS`].
pub fn canonical_form(input: &str) -> Result<String> {
    let mut out = String::new();
    for document in canonical_documents(input)? {
        out.push_str(&document);
    }
    Ok(out)
}

/// Lowercase SHA-256 hex digest of the canonical YAML multi-document
/// stream.
///
/// # Errors
///
/// As [`canonical_form`].
pub fn canonical_digest(input: &str) -> Result<String> {
    Ok(sha256_hex(canonical_form(input)?.as_bytes()))
}

/// Per-document SHA-256 hex digests of each document's canonical form,
/// in stream order. For a one-document stream the single element
/// equals `canonical_digest(Format::Yaml, input)`.
///
/// # Errors
///
/// As [`canonical_form`].
pub fn digests(input: &str) -> Result<Vec<String>> {
    Ok(canonical_documents(input)?
        .iter()
        .map(|document| sha256_hex(document.as_bytes()))
        .collect())
}

/// True when two YAML multi-document streams are equivalent:
/// document-count-aware comparison — the same number of documents and
/// the same canonical form for each corresponding document.
///
/// # Errors
///
/// As [`canonical_form`] for either stream.
pub fn equivalent(first: &str, second: &str) -> Result<bool> {
    Ok(canonical_documents(first)? == canonical_documents(second)?)
}

/// Streams a YAML multi-document stream from `reader` and returns the
/// canonical digest (see [`canonical_digest`]). The yeptris event
/// recorder steps document-at-a-time, so memory is bounded by one
/// document plus one input chunk.
///
/// # Errors
///
/// As [`canonical_form`], plus [`crate::Error::Io`] when reading
/// fails.
pub fn digest_io<R: Read>(reader: R) -> Result<String> {
    let stream = DigestStream::from_engine(yaml_multidoc_engine()?);
    digest_stream_io(reader, stream)
}

/// Streams a YAML multi-document stream from `reader` to `writer`
/// producing the canonical stream (see [`canonical_form`]).
///
/// # Errors
///
/// As [`canonical_form`], plus [`crate::Error::Io`] when reading or
/// writing fails.
pub fn canonicalize_io<R: Read, W: Write>(reader: R, writer: W) -> Result<()> {
    let stream = CanonicalStream::from_engine(yaml_multidoc_engine()?);
    canonicalize_stream_io(reader, writer, stream)
}
