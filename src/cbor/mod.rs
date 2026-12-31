//! Deterministic CBOR (RFC 8949 Section 4.2.1, "Core Deterministic
//! Encoding Requirements"): canonical form, canonical digest, strict
//! deterministic validation and data-model equivalence/diff for the
//! binary CBOR format (moxml/canon#445).
//!
//! # Supported surface
//!
//! * [`canonical_form`] (`canonical_form(&[u8]) -> Result<Vec<u8>>`) —
//!   parse any well-formed CBOR (definite or indefinite length, preferred
//!   or non-preferred serialization) and re-encode it deterministically.
//! * [`canonical_digest`] — lowercase SHA-256 hex of the canonical bytes.
//! * [`equivalent`] — true when the two documents share one canonical
//!   form: maps compare key-order-insensitively, all NaNs are equal,
//!   `-0.0` and `+0.0` are distinct, integers and floats are different
//!   types.
//! * [`diff`] — structured [`CborDiffResult`] over the data model.
//! * [`parse`] / [`parse_strict`] / [`encode_deterministic`] — the
//!   decoder, the deterministic validator and the encoder.
//!
//! # Deterministic encoding rules (RFC 8949 Section 4.2.1)
//!
//! * **Preferred serialization**: arguments for integers, lengths in
//!   major types 2 through 5, and tags use the shortest form (0..=23 in
//!   the initial byte, then uint8 / uint16 / uint32 / uint64 only when
//!   the value does not fit the shorter form).
//! * **Definite lengths only**: indefinite-length input is accepted by
//!   [`parse`] and normalized by [`canonical_form`] (a chunked string is
//!   one definite-length string; an indefinite-length array or map is
//!   re-encoded with its item count). [`parse_strict`] refuses
//!   indefinite-length input.
//! * **Map key order**: keys are sorted in the bytewise lexicographic
//!   order of their deterministic encodings; duplicate keys (identical
//!   deterministic key bytes) are refused with
//!   [`crate::Error::CborDuplicateKey`].
//! * **Floating-point**: the shortest of binary16, binary32 and binary64
//!   that preserves the value bit-for-bit (`-0.0` stays negative and is
//!   distinct from `+0.0`; infinities become binary16); every NaN is the
//!   canonical half-precision quiet NaN `0xf9 7e00`.
//! * **Simple values**: `0..=19` in the initial byte (`0xe0..`),
//!   `false`/`true`/`null`/`undefined` as `0xf4..0xf7`, `32..=255` as
//!   `0xf8 <byte>`; the reserved range `24..=31` is refused.
//! * **Text strings** must be valid UTF-8 (each chunk of an
//!   indefinite-length text string is validated on its own).
//! * **Tags** are preserved, with the shortest tag-number argument
//!   encoding.
//!
//! # Hazard limits
//!
//! Nesting deeper than [`MAX_DEPTH`] (128) and documents with more than
//! [`MAX_NODES`] (1,000,000) data items are refused with
//! [`crate::Error::SizeLimitExceeded`] (`kind: "cbor_depth"` /
//! `"cbor_nodes"`), so neither the recursive decoder nor the encoder can
//! be driven into stack exhaustion by hostile input.
//!
//! # Idempotence
//!
//! `canonical_form(canonical_form(x)) == canonical_form(x)` for every
//! valid CBOR `x`: the canonical output is itself deterministic, so
//! [`parse_strict`] accepts it and [`encode_deterministic`] reproduces
//! it byte-for-byte.

mod compare;
mod decoder;
mod encoder;
mod value;

pub use compare::{CborDiffResult, CborDifference, CborDifferenceKind};
pub use decoder::{parse, parse_strict};
pub use encoder::encode_deterministic;
pub use value::CborValue;

use crate::error::Result;

/// Maximum nesting depth of arrays, maps and tags accepted by the
/// decoder and the encoder.
pub const MAX_DEPTH: usize = 128;

/// Maximum number of data items accepted in one document.
pub const MAX_NODES: usize = 1_000_000;

/// Returns the RFC 8949 Section 4.2.1 deterministic encoding of any
/// well-formed CBOR input.
///
/// # Errors
///
/// Returns [`crate::Error::CborParse`] / [`crate::Error::CborDuplicateKey`] for
/// malformed input, [`crate::Error::CborEncode`] for a model the encoder
/// refuses, and [`crate::Error::SizeLimitExceeded`] past [`MAX_DEPTH`] or
/// [`MAX_NODES`].
pub fn canonical_form(input: &[u8]) -> Result<Vec<u8>> {
    let value = parse(input)?;
    encode_deterministic(&value)
}

/// Lowercase SHA-256 hex digest of the deterministic encoding of `input`.
///
/// # Errors
///
/// As [`canonical_form`].
pub fn canonical_digest(input: &[u8]) -> Result<String> {
    Ok(crate::util::sha256_hex(&canonical_form(input)?))
}

/// True when two CBOR documents are equivalent: they have the same
/// decoded data model and therefore the same canonical form.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed CBOR input.
pub fn equivalent(first: &[u8], second: &[u8]) -> Result<bool> {
    compare::equivalent(first, second)
}

/// Structured comparison of two CBOR documents over the data model.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed CBOR input.
pub fn diff(first: &[u8], second: &[u8]) -> Result<CborDiffResult> {
    compare::diff(first, second)
}
