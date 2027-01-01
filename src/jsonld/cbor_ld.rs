//! CBOR-LD 1.0 hooks on [`crate::jsonld`]: thin delegates to
//! [`crate::cborld`] with default options (published registry snapshot,
//! no remote contexts; no network access).

use crate::error::Result;

/// Human-readable specification status.
pub const SPEC_STATUS: &str = crate::cborld::SPEC_STATUS;

/// True: the CBOR-LD 1.0 codec is available as [`crate::cborld`].
#[must_use]
pub const fn available() -> bool {
    true
}

/// Decodes a CBOR-LD payload to a JSON-LD document (compact JSON text)
/// with the default options.
///
/// # Errors
///
/// Returns [`crate::Error::CborLd`] for malformed payloads, registry
/// failures or remote contexts not supplied offline, and
/// [`crate::Error::SizeLimitExceeded`] past a hazard limit.
pub fn decode(input: &[u8]) -> Result<String> {
    crate::cborld::decode_json(input, &crate::cborld::CborldOptions::default())
}

/// Encodes a JSON-LD document into CBOR-LD bytes with the default
/// options (published registry entry 1).
///
/// # Errors
///
/// As [`crate::cborld::encode`].
pub fn encode(jsonld: &str) -> Result<Vec<u8>> {
    crate::cborld::encode(jsonld, &crate::cborld::CborldOptions::default())
}
