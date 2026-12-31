//! Agent-payload canonicalization helpers (moxml/canon#480).
//!
//! The 2026 agent-interop protocols sign RFC 8785 JCS preimages or
//! deterministic CBOR claims: A2A Agent Cards, MCP/VERNOT signed
//! messages, SCITT payload bindings, x402 payment receipts and C2PA
//! claims. This module is the Rust half of the cross-runtime helper
//! surface (`Canon::AgentPayload` in the Ruby gem):
//!
//! * [`jcs_preimage`] / [`jcs_preimage_bytes`] — the strict RFC 8785
//!   JCS preimage of a JSON payload, refusing non-I-JSON input
//!   (non-finite numbers, lone surrogates, duplicate object keys,
//!   invalid UTF-8, integers beyond 2^53). `-0.0` serializes as `0`;
//!   object keys sort by UTF-16 code units.
//! * [`digest`] — the lowercase SHA-256 hex digest of [`jcs_preimage`].
//! * [`cbor_canonical_form`] / [`cbor_digest`] — RFC 8949 Section
//!   4.2.1 deterministic CBOR bytes and their SHA-256 hex digest
//!   (delegating to [`crate::cbor`]).
//! * [`jws_signing_input`] / [`jws_signing_input_bytes`] — the RFC
//!   7515 Section 5.1 signing input over a JCS-canonicalized header and
//!   a JSON or raw-octet payload.
//! * [`jwk_thumbprint`] / [`jwk_thumbprint_preimage`] — the RFC 7638
//!   SHA-256 JWK thumbprint and its canonical JSON preimage.
//!
//! No cryptography beyond digesting is performed: signature creation
//! and verification stay with the caller.

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::json::JsonValue;
use crate::util::sha256_hex;
use crate::{cbor, jcs_canonicalize, jcs_serialize, parse_json};

/// Default digest algorithm name (SHA-256), matching Ruby
/// `Canon::AgentPayload::DEFAULT_DIGEST_ALGORITHM`.
pub const DEFAULT_DIGEST_ALGORITHM: &str = "sha256";

/// Required JWK members per `kty`, in RFC 7638 Section 3.2
/// lexicographic order (RFC 7518 for RSA/EC/oct, RFC 8037 Section 2
/// for OKP).
pub const JWK_REQUIRED_MEMBERS: &[(&str, &[&str])] = &[
    ("RSA", &["e", "kty", "n"]),
    ("EC", &["crv", "kty", "x", "y"]),
    ("OKP", &["crv", "kty", "x"]),
    ("oct", &["k", "kty"]),
];

/// The strict RFC 8785 JCS canonical preimage of a JSON payload.
///
/// # Errors
///
/// Returns [`Error::JsonParse`] for malformed JSON (including lone
/// surrogates), [`Error::JsonDuplicateKey`] for duplicate object keys,
/// [`Error::JcsNonFiniteNumber`] for non-finite numbers and
/// [`Error::JcsIntegerOutOfRange`] for integers beyond 2^53.
pub fn jcs_preimage(json: &str) -> Result<String> {
    jcs_canonicalize(json)
}

/// The strict RFC 8785 JCS canonical preimage of a UTF-8 JSON byte
/// slice. Invalid UTF-8 is refused with [`Error::JsonParse`] instead
/// of being reinterpreted.
///
/// # Errors
///
/// As [`jcs_preimage`], plus [`Error::JsonParse`] when `bytes` is not
/// valid UTF-8.
pub fn jcs_preimage_bytes(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| Error::JsonParse(format!("JSON text must be valid UTF-8: {error}")))?;
    jcs_preimage(text)
}

/// The lowercase SHA-256 hex digest of [`jcs_preimage`].
///
/// # Errors
///
/// As [`jcs_preimage`].
pub fn digest(json: &str) -> Result<String> {
    Ok(sha256_hex(jcs_preimage(json)?.as_bytes()))
}

/// The RFC 8949 Section 4.2.1 deterministic encoding of a CBOR claim
/// (delegates to [`cbor::canonical_form`]).
///
/// # Errors
///
/// As [`cbor::canonical_form`].
pub fn cbor_canonical_form(bytes: &[u8]) -> Result<Vec<u8>> {
    cbor::canonical_form(bytes)
}

/// The lowercase SHA-256 hex digest of [`cbor_canonical_form`]
/// (delegates to [`cbor::canonical_digest`]).
///
/// # Errors
///
/// As [`cbor::canonical_digest`].
pub fn cbor_digest(bytes: &[u8]) -> Result<String> {
    cbor::canonical_digest(bytes)
}

/// RFC 7515 Section 5.1 JWS signing input with a JSON payload:
/// `BASE64URL(UTF8(JCS(header))) || '.' || BASE64URL(UTF8(JCS(payload)))`.
/// Both arguments are JSON texts; the header must be a JSON object.
///
/// # Errors
///
/// Returns [`Error::JsonParse`] when the header is not a JSON object,
/// and the [`jcs_preimage`] refusals for either document.
pub fn jws_signing_input(header_json: &str, payload_json: &str) -> Result<String> {
    let header = jws_header_preimage(header_json)?;
    let payload = jcs_preimage(payload_json)?;
    Ok(format!(
        "{}.{}",
        base64url(header.as_bytes()),
        base64url(payload.as_bytes())
    ))
}

/// RFC 7515 Section 5.1 JWS signing input with raw payload octets:
/// `BASE64URL(UTF8(JCS(header))) || '.' || BASE64URL(payload)`.
///
/// # Errors
///
/// Returns [`Error::JsonParse`] when the header is not a JSON object,
/// and the [`jcs_preimage`] refusals for the header.
pub fn jws_signing_input_bytes(header_json: &str, payload: &[u8]) -> Result<String> {
    let header = jws_header_preimage(header_json)?;
    Ok(format!(
        "{}.{}",
        base64url(header.as_bytes()),
        base64url(payload)
    ))
}

/// The RFC 7638 Section 3 step-1 canonical JSON preimage of a JWK
/// thumbprint: the JCS object holding only the required members for
/// the key's `kty`.
///
/// # Errors
///
/// Returns [`Error::JsonParse`] for malformed JSON, a non-object JWK,
/// a missing `kty`, an unsupported `kty`, or a missing or non-string
/// required member; the JCS number refusals cannot arise from valid
/// JWK text.
pub fn jwk_thumbprint_preimage(jwk_json: &str) -> Result<String> {
    let jwk = parse_json(jwk_json)?;
    let members = thumbprint_members(&jwk)?;
    jcs_serialize(&members)
}

/// The RFC 7638 SHA-256 JWK thumbprint: the unpadded base64url digest
/// of [`jwk_thumbprint_preimage`].
///
/// # Errors
///
/// As [`jwk_thumbprint_preimage`].
pub fn jwk_thumbprint(jwk_json: &str) -> Result<String> {
    let preimage = jwk_thumbprint_preimage(jwk_json)?;
    let raw = Sha256::digest(preimage.as_bytes());
    Ok(base64url(&raw))
}

/// RFC 7515 Section 2 BASE64URL: base64url without padding.
#[must_use]
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(n & 63) as usize] as char);
    }
    match chunks.remainder() {
        [single] => {
            let n = u32::from(*single) << 16;
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        }
        [first, second] => {
            let n = (u32::from(*first) << 16) | (u32::from(*second) << 8);
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

fn jws_header_preimage(header_json: &str) -> Result<String> {
    let header = parse_json(header_json)?;
    if !matches!(&header, JsonValue::Object(_)) {
        return Err(Error::JsonParse(
            "JWS header must be a JSON object".to_string(),
        ));
    }
    jcs_serialize(&header)
}

fn thumbprint_members(jwk: &JsonValue) -> Result<JsonValue> {
    let JsonValue::Object(entries) = jwk else {
        return Err(Error::JsonParse("JWK must be a JSON object".to_string()));
    };
    let kty = match member(entries, "kty") {
        Some(JsonValue::String(value)) => value,
        Some(_) => {
            return Err(Error::JsonParse(
                "JWK member \"kty\" must be a string".to_string(),
            ))
        }
        None => {
            return Err(Error::JsonParse(
                "JWK member \"kty\" is required".to_string(),
            ))
        }
    };
    let Some((_, required)) = JWK_REQUIRED_MEMBERS.iter().find(|(name, _)| name == kty) else {
        return Err(Error::JsonParse(format!("Unsupported JWK kty: {kty:?}")));
    };
    let mut members = Vec::with_capacity(required.len());
    for name in *required {
        match member(entries, name) {
            Some(JsonValue::String(value)) if !value.is_empty() => {
                members.push(((*name).to_string(), JsonValue::String(value.clone())));
            }
            Some(_) => {
                return Err(Error::JsonParse(format!(
                    "JWK {kty} member {name:?} must be a non-empty string"
                )))
            }
            None => {
                return Err(Error::JsonParse(format!(
                    "JWK {kty} member {name:?} is required"
                )))
            }
        }
    }
    Ok(JsonValue::Object(members))
}

fn member<'a>(entries: &'a [(String, JsonValue)], name: &str) -> Option<&'a JsonValue> {
    entries
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc_4648_vectors_without_padding() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff], "-_8"),
        ];
        for (input, expected) in cases {
            assert_eq!(base64url(input), *expected);
        }
    }

    #[test]
    fn jcs_preimage_bytes_refuses_invalid_utf8() {
        let error = jcs_preimage_bytes(&[b'{', 0xff, b'}']).expect_err("invalid UTF-8");
        assert!(matches!(error, Error::JsonParse(_)));
        assert!(error.to_string().contains("UTF-8"));
        assert_eq!(
            jcs_preimage_bytes(br#"{"a":1}"#).expect("valid UTF-8"),
            r#"{"a":1}"#
        );
    }

    #[test]
    fn jwk_thumbprint_refuses_missing_members_and_unknown_kty() {
        assert!(jwk_thumbprint(r#"{"kty":"RSA","n":"AQAB"}"#).is_err());
        assert!(jwk_thumbprint(r#"{"kty":"WEIRD","x":"AQAB"}"#).is_err());
        assert!(jwk_thumbprint(r#"{"n":"AQAB"}"#).is_err());
        assert!(jwk_thumbprint(r#"["not","an","object"]"#).is_err());
    }

    #[test]
    fn jws_header_must_be_an_object() {
        assert!(jws_signing_input(r#"["not","an","object"]"#, r#"{"a":1}"#).is_err());
        assert!(jws_signing_input_bytes(r#"["not","an","object"]"#, b"x").is_err());
    }
}
