//! JWS (RFC 7515) helpers over JCS-canonicalized protected headers and
//! payloads (moxml/canon-rs#66).
//!
//! Extends [`crate::agent_payload::jws_signing_input`] with:
//!
//! * [`compact_signing_input`] / [`detached_signing_input`] — the
//!   RFC 7515 Section 5.1 signing input for a JSON object protected
//!   header and a raw or JCS-canonicalized payload. Detached JWS
//!   (RFC 7515 Appendix F, the A2A `AgentCardSignature` shape) signs the
//!   same input and transmits only the protected header and signature.
//! * [`sign`] / [`verify`] — JWS signature creation and verification
//!   through a pluggable [`Backend`], with an optional key resolver.
//!
//! Protected header JSON is canonicalized with RFC 8785 JCS when JSON is
//! supplied, so header bytes are deterministic. Signature values are
//! unpadded base64url (RFC 4648 Section 5).

use crate::data_integrity::multibase;
use crate::error::{Error, Result};
use crate::jcs_serialize;
use crate::json::{parse, JsonValue};
use crate::signing::{Backend, SignatureAlgorithm};

use super::jcs_preimage;

/// Callable resolving a verification key from the decoded protected
/// header (for example a `kid` to JWK lookup).
pub type HeaderKeyResolver<'a> = &'a dyn Fn(&JsonValue) -> Option<Vec<u8>>;

use super::{base64url, signing_error, signing_error_message};

/// Registry entry for a supported JWS algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmInfo {
    /// JWS `alg` header value (for example `"EdDSA"` or `"ES256"`).
    pub name: &'static str,
    /// Signature family (`eddsa`, `ecdsa`, `rsa`, `rsa_pss`).
    pub kind: &'static str,
    /// Canon algorithm backing the identifier.
    pub algorithm: SignatureAlgorithm,
}

/// Supported JWS algorithms (`alg` header values).
pub const ALGORITHMS: &[AlgorithmInfo] = &[
    AlgorithmInfo {
        name: "EdDSA",
        kind: "eddsa",
        algorithm: SignatureAlgorithm::Ed25519,
    },
    AlgorithmInfo {
        name: "ES256",
        kind: "ecdsa",
        algorithm: SignatureAlgorithm::Es256,
    },
    AlgorithmInfo {
        name: "ES384",
        kind: "ecdsa",
        algorithm: SignatureAlgorithm::Es384,
    },
    AlgorithmInfo {
        name: "ES512",
        kind: "ecdsa",
        algorithm: SignatureAlgorithm::Es512,
    },
    AlgorithmInfo {
        name: "RS256",
        kind: "rsa",
        algorithm: SignatureAlgorithm::Rs256,
    },
    AlgorithmInfo {
        name: "RS384",
        kind: "rsa",
        algorithm: SignatureAlgorithm::Rs384,
    },
    AlgorithmInfo {
        name: "RS512",
        kind: "rsa",
        algorithm: SignatureAlgorithm::Rs512,
    },
    AlgorithmInfo {
        name: "PS256",
        kind: "rsa_pss",
        algorithm: SignatureAlgorithm::Ps256,
    },
    AlgorithmInfo {
        name: "PS384",
        kind: "rsa_pss",
        algorithm: SignatureAlgorithm::Ps384,
    },
    AlgorithmInfo {
        name: "PS512",
        kind: "rsa_pss",
        algorithm: SignatureAlgorithm::Ps512,
    },
];

/// A signed JWS: the encoded protected header and the base64url
/// signature value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedJws {
    /// The base64url-encoded protected header.
    pub protected: String,
    /// The base64url-encoded signature.
    pub signature: String,
}

impl SignedJws {
    /// The `{"protected": ..., "signature": ...}` JSON text (JCS key
    /// order).
    ///
    /// # Errors
    ///
    /// Returns an encoding error when the strings cannot be serialized
    /// (they always can).
    pub fn to_json(&self) -> Result<String> {
        jcs_serialize(&JsonValue::Object(vec![
            (
                "protected".to_string(),
                JsonValue::String(self.protected.clone()),
            ),
            (
                "signature".to_string(),
                JsonValue::String(self.signature.clone()),
            ),
        ]))
    }
}

/// The supported JWS algorithm names.
#[must_use]
pub fn supported_algorithms() -> Vec<&'static str> {
    ALGORITHMS.iter().map(|entry| entry.name).collect()
}

/// Registry information for a JWS algorithm name.
///
/// # Errors
///
/// Returns [`Error::AgentPayloadSigning`] with reason
/// `unsupported_jws_algorithm` for an unknown algorithm.
pub fn algorithm_info(alg: &str) -> Result<&'static AlgorithmInfo> {
    ALGORITHMS
        .iter()
        .find(|entry| entry.name == alg)
        .ok_or_else(|| {
            signing_error(
                "unsupported_jws_algorithm",
                format!("unsupported JWS algorithm: {alg:?}"),
            )
        })
}

/// Encodes a protected header JSON object as
/// `base64url(JCS(header))`.
///
/// # Errors
///
/// Returns [`Error::AgentPayloadSigning`] with reason `invalid_jws_header`
/// for malformed JSON, a non-object header or a JCS refusal.
pub fn encode_protected_header(header_json: &str) -> Result<String> {
    let header = parse(header_json).map_err(|err| {
        signing_error(
            "invalid_jws_header",
            format!(
                "invalid JWS protected header: {}",
                signing_error_message(&err)
            ),
        )
    })?;
    if !matches!(header, JsonValue::Object(_)) {
        return Err(signing_error(
            "invalid_jws_header",
            "JWS protected header must be a JSON object",
        ));
    }
    let canonical = jcs_serialize(&header).map_err(|err| {
        signing_error(
            "invalid_jws_header",
            format!(
                "invalid JWS protected header: {}",
                signing_error_message(&err)
            ),
        )
    })?;
    Ok(base64url(canonical.as_bytes()))
}

/// Decodes a base64url-encoded protected header into its JSON object.
///
/// # Errors
///
/// Returns [`Error::AgentPayloadSigning`] with reason `invalid_jws_header`
/// when the encoding is not canonical base64url, the JSON is malformed
/// or has duplicate keys, or the value is not an object.
pub fn decode_protected_header(encoded: &str) -> Result<JsonValue> {
    let bytes = multibase::decode_base64url_strict(encoded).ok_or_else(|| {
        signing_error(
            "invalid_jws_header",
            "JWS protected header is not canonical base64url",
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|err| {
        signing_error(
            "invalid_jws_header",
            format!("invalid JWS protected header: {err}"),
        )
    })?;
    let header = parse(&text).map_err(|err| {
        signing_error(
            "invalid_jws_header",
            format!(
                "invalid JWS protected header: {}",
                signing_error_message(&err)
            ),
        )
    })?;
    if !matches!(header, JsonValue::Object(_)) {
        return Err(signing_error(
            "invalid_jws_header",
            "JWS protected header must be a JSON object",
        ));
    }
    Ok(header)
}

/// RFC 7515 Section 5.1 JWS signing input with a protected header JSON
/// object and a JSON payload object: the protected header is
/// JCS-canonicalized and the payload is JCS-canonicalized.
///
/// # Errors
///
/// As [`encode_protected_header`] and the JCS payload refusals.
pub fn compact_signing_input(header_json: &str, payload_json: &str) -> Result<String> {
    let encoded = encode_protected_header(header_json)?;
    let payload = jcs_preimage(payload_json)?;
    Ok(format!("{}.{}", encoded, base64url(payload.as_bytes())))
}

/// RFC 7515 Section 5.1 JWS signing input with a protected header JSON
/// object and raw payload octets.
///
/// # Errors
///
/// As [`encode_protected_header`].
pub fn compact_signing_input_bytes(header_json: &str, payload: &[u8]) -> Result<String> {
    let encoded = encode_protected_header(header_json)?;
    Ok(format!("{}.{}", encoded, base64url(payload)))
}

/// Detached JWS signing input (RFC 7515 Appendix F): the detached
/// serialization omits the payload segment, but the signing input is
/// the same protected-header/payload concatenation as the compact form.
///
/// # Errors
///
/// As [`compact_signing_input`].
pub fn detached_signing_input(header_json: &str, payload_json: &str) -> Result<String> {
    compact_signing_input(header_json, payload_json)
}

/// Detached JWS signing input with raw payload octets.
///
/// # Errors
///
/// As [`compact_signing_input_bytes`].
pub fn detached_signing_input_bytes(header_json: &str, payload: &[u8]) -> Result<String> {
    compact_signing_input_bytes(header_json, payload)
}

/// RFC 7515 Section 5.1 signing input for an already-encoded protected
/// header (canonical base64url) and a JSON payload object.
///
/// # Errors
///
/// Returns [`Error::AgentPayloadSigning`] with reason `invalid_jws_header`
/// when the protected header is not canonical base64url.
pub fn signing_input_encoded(encoded_header: &str, payload_json: &str) -> Result<String> {
    validate_encoded_header(encoded_header)?;
    let payload = jcs_preimage(payload_json)?;
    Ok(format!(
        "{}.{}",
        encoded_header,
        base64url(payload.as_bytes())
    ))
}

/// RFC 7515 Section 5.1 signing input for an already-encoded protected
/// header and raw payload octets.
///
/// # Errors
///
/// As [`signing_input_encoded`] (apart from the payload).
pub fn signing_input_encoded_bytes(encoded_header: &str, payload: &[u8]) -> Result<String> {
    validate_encoded_header(encoded_header)?;
    Ok(format!("{}.{}", encoded_header, base64url(payload)))
}

/// Signs a JWS signing input over a JCS-canonicalized JSON payload.
///
/// # Errors
///
/// Returns [`Error::AgentPayloadSigning`] for an invalid header, a
/// missing/unsupported/mismatched `alg` or a backend signing failure.
pub fn sign(
    header_json: &str,
    payload_json: &str,
    private_key: &[u8],
    backend: &dyn Backend,
    expected_alg: Option<&str>,
) -> Result<SignedJws> {
    let header = parse_header_object(header_json)?;
    let info = resolve_algorithm(&header, expected_alg)?;
    let encoded = encode_protected_header(header_json)?;
    let payload = jcs_preimage(payload_json)?;
    let data = format!("{}.{}", encoded, base64url(payload.as_bytes()));
    let signature = backend
        .sign(info.algorithm, data.as_bytes(), private_key)
        .map_err(|err| crypto_error("JWS signing failed", err))?;
    Ok(SignedJws {
        protected: encoded,
        signature: base64url(&signature),
    })
}

/// Signs a JWS signing input over raw payload octets.
///
/// # Errors
///
/// As [`sign`].
pub fn sign_bytes(
    header_json: &str,
    payload: &[u8],
    private_key: &[u8],
    backend: &dyn Backend,
    expected_alg: Option<&str>,
) -> Result<SignedJws> {
    let header = parse_header_object(header_json)?;
    let info = resolve_algorithm(&header, expected_alg)?;
    let encoded = encode_protected_header(header_json)?;
    let data = format!("{}.{}", encoded, base64url(payload));
    let signature = backend
        .sign(info.algorithm, data.as_bytes(), private_key)
        .map_err(|err| crypto_error("JWS signing failed", err))?;
    Ok(SignedJws {
        protected: encoded,
        signature: base64url(&signature),
    })
}

/// Verifies a JWS signature over a JSON payload object.
///
/// `encoded_header` is the base64url protected header as transmitted.
///
/// # Errors
///
/// Returns [`Error::AgentPayloadSigning`] for an invalid header,
/// unsupported algorithm, non-canonical signature encoding, missing key
/// or backend failure; a mismatched signature returns `Ok(false)`.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    encoded_header: &str,
    payload_json: &str,
    signature: &str,
    public_key: Option<&[u8]>,
    key_resolver: Option<HeaderKeyResolver<'_>>,
    backend: &dyn Backend,
    expected_alg: Option<&str>,
) -> Result<bool> {
    let header = decode_protected_header(encoded_header)?;
    let info = resolve_algorithm(&header, expected_alg)?;
    let payload = jcs_preimage(payload_json)?;
    let data = format!("{}.{}", encoded_header, base64url(payload.as_bytes()));
    verify_data(
        &header,
        info,
        &data,
        signature,
        public_key,
        key_resolver,
        backend,
    )
}

/// Verifies a JWS signature over raw payload octets.
///
/// # Errors
///
/// As [`verify`].
#[allow(clippy::too_many_arguments)]
pub fn verify_bytes(
    encoded_header: &str,
    payload: &[u8],
    signature: &str,
    public_key: Option<&[u8]>,
    key_resolver: Option<HeaderKeyResolver<'_>>,
    backend: &dyn Backend,
    expected_alg: Option<&str>,
) -> Result<bool> {
    let header = decode_protected_header(encoded_header)?;
    let info = resolve_algorithm(&header, expected_alg)?;
    let data = format!("{}.{}", encoded_header, base64url(payload));
    verify_data(
        &header,
        info,
        &data,
        signature,
        public_key,
        key_resolver,
        backend,
    )
}

fn verify_data(
    header: &JsonValue,
    info: &AlgorithmInfo,
    data: &str,
    signature: &str,
    public_key: Option<&[u8]>,
    key_resolver: Option<HeaderKeyResolver<'_>>,
    backend: &dyn Backend,
) -> Result<bool> {
    let signature_bytes = multibase::decode_base64url_strict(signature).ok_or_else(|| {
        signing_error("invalid_input", "JWS signature is not canonical base64url")
    })?;
    let key = if let Some(key) = public_key {
        Some(key.to_vec())
    } else if let Some(resolver) = key_resolver {
        resolver(header)
    } else {
        None
    };
    let Some(key) = key else {
        return Err(signing_error(
            "missing_key",
            "no verification key: pass public_key: or key_resolver:",
        ));
    };
    backend
        .verify(info.algorithm, data.as_bytes(), &signature_bytes, &key)
        .map_err(|err| crypto_error("JWS verification failed", err))
}

fn validate_encoded_header(encoded_header: &str) -> Result<()> {
    if multibase::decode_base64url_strict(encoded_header).is_none() {
        return Err(signing_error(
            "invalid_jws_header",
            "JWS protected header is not canonical base64url",
        ));
    }
    Ok(())
}

fn parse_header_object(header_json: &str) -> Result<JsonValue> {
    let header = parse(header_json).map_err(|err| {
        signing_error(
            "invalid_jws_header",
            format!(
                "invalid JWS protected header: {}",
                signing_error_message(&err)
            ),
        )
    })?;
    if !matches!(header, JsonValue::Object(_)) {
        return Err(signing_error(
            "invalid_jws_header",
            "JWS protected header must be a JSON object",
        ));
    }
    Ok(header)
}

fn resolve_algorithm(header: &JsonValue, expected: Option<&str>) -> Result<&'static AlgorithmInfo> {
    let header_alg = match header.get("alg") {
        None | Some(JsonValue::Null) => {
            return Err(signing_error(
                "invalid_jws_header",
                "JWS protected header has no alg",
            ))
        }
        Some(JsonValue::String(alg)) => alg.as_str(),
        Some(_) => {
            return Err(signing_error(
                "invalid_jws_header",
                "JWS protected header alg must be a String",
            ))
        }
    };
    if let Some(expected) = expected {
        if expected != header_alg {
            return Err(signing_error(
                "invalid_jws_header",
                format!("alg {expected:?} does not match protected header alg {header_alg:?}"),
            ));
        }
    }
    algorithm_info(header_alg)
}

fn crypto_error(context: &str, backend_error: Error) -> Error {
    if backend_error.reason().is_some() {
        return backend_error;
    }
    signing_error("crypto_error", format!("{context}: {backend_error}"))
}
