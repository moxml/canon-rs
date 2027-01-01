//! A2A `signed-receipts/v1` (draft 0.3) receipt helpers
//! (moxml/canon-rs#66).
//!
//! A receipt is a JSON object carrying `content_id` (lowercase hex
//! SHA-256 of the RFC 8785 JCS canonical bytes of the receipt with
//! `content_id` and `signature` removed) and a `signature` member
//! (`alg`, `kid`, `signer_public_key`, `sig`). The signature covers the
//! JCS canonical bytes of the receipt with `signature` removed, so
//! `content_id` is signed as well.
//!
//! Verification returns exactly one of three results, in this order:
//! well-formed → integrity (`content_id` and signature) → key trust
//! (DID `did:web` document or trusted public key list). A failed DID
//! resolution after integrity holds is `UNVERIFIABLE_KEY`, never
//! `VALID`.

use std::collections::BTreeMap;

use crate::data_integrity::multibase;
use crate::error::Result;
use crate::jcs_serialize;
use crate::json::{parse, JsonValue};
use crate::signing::{Backend, SignatureAlgorithm};
use crate::util::sha256_hex;

use super::jcs_preimage;

use super::{signing_error, signing_error_message};

/// Callable resolving a DID document JSON text from a DID string.
pub type DidResolver<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Receipt schema identifier.
pub const SCHEMA: &str = "a2a.signed-receipt/0.1";

/// Ed25519 receipt algorithm name.
pub const ED25519_ALG: &str = "Ed25519";
/// ML-DSA-65 receipt algorithm name.
pub const MLDSA65_ALG: &str = "ML-DSA-65";

/// The three-result verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultCode {
    /// The receipt is authentic and the signer key is trusted/resolved.
    Valid,
    /// The receipt is malformed, tampered, or the key is untrusted.
    Invalid,
    /// Integrity holds but the signer key could not be resolved.
    UnverifiableKey,
}

impl ResultCode {
    /// The wire code (`VALID`, `INVALID` or `UNVERIFIABLE_KEY`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            ResultCode::Valid => "VALID",
            ResultCode::Invalid => "INVALID",
            ResultCode::UnverifiableKey => "UNVERIFIABLE_KEY",
        }
    }

    /// The lowercase name (`valid`, `invalid` or `unverifiable_key`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ResultCode::Valid => "valid",
            ResultCode::Invalid => "invalid",
            ResultCode::UnverifiableKey => "unverifiable_key",
        }
    }
}

/// Outcome of [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    /// The result code.
    pub result: ResultCode,
    /// The machine-readable reason category.
    pub reason: Option<String>,
}

impl VerificationResult {
    fn new(result: ResultCode, reason: &str) -> Self {
        VerificationResult {
            result,
            reason: Some(reason.to_string()),
        }
    }

    fn invalid_result(reason: &str) -> Self {
        VerificationResult {
            result: ResultCode::Invalid,
            reason: Some(reason.to_string()),
        }
    }

    /// True when the result is `VALID`.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.result == ResultCode::Valid
    }

    /// True when the result is `INVALID`.
    #[must_use]
    pub fn invalid(&self) -> bool {
        self.result == ResultCode::Invalid
    }

    /// True when the result is `UNVERIFIABLE_KEY`.
    #[must_use]
    pub fn unverifiable_key(&self) -> bool {
        self.result == ResultCode::UnverifiableKey
    }

    /// The wire code (`VALID`, `INVALID` or `UNVERIFIABLE_KEY`).
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.result.code()
    }

    /// The failure reason category.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Hex,
    Base64,
}

/// Lowercase hex SHA-256 of the canonical receipt bytes with
/// `content_id` and `signature` removed.
///
/// # Errors
///
/// Returns [`crate::Error`] when the receipt is not a JSON object or a
/// JCS refusal occurs.
pub fn content_id(receipt_json: &str) -> Result<String> {
    let receipt = parse_receipt(receipt_json)?;
    content_id_value(&receipt)
}

/// The JCS canonical bytes covered by `signature.sig`: the receipt with
/// `signature` removed (so `content_id` is covered).
///
/// # Errors
///
/// As [`content_id`].
pub fn signature_preimage(receipt_json: &str) -> Result<String> {
    let receipt = parse_receipt(receipt_json)?;
    let body = remove_member(&receipt, "signature");
    jcs_preimage(&jcs_serialize(&body)?)
}

/// Signs a receipt, returning a new receipt JSON object carrying
/// `content_id` and `signature`.
///
/// `signer_public_key` is the explicit key encoding (`hex` for Ed25519,
/// standard base64 for ML-DSA-65); when omitted it is derived from the
/// private key through [`Backend::public_key`].
///
/// # Errors
///
/// Returns [`crate::Error`] for an invalid receipt, an unsupported
/// algorithm, a malformed signer public key or a backend failure.
pub fn sign(
    receipt_json: &str,
    private_key: &[u8],
    kid: &str,
    signer_public_key: Option<&str>,
    alg: &str,
    backend: &dyn Backend,
) -> Result<String> {
    let receipt = parse_receipt(receipt_json)?;
    let body = remove_member(&remove_member(&receipt, "content_id"), "signature");
    let cid = sha256_hex(jcs_serialize(&body)?.as_bytes());
    let mut unsigned = body;
    set_member(&mut unsigned, "content_id", JsonValue::String(cid));
    let preimage = jcs_serialize(&unsigned)?;
    let (algorithm, encoding) = algorithm_info(alg)?;
    let public_bytes = match signer_public_key {
        Some(encoded) => decode_public_key(encoded, encoding, algorithm)?,
        None => backend
            .public_key(algorithm, private_key)
            .map_err(|err| crypto_error("cannot derive signer public key", err))?,
    };
    let signature = backend
        .sign(algorithm, preimage.as_bytes(), private_key)
        .map_err(|err| crypto_error("receipt signing failed", err))?;
    let signature_object = JsonValue::Object(vec![
        ("alg".to_string(), JsonValue::String(alg.to_string())),
        ("kid".to_string(), JsonValue::String(kid.to_string())),
        (
            "signer_public_key".to_string(),
            JsonValue::String(encode_key(&public_bytes, encoding)),
        ),
        (
            "sig".to_string(),
            JsonValue::String(encode_key(&signature, encoding)),
        ),
    ]);
    set_member(&mut unsigned, "signature", signature_object);
    jcs_serialize(&unsigned)
}

/// Verifies a receipt.
///
/// * `did_documents` maps `did:web:` DIDs to their DID document JSON
///   text for offline resolution.
/// * `trusted_public_keys` is the trust list for the ML-DSA-65 interop
///   profile (standard base64 public keys); an empty or `None` list is
///   unresolvable.
/// * `resolver` is an optional explicit DID resolver taking the DID
///   string and returning a DID document JSON text.
#[must_use]
pub fn verify(
    receipt_json: &str,
    did_documents: &BTreeMap<String, String>,
    trusted_public_keys: Option<&[String]>,
    resolver: Option<DidResolver<'_>>,
    backend: &dyn Backend,
) -> VerificationResult {
    match verify_inner(
        receipt_json,
        did_documents,
        trusted_public_keys,
        resolver,
        backend,
    ) {
        Ok(result) => result,
        Err(_) => VerificationResult::invalid_result("malformed"),
    }
}

fn verify_inner(
    receipt_json: &str,
    did_documents: &BTreeMap<String, String>,
    trusted_public_keys: Option<&[String]>,
    resolver: Option<DidResolver<'_>>,
    backend: &dyn Backend,
) -> Result<VerificationResult> {
    let parsed = match parse(receipt_json) {
        Ok(value @ JsonValue::Object(_)) => value,
        _ => return Ok(VerificationResult::invalid_result("malformed")),
    };
    let Some(structure) = well_formed(&parsed) else {
        return Ok(VerificationResult::invalid_result("malformed"));
    };
    let (alg, signer_key_bytes, sig_bytes, signature_object) = structure;

    let expected_cid = content_id_value(&parsed)?;
    match parsed.get("content_id") {
        Some(JsonValue::String(content_id)) if *content_id == expected_cid => {}
        _ => return Ok(VerificationResult::invalid_result("content_id_mismatch")),
    }
    let unsigned = remove_member(&parsed, "signature");
    let preimage = jcs_preimage(&jcs_serialize(&unsigned)?)?;
    let (algorithm, _) = algorithm_info(&alg)?;
    let verified = backend
        .verify(
            algorithm,
            preimage.as_bytes(),
            &sig_bytes,
            &signer_key_bytes,
        )
        .unwrap_or(false);
    if !verified {
        return Ok(VerificationResult::invalid_result("bad_signature"));
    }
    if alg == MLDSA65_ALG {
        return Ok(verify_mldsa65_trust(signer_key_bytes, trusted_public_keys));
    }
    Ok(verify_ed25519_key(
        &signature_object,
        &signer_key_bytes,
        did_documents,
        resolver,
    ))
}

fn verify_mldsa65_trust(
    signer_key_bytes: Vec<u8>,
    trusted_keys: Option<&[String]>,
) -> VerificationResult {
    let Some(trusted_keys) = trusted_keys.filter(|keys| !keys.is_empty()) else {
        return VerificationResult::new(ResultCode::UnverifiableKey, "did_unresolvable");
    };
    let trusted = trusted_keys.iter().any(|encoded| {
        multibase::base64_decode(encoded)
            .map(|bytes| bytes == signer_key_bytes)
            .unwrap_or(false)
    });
    if trusted {
        VerificationResult::new(ResultCode::Valid, "key_resolved")
    } else {
        VerificationResult::invalid_result("key_not_in_did_document")
    }
}

fn verify_ed25519_key(
    signature: &JsonValue,
    signer_key_bytes: &[u8],
    did_documents: &BTreeMap<String, String>,
    resolver: Option<DidResolver<'_>>,
) -> VerificationResult {
    let Some(kid) = signature.get("kid").and_then(JsonValue::as_str) else {
        return VerificationResult::invalid_result("malformed");
    };
    let Some((did, fragment)) = kid.split_once('#') else {
        return VerificationResult::invalid_result("malformed");
    };
    if fragment.is_empty() {
        return VerificationResult::invalid_result("malformed");
    }
    let Some(document) = resolve_did(did, did_documents, resolver) else {
        return VerificationResult::new(ResultCode::UnverifiableKey, "did_unresolvable");
    };
    let Some(method) = find_verification_method(&document, kid) else {
        return VerificationResult::invalid_result("key_not_in_did_document");
    };
    if matches!(method.get("revoked"), Some(JsonValue::Bool(true))) {
        return VerificationResult::invalid_result("key_revoked");
    }
    match verification_method_bytes(method) {
        Some(key_bytes) if key_bytes == signer_key_bytes => {
            VerificationResult::new(ResultCode::Valid, "key_resolved")
        }
        _ => VerificationResult::invalid_result("key_not_in_did_document"),
    }
}

fn resolve_did(
    did: &str,
    did_documents: &BTreeMap<String, String>,
    resolver: Option<DidResolver<'_>>,
) -> Option<JsonValue> {
    if let Some(resolver) = resolver {
        let document = resolver(did)?;
        return parse_did_document(&document);
    }
    if !did.starts_with("did:web:") {
        return None;
    }
    let document = did_documents.get(did)?;
    parse_did_document(document)
}

fn parse_did_document(text: &str) -> Option<JsonValue> {
    match parse(text) {
        Ok(value @ JsonValue::Object(_)) => Some(value),
        _ => None,
    }
}

fn find_verification_method<'a>(document: &'a JsonValue, kid: &str) -> Option<&'a JsonValue> {
    let JsonValue::Array(methods) = document.get("verificationMethod")? else {
        return None;
    };
    methods
        .iter()
        .find(|entry| entry.get("id").and_then(JsonValue::as_str) == Some(kid))
}

fn verification_method_bytes(method: &JsonValue) -> Option<Vec<u8>> {
    if let Some(JsonValue::String(hex)) = method.get("publicKeyHex") {
        if !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return multibase::decode_hex(hex).ok();
        }
    }
    if let Some(JsonValue::String(multibase_key)) = method.get("publicKeyMultibase") {
        return multibase::decode(multibase_key).ok();
    }
    let jwk = method.get("publicKeyJwk")?;
    let kty = jwk.get("kty").and_then(JsonValue::as_str);
    let crv = jwk.get("crv").and_then(JsonValue::as_str);
    let x = jwk.get("x").and_then(JsonValue::as_str);
    if kty == Some("OKP") && crv == Some("Ed25519") {
        if let Some(x) = x {
            return multibase::base64url_decode(x).ok();
        }
    }
    None
}

fn algorithm_info(alg: &str) -> Result<(SignatureAlgorithm, Encoding)> {
    match alg {
        ED25519_ALG => Ok((SignatureAlgorithm::Ed25519, Encoding::Hex)),
        MLDSA65_ALG => Ok((SignatureAlgorithm::MlDsa65, Encoding::Base64)),
        other => Err(signing_error(
            "invalid_input",
            format!("unsupported receipt signature alg: {other:?}"),
        )),
    }
}

fn well_formed(receipt: &JsonValue) -> Option<(String, Vec<u8>, Vec<u8>, JsonValue)> {
    if receipt.get("schema").and_then(JsonValue::as_str) != Some(SCHEMA) {
        return None;
    }
    let content_id = receipt.get("content_id").and_then(JsonValue::as_str)?;
    if !is_lower_hex(content_id, 64) {
        return None;
    }
    let signature = receipt.get("signature")?;
    let JsonValue::Object(_) = signature else {
        return None;
    };
    let alg = signature.get("alg").and_then(JsonValue::as_str)?;
    let kid = signature.get("kid").and_then(JsonValue::as_str)?;
    let public_key = signature
        .get("signer_public_key")
        .and_then(JsonValue::as_str)?;
    let sig = signature.get("sig").and_then(JsonValue::as_str)?;
    if kid.is_empty() {
        return None;
    }
    match alg {
        ED25519_ALG => {
            if !is_lower_hex(public_key, 64) || !is_lower_hex(sig, 128) {
                return None;
            }
            let public_bytes = multibase::decode_hex(public_key).ok()?;
            let sig_bytes = multibase::decode_hex(sig).ok()?;
            Some((alg.to_string(), public_bytes, sig_bytes, signature.clone()))
        }
        MLDSA65_ALG => {
            let public_bytes = multibase::base64_decode(public_key).ok()?;
            let sig_bytes = multibase::base64_decode(sig).ok()?;
            if public_bytes.len() != 1952 || sig_bytes.len() != 3309 {
                return None;
            }
            Some((alg.to_string(), public_bytes, sig_bytes, signature.clone()))
        }
        _ => None,
    }
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_public_key(
    encoded: &str,
    encoding: Encoding,
    algorithm: SignatureAlgorithm,
) -> Result<Vec<u8>> {
    let bytes = match encoding {
        Encoding::Hex => {
            if encoded.is_empty()
                || encoded.len() % 2 != 0
                || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(signing_error("invalid_input", "invalid signer_public_key"));
            }
            multibase::decode_hex(encoded).map_err(|err| {
                signing_error(
                    "invalid_input",
                    format!("invalid signer_public_key: {}", signing_error_message(&err)),
                )
            })?
        }
        Encoding::Base64 => multibase::base64_decode(encoded)
            .map_err(|_| signing_error("invalid_input", "invalid signer_public_key"))?,
    };
    let expected = algorithm.public_key_size().unwrap_or(bytes.len());
    if bytes.len() != expected {
        return Err(signing_error(
            "invalid_input",
            "signer_public_key has wrong length",
        ));
    }
    Ok(bytes)
}

fn encode_key(bytes: &[u8], encoding: Encoding) -> String {
    match encoding {
        Encoding::Hex => multibase::encode_hex(bytes),
        Encoding::Base64 => multibase::base64_encode(bytes),
    }
}

fn content_id_value(receipt: &JsonValue) -> Result<String> {
    let body = remove_member(&remove_member(receipt, "content_id"), "signature");
    Ok(sha256_hex(jcs_serialize(&body)?.as_bytes()))
}

fn parse_receipt(receipt_json: &str) -> Result<JsonValue> {
    let parsed = parse(receipt_json).map_err(|err| {
        signing_error(
            "invalid_input",
            format!(
                "receipt must be a JSON object: {}",
                signing_error_message(&err)
            ),
        )
    })?;
    if !matches!(parsed, JsonValue::Object(_)) {
        return Err(signing_error(
            "invalid_input",
            "receipt must be a JSON object",
        ));
    }
    Ok(parsed)
}

fn remove_member(value: &JsonValue, name: &str) -> JsonValue {
    match value {
        JsonValue::Object(entries) => JsonValue::Object(
            entries
                .iter()
                .filter(|(key, _)| key != name)
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

fn set_member(value: &mut JsonValue, name: &str, new_value: JsonValue) {
    if let JsonValue::Object(entries) = value {
        if let Some(entry) = entries.iter_mut().find(|(key, _)| key == name) {
            entry.1 = new_value;
        } else {
            entries.push((name.to_string(), new_value));
        }
    }
}

fn crypto_error(context: &str, backend_error: crate::Error) -> crate::Error {
    if backend_error.reason().is_some() {
        return backend_error;
    }
    signing_error("crypto_error", format!("{context}: {backend_error}"))
}
