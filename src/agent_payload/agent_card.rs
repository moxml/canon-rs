//! A2A v1.0 Section 8.4 Agent Card signing (moxml/canon-rs#66).
//!
//! An Agent Card is signed with JSON Web Signature over the RFC 8785
//! JCS canonical form of the card with its `signatures` member removed.
//! The wire object is `AgentCardSignature` (`protected`, `signature`,
//! optional unprotected `header`), a detached JWS: the payload is the
//! canonical card itself.
//!
//! Callers whose Agent Card comes from Protocol Buffer JSON
//! serialization must apply the Section 8.4.1 field-presence/default-value
//! removal (omit unset optional fields, unset default-valued optional
//! fields and empty optional repeated fields) before calling these
//! helpers; the helpers remove only `signatures` and canonicalize.

use crate::error::Result;
use crate::jcs_serialize;
use crate::json::{parse, JsonValue};
use crate::signing::Backend;

use super::jws::{self, SignedJws};
use super::{signing_error, signing_error_message};

/// An A2A `AgentCardSignature`: the encoded protected header, the
/// base64url signature and the optional unprotected header.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCardSignature {
    /// The base64url-encoded protected header.
    pub protected: String,
    /// The base64url-encoded signature.
    pub signature: String,
    /// The optional unprotected JWS header object.
    pub header: Option<JsonValue>,
}

impl AgentCardSignature {
    /// The `{"protected": ..., "signature": ...[, "header": ...]}` JSON
    /// text (JCS key order).
    ///
    /// # Errors
    ///
    /// As [`jcs_serialize`].
    pub fn to_json(&self) -> Result<String> {
        let mut entries = vec![
            (
                "protected".to_string(),
                JsonValue::String(self.protected.clone()),
            ),
            (
                "signature".to_string(),
                JsonValue::String(self.signature.clone()),
            ),
        ];
        if let Some(header) = &self.header {
            entries.push(("header".to_string(), header.clone()));
        }
        jcs_serialize(&JsonValue::Object(entries))
    }

    fn from_signed(signed: SignedJws, header: Option<JsonValue>) -> Self {
        AgentCardSignature {
            protected: signed.protected,
            signature: signed.signature,
            header,
        }
    }
}

/// The canonical Agent Card payload: JCS of the card with its
/// `signatures` member removed.
///
/// # Errors
///
/// Returns [`crate::Error`] for malformed JSON, a non-object card or a
/// JCS refusal.
pub fn canonical_payload(card_json: &str) -> Result<String> {
    let card = normalize_card(card_json)?;
    let body = remove_signatures(&card);
    jcs_serialize(&body)
}

/// Creates an A2A `AgentCardSignature` for a card.
///
/// `protected_header_json` is the JWS protected header JSON object; it
/// MUST carry `alg` (a supported JWS algorithm) and `kid` (a non-empty
/// string). `unprotected_header_json` is an optional JSON object.
///
/// # Errors
///
/// Returns [`crate::Error`] for an invalid card/header, missing `alg` or
/// `kid`, an unsupported algorithm, or a backend signing failure.
pub fn sign(
    card_json: &str,
    protected_header_json: &str,
    private_key: &[u8],
    unprotected_header_json: Option<&str>,
    backend: &dyn Backend,
    expected_alg: Option<&str>,
) -> Result<AgentCardSignature> {
    let header = parse_json_object(protected_header_json, "JWS protected header")?;
    validate_decoded_header(&header)?;
    let unprotected = match unprotected_header_json {
        None => None,
        Some(text) => {
            let value = parse(text).map_err(|err| {
                signing_error(
                    "invalid_jws_header",
                    format!(
                        "invalid JWS unprotected header: {}",
                        signing_error_message(&err)
                    ),
                )
            })?;
            if !matches!(value, JsonValue::Object(_)) {
                return Err(signing_error(
                    "invalid_jws_header",
                    "JWS unprotected header must be a Hash",
                ));
            }
            Some(value)
        }
    };
    let payload = canonical_payload(card_json)?;
    let signed = jws::sign(
        protected_header_json,
        &payload,
        private_key,
        backend,
        expected_alg,
    )?;
    Ok(AgentCardSignature::from_signed(signed, unprotected))
}

/// Verifies an A2A `AgentCardSignature` against an Agent Card.
///
/// `agent_card_signature_json` is the `AgentCardSignature` JSON object.
///
/// # Errors
///
/// Returns [`crate::Error`] for invalid input, an invalid protected
/// header, a missing key or a backend failure; a mismatched signature
/// returns `Ok(false)`.
pub fn verify(
    card_json: &str,
    agent_card_signature_json: &str,
    public_key: Option<&[u8]>,
    key_resolver: Option<jws::HeaderKeyResolver<'_>>,
    backend: &dyn Backend,
) -> Result<bool> {
    let signature_value = parse(agent_card_signature_json).map_err(|err| {
        signing_error(
            "invalid_input",
            format!(
                "malformed AgentCardSignature JSON: {}",
                signing_error_message(&err)
            ),
        )
    })?;
    let JsonValue::Object(_) = &signature_value else {
        return Err(signing_error(
            "invalid_input",
            "AgentCardSignature must be a Hash",
        ));
    };
    let protected = signature_value
        .get("protected")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            signing_error(
                "invalid_input",
                "AgentCardSignature requires String protected and signature",
            )
        })?;
    let signature = signature_value
        .get("signature")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            signing_error(
                "invalid_input",
                "AgentCardSignature requires String protected and signature",
            )
        })?;
    let header = jws::decode_protected_header(protected)?;
    validate_decoded_header(&header)?;
    let payload = canonical_payload(card_json)?;
    jws::verify(
        protected,
        &payload,
        signature,
        public_key,
        key_resolver,
        backend,
        None,
    )
}

fn normalize_card(card_json: &str) -> Result<JsonValue> {
    let card = parse(card_json).map_err(|err| {
        signing_error(
            "invalid_input",
            format!("malformed Agent Card JSON: {}", signing_error_message(&err)),
        )
    })?;
    if !matches!(card, JsonValue::Object(_)) {
        return Err(signing_error(
            "invalid_input",
            "Agent Card must be a JSON object",
        ));
    }
    Ok(card)
}

fn remove_signatures(card: &JsonValue) -> JsonValue {
    match card {
        JsonValue::Object(entries) => JsonValue::Object(
            entries
                .iter()
                .filter(|(key, _)| key != "signatures")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

fn parse_json_object(text: &str, label: &str) -> Result<JsonValue> {
    let value = parse(text).map_err(|err| {
        signing_error(
            "invalid_jws_header",
            format!("invalid {label}: {}", signing_error_message(&err)),
        )
    })?;
    if !matches!(value, JsonValue::Object(_)) {
        return Err(signing_error(
            "invalid_jws_header",
            format!("{label} must be a JSON object"),
        ));
    }
    Ok(value)
}

fn validate_decoded_header(header: &JsonValue) -> Result<()> {
    let alg = match header.get("alg") {
        Some(JsonValue::String(alg)) if !alg.is_empty() => alg.as_str(),
        _ => {
            return Err(signing_error(
                "invalid_jws_header",
                "JWS protected header requires alg",
            ))
        }
    };
    jws::algorithm_info(alg)?;
    match header.get("kid") {
        Some(JsonValue::String(kid)) if !kid.is_empty() => Ok(()),
        _ => Err(signing_error(
            "invalid_jws_header",
            "A2A AgentCardSignature requires kid in the protected header",
        )),
    }
}
