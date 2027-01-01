//! PQ hybrid delegation envelope helpers for
//! `draft-durga-pquip-pqc-agentic-delegation-02` (moxml/canon-rs#66).
//!
//! **Draft revision**: [`DRAFT_REVISION`] is `-02` (rules as announced
//! by the draft author for -02; the -02 text was not yet published at
//! the 2027-01-01 vector generation date). Revisit this module when the
//! draft changes.
//!
//! The signing transcript is:
//!
//! ```text
//! PreImage = ASCII("PQ-AGENTIC-DELEGATION-V1") || 0x00
//!            || UTF8(JCS(envelope without "signatures"))
//! ```
//!
//! Both `signatures.ed25519` (pure Ed25519, 64 bytes) and
//! `signatures.ml_dsa_65` (pure ML-DSA-65, empty ctx, 3,309 bytes) sign
//! the identical PreImage, unpadded base64url. The composite key
//! identifier is
//!
//! ```text
//! kid = "shake256:" || base64url(SHAKE256(Ed25519_pk_32 ||
//!                                          ML_DSA_65_pk_1952, 32))
//! ```
//!
//! Verification follows the draft's strict order: MALFORMED →
//! KID_MISMATCH → SIGNATURE_INVALID → EXPIRED → VALID.

use crate::data_integrity::multibase;
use crate::error::Result;
use crate::json::{parse, JsonNumber, JsonValue};
use crate::signing::{Backend, SignatureAlgorithm};
use crate::{jcs_serialize, util::hex_encode};

use super::sha3;
use super::{signing_error, signing_error_message};

/// Domain separation prefix text.
pub const DOMAIN: &str = "PQ-AGENTIC-DELEGATION-V1";
/// Suite identifier bound in the envelope.
pub const SUITE_ID: &str = "HYBRID-ED25519-MLDSA65-SHAKE256";
/// Target draft revision of the rules implemented here.
pub const DRAFT_REVISION: &str = "-02";
/// Target draft name.
pub const DRAFT: &str = "draft-durga-pquip-pqc-agentic-delegation-02";

/// Ed25519 public-key size in bytes.
pub const ED25519_PUBLIC_SIZE: usize = 32;
/// Ed25519 signature size in bytes.
pub const ED25519_SIGNATURE_SIZE: usize = 64;
/// ML-DSA-65 public-key size in bytes.
pub const MLDSA65_PUBLIC_SIZE: usize = 1952;
/// ML-DSA-65 signature size in bytes.
pub const MLDSA65_SIGNATURE_SIZE: usize = 3309;
/// Largest safe JSON integer (2^53 - 1).
pub const MAX_SAFE_INTEGER: i64 = (1i64 << 53) - 1;
/// Clock-skew allowance in seconds.
pub const CLOCK_SKEW: i64 = 60;

/// Envelope fields that must be present and non-null.
pub const REQUIRED_FIELDS: &[&str] = &[
    "pq_profile",
    "suite_id",
    "policy_epoch",
    "policy_manifest_sha256",
    "invoker_pq_kid",
    "hop_chain_digests",
    "effective_scope",
    "clean_context_root",
    "iat",
    "exp",
    "nonce",
    "signatures",
];

/// The verification outcome, in the draft's strict order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqVerification {
    /// Structure, kid, both signatures and the validity window hold.
    Valid,
    /// Structurally invalid envelope, encoding or timestamp.
    Malformed,
    /// The invoker_pq_kid does not match the supplied public keys.
    KidMismatch,
    /// Either signature failed.
    SignatureInvalid,
    /// The verification time is outside [iat - 60, exp + 60].
    Expired,
}

impl PqVerification {
    /// The wire spelling (`VALID`, `MALFORMED`, `KID_MISMATCH`,
    /// `SIGNATURE_INVALID` or `EXPIRED`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            PqVerification::Valid => "VALID",
            PqVerification::Malformed => "MALFORMED",
            PqVerification::KidMismatch => "KID_MISMATCH",
            PqVerification::SignatureInvalid => "SIGNATURE_INVALID",
            PqVerification::Expired => "EXPIRED",
        }
    }

    /// The lowercase name (`valid`, `malformed`, ...).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            PqVerification::Valid => "valid",
            PqVerification::Malformed => "malformed",
            PqVerification::KidMismatch => "kid_mismatch",
            PqVerification::SignatureInvalid => "signature_invalid",
            PqVerification::Expired => "expired",
        }
    }

    /// True when the envelope verified.
    #[must_use]
    pub fn is_valid(self) -> bool {
        self == PqVerification::Valid
    }
}

fn prefix() -> Vec<u8> {
    let mut out = DOMAIN.as_bytes().to_vec();
    out.push(0);
    out
}

/// The JCS bytes of `envelope` with its top-level `signatures` member
/// removed.
///
/// # Errors
///
/// Returns [`crate::Error`] when the envelope is malformed JSON or not a
/// JSON object.
pub fn canonical_bytes(envelope_json: &str) -> Result<String> {
    let body = body_without_signatures(envelope_json)?;
    canonical_bytes_value(&body)
}

/// The binary signing preimage:
/// `"PQ-AGENTIC-DELEGATION-V1" || 0x00 || JCS(envelope minus signatures)`.
///
/// # Errors
///
/// As [`canonical_bytes`].
pub fn preimage(envelope_json: &str) -> Result<Vec<u8>> {
    let body = body_without_signatures(envelope_json)?;
    preimage_value(&body)
}

/// The hex form of [`preimage`].
///
/// # Errors
///
/// As [`canonical_bytes`].
pub fn preimage_hex(envelope_json: &str) -> Result<String> {
    Ok(hex_encode(&preimage(envelope_json)?))
}

/// The composite key identifier from the raw Ed25519 and ML-DSA-65
/// public keys.
///
/// # Errors
///
/// Returns [`crate::Error`] with reason `invalid_key` when either key
/// has the wrong length.
pub fn composite_kid(ed25519_public_key: &[u8], ml_dsa_65_public_key: &[u8]) -> Result<String> {
    if ed25519_public_key.len() != ED25519_PUBLIC_SIZE {
        return Err(signing_error(
            "invalid_key",
            "public key has wrong size for the suite",
        ));
    }
    if ml_dsa_65_public_key.len() != MLDSA65_PUBLIC_SIZE {
        return Err(signing_error(
            "invalid_key",
            "public key has wrong size for the suite",
        ));
    }
    let mut material = Vec::with_capacity(ED25519_PUBLIC_SIZE + MLDSA65_PUBLIC_SIZE);
    material.extend_from_slice(ed25519_public_key);
    material.extend_from_slice(ml_dsa_65_public_key);
    let digest = sha3::shake256(&material, 32);
    Ok(format!("shake256:{}", multibase::base64url_encode(&digest)))
}

/// The composite key identifier from hex-encoded public keys (the
/// vector encoding accepted by Ruby `PqDelegation.composite_kid`).
///
/// # Errors
///
/// As [`composite_kid`] plus hex decoding refusals (reported as
/// `invalid_key`).
pub fn composite_kid_hex(
    ed25519_public_key_hex: &str,
    ml_dsa_65_public_key_hex: &str,
) -> Result<String> {
    let ed = normalize_key_hex(ed25519_public_key_hex, ED25519_PUBLIC_SIZE)?;
    let ml = normalize_key_hex(ml_dsa_65_public_key_hex, MLDSA65_PUBLIC_SIZE)?;
    composite_kid(&ed, &ml)
}

/// Signs an envelope with both hybrid algorithms and returns a new
/// envelope JSON text carrying the `signatures` member.
///
/// # Errors
///
/// As [`canonical_bytes`] plus backend signing failures.
pub fn sign(
    envelope_json: &str,
    ed25519_private_key: &[u8],
    ml_dsa_65_private_key: &[u8],
    backend: &dyn Backend,
) -> Result<String> {
    let body = body_without_signatures(envelope_json)?;
    let data = preimage_value(&body)?;
    let ed_signature = backend
        .sign(SignatureAlgorithm::Ed25519, &data, ed25519_private_key)
        .map_err(|err| crypto_error("ed25519 signing failed", err))?;
    let ml_signature = backend
        .sign(SignatureAlgorithm::MlDsa65, &data, ml_dsa_65_private_key)
        .map_err(|err| crypto_error("ml_dsa_65 signing failed", err))?;
    let signatures = JsonValue::Object(vec![
        (
            "ed25519".to_string(),
            JsonValue::String(multibase::base64url_encode(&ed_signature)),
        ),
        (
            "ml_dsa_65".to_string(),
            JsonValue::String(multibase::base64url_encode(&ml_signature)),
        ),
    ]);
    let mut signed = body;
    set_member(&mut signed, "signatures", signatures);
    jcs_serialize(&signed)
}

/// Verifies an envelope following the draft's strict order: MALFORMED →
/// KID_MISMATCH → SIGNATURE_INVALID → EXPIRED → VALID.
#[must_use]
pub fn verify(
    envelope_json: &str,
    ed25519_public_key: &[u8],
    ml_dsa_65_public_key: &[u8],
    verification_time: i64,
    backend: &dyn Backend,
) -> PqVerification {
    let Ok(parsed) = parse(envelope_json) else {
        return PqVerification::Malformed;
    };
    if !matches!(parsed, JsonValue::Object(_)) {
        return PqVerification::Malformed;
    }
    let Some((ed_signature, ml_signature)) = structure_check(&parsed) else {
        return PqVerification::Malformed;
    };
    if ed25519_public_key.len() != ED25519_PUBLIC_SIZE
        || ml_dsa_65_public_key.len() != MLDSA65_PUBLIC_SIZE
    {
        return PqVerification::Malformed;
    }
    let Ok(expected_kid) = composite_kid(ed25519_public_key, ml_dsa_65_public_key) else {
        return PqVerification::Malformed;
    };
    if parsed.get("invoker_pq_kid").and_then(JsonValue::as_str) != Some(expected_kid.as_str()) {
        return PqVerification::KidMismatch;
    }
    let Ok(data) = preimage_value(&remove_signatures(&parsed)) else {
        return PqVerification::Malformed;
    };
    let ed_ok = backend
        .verify(
            SignatureAlgorithm::Ed25519,
            &data,
            &ed_signature,
            ed25519_public_key,
        )
        .unwrap_or(false);
    let ml_ok = backend
        .verify(
            SignatureAlgorithm::MlDsa65,
            &data,
            &ml_signature,
            ml_dsa_65_public_key,
        )
        .unwrap_or(false);
    if !(ed_ok && ml_ok) {
        return PqVerification::SignatureInvalid;
    }
    let Some(iat) = json_integer(parsed.get("iat")) else {
        return PqVerification::Malformed;
    };
    let Some(exp) = json_integer(parsed.get("exp")) else {
        return PqVerification::Malformed;
    };
    if verification_time < iat - CLOCK_SKEW || verification_time > exp + CLOCK_SKEW {
        return PqVerification::Expired;
    }
    PqVerification::Valid
}

fn structure_check(envelope: &JsonValue) -> Option<(Vec<u8>, Vec<u8>)> {
    if envelope.get("sig").is_some() || envelope.get("signature").is_some() {
        return None;
    }
    for field in REQUIRED_FIELDS {
        match envelope.get(field) {
            Some(JsonValue::Null) | None => return None,
            Some(_) => {}
        }
    }
    envelope.get("pq_profile").and_then(JsonValue::as_str)?;
    envelope.get("suite_id").and_then(JsonValue::as_str)?;
    json_integer(envelope.get("policy_epoch"))?;
    envelope
        .get("policy_manifest_sha256")
        .and_then(JsonValue::as_str)?;
    envelope.get("invoker_pq_kid").and_then(JsonValue::as_str)?;
    if !matches!(envelope.get("hop_chain_digests"), Some(JsonValue::Array(_))) {
        return None;
    }
    if !matches!(envelope.get("effective_scope"), Some(JsonValue::Array(_))) {
        return None;
    }
    envelope
        .get("clean_context_root")
        .and_then(JsonValue::as_str)?;
    envelope.get("nonce").and_then(JsonValue::as_str)?;
    let iat = json_integer(envelope.get("iat"))?;
    let exp = json_integer(envelope.get("exp"))?;
    if !(0..=MAX_SAFE_INTEGER).contains(&iat) || !(0..=MAX_SAFE_INTEGER).contains(&exp) {
        return None;
    }
    if exp <= iat {
        return None;
    }
    let Some(signatures @ JsonValue::Object(entries)) = envelope.get("signatures") else {
        return None;
    };
    if entries.len() != 2 {
        return None;
    }
    let mut keys: Vec<&str> = entries.iter().map(|(key, _)| key.as_str()).collect();
    keys.sort_unstable();
    if keys != ["ed25519", "ml_dsa_65"] {
        return None;
    }
    let ed_text = signatures.get("ed25519").and_then(JsonValue::as_str)?;
    let ml_text = signatures.get("ml_dsa_65").and_then(JsonValue::as_str)?;
    let ed_signature = decode_canonical_base64url(ed_text, ED25519_SIGNATURE_SIZE)?;
    let ml_signature = decode_canonical_base64url(ml_text, MLDSA65_SIGNATURE_SIZE)?;
    Some((ed_signature, ml_signature))
}

fn decode_canonical_base64url(text: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    let decoded = multibase::decode_base64url_strict(text)?;
    if decoded.len() != expected_bytes {
        return None;
    }
    Some(decoded)
}

fn body_without_signatures(envelope_json: &str) -> Result<JsonValue> {
    let parsed = parse(envelope_json).map_err(|err| {
        signing_error(
            "invalid_input",
            format!(
                "envelope must be a JSON object Hash or JSON text: {}",
                signing_error_message(&err)
            ),
        )
    })?;
    if !matches!(parsed, JsonValue::Object(_)) {
        return Err(signing_error(
            "invalid_input",
            "envelope must be a JSON object",
        ));
    }
    Ok(remove_signatures(&parsed))
}

fn remove_signatures(envelope: &JsonValue) -> JsonValue {
    match envelope {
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

fn canonical_bytes_value(body: &JsonValue) -> Result<String> {
    jcs_serialize(body).map_err(|err| {
        signing_error(
            "invalid_input",
            format!(
                "cannot canonicalize envelope: {}",
                signing_error_message(&err)
            ),
        )
    })
}

fn preimage_value(body: &JsonValue) -> Result<Vec<u8>> {
    let canonical = canonical_bytes_value(body)?;
    let mut data = prefix();
    data.extend_from_slice(canonical.as_bytes());
    Ok(data)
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

fn json_integer(value: Option<&JsonValue>) -> Option<i64> {
    match value {
        Some(JsonValue::Number(JsonNumber::Int(number))) => i64::try_from(*number).ok(),
        _ => None,
    }
}

fn normalize_key_hex(hex: &str, size: usize) -> Result<Vec<u8>> {
    if hex.len() == size * 2 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        multibase::decode_hex(hex).map_err(|err| {
            signing_error(
                "invalid_key",
                format!("invalid public key hex: {}", signing_error_message(&err)),
            )
        })
    } else {
        Err(signing_error(
            "invalid_key",
            "public key has wrong size for the suite",
        ))
    }
}

fn crypto_error(context: &str, backend_error: crate::Error) -> crate::Error {
    if backend_error.reason().is_some() {
        return backend_error;
    }
    signing_error("crypto_error", format!("{context}: {backend_error}"))
}
