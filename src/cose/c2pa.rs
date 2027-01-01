//! C2PA 2.2 claim signature helpers (Section 10.3.2.4 and Section
//! 13.2): the serialized claim CBOR payload, the deterministic
//! `Sig_structure` preimage, detached `COSE_Sign1_Tagged` claim signing
//! and verification.
//!
//! C2PA requires:
//!
//! * `payload` of `Sig_structure` is the serialized CBOR of the claim
//!   document; the COSE structure uses detached content (the COSE
//!   payload field is nil).
//! * `context` is `"Signature1"` and `external_aad` is a zero-length
//!   byte string.
//! * `alg` is present in the protected header as integer label 1 and is
//!   one of ES256, ES384, ES512, PS256, PS384, PS512 or EdDSA.
//! * The signature is a `COSE_Sign1_Tagged` (CBOR tag 18).
//!
//! This module covers the cryptographic envelope and preimage. Signer
//! identity credentials (X.509 `x5chain`/`x5t`), trust chains and
//! timestamps are the caller's responsibility.

use crate::cbor::{self, CborValue};
use crate::error::Result;
use crate::signing::Backend;
use crate::util::sha256_hex;

use super::sign1::{self, Message, Sign1Params, VerifyParams};
use super::{
    algorithm_info, check_disjoint_headers, error, header_get, header_has_text, integer_value,
    normalize_header, validate_header_map, ALGORITHMS, EMPTY_BYTES, HEADER_ALG,
};

/// Allowed C2PA 2.2 claim signature algorithms (Section 13.2.1).
pub const ALLOWED_ALGORITHMS: &[i64] = &[
    -7,  // ES256
    -35, // ES384
    -36, // ES512
    -37, // PS256
    -38, // PS384
    -39, // PS512
    -8,  // EdDSA (Ed25519 only)
];

/// Result of [`verify_claim`] and [`verify_claim_bytes`].
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimVerificationResult {
    /// True when the signature verified and every structural check
    /// passed.
    pub valid: bool,
    /// Machine-readable failure category when invalid.
    pub reason: Option<String>,
    /// The decoded COSE message when it decoded successfully.
    pub message: Option<Message>,
    /// The claim CBOR bytes covered by the signature.
    pub claim_bytes: Option<Vec<u8>>,
    /// The decoded claim map.
    pub claim: Option<CborValue>,
}

impl ClaimVerificationResult {
    fn invalid_result(
        reason: &str,
        claim_bytes: Option<Vec<u8>>,
        claim: Option<CborValue>,
    ) -> Self {
        ClaimVerificationResult {
            valid: false,
            reason: Some(reason.to_string()),
            message: None,
            claim_bytes,
            claim,
        }
    }

    /// True when the claim verified.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.valid
    }

    /// True when the claim did not verify.
    #[must_use]
    pub fn invalid(&self) -> bool {
        !self.valid
    }

    /// The failure reason category when invalid.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The protected header of the decoded message.
    #[must_use]
    pub fn protected_header(&self) -> Option<&CborValue> {
        self.message
            .as_ref()
            .map(|message| &message.protected_header)
    }

    /// The unprotected header of the decoded message.
    #[must_use]
    pub fn unprotected_header(&self) -> Option<&CborValue> {
        self.message
            .as_ref()
            .map(|message| &message.unprotected_header)
    }

    /// The COSE algorithm identifier from the decoded protected header.
    #[must_use]
    pub fn alg(&self) -> Option<i64> {
        self.message.as_ref().and_then(Message::alg)
    }

    /// The signature bytes of the decoded message.
    #[must_use]
    pub fn signature(&self) -> Option<&[u8]> {
        self.message
            .as_ref()
            .map(|message| message.signature.as_slice())
    }
}

/// The deterministic CBOR serialization of a C2PA claim document (a CBOR
/// map).
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_claim` when the claim is
/// not a CBOR map, or `invalid_cbor` when it cannot be encoded.
pub fn claim_cbor(claim: &CborValue) -> Result<Vec<u8>> {
    validate_claim_map(claim)?;
    cbor::encode_deterministic(claim)
        .map_err(|err| error("invalid_cbor", format!("cannot encode CBOR: {err}")))
}

/// Validates claim bytes that must already be deterministic CBOR and
/// returns them verbatim.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_claim` when the bytes
/// are not strict deterministic CBOR or do not decode to a CBOR map.
pub fn claim_cbor_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
    let parsed = cbor::parse_strict(bytes).map_err(|err| {
        error(
            "invalid_claim",
            format!("C2PA claim must be deterministic CBOR: {err}"),
        )
    })?;
    validate_claim_map(&parsed)?;
    Ok(bytes.to_vec())
}

/// Lowercase SHA-256 hex digest of [`claim_cbor`].
///
/// # Errors
///
/// As [`claim_cbor`].
pub fn claim_digest(claim: &CborValue) -> Result<String> {
    Ok(sha256_hex(&claim_cbor(claim)?))
}

/// Lowercase SHA-256 hex digest of deterministic claim bytes.
///
/// # Errors
///
/// As [`claim_cbor_bytes`].
pub fn claim_digest_bytes(bytes: &[u8]) -> Result<String> {
    Ok(sha256_hex(&claim_cbor_bytes(bytes)?))
}

/// The C2PA `Sig_structure` preimage:
/// `["Signature1", protected, bstr(empty), claim_cbor]` encoded with
/// deterministic CBOR.
///
/// # Errors
///
/// As [`claim_cbor`] and [`sign1::encode_protected_header`].
pub fn sig_structure(claim: &CborValue, protected_header: &CborValue) -> Result<Vec<u8>> {
    let claim_bytes = claim_cbor(claim)?;
    sign1::sig_structure_from_header(protected_header, &claim_bytes, EMPTY_BYTES)
}

/// The C2PA `Sig_structure` preimage from already serialized claim bytes
/// and exact protected-header bytes (both used verbatim).
///
/// # Errors
///
/// As [`sign1::sig_structure`].
pub fn sig_structure_bytes(claim_bytes: &[u8], protected_header_bytes: &[u8]) -> Result<Vec<u8>> {
    sign1::sig_structure(claim_bytes, protected_header_bytes, EMPTY_BYTES)
}

/// Signs a C2PA claim document in detached `COSE_Sign1_Tagged` form.
///
/// # Errors
///
/// Returns [`Error::Cose`] for an invalid claim, a disallowed or missing
/// algorithm in the protected header, or a backend signing failure.
pub fn sign_claim(
    claim: &CborValue,
    protected_header: &CborValue,
    private_key: &[u8],
    unprotected_header: Option<&CborValue>,
    backend: &dyn Backend,
) -> Result<Vec<u8>> {
    let claim_bytes = claim_cbor(claim)?;
    let header = normalize_header(Some(protected_header), "protected header")?;
    let unprotected = normalize_header(unprotected_header, "unprotected header")?;
    check_disjoint_headers(&header, &unprotected)?;
    validate_protected_header(&header)?;
    let params = Sign1Params::new(&claim_bytes, &header, private_key)
        .unprotected_header(&unprotected)
        .detached(true)
        .tagged(true);
    sign1::create(&params, backend)
}

/// Verifies a C2PA claim signature against a claim document (a CBOR
/// map).
///
/// Verification failures (including malformed signatures and missing
/// keys) are reported in the returned [`ClaimVerificationResult`].
#[must_use]
pub fn verify_claim(
    claim: &CborValue,
    signature: &[u8],
    params: &VerifyParams<'_>,
    backend: &dyn Backend,
) -> ClaimVerificationResult {
    let claim_bytes = match claim_cbor(claim) {
        Ok(bytes) => bytes,
        Err(err) => {
            return ClaimVerificationResult::invalid_result(
                err.reason().unwrap_or("invalid_claim"),
                None,
                None,
            )
        }
    };
    verify_claim_bytes(&claim_bytes, signature, params, backend)
}

/// Verifies a C2PA claim signature against already serialized claim
/// bytes (used verbatim; they need not be deterministic).
#[must_use]
pub fn verify_claim_bytes(
    claim_bytes: &[u8],
    signature: &[u8],
    params: &VerifyParams<'_>,
    backend: &dyn Backend,
) -> ClaimVerificationResult {
    let claim_bytes = claim_bytes.to_vec();
    let (claim_map, claim_reason) = parse_claim(&claim_bytes);
    if let Some(reason) = claim_reason {
        return ClaimVerificationResult::invalid_result(&reason, Some(claim_bytes), None);
    }
    let decoded = match sign1::decode(signature) {
        Ok(message) => message,
        Err(err) => {
            return ClaimVerificationResult {
                valid: false,
                reason: Some(err.reason().unwrap_or("malformed_cbor").to_string()),
                message: None,
                claim_bytes: Some(claim_bytes),
                claim: claim_map,
            }
        }
    };
    if let Some(reason) = message_reason(&decoded) {
        return ClaimVerificationResult {
            valid: false,
            reason: Some(reason),
            message: Some(decoded),
            claim_bytes: Some(claim_bytes),
            claim: claim_map,
        };
    }
    let structure = match sig_structure_bytes(&claim_bytes, &decoded.protected_bytes) {
        Ok(structure) => structure,
        Err(err) => {
            return ClaimVerificationResult {
                valid: false,
                reason: Some(err.reason().unwrap_or("invalid_cbor").to_string()),
                message: Some(decoded),
                claim_bytes: Some(claim_bytes),
                claim: claim_map,
            }
        }
    };
    let key = if let Some(key) = params.public_key {
        Some(key.to_vec())
    } else if let Some(resolver) = params.key_resolver {
        resolver(&decoded)
    } else {
        None
    };
    let Some(key) = key else {
        return ClaimVerificationResult {
            valid: false,
            reason: Some("missing_key".to_string()),
            message: Some(decoded),
            claim_bytes: Some(claim_bytes),
            claim: claim_map,
        };
    };
    let alg = decoded.alg().expect("validated protected header alg");
    let info = algorithm_info(alg).expect("validated C2PA algorithm");
    match backend.verify(info.algorithm, &structure, &decoded.signature, &key) {
        Ok(true) => ClaimVerificationResult {
            valid: true,
            reason: None,
            message: Some(decoded),
            claim_bytes: Some(claim_bytes),
            claim: claim_map,
        },
        Ok(false) => ClaimVerificationResult {
            valid: false,
            reason: Some("invalid_signature".to_string()),
            message: Some(decoded),
            claim_bytes: Some(claim_bytes),
            claim: claim_map,
        },
        Err(err) => ClaimVerificationResult {
            valid: false,
            reason: Some(err.reason().unwrap_or("crypto_error").to_string()),
            message: Some(decoded),
            claim_bytes: Some(claim_bytes),
            claim: claim_map,
        },
    }
}

fn validate_claim_map(value: &CborValue) -> Result<()> {
    if matches!(value, CborValue::Map(_)) {
        Ok(())
    } else {
        Err(error(
            "invalid_claim",
            "C2PA claim document must be a CBOR map",
        ))
    }
}

fn parse_claim(bytes: &[u8]) -> (Option<CborValue>, Option<String>) {
    match cbor::parse(bytes) {
        Ok(parsed @ CborValue::Map(_)) => (Some(parsed), None),
        Ok(_) => (None, Some("invalid_claim".to_string())),
        Err(_) => (None, Some("malformed_cbor".to_string())),
    }
}

fn validate_protected_header(header: &CborValue) -> Result<()> {
    validate_header_map(header, "protected header")?;
    if header_has_text(header, "alg") {
        return Err(error(
            "invalid_header_label",
            "C2PA alg header must use integer label 1, not the string \"alg\"",
        ));
    }
    let Some(alg_value) = header_get(header, HEADER_ALG) else {
        return Err(error(
            "missing_algorithm",
            "C2PA protected header must include alg (label 1)",
        ));
    };
    let Some(alg) = integer_value(alg_value) else {
        return Err(error(
            "invalid_algorithm",
            "C2PA alg header must be an integer",
        ));
    };
    if !ALLOWED_ALGORITHMS.contains(&alg) {
        let name = ALGORITHMS
            .iter()
            .find(|entry| entry.id == alg)
            .map_or_else(|| alg.to_string(), |entry| entry.name.to_string());
        return Err(error(
            "unsupported_algorithm",
            format!("C2PA algorithm {name} is not allowed"),
        ));
    }
    Ok(())
}

fn message_reason(message: &Message) -> Option<String> {
    if !message.tagged() {
        return Some("untagged".to_string());
    }
    if !message.detached() {
        return Some("attached_payload".to_string());
    }
    match validate_protected_header(&message.protected_header) {
        Ok(()) => None,
        Err(err) => Some(err.reason().unwrap_or("invalid_header").to_string()),
    }
}
