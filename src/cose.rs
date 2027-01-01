//! COSE_Sign1 signing and verification over RFC 8949 Section 4.2.1
//! deterministic CBOR, with SCITT (RFC 9942 / RFC 9943) and C2PA 2.2
//! claim-signature helpers (moxml/canon-rs#64).
//!
//! Mirrors Ruby `Canon::Cose`:
//!
//! * [`sign1`] — COSE_Sign1 create, decode and verify (RFC 9052 §4.2 and
//!   §4.4) with a pluggable [`Backend`](crate::signing::Backend).
//! * [`scitt`] — SCITT Signed Statements, Transparent Statements,
//!   RFC 9162 inclusion and consistency receipts, and their preimage
//!   helpers.
//! * [`c2pa`] — C2PA 2.2 claim payload, `Sig_structure` preimage, claim
//!   signing and verification (detached `COSE_Sign1_Tagged`, context
//!   `Signature1`, empty `external_aad`).
//!
//! Every structure produced by this module is encoded with
//! [`crate::cbor::encode_deterministic`] (RFC 8949 Section 4.2.1).
//! Verification accepts well-formed CBOR (including non-deterministic
//! encodings produced by other implementations) while always computing
//! `Sig_structure` with the deterministic encoding required by RFC 9052
//! Section 9; the `protected` header bytes are included verbatim in
//! `Sig_structure`, as the signature covers that exact serialization.

pub mod c2pa;
pub mod scitt;
pub mod sign1;

use crate::cbor::{self, CborValue};
use crate::error::{Error, Result};
use crate::signing::SignatureAlgorithm;

/// CBOR tag for COSE_Sign1_Tagged (RFC 9052 Section 4.2).
pub const TAG_COSE_SIGN1: u64 = 18;

/// COSE header parameter label: `alg`.
pub const HEADER_ALG: i64 = 1;
/// COSE header parameter label: `crit`.
pub const HEADER_CRIT: i64 = 2;
/// COSE header parameter label: `content type`.
pub const HEADER_CONTENT_TYPE: i64 = 3;
/// COSE header parameter label: `kid`.
pub const HEADER_KID: i64 = 4;
/// COSE header parameter label: `IV`.
pub const HEADER_IV: i64 = 5;
/// COSE header parameter label: `Partial IV`.
pub const HEADER_PARTIAL_IV: i64 = 6;
/// COSE header parameter label: `counter signature`.
pub const HEADER_COUNTER_SIGNATURE: i64 = 7;
/// COSE header parameter label: CWT Claims (RFC 8392).
pub const HEADER_CWT_CLAIMS: i64 = 15;
/// COSE header parameter label: `x5chain`.
pub const HEADER_X5CHAIN: i64 = 33;
/// COSE header parameter label: `x5t`.
pub const HEADER_X5T: i64 = 34;
/// COSE header parameter label: `receipts` (RFC 9942).
pub const HEADER_RECEIPTS: i64 = 394;
/// COSE header parameter label: `vds` (RFC 9942).
pub const HEADER_VDS: i64 = 395;
/// COSE header parameter label: `vdp` (RFC 9942).
pub const HEADER_VDP: i64 = 396;

/// CWT Claims label: Issuer (RFC 8392).
pub const CWT_ISS: i64 = 1;
/// CWT Claims label: Subject (RFC 8392).
pub const CWT_SUB: i64 = 2;

/// COSE Verifiable Data Structure algorithm identifier RFC9162_SHA256.
pub const VDS_RFC9162_SHA256: i64 = 1;

/// COSE Verifiable Data Structure proof label: inclusion proof (RFC 9942).
pub const PROOF_INCLUSION: i64 = -1;
/// COSE Verifiable Data Structure proof label: consistency proof (RFC 9942).
pub const PROOF_CONSISTENCY: i64 = -2;

/// COSE_Sign1 `Sig_structure` context text string.
pub const CONTEXT_SIGNATURE1: &str = "Signature1";

/// Empty byte slice used for absent protected headers and `external_aad`.
pub const EMPTY_BYTES: &[u8] = &[];

/// Registry entry for a supported COSE algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmInfo {
    /// COSE algorithm identifier (for example `-8`).
    pub id: i64,
    /// Canonical COSE algorithm name (for example `"EdDSA"`).
    pub name: &'static str,
    /// JWS algorithm name (for example `"EdDSA"`).
    pub jws: &'static str,
    /// Canon algorithm backing the identifier.
    pub algorithm: SignatureAlgorithm,
}

/// COSE algorithm registry entries supported by the default flows,
/// mirroring Ruby `Canon::Cose::ALGORITHMS`.
pub const ALGORITHMS: &[AlgorithmInfo] = &[
    AlgorithmInfo {
        id: -7,
        name: "ES256",
        jws: "ES256",
        algorithm: SignatureAlgorithm::Es256,
    },
    AlgorithmInfo {
        id: -8,
        name: "EdDSA",
        jws: "EdDSA",
        algorithm: SignatureAlgorithm::Ed25519,
    },
    AlgorithmInfo {
        id: -35,
        name: "ES384",
        jws: "ES384",
        algorithm: SignatureAlgorithm::Es384,
    },
    AlgorithmInfo {
        id: -36,
        name: "ES512",
        jws: "ES512",
        algorithm: SignatureAlgorithm::Es512,
    },
    AlgorithmInfo {
        id: -37,
        name: "PS256",
        jws: "PS256",
        algorithm: SignatureAlgorithm::Ps256,
    },
    AlgorithmInfo {
        id: -38,
        name: "PS384",
        jws: "PS384",
        algorithm: SignatureAlgorithm::Ps384,
    },
    AlgorithmInfo {
        id: -39,
        name: "PS512",
        jws: "PS512",
        algorithm: SignatureAlgorithm::Ps512,
    },
    AlgorithmInfo {
        id: -257,
        name: "RS256",
        jws: "RS256",
        algorithm: SignatureAlgorithm::Rs256,
    },
    AlgorithmInfo {
        id: -258,
        name: "RS384",
        jws: "RS384",
        algorithm: SignatureAlgorithm::Rs384,
    },
    AlgorithmInfo {
        id: -259,
        name: "RS512",
        jws: "RS512",
        algorithm: SignatureAlgorithm::Rs512,
    },
];

/// The supported COSE algorithm identifiers.
#[must_use]
pub fn supported_algorithms() -> Vec<i64> {
    ALGORITHMS.iter().map(|entry| entry.id).collect()
}

/// Registry information for a COSE algorithm identifier.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `unsupported_algorithm` for an
/// identifier outside [`ALGORITHMS`].
pub fn algorithm_info(id: i64) -> Result<&'static AlgorithmInfo> {
    ALGORITHMS
        .iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| {
            error(
                "unsupported_algorithm",
                format!("unsupported COSE algorithm: {id}"),
            )
        })
}

/// The canonical COSE algorithm name for an identifier.
///
/// # Errors
///
/// As [`algorithm_info`].
pub fn algorithm_name(id: i64) -> Result<&'static str> {
    Ok(algorithm_info(id)?.name)
}

/// Builds a canonical [`Error::Cose`].
pub(crate) fn error(reason: &str, message: impl Into<String>) -> Error {
    Error::Cose {
        reason: reason.to_string(),
        message: message.into(),
    }
}

/// Validates that `value` is a CBOR map with integer or text labels and
/// no duplicate labels (RFC 9052 Section 1.5).
pub(crate) fn validate_header_map(value: &CborValue, label: &str) -> Result<()> {
    let CborValue::Map(entries) = value else {
        return Err(error(
            "invalid_header",
            format!("{label} must be a CBOR map"),
        ));
    };
    let mut seen: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
    for (key, _) in entries {
        validate_header_label(key, label)?;
        let encoded = cbor::encode_deterministic(key)
            .map_err(|err| error("invalid_header_label", err.to_string()))?;
        if seen.contains(&encoded) {
            return Err(error(
                "duplicate_header_label",
                format!("duplicate label in {label}"),
            ));
        }
        seen.push(encoded);
    }
    Ok(())
}

fn validate_header_label(key: &CborValue, label: &str) -> Result<()> {
    match key {
        CborValue::Unsigned(_) | CborValue::Negative(_) | CborValue::Text(_) => Ok(()),
        _ => Err(error(
            "invalid_header_label",
            format!("{label} label must be an integer or text string"),
        )),
    }
}

/// Normalizes an optional header map: `None` is the empty CBOR map, a
/// present value must be a valid header map. Returns a validated clone.
pub(crate) fn normalize_header(value: Option<&CborValue>, label: &str) -> Result<CborValue> {
    match value {
        None => Ok(CborValue::Map(Vec::new())),
        Some(header) => {
            validate_header_map(header, label)?;
            Ok(header.clone())
        }
    }
}

/// Returns the value for an integer header label (for example label 1
/// `alg` or label 4 `kid`).
#[must_use]
pub fn header_get(header: &CborValue, label: i64) -> Option<&CborValue> {
    let CborValue::Map(entries) = header else {
        return None;
    };
    let key = CborValue::int(label);
    entries
        .iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, value)| value)
}

/// Returns the value for a text header label.
#[must_use]
pub fn header_get_text<'a>(header: &'a CborValue, label: &str) -> Option<&'a CborValue> {
    let CborValue::Map(entries) = header else {
        return None;
    };
    entries
        .iter()
        .find(|(candidate, _)| matches!(candidate, CborValue::Text(text) if text == label))
        .map(|(_, value)| value)
}

/// True when `header` contains an integer label.
#[must_use]
pub fn header_has(header: &CborValue, label: i64) -> bool {
    header_get(header, label).is_some()
}

/// True when `header` contains a text label.
#[must_use]
pub fn header_has_text(header: &CborValue, label: &str) -> bool {
    header_get_text(header, label).is_some()
}

/// Checks that no label appears in both header hashes.
pub(crate) fn check_disjoint_headers(protected: &CborValue, unprotected: &CborValue) -> Result<()> {
    let CborValue::Map(protected_entries) = protected else {
        return Ok(());
    };
    let CborValue::Map(unprotected_entries) = unprotected else {
        return Ok(());
    };
    let mut unprotected_keys: Vec<Vec<u8>> = Vec::with_capacity(unprotected_entries.len());
    for (key, _) in unprotected_entries {
        unprotected_keys.push(
            cbor::encode_deterministic(key)
                .map_err(|err| error("invalid_header_label", err.to_string()))?,
        );
    }
    for (key, _) in protected_entries {
        let encoded = cbor::encode_deterministic(key)
            .map_err(|err| error("invalid_header_label", err.to_string()))?;
        if unprotected_keys.contains(&encoded) {
            return Err(error(
                "duplicate_header_label",
                "header label present in both protected and unprotected buckets",
            ));
        }
    }
    Ok(())
}

/// Returns the CBOR integer value of an item when it is an integer that
/// fits in an `i64`.
pub(crate) fn integer_value(value: &CborValue) -> Option<i64> {
    match value {
        CborValue::Unsigned(number) => i64::try_from(*number).ok(),
        CborValue::Negative(argument) => {
            let magnitude = i128::from(*argument) + 1;
            let value = -magnitude;
            i64::try_from(value).ok()
        }
        _ => None,
    }
}

/// Returns a cloned header map with `extra` entries appended. Callers
/// check label conflicts before calling.
pub(crate) fn merge_header_entries(
    header: &CborValue,
    extra: Vec<(CborValue, CborValue)>,
) -> CborValue {
    let mut entries = match header {
        CborValue::Map(entries) => entries.clone(),
        _ => Vec::new(),
    };
    entries.extend(extra);
    CborValue::Map(entries)
}
