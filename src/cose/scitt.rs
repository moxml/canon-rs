//! SCITT (RFC 9942 / RFC 9943) helpers: Signed Statements, Transparent
//! Statements, RFC 9162 inclusion and consistency receipts, and their
//! signing preimages (`Sig_structure` bytes).
//!
//! A SCITT Signed Statement is a `COSE_Sign1_Tagged` whose protected
//! header includes the CWT Claims parameter (label 15) with the Issuer
//! (claim 1) and Subject (claim 2) claims, and identifies the signing
//! key with `kid` (label 4) or an X.509 reference (`x5t` label 34 or
//! `x5chain` label 33). A Transparent Statement carries one or more
//! Receipts in the unprotected `receipts` header (label 394).
//!
//! A receipt is itself a `COSE_Sign1_Tagged` whose protected header
//! carries the `alg` (1), `vds` (395) and CWT Claims (15) parameters,
//! and whose unprotected header carries the `vdp` map (396) with the
//! inclusion (`-1`) or consistency (`-2`) proofs. This module builds and
//! verifies the COSE envelope; Merkle proof math and X.509 trust
//! validation remain the caller's responsibility.

use crate::cbor::{self, CborValue};
use crate::error::Result;
use crate::signing::Backend;

use super::sign1::{self, Message, Sign1Params, VerificationResult, VerifyParams};
use super::{
    check_disjoint_headers, error, header_get, header_has, integer_value, merge_header_entries,
    normalize_header, validate_header_map, CWT_ISS, CWT_SUB, EMPTY_BYTES, HEADER_CWT_CLAIMS,
    HEADER_KID, HEADER_RECEIPTS, HEADER_VDP, HEADER_VDS, HEADER_X5CHAIN, HEADER_X5T,
    PROOF_CONSISTENCY, PROOF_INCLUSION, VDS_RFC9162_SHA256,
};

/// Maximum issuer claim length in characters (RFC 9943 Section 6).
pub const MAX_ISSUER_LENGTH: usize = 8192;

fn encode_value(value: &CborValue) -> Result<Vec<u8>> {
    cbor::encode_deterministic(value)
        .map_err(|err| error("invalid_cbor", format!("cannot encode CBOR: {err}")))
}

/// Parameters for [`signed_statement`] and
/// [`signed_statement_sig_structure`].
#[derive(Debug, Clone)]
pub struct StatementParams<'a> {
    /// Statement payload bytes.
    pub payload: &'a [u8],
    /// CWT `iss` claim.
    pub issuer: &'a str,
    /// CWT `sub` claim.
    pub subject: &'a str,
    /// Protected header (must include `alg` label 1 and a key identifier:
    /// `kid` label 4, `x5t` label 34 or `x5chain` label 33; must not
    /// include label 15).
    pub protected_header: &'a CborValue,
    /// Unprotected header map (`None` is the empty map).
    pub unprotected_header: Option<&'a CborValue>,
    /// Additional CWT claims (a CBOR map; must not conflict with issuer
    /// or subject).
    pub cwt_claims: Option<&'a CborValue>,
    /// True for a detached payload.
    pub detached: bool,
    /// External authenticated data.
    pub external_aad: &'a [u8],
}

impl<'a> StatementParams<'a> {
    /// Parameters with defaults: no extra CWT claims, empty unprotected
    /// header and external AAD, attached payload.
    #[must_use]
    pub fn new(
        payload: &'a [u8],
        issuer: &'a str,
        subject: &'a str,
        protected_header: &'a CborValue,
    ) -> Self {
        StatementParams {
            payload,
            issuer,
            subject,
            protected_header,
            unprotected_header: None,
            cwt_claims: None,
            detached: false,
            external_aad: EMPTY_BYTES,
        }
    }

    /// Sets the unprotected header map.
    #[must_use]
    pub fn unprotected_header(mut self, header: &'a CborValue) -> Self {
        self.unprotected_header = Some(header);
        self
    }

    /// Sets additional CWT claims.
    #[must_use]
    pub fn cwt_claims(mut self, claims: &'a CborValue) -> Self {
        self.cwt_claims = Some(claims);
        self
    }

    /// Selects detached content mode.
    #[must_use]
    pub fn detached(mut self, detached: bool) -> Self {
        self.detached = detached;
        self
    }

    /// Sets the external authenticated data.
    #[must_use]
    pub fn external_aad(mut self, external_aad: &'a [u8]) -> Self {
        self.external_aad = external_aad;
        self
    }
}

/// Parameters for the RFC 9162 inclusion receipt helpers.
#[derive(Debug, Clone)]
pub struct InclusionReceiptParams<'a> {
    /// Merkle Tree Hash (the signed payload).
    pub root: &'a [u8],
    /// CWT `iss` claim.
    pub issuer: &'a str,
    /// CWT `sub` claim.
    pub subject: &'a str,
    /// Protected header base (must include `alg` and a key identifier).
    pub protected_header: &'a CborValue,
    /// Tree size (positive).
    pub tree_size: u64,
    /// Leaf index (`0 <= leaf_index < tree_size`).
    pub leaf_index: u64,
    /// Inclusion path hashes (each 32 bytes).
    pub inclusion_path: &'a [Vec<u8>],
    /// Additional CWT claims.
    pub cwt_claims: Option<&'a CborValue>,
    /// Unprotected header map base (must not include `vdp` label 396).
    pub unprotected_header: Option<&'a CborValue>,
    /// True (the default) for a nil payload field.
    pub detached: bool,
    /// External authenticated data.
    pub external_aad: &'a [u8],
}

impl<'a> InclusionReceiptParams<'a> {
    /// Inclusion receipt parameters with the defaults `cwt_claims: None`,
    /// `unprotected_header: None`, `detached: true`, empty external AAD.
    #[must_use]
    pub fn new(
        root: &'a [u8],
        issuer: &'a str,
        subject: &'a str,
        protected_header: &'a CborValue,
        tree_size: u64,
        leaf_index: u64,
        inclusion_path: &'a [Vec<u8>],
    ) -> Self {
        InclusionReceiptParams {
            root,
            issuer,
            subject,
            protected_header,
            tree_size,
            leaf_index,
            inclusion_path,
            cwt_claims: None,
            unprotected_header: None,
            detached: true,
            external_aad: EMPTY_BYTES,
        }
    }

    /// Sets additional CWT claims.
    #[must_use]
    pub fn cwt_claims(mut self, claims: &'a CborValue) -> Self {
        self.cwt_claims = Some(claims);
        self
    }

    /// Sets the unprotected header map base.
    #[must_use]
    pub fn unprotected_header(mut self, header: &'a CborValue) -> Self {
        self.unprotected_header = Some(header);
        self
    }

    /// Selects detached content mode.
    #[must_use]
    pub fn detached(mut self, detached: bool) -> Self {
        self.detached = detached;
        self
    }

    /// Sets the external authenticated data.
    #[must_use]
    pub fn external_aad(mut self, external_aad: &'a [u8]) -> Self {
        self.external_aad = external_aad;
        self
    }
}

/// Parameters for the RFC 9162 consistency receipt helpers.
#[derive(Debug, Clone)]
pub struct ConsistencyReceiptParams<'a> {
    /// Newer Merkle Tree Hash (the signed payload).
    pub newer_root: &'a [u8],
    /// CWT `iss` claim.
    pub issuer: &'a str,
    /// CWT `sub` claim.
    pub subject: &'a str,
    /// Protected header base (must include `alg` and a key identifier).
    pub protected_header: &'a CborValue,
    /// Older tree size (positive, `<= tree_size_2`).
    pub tree_size_1: u64,
    /// Newer tree size (positive).
    pub tree_size_2: u64,
    /// Consistency path hashes (each 32 bytes).
    pub consistency_path: &'a [Vec<u8>],
    /// Additional CWT claims.
    pub cwt_claims: Option<&'a CborValue>,
    /// Unprotected header map base (must not include `vdp` label 396).
    pub unprotected_header: Option<&'a CborValue>,
    /// True (the default) for a nil payload field.
    pub detached: bool,
    /// External authenticated data.
    pub external_aad: &'a [u8],
}

impl<'a> ConsistencyReceiptParams<'a> {
    /// Consistency receipt parameters with the defaults `cwt_claims:
    /// None`, `unprotected_header: None`, `detached: true`, empty
    /// external AAD.
    #[must_use]
    pub fn new(
        newer_root: &'a [u8],
        issuer: &'a str,
        subject: &'a str,
        protected_header: &'a CborValue,
        tree_size_1: u64,
        tree_size_2: u64,
        consistency_path: &'a [Vec<u8>],
    ) -> Self {
        ConsistencyReceiptParams {
            newer_root,
            issuer,
            subject,
            protected_header,
            tree_size_1,
            tree_size_2,
            consistency_path,
            cwt_claims: None,
            unprotected_header: None,
            detached: true,
            external_aad: EMPTY_BYTES,
        }
    }

    /// Sets additional CWT claims.
    #[must_use]
    pub fn cwt_claims(mut self, claims: &'a CborValue) -> Self {
        self.cwt_claims = Some(claims);
        self
    }

    /// Sets the unprotected header map base.
    #[must_use]
    pub fn unprotected_header(mut self, header: &'a CborValue) -> Self {
        self.unprotected_header = Some(header);
        self
    }

    /// Selects detached content mode.
    #[must_use]
    pub fn detached(mut self, detached: bool) -> Self {
        self.detached = detached;
        self
    }

    /// Sets the external authenticated data.
    #[must_use]
    pub fn external_aad(mut self, external_aad: &'a [u8]) -> Self {
        self.external_aad = external_aad;
        self
    }
}

/// Builds and signs a SCITT Signed Statement (`COSE_Sign1_Tagged`).
///
/// # Errors
///
/// Returns [`Error::Cose`] for an invalid protected header or a backend
/// signing failure.
pub fn signed_statement(
    params: &StatementParams<'_>,
    private_key: &[u8],
    backend: &dyn Backend,
) -> Result<Vec<u8>> {
    let header = signed_statement_protected_header(
        params.protected_header,
        params.issuer,
        params.subject,
        params.cwt_claims,
    )?;
    let mut sign1 = Sign1Params::new(params.payload, &header, private_key)
        .detached(params.detached)
        .external_aad(params.external_aad);
    if let Some(unprotected) = params.unprotected_header {
        sign1 = sign1.unprotected_header(unprotected);
    }
    sign1::create(&sign1, backend)
}

/// The deterministic `Sig_structure` preimage bytes of a SCITT Signed
/// Statement.
///
/// # Errors
///
/// As [`signed_statement`].
pub fn signed_statement_sig_structure(params: &StatementParams<'_>) -> Result<Vec<u8>> {
    let header = signed_statement_protected_header(
        params.protected_header,
        params.issuer,
        params.subject,
        params.cwt_claims,
    )?;
    sign1::sig_structure_from_header(&header, params.payload, params.external_aad)
}

/// Verifies a SCITT Signed Statement: the required protected headers
/// (CWT Claims with iss/sub, key identifier) and the COSE signature.
#[must_use]
pub fn verify_signed_statement(
    message: &Message,
    params: &VerifyParams<'_>,
    backend: &dyn Backend,
) -> VerificationResult {
    if let Some(reason) = signed_statement_header_reason(&message.protected_header) {
        return VerificationResult::invalid_result(reason, Some(message.clone()));
    }
    sign1::verify_message(message, params, backend)
}

/// Verifies a SCITT Signed Statement given as CBOR bytes.
#[must_use]
pub fn verify_signed_statement_bytes(
    bytes: &[u8],
    params: &VerifyParams<'_>,
    backend: &dyn Backend,
) -> VerificationResult {
    match sign1::decode(bytes) {
        Ok(message) => verify_signed_statement(&message, params, backend),
        Err(err) => {
            VerificationResult::invalid_result(err.reason().unwrap_or("malformed_cbor"), None)
        }
    }
}

/// Attaches one or more Receipts to a Signed Statement, producing a
/// Transparent Statement (a `COSE_Sign1_Tagged` whose unprotected
/// header contains `receipts` label 394). The protected header and
/// signature are preserved; the unprotected header is not signed.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_receipt` for a malformed
/// or untagged receipt, `invalid_receipts` for a malformed existing
/// receipts header, or the header validation refusals.
pub fn attach_receipts(statement: &Message, receipts: &[Vec<u8>]) -> Result<Vec<u8>> {
    for receipt in receipts {
        validate_receipt_bytes(receipt)?;
    }
    let existing = receipts_from_message(statement)?;
    let mut combined = existing;
    combined.extend(receipts.iter().cloned());
    let normalized = normalize_header(Some(&statement.unprotected_header), "unprotected header")?;
    let unprotected = replace_header_entry(
        &normalized,
        HEADER_RECEIPTS,
        CborValue::array(combined.into_iter().map(CborValue::bytes).collect()),
    );
    check_disjoint_headers(&statement.protected_header, &unprotected)?;
    let transparent = Message::new(
        statement.protected_bytes.clone(),
        statement.protected_header.clone(),
        unprotected,
        statement.payload.clone(),
        statement.signature.clone(),
        true,
    );
    transparent.to_cbor(Some(true))
}

/// Attaches one or more Receipts to a Signed Statement given as CBOR
/// bytes, returning the Transparent Statement CBOR bytes.
///
/// # Errors
///
/// As [`attach_receipts`] plus the COSE decode refusals.
pub fn attach_receipts_bytes(statement: &[u8], receipts: &[Vec<u8>]) -> Result<Vec<u8>> {
    let decoded = sign1::decode(statement)?;
    attach_receipts(&decoded, receipts)
}

/// Extracts the Receipt CBOR byte strings from a Transparent
/// Statement's unprotected `receipts` header (label 394).
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_receipts` when the
/// header is not an array of byte strings.
pub fn receipts(message: &Message) -> Result<Vec<Vec<u8>>> {
    receipts_from_message(message)
}

/// Extracts the Receipt CBOR byte strings from Transparent Statement
/// CBOR bytes.
///
/// # Errors
///
/// As [`receipts`] plus the COSE decode refusals.
pub fn receipts_bytes(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    receipts(&sign1::decode(bytes)?)
}

/// Deterministic CBOR of an RFC 9162 inclusion proof content
/// structure: `[tree_size, leaf_index, [hash, ...]]`.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_proof` for a
/// non-positive tree size, an out-of-range leaf index or a path entry
/// that is not 32 bytes.
pub fn inclusion_proof_content<P: AsRef<[u8]>>(
    tree_size: u64,
    leaf_index: u64,
    inclusion_path: &[P],
) -> Result<Vec<u8>> {
    validate_tree_size(tree_size)?;
    if leaf_index >= tree_size {
        return Err(error(
            "invalid_proof",
            "leaf_index must be an Integer in 0...tree_size",
        ));
    }
    let path = validate_hash_path(inclusion_path, "inclusion_path")?;
    let value = CborValue::array(vec![
        CborValue::Unsigned(tree_size),
        CborValue::Unsigned(leaf_index),
        path,
    ]);
    encode_value(&value)
}

/// Deterministic CBOR of an RFC 9162 consistency proof content
/// structure: `[tree_size_1, tree_size_2, [hash, ...]]`.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_proof` for a
/// non-positive tree size, `tree_size_1 > tree_size_2` or a path entry
/// that is not 32 bytes.
pub fn consistency_proof_content<P: AsRef<[u8]>>(
    tree_size_1: u64,
    tree_size_2: u64,
    consistency_path: &[P],
) -> Result<Vec<u8>> {
    validate_tree_size(tree_size_1)?;
    validate_tree_size(tree_size_2)?;
    if tree_size_1 > tree_size_2 {
        return Err(error(
            "invalid_proof",
            "tree_size_1 must not exceed tree_size_2",
        ));
    }
    let path = validate_hash_path(consistency_path, "consistency_path")?;
    let value = CborValue::array(vec![
        CborValue::Unsigned(tree_size_1),
        CborValue::Unsigned(tree_size_2),
        path,
    ]);
    encode_value(&value)
}

/// Builds the protected and unprotected header maps for an RFC 9162
/// inclusion receipt.
///
/// # Errors
///
/// As [`inclusion_proof_content`] plus the SCITT protected-header
/// validation refusals.
pub fn inclusion_receipt_headers(
    params: &InclusionReceiptParams<'_>,
) -> Result<(CborValue, CborValue)> {
    let header = receipt_protected_header(
        params.protected_header,
        params.issuer,
        params.subject,
        params.cwt_claims,
    )?;
    let proof =
        inclusion_proof_content(params.tree_size, params.leaf_index, params.inclusion_path)?;
    let vdp = CborValue::map(vec![(
        CborValue::int(PROOF_INCLUSION),
        CborValue::array(vec![CborValue::bytes(proof)]),
    )]);
    Ok((
        header,
        CborValue::map(vec![(CborValue::int(HEADER_VDP), vdp)]),
    ))
}

/// Builds the protected and unprotected header maps for an RFC 9162
/// consistency receipt.
///
/// # Errors
///
/// As [`consistency_proof_content`] plus the SCITT protected-header
/// validation refusals.
pub fn consistency_receipt_headers(
    params: &ConsistencyReceiptParams<'_>,
) -> Result<(CborValue, CborValue)> {
    let header = receipt_protected_header(
        params.protected_header,
        params.issuer,
        params.subject,
        params.cwt_claims,
    )?;
    let proof = consistency_proof_content(
        params.tree_size_1,
        params.tree_size_2,
        params.consistency_path,
    )?;
    let vdp = CborValue::map(vec![(
        CborValue::int(PROOF_CONSISTENCY),
        CborValue::array(vec![CborValue::bytes(proof)]),
    )]);
    Ok((
        header,
        CborValue::map(vec![(CborValue::int(HEADER_VDP), vdp)]),
    ))
}

/// The deterministic `Sig_structure` preimage bytes of an RFC 9162
/// inclusion receipt.
///
/// # Errors
///
/// As [`inclusion_receipt_headers`].
pub fn inclusion_receipt_sig_structure(params: &InclusionReceiptParams<'_>) -> Result<Vec<u8>> {
    let (header, _) = inclusion_receipt_headers(params)?;
    sign1::sig_structure_from_header(&header, params.root, params.external_aad)
}

/// The deterministic `Sig_structure` preimage bytes of an RFC 9162
/// consistency receipt.
///
/// # Errors
///
/// As [`consistency_receipt_headers`].
pub fn consistency_receipt_sig_structure(params: &ConsistencyReceiptParams<'_>) -> Result<Vec<u8>> {
    let (header, _) = consistency_receipt_headers(params)?;
    sign1::sig_structure_from_header(&header, params.newer_root, params.external_aad)
}

/// Builds and signs an RFC 9162 inclusion receipt.
///
/// # Errors
///
/// As [`inclusion_receipt_headers`] plus the backend signing failure.
pub fn inclusion_receipt(
    params: &InclusionReceiptParams<'_>,
    private_key: &[u8],
    backend: &dyn Backend,
) -> Result<Vec<u8>> {
    let (header, proof_header) = inclusion_receipt_headers(params)?;
    let unprotected = merge_vdp(params.unprotected_header, proof_header)?;
    let sign1 = Sign1Params::new(params.root, &header, private_key)
        .unprotected_header(&unprotected)
        .detached(params.detached)
        .external_aad(params.external_aad);
    sign1::create(&sign1, backend)
}

/// Builds and signs an RFC 9162 consistency receipt.
///
/// # Errors
///
/// As [`consistency_receipt_headers`] plus the backend signing failure.
pub fn consistency_receipt(
    params: &ConsistencyReceiptParams<'_>,
    private_key: &[u8],
    backend: &dyn Backend,
) -> Result<Vec<u8>> {
    let (header, proof_header) = consistency_receipt_headers(params)?;
    let unprotected = merge_vdp(params.unprotected_header, proof_header)?;
    let sign1 = Sign1Params::new(params.newer_root, &header, private_key)
        .unprotected_header(&unprotected)
        .detached(params.detached)
        .external_aad(params.external_aad);
    sign1::create(&sign1, backend)
}

/// Verifies a SCITT or COSE receipt envelope: protected headers (`alg`,
/// `vds` = 1, CWT Claims, key identifier), the `vdp` proof structure,
/// and the COSE signature. The Merkle proof itself is only structurally
/// validated.
///
/// For a detached receipt, pass the Merkle Tree Hash as
/// [`VerifyParams::payload`].
#[must_use]
pub fn verify_receipt(
    bytes: &[u8],
    params: &VerifyParams<'_>,
    backend: &dyn Backend,
) -> VerificationResult {
    match sign1::decode(bytes) {
        Ok(message) => {
            if let Some(reason) = receipt_header_reason(&message) {
                return VerificationResult::invalid_result(reason, Some(message));
            }
            sign1::verify_message(&message, params, backend)
        }
        Err(err) => {
            VerificationResult::invalid_result(err.reason().unwrap_or("malformed_cbor"), None)
        }
    }
}

fn signed_statement_protected_header(
    protected_header: &CborValue,
    issuer: &str,
    subject: &str,
    cwt_claims: Option<&CborValue>,
) -> Result<CborValue> {
    validate_header_map(protected_header, "protected header")?;
    if header_has(protected_header, HEADER_CWT_CLAIMS) {
        return Err(error(
            "duplicate_header_label",
            "protected_header must not include CWT Claims (label 15); use issuer:/subject:/cwt_claims:",
        ));
    }
    let header = merge_header_entries(
        protected_header,
        vec![(
            CborValue::int(HEADER_CWT_CLAIMS),
            cwt_claims_map(issuer, subject, cwt_claims)?,
        )],
    );
    if let Some(reason) = signed_statement_header_reason(&header) {
        return Err(error(
            reason,
            format!("invalid SCITT protected header: {reason}"),
        ));
    }
    Ok(header)
}

fn receipt_protected_header(
    protected_header: &CborValue,
    issuer: &str,
    subject: &str,
    cwt_claims: Option<&CborValue>,
) -> Result<CborValue> {
    let header = signed_statement_protected_header(protected_header, issuer, subject, cwt_claims)?;
    if header_has(&header, HEADER_VDS) {
        return Err(error(
            "duplicate_header_label",
            "protected_header must not include vds (label 395)",
        ));
    }
    Ok(merge_header_entries(
        &header,
        vec![(
            CborValue::int(HEADER_VDS),
            CborValue::int(VDS_RFC9162_SHA256),
        )],
    ))
}

fn cwt_claims_map(issuer: &str, subject: &str, extra: Option<&CborValue>) -> Result<CborValue> {
    let extra_entries = match extra {
        None => &[][..],
        Some(CborValue::Map(entries)) => entries.as_slice(),
        Some(_) => {
            return Err(error("invalid_input", "cwt_claims must be a Hash"));
        }
    };
    validate_cwt_text(issuer, "issuer", Some(MAX_ISSUER_LENGTH))?;
    validate_cwt_text(subject, "subject", None)?;

    let mut claims: Vec<(CborValue, CborValue)> = vec![
        (CborValue::int(CWT_ISS), CborValue::text(issuer.to_string())),
        (
            CborValue::int(CWT_SUB),
            CborValue::text(subject.to_string()),
        ),
    ];
    for (key, value) in extra_entries {
        if *key == CborValue::int(CWT_ISS) {
            if !matches!(value, CborValue::Text(text) if text == issuer) {
                return Err(error(
                    "invalid_cwt_claims",
                    "cwt_claims issuer does not match issuer:",
                ));
            }
            continue;
        }
        if *key == CborValue::int(CWT_SUB) {
            if !matches!(value, CborValue::Text(text) if text == subject) {
                return Err(error(
                    "invalid_cwt_claims",
                    "cwt_claims subject does not match subject:",
                ));
            }
            continue;
        }
        claims.push((key.clone(), value.clone()));
    }
    Ok(CborValue::map(claims))
}

fn validate_cwt_text(value: &str, label: &str, max: Option<usize>) -> Result<()> {
    if value.is_empty() {
        return Err(error(
            "invalid_cwt_claims",
            format!("{label} must be a non-empty UTF-8 String"),
        ));
    }
    if let Some(max) = max {
        if value.chars().count() > max {
            return Err(error(
                "invalid_issuer_length",
                format!("{label} exceeds {max} characters"),
            ));
        }
    }
    Ok(())
}

fn valid_cwt_text(value: Option<&CborValue>) -> Option<&str> {
    match value {
        Some(CborValue::Text(text)) if !text.is_empty() => Some(text.as_str()),
        _ => None,
    }
}

fn signed_statement_header_reason(header: &CborValue) -> Option<&'static str> {
    let Some(claims) = header_get(header, HEADER_CWT_CLAIMS) else {
        return Some("missing_cwt_claims");
    };
    if !matches!(claims, CborValue::Map(_)) {
        return Some("missing_cwt_claims");
    }
    let Some(issuer) = valid_cwt_text(header_get(claims, CWT_ISS)) else {
        return Some("invalid_cwt_claims");
    };
    if issuer.chars().count() > MAX_ISSUER_LENGTH {
        return Some("invalid_issuer_length");
    }
    if valid_cwt_text(header_get(claims, CWT_SUB)).is_none() {
        return Some("invalid_cwt_claims");
    }
    identity_key_reason(header)
}

fn identity_key_reason(header: &CborValue) -> Option<&'static str> {
    if let Some(kid) = header_get(header, HEADER_KID) {
        return match kid {
            CborValue::Bytes(_) => None,
            _ => Some("invalid_key_identifier"),
        };
    }
    if header_has(header, HEADER_X5T) || header_has(header, HEADER_X5CHAIN) {
        return None;
    }
    Some("missing_key_identifier")
}

fn receipt_header_reason(message: &Message) -> Option<&'static str> {
    if let Some(reason) = signed_statement_header_reason(&message.protected_header) {
        return Some(reason);
    }
    match header_get(&message.protected_header, HEADER_VDS) {
        None => return Some("missing_vds"),
        Some(value) => {
            if integer_value(value) != Some(VDS_RFC9162_SHA256) {
                return Some("unsupported_vds");
            }
        }
    }
    validate_receipt_vdp(header_get(&message.unprotected_header, HEADER_VDP))
}

fn validate_receipt_vdp(vdp: Option<&CborValue>) -> Option<&'static str> {
    let Some(vdp) = vdp else {
        return Some("missing_vdp");
    };
    if !matches!(vdp, CborValue::Map(_)) {
        return Some("missing_vdp");
    }
    let inclusion = header_get(vdp, PROOF_INCLUSION);
    let consistency = header_get(vdp, PROOF_CONSISTENCY);
    if inclusion.is_none() && consistency.is_none() {
        return Some("invalid_vdp");
    }
    if inclusion.is_some() && consistency.is_some() {
        return Some("invalid_vdp");
    }
    if let Some(inclusion) = inclusion {
        validate_proof_entries(inclusion, true)
    } else {
        validate_proof_entries(consistency.expect("consistency is present"), false)
    }
}

fn validate_proof_entries(entries: &CborValue, inclusion: bool) -> Option<&'static str> {
    let CborValue::Array(items) = entries else {
        return Some("invalid_vdp");
    };
    if items.is_empty() {
        return Some("invalid_vdp");
    }
    for item in items {
        let CborValue::Bytes(bytes) = item else {
            return Some("invalid_proof");
        };
        if let Some(reason) = proof_entry_reason(bytes, inclusion) {
            return Some(reason);
        }
    }
    None
}

fn proof_entry_reason(bytes: &[u8], inclusion: bool) -> Option<&'static str> {
    let parsed = cbor::parse(bytes).ok()?;
    let CborValue::Array(items) = parsed else {
        return Some("invalid_proof");
    };
    if items.len() != 3 {
        return Some("invalid_proof");
    }
    let (Some(first), Some(second)) =
        (integer_item_value(&items[0]), integer_item_value(&items[1]))
    else {
        return Some("invalid_proof");
    };
    let CborValue::Array(path) = &items[2] else {
        return Some("invalid_proof");
    };
    if !path.iter().all(|item| matches!(item, CborValue::Bytes(_))) {
        return Some("invalid_proof");
    }
    if inclusion {
        if !(first >= 1 && second < first) {
            return Some("invalid_proof");
        }
    } else if !(first >= 1 && first <= second) {
        return Some("invalid_proof");
    }
    None
}

fn integer_item_value(value: &CborValue) -> Option<i128> {
    match value {
        CborValue::Unsigned(number) => Some(i128::from(*number)),
        CborValue::Negative(argument) => Some(-1i128 - i128::from(*argument)),
        _ => None,
    }
}

fn validate_tree_size(value: u64) -> Result<()> {
    if value == 0 {
        return Err(error(
            "invalid_proof",
            "tree_size must be a positive Integer",
        ));
    }
    Ok(())
}

fn validate_hash_path<P: AsRef<[u8]>>(path: &[P], label: &str) -> Result<CborValue> {
    let mut items = Vec::with_capacity(path.len());
    for hash in path {
        let hash = hash.as_ref();
        if hash.len() != 32 {
            return Err(error(
                "invalid_proof",
                format!("{label} entries must be 32-byte Strings"),
            ));
        }
        items.push(CborValue::bytes(hash.to_vec()));
    }
    Ok(CborValue::array(items))
}

fn validate_receipt_bytes(bytes: &[u8]) -> Result<()> {
    match sign1::decode(bytes) {
        Ok(decoded) => {
            if decoded.tagged() {
                Ok(())
            } else {
                Err(error(
                    "invalid_receipt",
                    "a Receipt must be a COSE_Sign1_Tagged",
                ))
            }
        }
        Err(err) => Err(error(
            "invalid_receipt",
            format!("invalid Receipt: {}", err),
        )),
    }
}

fn receipts_from_message(message: &Message) -> Result<Vec<Vec<u8>>> {
    let Some(value) = header_get(&message.unprotected_header, HEADER_RECEIPTS) else {
        return Ok(Vec::new());
    };
    let CborValue::Array(items) = value else {
        return Err(error(
            "invalid_receipts",
            "unprotected receipts header must be an Array of byte strings",
        ));
    };
    let mut receipts = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Bytes(bytes) = item else {
            return Err(error(
                "invalid_receipts",
                "unprotected receipts header must be an Array of byte strings",
            ));
        };
        receipts.push(bytes.clone());
    }
    Ok(receipts)
}

fn merge_vdp(unprotected_header: Option<&CborValue>, proof_header: CborValue) -> Result<CborValue> {
    let header = normalize_header(unprotected_header, "unprotected header")?;
    if header_has(&header, HEADER_VDP) {
        return Err(error(
            "duplicate_header_label",
            "unprotected_header must not include vdp (label 396)",
        ));
    }
    let extra = match proof_header {
        CborValue::Map(entries) => entries,
        _ => Vec::new(),
    };
    Ok(merge_header_entries(&header, extra))
}

fn replace_header_entry(header: &CborValue, label: i64, value: CborValue) -> CborValue {
    let key = CborValue::int(label);
    let mut entries: Vec<(CborValue, CborValue)> = match header {
        CborValue::Map(entries) => entries
            .iter()
            .filter(|(candidate, _)| *candidate != key)
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    entries.push((key, value));
    CborValue::map(entries)
}
