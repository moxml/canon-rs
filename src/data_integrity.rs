//! W3C Data Integrity proof preimages and verification
//! (moxml/canon-rs#65).
//!
//! Implements the proof configuration, transformation, hashing,
//! serialization and verification algorithms of:
//!
//! * W3C Data Integrity EdDSA Cryptosuites v1.0: `eddsa-jcs-2022` and
//!   `eddsa-rdfc-2022` (RFC 8032 Ed25519 over SHA-256, base58-btc
//!   Multibase proofValue).
//! * W3C Quantum-Resistant Cryptosuites (TR v1.0 and editor's draft):
//!   `mldsa44-jcs-2024`, `mldsa44-rdfc-2024`, `mldsa65-jcs-2024`,
//!   `mldsa65-rdfc-2024`, `mldsa87-jcs-2024`, `mldsa87-rdfc-2024`,
//!   `slhdsa128-jcs-2024`, `slhdsa128-rdfc-2024`, `slhdsa192-jcs-2024`,
//!   `slhdsa192-rdfc-2024`, `slhdsa256-jcs-2024`, `slhdsa256-rdfc-2024`
//!   (FIPS 204 ML-DSA / FIPS 205 SLH-DSA over SHA-256/SHA-384/SHA-512
//!   by claimed security category, base64-url-nopad Multibase
//!   proofValue).
//!
//! The signed bytes are always `proofConfigHash ||
//! transformedDocumentHash` (SHA-256/384/512 with the suite's hash): the
//! proof configuration clones the proof options, carries the unsecured
//! document's `@context` where the suite requires it, and is
//! canonicalized with JCS (RFC 8785) or RDFC-1.0 (via
//! [`crate::jsonld`] and [`crate::rdfc`] with the suite's hash
//! algorithm). Remote JSON-LD contexts are never fetched: supply them in
//! [`DataIntegrityOptions::contexts`], as everywhere else in canon.
//!
//! Cryptography goes through a pluggable [`Backend`] (see
//! [`crate::signing`]). Pass the verification key bytes directly or
//! resolve them from a `did:key` Multikey verification method.

pub mod multibase;

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::json::{generate_compact, parse, JsonNumber, JsonValue};
use crate::jsonld::{self, JsonLdOptions};
use crate::rdfc::{self, NQuads, RdfcDigest, RdfcOptions};
use crate::signing::{Backend, SignatureAlgorithm};

/// Callable resolving raw verification-key bytes from a
/// verification method identifier.
pub type KeyResolver<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;
use crate::util::hex_encode;

use multibase::MultibaseBase;

/// Proof canonicalization mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canonicalization {
    /// RFC 8785 JSON Canonicalization Scheme.
    Jcs,
    /// RDF Dataset Canonicalization 1.0 (canonical N-Quads).
    Rdfc,
}

/// Multibase alphabet used for the `proofValue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofEncoding {
    /// Base58-btc with prefix `z`.
    Base58Btc,
    /// Unpadded base64-url with prefix `u`.
    Base64Url,
}

impl ProofEncoding {
    fn base(self) -> MultibaseBase {
        match self {
            ProofEncoding::Base58Btc => MultibaseBase::Base58Btc,
            ProofEncoding::Base64Url => MultibaseBase::Base64Url,
        }
    }

    fn prefix(self) -> char {
        match self {
            ProofEncoding::Base58Btc => 'z',
            ProofEncoding::Base64Url => 'u',
        }
    }
}

/// Metadata for a W3C Data Integrity cryptosuite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    /// Cryptosuite identifier (for example `"eddsa-jcs-2022"`).
    pub name: &'static str,
    /// Proof canonicalization mode.
    pub canonicalization: Canonicalization,
    /// Hash algorithm for `hashData` and the RDFC hash parameter.
    pub digest: RdfcDigest,
    /// Signature algorithm.
    pub algorithm: SignatureAlgorithm,
    /// Fixed signature size in bytes.
    pub signature_size: usize,
    /// Digest size in bytes.
    pub hash_size: usize,
    /// Multibase alphabet of `proofValue`.
    pub proof_encoding: ProofEncoding,
    /// Hex multicodec prefix of the Multikey public key.
    pub multikey_prefix: &'static str,
    /// True when the proof configuration inherits the document's
    /// `@context`.
    pub auto_context: bool,
}

macro_rules! suite {
    ($name:literal, $canon:ident, $digest:ident, $alg:ident, $sig:literal, $hash:literal, $enc:ident, $prefix:literal, $ctx:literal) => {
        Suite {
            name: $name,
            canonicalization: Canonicalization::$canon,
            digest: RdfcDigest::$digest,
            algorithm: SignatureAlgorithm::$alg,
            signature_size: $sig,
            hash_size: $hash,
            proof_encoding: ProofEncoding::$enc,
            multikey_prefix: $prefix,
            auto_context: $ctx,
        }
    };
}

/// The supported Data Integrity cryptosuites, in the Ruby registry order.
pub const SUITES: &[Suite] = &[
    suite!(
        "eddsa-jcs-2022",
        Jcs,
        Sha256,
        Ed25519,
        64,
        32,
        Base58Btc,
        "ed01",
        false
    ),
    suite!(
        "eddsa-rdfc-2022",
        Rdfc,
        Sha256,
        Ed25519,
        64,
        32,
        Base58Btc,
        "ed01",
        true
    ),
    suite!(
        "mldsa44-jcs-2024",
        Jcs,
        Sha256,
        MlDsa44,
        2420,
        32,
        Base64Url,
        "9024",
        true
    ),
    suite!(
        "mldsa44-rdfc-2024",
        Rdfc,
        Sha256,
        MlDsa44,
        2420,
        32,
        Base64Url,
        "9024",
        true
    ),
    suite!(
        "mldsa65-jcs-2024",
        Jcs,
        Sha384,
        MlDsa65,
        3309,
        48,
        Base64Url,
        "9124",
        true
    ),
    suite!(
        "mldsa65-rdfc-2024",
        Rdfc,
        Sha384,
        MlDsa65,
        3309,
        48,
        Base64Url,
        "9124",
        true
    ),
    suite!(
        "mldsa87-jcs-2024",
        Jcs,
        Sha512,
        MlDsa87,
        4627,
        64,
        Base64Url,
        "9224",
        true
    ),
    suite!(
        "mldsa87-rdfc-2024",
        Rdfc,
        Sha512,
        MlDsa87,
        4627,
        64,
        Base64Url,
        "9224",
        true
    ),
    suite!(
        "slhdsa128-jcs-2024",
        Jcs,
        Sha256,
        SlhDsa128,
        7856,
        32,
        Base64Url,
        "a024",
        true
    ),
    suite!(
        "slhdsa128-rdfc-2024",
        Rdfc,
        Sha256,
        SlhDsa128,
        7856,
        32,
        Base64Url,
        "a024",
        true
    ),
    suite!(
        "slhdsa192-jcs-2024",
        Jcs,
        Sha384,
        SlhDsa192,
        16224,
        48,
        Base64Url,
        "a424",
        true
    ),
    suite!(
        "slhdsa192-rdfc-2024",
        Rdfc,
        Sha384,
        SlhDsa192,
        16224,
        48,
        Base64Url,
        "a424",
        true
    ),
    suite!(
        "slhdsa256-jcs-2024",
        Jcs,
        Sha512,
        SlhDsa256,
        29792,
        64,
        Base64Url,
        "a824",
        true
    ),
    suite!(
        "slhdsa256-rdfc-2024",
        Rdfc,
        Sha512,
        SlhDsa256,
        29792,
        64,
        Base64Url,
        "a824",
        true
    ),
];

/// Multicodec public-key prefixes for the Multikey key encodings used by
/// the suites (hex prefix, algorithm and raw public-key size).
const PUBLIC_PREFIXES: &[(&str, SignatureAlgorithm, usize)] = &[
    ("ed01", SignatureAlgorithm::Ed25519, 32),
    ("9024", SignatureAlgorithm::MlDsa44, 1312),
    ("9124", SignatureAlgorithm::MlDsa65, 1952),
    ("9224", SignatureAlgorithm::MlDsa87, 2592),
    ("a024", SignatureAlgorithm::SlhDsa128, 32),
    ("a424", SignatureAlgorithm::SlhDsa192, 48),
    ("a824", SignatureAlgorithm::SlhDsa256, 64),
];

/// Result of [`verify_proof`].
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationResult {
    /// True when the proof verified.
    pub verified: bool,
    /// The cryptosuite identifier.
    pub cryptosuite: String,
    /// The unsecured document (proof removed) when verification
    /// succeeded.
    pub verified_document: Option<JsonValue>,
    /// The canonical proof configuration (JCS text or canonical
    /// N-Quads).
    pub proof_configuration: Option<String>,
    /// The canonical transformed document (JCS text or canonical
    /// N-Quads).
    pub transformed_document: Option<String>,
    /// The signed preimage bytes (`proofConfigHash ||
    /// transformedDocumentHash`).
    pub hash_data: Option<Vec<u8>>,
    /// The decoded signature bytes.
    pub proof_bytes: Option<Vec<u8>>,
    /// Machine-readable failure category when verification failed.
    pub reason: Option<String>,
}

impl VerificationResult {
    fn failed(cryptosuite: &str, reason: &str) -> Self {
        VerificationResult {
            verified: false,
            cryptosuite: cryptosuite.to_string(),
            verified_document: None,
            proof_configuration: None,
            transformed_document: None,
            hash_data: None,
            proof_bytes: None,
            reason: Some(reason.to_string()),
        }
    }

    /// True when verification succeeded.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.verified
    }

    /// The failure reason category when verification failed.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

/// Options for the Data Integrity helpers: the optional cryptosuite
/// override plus the static offline JSON-LD context loader and document
/// base IRI.
#[derive(Debug, Clone, Default)]
pub struct DataIntegrityOptions {
    /// Explicit cryptosuite identifier. Must match
    /// `proof_options["cryptosuite"]` when both are given.
    pub cryptosuite: Option<String>,
    /// Static offline context map: remote context URL → context document
    /// JSON text (with a top-level `@context` entry).
    pub contexts: BTreeMap<String, String>,
    /// Document base IRI for JSON-LD expansion.
    pub base: Option<String>,
}

impl DataIntegrityOptions {
    /// Options with a static offline context map.
    #[must_use]
    pub fn with_contexts(contexts: BTreeMap<String, String>) -> Self {
        DataIntegrityOptions {
            cryptosuite: None,
            contexts,
            base: None,
        }
    }

    /// Selects an explicit cryptosuite identifier.
    #[must_use]
    pub fn cryptosuite(mut self, cryptosuite: &str) -> Self {
        self.cryptosuite = Some(cryptosuite.to_string());
        self
    }

    /// Sets the document base IRI.
    #[must_use]
    pub fn base(mut self, base: &str) -> Self {
        self.base = Some(base.to_string());
        self
    }
}

/// Builds a canonical [`Error::DataIntegrity`].
fn error(reason: &str, message: impl Into<String>) -> Error {
    Error::DataIntegrity {
        reason: reason.to_string(),
        message: message.into(),
    }
}

fn error_message(error: &Error) -> String {
    match error {
        Error::DataIntegrity { message, .. } => message.clone(),
        other => other.to_string(),
    }
}

/// The supported cryptosuite identifiers.
#[must_use]
pub fn supported_cryptosuites() -> Vec<&'static str> {
    SUITES.iter().map(|suite| suite.name).collect()
}

/// True when `name` is a supported cryptosuite identifier.
#[must_use]
pub fn supported_cryptosuite(name: &str) -> bool {
    SUITES.iter().any(|suite| suite.name == name)
}

/// Returns the suite metadata for a cryptosuite identifier.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `unsupported_cryptosuite`
/// for an unknown name.
pub fn suite_for(name: &str) -> Result<&'static Suite> {
    SUITES
        .iter()
        .find(|suite| suite.name == name)
        .ok_or_else(|| {
            error(
                "unsupported_cryptosuite",
                format!("unsupported cryptosuite: {name:?}"),
            )
        })
}

/// Canonical proof configuration for `proof_options` against
/// `document` (the unsecured document).
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] for malformed input, an invalid
/// proof configuration, an unsupported cryptosuite or a
/// canonicalization failure.
pub fn proof_configuration(
    document: &str,
    proof_options: &str,
    options: &DataIntegrityOptions,
) -> Result<String> {
    let document = unsecured_document(document)?;
    let proof_options = parse_object(proof_options, "proof options", "invalid_input")?;
    let suite = create_suite_for(&proof_options, options.cryptosuite.as_deref())?;
    let config = build_proof_configuration(&document, &proof_options, suite)?;
    canonicalize(&config, suite, options)
}

/// Canonical transformed document (the unsecured document after JCS or
/// RDFC-1.0 per the suite).
///
/// # Errors
///
/// As [`proof_configuration`].
pub fn transformed_document(
    document: &str,
    cryptosuite: &str,
    options: &DataIntegrityOptions,
) -> Result<String> {
    let document = unsecured_document(document)?;
    let suite = suite_for(cryptosuite)?;
    canonicalize(&document, suite, options)
}

/// The signing preimage bytes: `proofConfigHash ||
/// transformedDocumentHash`.
///
/// # Errors
///
/// As [`proof_configuration`].
pub fn hash_data(
    document: &str,
    proof_options: &str,
    options: &DataIntegrityOptions,
) -> Result<Vec<u8>> {
    let document = unsecured_document(document)?;
    let proof_options = parse_object(proof_options, "proof options", "invalid_input")?;
    let suite = create_suite_for(&proof_options, options.cryptosuite.as_deref())?;
    let config = build_proof_configuration(&document, &proof_options, suite)?;
    let proof_bytes = canonicalize(&config, suite, options)?;
    let doc_bytes = canonicalize(&document, suite, options)?;
    let mut data = digest(suite, proof_bytes.as_bytes());
    data.extend(digest(suite, doc_bytes.as_bytes()));
    Ok(data)
}

/// The lowercase hex form of [`hash_data`].
///
/// # Errors
///
/// As [`proof_configuration`].
pub fn hash_data_hex(
    document: &str,
    proof_options: &str,
    options: &DataIntegrityOptions,
) -> Result<String> {
    Ok(hex_encode(&hash_data(document, proof_options, options)?))
}

/// Alias for [`hash_data`]: the bytes that are signed and verified.
///
/// # Errors
///
/// As [`proof_configuration`].
pub fn preimage(
    document: &str,
    proof_options: &str,
    options: &DataIntegrityOptions,
) -> Result<Vec<u8>> {
    hash_data(document, proof_options, options)
}

/// Creates a Data Integrity proof for an unsecured document, returning
/// the proof object with `proofValue` added.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] for malformed input, an invalid
/// proof configuration, an unsupported cryptosuite, a canonicalization
/// failure or a backend signing failure (including a signature whose
/// size does not match the suite).
pub fn create_proof(
    document: &str,
    proof_options: &str,
    private_key: &[u8],
    backend: &dyn Backend,
    options: &DataIntegrityOptions,
) -> Result<JsonValue> {
    let document = unsecured_document(document)?;
    let proof_options = parse_object(proof_options, "proof options", "invalid_input")?;
    let suite = create_suite_for(&proof_options, options.cryptosuite.as_deref())?;
    let mut proof = remove_member(&proof_options, "proofValue");
    validate_proof_type(&proof, suite)?;
    validate_created(&proof)?;
    if suite.canonicalization == Canonicalization::Jcs {
        if let Some(context) = document.get("@context") {
            set_member(&mut proof, "@context", context.clone());
        }
    }
    let config = build_proof_configuration(&document, &proof, suite)?;
    let proof_bytes = canonicalize(&config, suite, options)?;
    let doc_bytes = canonicalize(&document, suite, options)?;
    let mut data = digest(suite, proof_bytes.as_bytes());
    data.extend(digest(suite, doc_bytes.as_bytes()));
    let signature = backend
        .sign(suite.algorithm, &data, private_key)
        .map_err(|err| crypto_error("signing failed", err))?;
    if signature.len() != suite.signature_size {
        return Err(error(
            "crypto_error",
            format!(
                "signature from backend has wrong size: {} bytes (expected {} for {})",
                signature.len(),
                suite.signature_size,
                suite.name
            ),
        ));
    }
    let proof_value = multibase::encode(&signature, suite.proof_encoding.base())?;
    set_member(&mut proof, "proofValue", JsonValue::String(proof_value));
    Ok(proof)
}

/// Verifies the proof on a secured document.
///
/// The verification key is taken from `public_key` when given, otherwise
/// resolved by `key_resolver` or extracted from a `did:key:`
/// verificationMethod (Multikey multibase).
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] for malformed documents, unsupported
/// suites, missing keys and canonicalization failures; tampered
/// documents/options yield `Ok(result)` with `verified == false`.
pub fn verify_proof(
    document: &str,
    public_key: Option<&[u8]>,
    key_resolver: Option<KeyResolver<'_>>,
    backend: &dyn Backend,
    options: &DataIntegrityOptions,
) -> Result<VerificationResult> {
    let secured = normalize_document(document)?;
    let Some(proof @ JsonValue::Object(_)) = secured.get("proof") else {
        return Err(error(
            "invalid_proof",
            "secured document has no proof object",
        ));
    };
    let suite = match proof.get("cryptosuite") {
        Some(JsonValue::String(name)) => suite_for(name)?,
        Some(other) => {
            return Err(error(
                "unsupported_cryptosuite",
                format!("unsupported cryptosuite: {}", other.ruby_to_s()),
            ))
        }
        None => {
            return Err(error(
                "unsupported_cryptosuite",
                "unsupported cryptosuite: nil",
            ))
        }
    };
    let proof_options = remove_member(proof, "proofValue");
    validate_proof_type(&proof_options, suite)?;
    validate_created(&proof_options)?;
    let mut unsecured = remove_member(&secured, "proof");
    let proof_bytes = decode_proof_value(proof.get("proofValue"), suite)?;
    if suite.name == "eddsa-jcs-2022" && proof_options.get("@context").is_some() {
        if !context_prefix_matches(&secured, &proof_options) {
            return Ok(VerificationResult::failed(
                suite.name,
                "context_prefix_mismatch",
            ));
        }
        let context = proof_options
            .get("@context")
            .cloned()
            .expect("@context is present");
        set_member(&mut unsecured, "@context", context);
    }
    let config = build_proof_configuration(&unsecured, &proof_options, suite)?;
    let proof_bytes_canon = canonicalize(&config, suite, options)?;
    let doc_bytes = canonicalize(&unsecured, suite, options)?;
    let mut data = digest(suite, proof_bytes_canon.as_bytes());
    data.extend(digest(suite, doc_bytes.as_bytes()));
    let key = resolve_verification_key(
        suite,
        proof_options.get("verificationMethod"),
        public_key,
        key_resolver,
    )?;
    let verified = if proof_bytes.len() == suite.signature_size {
        backend
            .verify(suite.algorithm, &data, &proof_bytes, &key)
            .map_err(|err| crypto_error("verification failed", err))?
    } else {
        false
    };
    Ok(VerificationResult {
        verified,
        cryptosuite: suite.name.to_string(),
        verified_document: if verified { Some(unsecured) } else { None },
        proof_configuration: Some(proof_bytes_canon),
        transformed_document: Some(doc_bytes),
        hash_data: Some(data),
        proof_bytes: Some(proof_bytes),
        reason: if verified {
            None
        } else {
            Some("verification_failed".to_string())
        },
    })
}

/// Decodes a `did:key:` or Multikey multibase public key into its
/// algorithm and raw public-key bytes.
///
/// # Errors
///
/// Returns [`Error::DataIntegrity`] with reason `invalid_multikey` for
/// an invalid multibase body, an unrecognized multicodec prefix or a
/// length mismatch.
pub fn public_key_from_multikey(multikey: &str) -> Result<(SignatureAlgorithm, Vec<u8>)> {
    let text = match multikey.strip_prefix("did:key:") {
        Some(rest) => rest.split('#').next().unwrap_or(rest),
        None => multikey,
    };
    let decoded = multibase::decode(text).map_err(|err| {
        error(
            "invalid_multikey",
            format!("invalid multikey: {}", error_message(&err)),
        )
    })?;
    let (algorithm, raw) = multikey_public_bytes(&decoded).ok_or_else(|| {
        error(
            "invalid_multikey",
            "unrecognised Multikey multicodec prefix or size",
        )
    })?;
    Ok((algorithm, raw.to_vec()))
}

/// Splits a decoded Multikey byte string into its algorithm and raw key
/// bytes; `None` when the prefix is unknown or the length does not
/// match.
#[must_use]
pub fn multikey_public_bytes(decoded: &[u8]) -> Option<(SignatureAlgorithm, &[u8])> {
    if decoded.len() <= 2 {
        return None;
    }
    let prefix = hex_encode(&decoded[..2]);
    let (_, algorithm, raw_size) = PUBLIC_PREFIXES
        .iter()
        .find(|(candidate, _, _)| *candidate == prefix)?;
    if decoded.len() - 2 != *raw_size {
        return None;
    }
    Some((*algorithm, &decoded[2..]))
}

/// True when `value` is a valid XML Schema 1.1 dateTime lexical form.
///
/// Matches Ruby `Canon::DataIntegrity.valid_xsd_datetime?`: an optional
/// negative year with at least four digits, month/day validity (with
/// leap years), an optional fractional second, an optional timezone
/// (`Z` or `±HH:MM`, offsets up to 14:00) and the `24:00:00` end-of-day
/// form.
#[must_use]
pub fn valid_xsd_datetime(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut pos = 0usize;
    if bytes.first() == Some(&b'-') {
        pos += 1;
    }
    let year_start = pos;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    if pos - year_start < 4 {
        return false;
    }
    let year_digits = &bytes[year_start..pos];
    let mut year_mod_400 = 0u32;
    for &digit in year_digits {
        year_mod_400 = (year_mod_400 * 10 + u32::from(digit - b'0')) % 400;
    }
    let leap = year_mod_400 % 4 == 0 && (year_mod_400 % 100 != 0 || year_mod_400 == 0);

    if bytes.get(pos) != Some(&b'-') {
        return false;
    }
    pos += 1;
    let Some(month) = parse_two_digits(bytes, &mut pos) else {
        return false;
    };
    if bytes.get(pos) != Some(&b'-') {
        return false;
    }
    pos += 1;
    let Some(day) = parse_two_digits(bytes, &mut pos) else {
        return false;
    };
    if bytes.get(pos) != Some(&b'T') {
        return false;
    }
    pos += 1;
    let Some(hour) = parse_two_digits(bytes, &mut pos) else {
        return false;
    };
    if bytes.get(pos) != Some(&b':') {
        return false;
    }
    pos += 1;
    let Some(minute) = parse_two_digits(bytes, &mut pos) else {
        return false;
    };
    if bytes.get(pos) != Some(&b':') {
        return false;
    }
    pos += 1;
    let Some(second) = parse_two_digits(bytes, &mut pos) else {
        return false;
    };
    let mut fraction_nonzero = false;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            if bytes[pos] != b'0' {
                fraction_nonzero = true;
            }
            pos += 1;
        }
        if pos == start {
            return false;
        }
    }
    let mut timezone: Option<(u32, u32)> = None;
    match bytes.get(pos) {
        Some(b'Z') => pos += 1,
        Some(b'+') | Some(b'-') => {
            pos += 1;
            let Some(tz_hour) = parse_two_digits(bytes, &mut pos) else {
                return false;
            };
            if bytes.get(pos) != Some(&b':') {
                return false;
            }
            pos += 1;
            let Some(tz_minute) = parse_two_digits(bytes, &mut pos) else {
                return false;
            };
            timezone = Some((tz_hour, tz_minute));
        }
        _ => {}
    }
    if pos != bytes.len() {
        return false;
    }

    if !(1..=12).contains(&month) {
        return false;
    }
    let days = days_in_month(month, leap);
    if !(1..=days).contains(&day) {
        return false;
    }
    if minute > 59 || second > 59 {
        return false;
    }
    if hour == 24 {
        if minute != 0 || second != 0 || fraction_nonzero {
            return false;
        }
    } else if hour > 23 {
        return false;
    }
    if let Some((tz_hour, tz_minute)) = timezone {
        if tz_hour > 14 || tz_minute > 59 {
            return false;
        }
        if tz_hour == 14 && tz_minute != 0 {
            return false;
        }
    }
    true
}

fn parse_two_digits(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let first = *bytes.get(*pos)?;
    let second = *bytes.get(*pos + 1)?;
    if !first.is_ascii_digit() || !second.is_ascii_digit() {
        return None;
    }
    *pos += 2;
    Some(u32::from(first - b'0') * 10 + u32::from(second - b'0'))
}

fn days_in_month(month: u32, leap: bool) -> u32 {
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// -- internals -------------------------------------------------------------

fn normalize_document(document: &str) -> Result<JsonValue> {
    let parsed = parse(document).map_err(|err| {
        error(
            "malformed_json",
            format!("malformed JSON document: {}", error_message(&err)),
        )
    })?;
    if !matches!(parsed, JsonValue::Object(_)) {
        return Err(error("invalid_input", "document must be a JSON object"));
    }
    Ok(parsed)
}

fn unsecured_document(document: &str) -> Result<JsonValue> {
    let document = normalize_document(document)?;
    Ok(remove_member(&document, "proof"))
}

fn parse_object(text: &str, label: &str, parse_reason: &str) -> Result<JsonValue> {
    let parsed = parse(text).map_err(|err| {
        error(
            parse_reason,
            format!("malformed {label}: {}", error_message(&err)),
        )
    })?;
    if !matches!(parsed, JsonValue::Object(_)) {
        return Err(error(
            "invalid_input",
            format!("{label} must be a JSON object"),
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

fn build_proof_configuration(
    document: &JsonValue,
    proof_options: &JsonValue,
    suite: &Suite,
) -> Result<JsonValue> {
    let mut config = proof_options.clone();
    remove_member_in_place(&mut config, "proofValue");
    validate_proof_type(&config, suite)?;
    validate_created(&config)?;
    if suite.auto_context {
        if let Some(context) = document.get("@context") {
            set_member(&mut config, "@context", context.clone());
        }
    }
    Ok(config)
}

fn remove_member_in_place(value: &mut JsonValue, name: &str) {
    if let JsonValue::Object(entries) = value {
        entries.retain(|(key, _)| key != name);
    }
}

fn validate_proof_type(config: &JsonValue, suite: &Suite) -> Result<()> {
    match config.get("type") {
        Some(JsonValue::String(value)) if value == "DataIntegrityProof" => {}
        other => {
            return Err(error(
                "invalid_proof_configuration",
                format!(
                    "proof type must be DataIntegrityProof; got {}",
                    format_value(other)
                ),
            ))
        }
    }
    match config.get("cryptosuite") {
        Some(JsonValue::String(value)) if value == suite.name => {}
        other => {
            return Err(error(
                "invalid_proof_configuration",
                format!(
                    "proof cryptosuite must be {}; got {}",
                    suite.name,
                    format_value(other)
                ),
            ))
        }
    }
    Ok(())
}

fn format_value(value: Option<&JsonValue>) -> String {
    match value {
        None => "nil".to_string(),
        Some(JsonValue::String(text)) => format!("{text:?}"),
        Some(other) => other.ruby_to_s(),
    }
}

fn validate_created(config: &JsonValue) -> Result<()> {
    let Some(created) = config.get("created") else {
        return Ok(());
    };
    match created {
        JsonValue::String(text) if valid_xsd_datetime(text) => Ok(()),
        other => Err(error(
            "invalid_datetime",
            format!(
                "proof created value is not a valid XML Schema dateTime: {}",
                format_value(Some(other))
            ),
        )),
    }
}

fn canonicalize(
    document: &JsonValue,
    suite: &Suite,
    options: &DataIntegrityOptions,
) -> Result<String> {
    match suite.canonicalization {
        Canonicalization::Jcs => crate::jcs_serialize(document).map_err(|err| {
            error(
                "canonicalization_error",
                format!("canonicalization failed: {}", error_message(&err)),
            )
        }),
        Canonicalization::Rdfc => rdfc_canonicalize(document, suite, options),
    }
}

fn rdfc_canonicalize(
    document: &JsonValue,
    suite: &Suite,
    options: &DataIntegrityOptions,
) -> Result<String> {
    let text = generate_compact(document).map_err(|err| {
        error(
            "canonicalization_error",
            format!("canonicalization failed: {}", error_message(&err)),
        )
    })?;
    let jsonld_options = JsonLdOptions {
        contexts: options.contexts.clone(),
        document_base: options.base.clone(),
        ..JsonLdOptions::default()
    };
    let dataset = jsonld::expand_with(&text, &jsonld_options).map_err(|err| {
        error(
            "canonicalization_error",
            format!("canonicalization failed: {}", error_message(&err)),
        )
    })?;
    let rdfc_options = RdfcOptions {
        digest: suite.digest,
        ..RdfcOptions::default()
    };
    let relabeled = rdfc::canonicalize_dataset(&dataset, &rdfc_options).map_err(|err| {
        error(
            "canonicalization_error",
            format!("canonicalization failed: {}", error_message(&err)),
        )
    })?;
    Ok(NQuads::serialize(&relabeled))
}

fn digest(suite: &Suite, bytes: &[u8]) -> Vec<u8> {
    suite.digest.digest(bytes)
}

fn create_suite_for(options: &JsonValue, cryptosuite: Option<&str>) -> Result<&'static Suite> {
    if let (Some(explicit), Some(option_value)) = (cryptosuite, options.get("cryptosuite")) {
        let matches = matches!(option_value, JsonValue::String(option) if option == explicit);
        if !matches {
            return Err(error(
                "invalid_proof_configuration",
                format!(
                    "cryptosuite {explicit:?} does not match proof option {}",
                    format_value(Some(option_value))
                ),
            ));
        }
    }
    let suite_name = match options.get("cryptosuite") {
        Some(JsonValue::String(name)) => name.as_str(),
        Some(other) => {
            return Err(error(
                "unsupported_cryptosuite",
                format!("unsupported cryptosuite: {}", other.ruby_to_s()),
            ))
        }
        None => match cryptosuite {
            Some(name) => name,
            None => {
                return Err(error(
                    "invalid_proof_configuration",
                    "cryptosuite is required",
                ))
            }
        },
    };
    suite_for(suite_name)
}

fn decode_proof_value(proof_value: Option<&JsonValue>, suite: &Suite) -> Result<Vec<u8>> {
    let Some(JsonValue::String(value)) = proof_value else {
        return Err(error(
            "invalid_proof_value",
            "proof has no proofValue string",
        ));
    };
    if value.is_empty() {
        return Err(error(
            "invalid_proof_value",
            "proof has no proofValue string",
        ));
    }
    let expected = suite.proof_encoding.prefix();
    if !value.starts_with(expected) {
        return Err(error(
            "invalid_proof_value",
            format!(
                "proofValue for {} must use multibase prefix {:?}",
                suite.name, expected
            ),
        ));
    }
    multibase::decode(value).map_err(|err| {
        error(
            "invalid_proof_value",
            format!("invalid proofValue: {}", error_message(&err)),
        )
    })
}

fn resolve_verification_key(
    suite: &Suite,
    verification_method: Option<&JsonValue>,
    public_key: Option<&[u8]>,
    key_resolver: Option<KeyResolver<'_>>,
) -> Result<Vec<u8>> {
    if let Some(key) = public_key {
        return Ok(key.to_vec());
    }
    if let Some(resolver) = key_resolver {
        let method = match verification_method {
            Some(JsonValue::String(method)) => method.as_str(),
            _ => "",
        };
        return resolver(method).ok_or_else(|| {
            error(
                "missing_key",
                format!("key resolver returned nil for {method:?}"),
            )
        });
    }
    let Some(JsonValue::String(method)) = verification_method else {
        return Err(error(
            "missing_key",
            format!(
                "cannot resolve verificationMethod {} without public_key: or key_resolver:",
                format_value(verification_method)
            ),
        ));
    };
    let Some(rest) = method.strip_prefix("did:key:") else {
        return Err(error(
            "missing_key",
            format!(
                "cannot resolve verificationMethod {method:?} without public_key: or key_resolver:"
            ),
        ));
    };
    let (multibase, fragment) = match rest.split_once('#') {
        Some((multibase, fragment)) => (multibase, Some(fragment)),
        None => (rest, None),
    };
    if let Some(fragment) = fragment {
        if !fragment.is_empty() && fragment != multibase {
            return Err(error(
                "invalid_multikey",
                format!("did:key fragment {fragment:?} does not match its multibase identifier"),
            ));
        }
    }
    let decoded = multibase::decode(multibase).map_err(|err| {
        error(
            "invalid_multikey",
            format!("invalid did:key multibase: {}", error_message(&err)),
        )
    })?;
    let Some((algorithm, raw)) = multikey_public_bytes(&decoded) else {
        return Err(error(
            "invalid_multikey",
            "unrecognised Multikey multicodec prefix or size",
        ));
    };
    if algorithm != suite.algorithm {
        return Err(error(
            "invalid_multikey",
            format!(
                "verification key algorithm {} does not match cryptosuite {}",
                algorithm.name(),
                suite.name
            ),
        ));
    }
    Ok(raw.to_vec())
}

fn context_prefix_matches(secured: &JsonValue, options: &JsonValue) -> bool {
    let Some(proof_context) = options.get("@context") else {
        return false;
    };
    let Some(document_context) = secured.get("@context") else {
        return false;
    };
    let proof_list: Vec<&JsonValue> = match proof_context {
        JsonValue::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    let document_list: Vec<&JsonValue> = match document_context {
        JsonValue::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    if document_list.len() < proof_list.len() {
        return false;
    }
    proof_list
        .iter()
        .zip(document_list.iter())
        .all(|(left, right)| json_equal(left, right))
}

fn json_equal(left: &JsonValue, right: &JsonValue) -> bool {
    match (left, right) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(a), JsonValue::Bool(b)) => a == b,
        (JsonValue::String(a), JsonValue::String(b)) => a == b,
        (JsonValue::Number(a), JsonValue::Number(b)) => numbers_equal(a, b),
        (JsonValue::Array(a), JsonValue::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| json_equal(x, y))
        }
        (JsonValue::Object(a), JsonValue::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|(key, value)| {
                    b.iter()
                        .find(|(other, _)| other == key)
                        .is_some_and(|(_, other_value)| json_equal(value, other_value))
                })
        }
        _ => false,
    }
}

fn numbers_equal(left: &JsonNumber, right: &JsonNumber) -> bool {
    match (left, right) {
        (JsonNumber::Int(a), JsonNumber::Int(b)) => a == b,
        (JsonNumber::Float(a), JsonNumber::Float(b)) => a == b,
        (JsonNumber::Int(a), JsonNumber::Float(b)) => (*a as f64) == *b,
        (JsonNumber::Float(a), JsonNumber::Int(b)) => *a == (*b as f64),
    }
}

fn crypto_error(context: &str, backend_error: Error) -> Error {
    if backend_error.reason().is_some() {
        return backend_error;
    }
    error("crypto_error", format!("{context}: {backend_error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_registry_matches_the_ruby_metadata() {
        assert_eq!(supported_cryptosuites().len(), 14);
        assert!(supported_cryptosuite("eddsa-jcs-2022"));
        assert!(!supported_cryptosuite("bogus"));
        for suite in SUITES {
            assert_eq!(
                suite.hash_size,
                suite.digest.size(),
                "{} hash size",
                suite.name
            );
            assert_eq!(
                suite.signature_size,
                suite.algorithm.signature_size().expect("fixed size"),
                "{} signature size",
                suite.name
            );
        }
        assert!(
            SUITES
                .iter()
                .find(|suite| suite.name == "eddsa-rdfc-2022")
                .expect("suite")
                .auto_context
        );
        assert!(
            !SUITES
                .iter()
                .find(|suite| suite.name == "eddsa-jcs-2022")
                .expect("suite")
                .auto_context
        );
    }

    #[test]
    fn validates_xsd_datetime_lexical_values() {
        for value in [
            "2023-02-24T23:36:38Z",
            "2023-02-24T23:36:38.123+02:00",
            "-0001-01-01T00:00:00Z",
            "2024-02-29T00:00:00",
            "2023-02-24T24:00:00Z",
            "2023-02-24T24:00:00.000Z",
        ] {
            assert!(valid_xsd_datetime(value), "expected {value} to be valid");
        }
        for value in [
            "not-a-date",
            "2023-13-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2023-01-01T25:00:00Z",
            "2023-01-01T00:60:00Z",
            "2023-01-01T00:00:60Z",
            "2023-01-01T00:00:00+15:00",
            "2023-01-01T24:00:01Z",
            "2023-01-01T24:00:00.001Z",
            "2023-01-01T00:00:00+14:01",
            "2023-01-01T00:00:00.",
            "2023-01-01T00:00:00X",
            "23-01-01T00:00:00Z",
        ] {
            assert!(!valid_xsd_datetime(value), "expected {value} to be invalid");
        }
    }

    #[test]
    fn multikey_prefixes_decode_to_algorithms() {
        let ed = multibase::decode_hex(
            "ed01d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .expect("hex");
        let (algorithm, raw) = multikey_public_bytes(&ed).expect("valid multikey");
        assert_eq!(algorithm, SignatureAlgorithm::Ed25519);
        assert_eq!(raw.len(), 32);
        assert!(multikey_public_bytes(&ed[..2]).is_none());
        assert!(multikey_public_bytes(&[0xff, 0xff, 0x00]).is_none());
    }
}
