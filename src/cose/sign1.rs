//! COSE_Sign1 (RFC 9052 Section 4.2) creation, decoding and
//! verification over deterministic CBOR.
//!
//! # `Sig_structure` (RFC 9052 Section 4.4)
//!
//! ```text
//! ["Signature1", body_protected, external_aad, payload]
//! ```
//!
//! encoded with RFC 8949 Section 4.2.1 deterministic encoding.
//! `body_protected` is the exact protected-header byte string carried in
//! the message (or the zero-length byte string when none is present);
//! `payload` is always the full payload, even in detached content mode.

use crate::cbor::{self, CborValue};
use crate::error::{Error, Result};
use crate::signing::Backend;

use super::{
    algorithm_info, check_disjoint_headers, error, header_get, integer_value, normalize_header,
    validate_header_map, ALGORITHMS, CONTEXT_SIGNATURE1, EMPTY_BYTES, HEADER_ALG, TAG_COSE_SIGN1,
};

/// A decoded or freshly built COSE_Sign1 message.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// The exact serialized protected header bytes carried in the
    /// message (empty when there is no protected header).
    pub protected_bytes: Vec<u8>,
    /// The decoded protected header map.
    pub protected_header: CborValue,
    /// The unprotected header map.
    pub unprotected_header: CborValue,
    /// The payload bytes, or `None` for a detached message.
    pub payload: Option<Vec<u8>>,
    /// The raw signature bytes.
    pub signature: Vec<u8>,
    /// True when the message was wrapped in CBOR tag 18
    /// (`COSE_Sign1_Tagged`).
    pub tagged: bool,
}

impl Message {
    /// Builds a message from its parts without validating header
    /// invariants (Ruby `Canon::Cose::Sign1::Message.new`). Callers that
    /// want validation should use [`build`] or [`decode`].
    #[must_use]
    pub fn new(
        protected_bytes: Vec<u8>,
        protected_header: CborValue,
        unprotected_header: CborValue,
        payload: Option<Vec<u8>>,
        signature: Vec<u8>,
        tagged: bool,
    ) -> Self {
        Message {
            protected_bytes,
            protected_header,
            unprotected_header,
            payload,
            signature,
            tagged,
        }
    }

    /// True when the message is wrapped in CBOR tag 18
    /// (`COSE_Sign1_Tagged`).
    #[must_use]
    pub fn tagged(&self) -> bool {
        self.tagged
    }

    /// True when the payload is detached (`payload` field nil).
    #[must_use]
    pub fn detached(&self) -> bool {
        self.payload.is_none()
    }

    /// The COSE algorithm identifier from the protected header.
    #[must_use]
    pub fn alg(&self) -> Option<i64> {
        header_get(&self.protected_header, HEADER_ALG).and_then(integer_value)
    }

    /// Encodes the message with deterministic CBOR. The protected
    /// header bytes are emitted verbatim.
    ///
    /// `tagged` `None` keeps the message's own tag state; `Some(true)` /
    /// `Some(false)` force `COSE_Sign1_Tagged` / untagged.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cose`] for an invalid unprotected header map or
    /// an encoding refusal.
    pub fn to_cbor(&self, tagged: Option<bool>) -> Result<Vec<u8>> {
        let unprotected = normalize_header(Some(&self.unprotected_header), "unprotected header")?;
        let array = CborValue::array(vec![
            CborValue::bytes(self.protected_bytes.clone()),
            unprotected,
            self.payload
                .as_ref()
                .map_or(CborValue::Null, |payload| CborValue::bytes(payload.clone())),
            CborValue::bytes(self.signature.clone()),
        ]);
        let wrap = tagged.unwrap_or(self.tagged);
        let value = if wrap {
            CborValue::Tag(TAG_COSE_SIGN1, Box::new(array))
        } else {
            array
        };
        cbor::encode_deterministic(&value)
            .map_err(|err| error("invalid_cbor", format!("cannot encode COSE_Sign1: {err}")))
    }

    /// The deterministic `Sig_structure` bytes for this message with an
    /// empty `external_aad`.
    ///
    /// `payload` supplies the detached payload when the message carries
    /// none.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cose`] with reason `missing_payload` or
    /// `payload_mismatch` when the supplied payload conflicts with the
    /// carried payload.
    pub fn sig_structure(&self, payload: Option<&[u8]>) -> Result<Vec<u8>> {
        self.sig_structure_with_aad(payload, EMPTY_BYTES)
    }

    /// The deterministic `Sig_structure` bytes for this message with
    /// explicit externally supplied authenticated data.
    ///
    /// # Errors
    ///
    /// As [`Message::sig_structure`].
    pub fn sig_structure_with_aad(
        &self,
        payload: Option<&[u8]>,
        external_aad: &[u8],
    ) -> Result<Vec<u8>> {
        let resolved = self.resolve_payload(payload)?;
        sig_structure(resolved, &self.protected_bytes, external_aad)
    }

    /// Resolves the payload for signing/verification: the carried
    /// payload, or the supplied detached payload.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cose`] with reason `missing_payload` when a
    /// detached payload is missing, and `payload_mismatch` when a
    /// supplied payload conflicts with a carried payload.
    pub fn resolve_payload<'a>(&'a self, payload: Option<&'a [u8]>) -> Result<&'a [u8]> {
        match (&self.payload, payload) {
            (None, None) => Err(error("missing_payload", "detached payload is required")),
            (None, Some(supplied)) => Ok(supplied),
            (Some(carried), None) => Ok(carried.as_slice()),
            (Some(carried), Some(supplied)) => {
                if carried.as_slice() == supplied {
                    Ok(carried.as_slice())
                } else {
                    Err(error(
                        "payload_mismatch",
                        "supplied payload does not match the carried payload",
                    ))
                }
            }
        }
    }

    /// Verifies this message (equivalently [`verify_message`]).
    #[must_use]
    pub fn verify(&self, params: &VerifyParams<'_>, backend: &dyn Backend) -> VerificationResult {
        verify_message(self, params, backend)
    }
}

/// Result of [`verify`] and [`verify_message`].
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationResult {
    /// True when the signature verified and every structural check
    /// passed.
    pub valid: bool,
    /// Machine-readable failure category when invalid.
    pub reason: Option<String>,
    /// The decoded message when the input decoded successfully.
    pub message: Option<Message>,
}

impl VerificationResult {
    pub(crate) fn success(message: Message) -> Self {
        VerificationResult {
            valid: true,
            reason: None,
            message: Some(message),
        }
    }

    pub(crate) fn invalid_result(reason: &str, message: Option<Message>) -> Self {
        VerificationResult {
            valid: false,
            reason: Some(reason.to_string()),
            message,
        }
    }

    /// True when the message verified.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.valid
    }

    /// True when the message did not verify.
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

    /// The carried payload of the decoded message.
    #[must_use]
    pub fn payload(&self) -> Option<&[u8]> {
        self.message
            .as_ref()
            .and_then(|message| message.payload.as_deref())
    }

    /// The signature bytes of the decoded message.
    #[must_use]
    pub fn signature(&self) -> Option<&[u8]> {
        self.message
            .as_ref()
            .map(|message| message.signature.as_slice())
    }

    /// The serialized protected header bytes of the decoded message.
    #[must_use]
    pub fn protected_bytes(&self) -> Option<&[u8]> {
        self.message
            .as_ref()
            .map(|message| message.protected_bytes.as_slice())
    }
}

/// Parameters for [`build`] and [`create`] (Ruby keyword arguments of
/// `Canon::Cose::Sign1.build` / `.create`).
#[derive(Debug, Clone)]
pub struct Sign1Params<'a> {
    /// Payload bytes (always signed, even when detached).
    pub payload: &'a [u8],
    /// Protected header map (integer or text labels; must contain label
    /// 1 `alg`).
    pub protected_header: &'a CborValue,
    /// Opaque signing key for the backend.
    pub private_key: &'a [u8],
    /// Unprotected header map (`None` is the empty map).
    pub unprotected_header: Option<&'a CborValue>,
    /// Externally supplied authenticated data.
    pub external_aad: &'a [u8],
    /// True to emit a nil payload field.
    pub detached: bool,
    /// Expected COSE algorithm identifier; refused when the protected
    /// header's `alg` differs.
    pub expected_alg: Option<i64>,
    /// True to wrap the message in tag 18.
    pub tagged: bool,
}

impl<'a> Sign1Params<'a> {
    /// Parameters with the default options: empty unprotected header and
    /// external AAD, attached payload, tagged output, no expected-alg
    /// check.
    #[must_use]
    pub fn new(payload: &'a [u8], protected_header: &'a CborValue, private_key: &'a [u8]) -> Self {
        Sign1Params {
            payload,
            protected_header,
            private_key,
            unprotected_header: None,
            external_aad: EMPTY_BYTES,
            detached: false,
            expected_alg: None,
            tagged: true,
        }
    }

    /// Sets the unprotected header map.
    #[must_use]
    pub fn unprotected_header(mut self, header: &'a CborValue) -> Self {
        self.unprotected_header = Some(header);
        self
    }

    /// Sets the external authenticated data.
    #[must_use]
    pub fn external_aad(mut self, external_aad: &'a [u8]) -> Self {
        self.external_aad = external_aad;
        self
    }

    /// Selects detached content mode.
    #[must_use]
    pub fn detached(mut self, detached: bool) -> Self {
        self.detached = detached;
        self
    }

    /// Requires the protected header `alg` to equal `alg`.
    #[must_use]
    pub fn expected_alg(mut self, alg: i64) -> Self {
        self.expected_alg = Some(alg);
        self
    }

    /// Selects tag 18 wrapping.
    #[must_use]
    pub fn tagged(mut self, tagged: bool) -> Self {
        self.tagged = tagged;
        self
    }
}

/// Parameters for [`verify`] and [`verify_message`] (Ruby keyword
/// arguments of `Canon::Cose::Sign1.verify`).
/// Callable receiving the decoded message and returning a verification
/// key (for example from its `kid`).
pub type MessageKeyResolver<'a> = &'a dyn Fn(&Message) -> Option<Vec<u8>>;

#[derive(Clone)]
pub struct VerifyParams<'a> {
    /// Explicit verification key for the backend.
    pub public_key: Option<&'a [u8]>,
    /// Callable receiving the decoded message and returning a
    /// verification key.
    pub key_resolver: Option<MessageKeyResolver<'a>>,
    /// Detached payload when the message carries none.
    pub payload: Option<&'a [u8]>,
    /// External authenticated data.
    pub external_aad: &'a [u8],
    /// Expected COSE algorithm identifier.
    pub expected_alg: Option<i64>,
}

impl Default for VerifyParams<'_> {
    fn default() -> Self {
        VerifyParams {
            public_key: None,
            key_resolver: None,
            payload: None,
            external_aad: EMPTY_BYTES,
            expected_alg: None,
        }
    }
}

impl<'a> VerifyParams<'a> {
    /// Verification parameters with an explicit public key.
    #[must_use]
    pub fn with_public_key(public_key: &'a [u8]) -> Self {
        VerifyParams {
            public_key: Some(public_key),
            ..VerifyParams::default()
        }
    }

    /// Verification parameters with a key resolver.
    #[must_use]
    pub fn with_key_resolver(resolver: &'a dyn Fn(&Message) -> Option<Vec<u8>>) -> Self {
        VerifyParams {
            key_resolver: Some(resolver),
            ..VerifyParams::default()
        }
    }

    /// Sets the detached payload.
    #[must_use]
    pub fn payload(mut self, payload: &'a [u8]) -> Self {
        self.payload = Some(payload);
        self
    }

    /// Sets the external authenticated data.
    #[must_use]
    pub fn external_aad(mut self, external_aad: &'a [u8]) -> Self {
        self.external_aad = external_aad;
        self
    }

    /// Requires the protected header `alg` to equal `alg`.
    #[must_use]
    pub fn expected_alg(mut self, alg: i64) -> Self {
        self.expected_alg = Some(alg);
        self
    }
}

/// Builds and signs a COSE_Sign1 message.
///
/// # Errors
///
/// Returns [`Error::Cose`] for invalid headers, a missing/mismatched
/// algorithm, or a backend signing failure.
pub fn build(params: &Sign1Params<'_>, backend: &dyn Backend) -> Result<Message> {
    let protected_hash = normalize_header(Some(params.protected_header), "protected header")?;
    let unprotected_hash = normalize_header(params.unprotected_header, "unprotected header")?;
    check_disjoint_headers(&protected_hash, &unprotected_hash)?;
    let info = signing_algorithm(&protected_hash, params.expected_alg)?;
    let protected_bytes = encode_protected_header(&protected_hash)?;
    let structure = sig_structure(params.payload, &protected_bytes, params.external_aad)?;
    let signature = backend
        .sign(info.algorithm, &structure, params.private_key)
        .map_err(|err| crypto_error("COSE signing failed", err))?;
    Ok(Message::new(
        protected_bytes,
        protected_hash,
        unprotected_hash,
        if params.detached {
            None
        } else {
            Some(params.payload.to_vec())
        },
        signature,
        params.tagged,
    ))
}

/// Builds, signs and encodes a COSE_Sign1 message with deterministic
/// CBOR (tagged according to [`Sign1Params::tagged`]).
///
/// # Errors
///
/// As [`build`] plus the deterministic encoding refusals.
pub fn create(params: &Sign1Params<'_>, backend: &dyn Backend) -> Result<Vec<u8>> {
    let message = build(params, backend)?;
    message.to_cbor(Some(params.tagged))
}

/// Builds the RFC 9052 Section 4.4 `Sig_structure` bytes with
/// deterministic CBOR encoding, using the `Signature1` context.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_cbor` when the structure
/// cannot be encoded.
pub fn sig_structure(
    payload: &[u8],
    protected_header_bytes: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    sig_structure_with_context(
        CONTEXT_SIGNATURE1,
        protected_header_bytes,
        external_aad,
        payload,
    )
}

/// Builds the RFC 9052 Section 4.4 `Sig_structure` bytes with an
/// explicit context text string.
///
/// # Errors
///
/// As [`sig_structure`].
pub fn sig_structure_with_context(
    context: &str,
    protected_header_bytes: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let value = CborValue::array(vec![
        CborValue::text(context),
        CborValue::bytes(protected_header_bytes.to_vec()),
        CborValue::bytes(external_aad.to_vec()),
        CborValue::bytes(payload.to_vec()),
    ]);
    cbor::encode_deterministic(&value)
        .map_err(|err| error("invalid_cbor", format!("cannot build Sig_structure: {err}")))
}

/// Builds the `Sig_structure` bytes from a protected header map,
/// serializing the header with deterministic CBOR first.
///
/// # Errors
///
/// As [`encode_protected_header`] and [`sig_structure`].
pub fn sig_structure_from_header(
    protected_header: &CborValue,
    payload: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    let protected_bytes = encode_protected_header(protected_header)?;
    sig_structure(payload, &protected_bytes, external_aad)
}

/// Serializes a protected header map in deterministic CBOR; an empty
/// header serializes to the zero-length byte string.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `invalid_header` for a non-map
/// header, `invalid_header_label` for a non-integer/text label,
/// `duplicate_header_label` for a repeated label and `invalid_cbor` for
/// an encoding refusal.
pub fn encode_protected_header(protected_header: &CborValue) -> Result<Vec<u8>> {
    validate_header_map(protected_header, "protected header")?;
    let CborValue::Map(entries) = protected_header else {
        return Err(error(
            "invalid_header",
            "protected header must be a CBOR map",
        ));
    };
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    cbor::encode_deterministic(protected_header).map_err(|err| {
        error(
            "invalid_cbor",
            format!("cannot encode protected header: {err}"),
        )
    })
}

/// Decodes a serialized protected header byte string into a CBOR map. A
/// zero-length byte string decodes to the empty map.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `malformed_cbor` for malformed
/// CBOR, or the header-map validation refusals.
pub fn decode_protected_header(protected_bytes: &[u8]) -> Result<CborValue> {
    if protected_bytes.is_empty() {
        return Ok(CborValue::Map(Vec::new()));
    }
    let parsed = cbor::parse(protected_bytes).map_err(|err| {
        error(
            "malformed_cbor",
            format!("malformed protected header: {err}"),
        )
    })?;
    validate_header_map(&parsed, "protected header")?;
    Ok(parsed)
}

/// Decodes a COSE_Sign1 or COSE_Sign1_Tagged byte string.
///
/// Non-deterministic encodings are accepted when well-formed.
///
/// # Errors
///
/// Returns [`Error::Cose`] with reason `malformed_cbor`, `invalid_tag`,
/// `malformed_structure`, `invalid_header_label` or
/// `duplicate_header_label`.
pub fn decode(bytes: &[u8]) -> Result<Message> {
    let root = cbor::parse(bytes)
        .map_err(|err| error("malformed_cbor", format!("malformed COSE_Sign1: {err}")))?;
    let (tagged, content) = match root {
        CborValue::Tag(tag, inner) => {
            if tag != TAG_COSE_SIGN1 {
                return Err(error(
                    "invalid_tag",
                    format!("unexpected COSE tag {tag}, expected 18"),
                ));
            }
            (true, *inner)
        }
        other => (false, other),
    };
    let CborValue::Array(items) = content else {
        return Err(error(
            "malformed_structure",
            "COSE_Sign1 must be a four-element CBOR array",
        ));
    };
    if items.len() != 4 {
        return Err(error(
            "malformed_structure",
            "COSE_Sign1 must be a four-element CBOR array",
        ));
    }
    let mut items = items.into_iter();
    let protected_item = items.next().expect("four elements");
    let unprotected_item = items.next().expect("four elements");
    let payload_item = items.next().expect("four elements");
    let signature_item = items.next().expect("four elements");
    let protected_bytes = bytes_item(protected_item, "protected header")?;
    let CborValue::Map(_) = &unprotected_item else {
        return Err(error(
            "malformed_structure",
            "unprotected header must be a CBOR map",
        ));
    };
    validate_header_map(&unprotected_item, "unprotected header")?;
    let protected_header = decode_protected_header(&protected_bytes)?;
    check_disjoint_headers(&protected_header, &unprotected_item)?;
    let payload = match payload_item {
        CborValue::Bytes(bytes) => Some(bytes),
        CborValue::Null => None,
        _ => {
            return Err(error(
                "malformed_structure",
                "COSE_Sign1 payload must be a byte string or nil",
            ))
        }
    };
    let signature = bytes_item(signature_item, "signature")?;
    Ok(Message::new(
        protected_bytes,
        protected_header,
        unprotected_item,
        payload,
        signature,
        tagged,
    ))
}

/// Verifies a COSE_Sign1 message given as CBOR bytes.
///
/// Decode and structural failures, missing keys and signature failures
/// are reported as an invalid [`VerificationResult`]; the detected
/// failure category is in [`VerificationResult::reason`].
#[must_use]
pub fn verify(
    bytes: &[u8],
    params: &VerifyParams<'_>,
    backend: &dyn Backend,
) -> VerificationResult {
    match decode(bytes) {
        Ok(message) => verify_message(&message, params, backend),
        Err(err) => {
            VerificationResult::invalid_result(err.reason().unwrap_or("malformed_cbor"), None)
        }
    }
}

/// Verifies a decoded COSE_Sign1 message.
#[must_use]
pub fn verify_message(
    message: &Message,
    params: &VerifyParams<'_>,
    backend: &dyn Backend,
) -> VerificationResult {
    let algorithm_id = match verify_algorithm_hash(&message.protected_header, params.expected_alg) {
        Ok(algorithm) => algorithm,
        Err(reason) => return VerificationResult::invalid_result(reason, Some(message.clone())),
    };
    let payload = match verification_payload(message, params.payload) {
        Ok(payload) => payload,
        Err(reason) => return VerificationResult::invalid_result(reason, Some(message.clone())),
    };
    let structure = match sig_structure(payload, &message.protected_bytes, params.external_aad) {
        Ok(structure) => structure,
        Err(err) => {
            return VerificationResult::invalid_result(
                err.reason().unwrap_or("invalid_cbor"),
                Some(message.clone()),
            )
        }
    };
    let key = if let Some(key) = params.public_key {
        Some(key.to_vec())
    } else if let Some(resolver) = params.key_resolver {
        resolver(message)
    } else {
        None
    };
    let Some(key) = key else {
        return VerificationResult::invalid_result("missing_key", Some(message.clone()));
    };
    let info = algorithm_info(algorithm_id).expect("algorithm was validated");
    match backend.verify(info.algorithm, &structure, &message.signature, &key) {
        Ok(true) => VerificationResult::success(message.clone()),
        Ok(false) => VerificationResult::invalid_result("invalid_signature", Some(message.clone())),
        Err(err) => VerificationResult::invalid_result(
            err.reason().unwrap_or("crypto_error"),
            Some(message.clone()),
        ),
    }
}

/// Verifies a COSE algorithm from a protected header hash.
///
/// Returns the algorithm identifier or a failure reason category
/// (`missing_algorithm`, `invalid_algorithm`, `unsupported_algorithm`,
/// `alg_mismatch`).
pub(crate) fn verify_algorithm_hash(
    header: &CborValue,
    expected: Option<i64>,
) -> std::result::Result<i64, &'static str> {
    let Some(value) = header_get(header, HEADER_ALG) else {
        return Err("missing_algorithm");
    };
    let Some(alg) = integer_value(value) else {
        return Err("invalid_algorithm");
    };
    if !ALGORITHMS.iter().any(|entry| entry.id == alg) {
        return Err("unsupported_algorithm");
    }
    if let Some(expected) = expected {
        if expected != alg {
            return Err("alg_mismatch");
        }
    }
    Ok(alg)
}

fn signing_algorithm(
    protected_header: &CborValue,
    expected: Option<i64>,
) -> Result<&'static super::AlgorithmInfo> {
    match verify_algorithm_hash(protected_header, expected) {
        Ok(alg) => algorithm_info(alg),
        Err(reason) => Err(error(
            reason,
            "protected header alg is required and must be a supported COSE algorithm identifier",
        )),
    }
}

fn verification_payload<'a>(
    message: &'a Message,
    supplied: Option<&'a [u8]>,
) -> std::result::Result<&'a [u8], &'static str> {
    match (&message.payload, supplied) {
        (None, None) => Err("missing_payload"),
        (None, Some(supplied)) => Ok(supplied),
        (Some(carried), None) => Ok(carried.as_slice()),
        (Some(carried), Some(supplied)) => {
            if carried.as_slice() == supplied {
                Ok(carried.as_slice())
            } else {
                Err("payload_mismatch")
            }
        }
    }
}

fn bytes_item(item: CborValue, label: &str) -> Result<Vec<u8>> {
    match item {
        CborValue::Bytes(bytes) => Ok(bytes),
        _ => Err(error(
            "malformed_structure",
            format!("{label} must be a CBOR byte string"),
        )),
    }
}

fn crypto_error(context: &str, backend_error: Error) -> Error {
    if backend_error.reason().is_some() {
        return backend_error;
    }
    error("crypto_error", format!("{context}: {backend_error}"))
}
