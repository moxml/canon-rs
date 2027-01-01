//! canon-c — the stable C ABI (`libcanon`) over canon-rs.
//!
//! Every canonical form, canonical digest, comparison, merge and patch
//! surface of canon-rs behind versioned `canon_*` C symbols. The crate
//! builds a shared library (`libcanon.so` / `libcanon.dylib` /
//! `canon.dll`), a static library (`libcanon.a` / `canon.lib`) and an
//! rlib; the C header is `include/canon.h`.
//!
//! # ABI contract
//!
//! * The interface is versioned by [`ABI_VERSION`] (`CANON_ABI_VERSION`
//!   in the header); [`canon_abi_version`] returns it at runtime.
//!   [`canon_version`] returns the wrapped canon-rs crate version.
//! * Every data-returning function returns an opaque [`CanonResult`],
//!   freed with [`canon_result_free`]. The payload is read with
//!   [`canon_result_data`] / [`canon_result_len`] and is valid until the
//!   result is freed. The payload buffer is always followed by a NUL
//!   terminator at index `len` (not counted in `len`).
//! * Status-only functions ([`canon_equivalent`]) return a
//!   [`CanonStatus`].
//! * A failure sets a thread-local error message, retrieved with
//!   [`canon_last_error`] (a newly allocated string, freed with
//!   [`canon_string_free`]). Every data-producing or comparison call
//!   clears the calling thread's previous last error; result accessors
//!   do not touch it.
//! * No panic crosses the ABI: every fallible entry point runs under
//!   `catch_unwind` and reports [`CanonStatus::Panic`] on an internal
//!   panic.
//! * `format` is a NUL-terminated ASCII format name (`xml`, `json`,
//!   `yaml`, `html`, `html4`, `html5`, `string`); `profile` is a
//!   NUL-terminated profile name, or NULL/empty for `default`. Document,
//!   patch and profile inputs are explicit `(pointer, length)` UTF-8
//!   byte pairs; a NULL pointer with length 0 is the empty document, a
//!   NULL pointer with non-zero length is [`CanonStatus::InvalidArgument`].
//! * All functions are reentrant; results are independent of one
//!   another, and the last-error slot is per thread.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::OnceLock;

use canon_rs::{
    canonical_bytes, canonical_digest, canonical_form, cbor_canonical_digest as rs_cbor_digest,
    cbor_canonical_form as rs_cbor_canonical_form, cbor_diff as rs_cbor_diff,
    cbor_equivalent as rs_cbor_equivalent, cborld_decode_json as rs_cborld_decode_json,
    cborld_encode as rs_cborld_encode, diff_with_profile, equivalent_with_profile,
    jcs_canonicalize, jsonl_canonical_digest_with as rs_jsonl_digest,
    jsonl_canonical_form_with as rs_jsonl_form, jsonl_digests as rs_jsonl_digests,
    jsonl_equivalent_with as rs_jsonl_equivalent, jsonld_canonical_digest as rs_jsonld_digest,
    jsonld_canonical_rdf as rs_jsonld_rdf, jsonld_equivalent as rs_jsonld_equivalent, merge::merge,
    merge::merge_with_options, patch, rdfc_canonical_digest as rs_rdfc_digest,
    rdfc_canonicalize as rs_rdfc_canonicalize, rdfc_diff as rs_rdfc_diff,
    rdfc_equivalent as rs_rdfc_equivalent, ruby_canonical_digest, ruby_canonical_form,
    yaml_multidoc_canonical_digest as rs_yaml_multidoc_digest,
    yaml_multidoc_canonical_form as rs_yaml_multidoc_form,
    yaml_multidoc_digests as rs_yaml_multidoc_digests,
    yaml_multidoc_equivalent as rs_yaml_multidoc_equivalent, CborDiffResult, CborldOptions,
    ComparisonResult, DiffValue, Error, Format, JsonNumber, JsonValue, JsonlOptions, MergeOptions,
    MergeResult, Profile, RdfcDiffResult,
};
use serde_json::{json, Map, Value};

/// The C ABI version. Bumped on any incompatible change to the symbols,
/// types or documented semantics of `include/canon.h`; mirrored by
/// `CANON_ABI_VERSION` in the header and reported by [`canon_abi_version`].
pub const ABI_VERSION: u32 = 1;

/// Status code of a C ABI call (matches `canon_status` in `canon.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonStatus {
    /// Success.
    Ok = 0,
    /// A required pointer was NULL, a length was invalid, or an input was
    /// not valid UTF-8.
    InvalidArgument = 1,
    /// An unsupported format, profile, patch format or merge format was
    /// requested.
    Unsupported = 2,
    /// Malformed input: an XML/HTML/JSON/YAML parse failure, a C14N or
    /// JCS refusal.
    Parse = 3,
    /// A patch operation failed, or the documents cannot be expressed as
    /// the requested patch format.
    Patch = 4,
    /// An internal panic was caught at the ABI boundary.
    Panic = 5,
}

/// Opaque result handle (`canon_result` in `canon.h`).
pub struct CanonResult {
    status: CanonStatus,
    /// Payload bytes (on success) or the UTF-8 error message (on
    /// failure), followed by a NUL terminator that is not counted in
    /// `len`.
    data: Vec<u8>,
    len: usize,
}

impl CanonResult {
    fn ok(payload: Vec<u8>) -> Self {
        let mut data = payload;
        let len = data.len();
        data.push(0);
        Self {
            status: CanonStatus::Ok,
            data,
            len,
        }
    }

    fn error(status: CanonStatus, message: &str) -> Self {
        let mut data: Vec<u8> = message
            .chars()
            .map(|ch| if ch == '\0' { ' ' } else { ch })
            .collect::<String>()
            .into_bytes();
        let len = data.len();
        data.push(0);
        Self { status, data, len }
    }
}

/// A typed failure inside the ABI layer: the status code plus the
/// human-readable message carried by the result and the last-error slot.
struct AbiError {
    status: CanonStatus,
    message: String,
}

impl AbiError {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            status: CanonStatus::InvalidArgument,
            message: message.into(),
        }
    }
}

fn status_for_error(error: &Error) -> CanonStatus {
    match error {
        Error::UnsupportedFormat(_)
        | Error::UnsupportedPatchFormat(_)
        | Error::UnsupportedMergeFormat(_)
        | Error::UnsupportedProfile { .. }
        | Error::CompareFormatMismatch { .. }
        | Error::YamlUnsupported(_) => CanonStatus::Unsupported,
        Error::PatchError { .. } | Error::PatchUnrepresentable(_) => CanonStatus::Patch,
        Error::Cose { reason, .. }
        | Error::DataIntegrity { reason, .. }
        | Error::AgentPayloadSigning { reason, .. } => match reason.as_str() {
            "unsupported_algorithm"
            | "unsupported_jws_algorithm"
            | "unsupported_cryptosuite"
            | "unsupported_key"
            | "unsupported_vds" => CanonStatus::Unsupported,
            "invalid_input"
            | "invalid_key"
            | "invalid_multikey"
            | "missing_key"
            | "invalid_proof_value" => CanonStatus::InvalidArgument,
            _ => CanonStatus::Parse,
        },
        Error::XmlParse(_)
        | Error::HtmlParse(_)
        | Error::C14n(_)
        | Error::XmlRelativeNamespaceUri(_)
        | Error::JsonParse(_)
        | Error::JsonDuplicateKey(_)
        | Error::JsonNumberOutOfRange(_)
        | Error::JcsNonFiniteNumber
        | Error::JcsIntegerOutOfRange(_)
        | Error::JcsInvalidUtf16(_)
        | Error::YamlParse(_)
        | Error::TomlParse(_)
        | Error::JsonlParse { .. }
        | Error::CborParse(_)
        | Error::CborDuplicateKey(_)
        | Error::CborNotDeterministic(_)
        | Error::NQuadsParse(_)
        | Error::Rdfc(_)
        | Error::JsonLd(_)
        | Error::JsonLdRemoteContext(_) => CanonStatus::Parse,
        Error::CborLd { code, .. } => match code.as_str() {
            "ERR_UNSUPPORTED_CODEC" => CanonStatus::Unsupported,
            "ERR_INVALID_REGISTRY_ENTRY"
            | "ERR_REGISTRY_ENTRY_MISMATCH"
            | "ERR_MISSING_TYPE_TABLE"
            | "ERR_INVALID_OPTIONS" => CanonStatus::InvalidArgument,
            _ => CanonStatus::Parse,
        },
        // A CBOR, N-Quads, TOML, multi-document stream or JSON-LD
        // document past a hazard limit is a malformed-input refusal
        // like any other parse failure.
        Error::SizeLimitExceeded { kind, .. }
            if kind.starts_with("cbor_")
                || kind.starts_with("cborld_")
                || kind.starts_with("rdfc_")
                || kind.starts_with("toml_")
                || kind.starts_with("multidoc_")
                || kind.starts_with("jsonl_")
                || kind.starts_with("jsonld_") =>
        {
            CanonStatus::Parse
        }
        // Streaming I/O failures never cross the C ABI (it has no
        // streaming entry point); the arm keeps the match exhaustive.
        // The semantic tree diff node-count guard is a caller
        // configuration limit, not a parse failure. `CborEncode` is a
        // model the encoder refuses, which no ABI input can produce.
        Error::Io(_) | Error::SizeLimitExceeded { .. } | Error::CborEncode(_) => {
            CanonStatus::InvalidArgument
        }
    }
}

fn abi_error(error: Error) -> AbiError {
    let status = status_for_error(&error);
    AbiError {
        status,
        message: error.to_string(),
    }
}

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn set_last_error(message: &str) {
    let message: String = message
        .chars()
        .map(|ch| if ch == '\0' { ' ' } else { ch })
        .collect();
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(message));
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = None);
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

fn error_result(status: CanonStatus, message: &str) -> *mut CanonResult {
    set_last_error(message);
    Box::into_raw(Box::new(CanonResult::error(status, message)))
}

/// Runs a data-producing body under `catch_unwind`, mapping success to an
/// OK result, a typed failure to an error result, and a panic to
/// `CanonStatus::Panic`.
fn ffi_result<F>(body: F) -> *mut CanonResult
where
    F: FnOnce() -> Result<Vec<u8>, AbiError>,
{
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(payload)) => Box::into_raw(Box::new(CanonResult::ok(payload))),
        Ok(Err(error)) => error_result(error.status, &error.message),
        Err(payload) => error_result(
            CanonStatus::Panic,
            &format!(
                "internal panic in libcanon: {}",
                panic_message(payload.as_ref())
            ),
        ),
    }
}

/// Runs a status-only body under `catch_unwind`.
fn ffi_status<F>(body: F) -> CanonStatus
where
    F: FnOnce() -> Result<(), AbiError>,
{
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => CanonStatus::Ok,
        Ok(Err(error)) => {
            set_last_error(&error.message);
            error.status
        }
        Err(payload) => {
            set_last_error(&format!(
                "internal panic in libcanon: {}",
                panic_message(payload.as_ref())
            ));
            CanonStatus::Panic
        }
    }
}

/// Reads a NUL-terminated format name and parses it into [`Format`].
///
/// # Safety
///
/// `pointer` must be NULL or point to a valid NUL-terminated C string.
unsafe fn parse_format(pointer: *const c_char) -> Result<Format, AbiError> {
    if pointer.is_null() {
        return Err(AbiError::invalid("format is NULL"));
    }
    let text = CStr::from_ptr(pointer)
        .to_str()
        .map_err(|_| AbiError::invalid("format is not valid UTF-8"))?;
    text.parse::<Format>().map_err(abi_error)
}

/// Borrows a `(pointer, length)` UTF-8 input pair as a `&str`. A NULL
/// pointer is accepted only for a zero length (the empty document).
///
/// # Safety
///
/// When `len > 0`, `pointer` must be non-NULL and point to `len` readable
/// bytes that stay valid for the duration of the call.
unsafe fn parse_text<'a>(
    pointer: *const c_char,
    len: usize,
    name: &str,
) -> Result<&'a str, AbiError> {
    if len == 0 {
        return Ok("");
    }
    if pointer.is_null() {
        return Err(AbiError::invalid(format!(
            "{name} is NULL with length {len}"
        )));
    }
    let bytes = slice::from_raw_parts(pointer.cast::<u8>(), len);
    std::str::from_utf8(bytes).map_err(|_| AbiError::invalid(format!("{name} is not valid UTF-8")))
}

/// Borrows a `(pointer, length)` raw byte input pair. A NULL pointer is
/// accepted only for a zero length (the empty input).
///
/// # Safety
///
/// When `len > 0`, `pointer` must be non-NULL and point to `len` readable
/// bytes that stay valid for the duration of the call.
unsafe fn parse_bytes<'a>(
    pointer: *const c_char,
    len: usize,
    name: &str,
) -> Result<&'a [u8], AbiError> {
    if len == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(AbiError::invalid(format!(
            "{name} is NULL with length {len}"
        )));
    }
    Ok(slice::from_raw_parts(pointer.cast::<u8>(), len))
}

/// Reads a NUL-terminated profile name; NULL or empty selects `default`.
///
/// # Safety
///
/// `pointer` must be NULL or point to a valid NUL-terminated C string.
unsafe fn parse_profile(pointer: *const c_char) -> Result<Profile, AbiError> {
    if pointer.is_null() {
        return Ok(Profile::Default);
    }
    let name = CStr::from_ptr(pointer)
        .to_str()
        .map_err(|_| AbiError::invalid("profile is not valid UTF-8"))?;
    match name {
        "" | "default" => Ok(Profile::Default),
        "strict" => Ok(Profile::Strict),
        "rendered" => Ok(Profile::Rendered),
        "spec_friendly" => Ok(Profile::SpecFriendly),
        "content_only" => Ok(Profile::ContentOnly),
        "html4" => Ok(Profile::Html4),
        "html5" => Ok(Profile::Html5),
        other => Err(AbiError {
            status: CanonStatus::Unsupported,
            message: format!(
                "unknown profile '{other}' (expected default, strict, rendered, spec_friendly, content_only, html4 or html5)"
            ),
        }),
    }
}

/// Borrows an optional identity-attribute name (`NULL` = format default,
/// empty string = identity alignment disabled).
///
/// # Safety
///
/// `pointer` must be NULL or point to a valid NUL-terminated C string.
unsafe fn parse_identity_attribute(pointer: *const c_char) -> Result<Option<String>, AbiError> {
    if pointer.is_null() {
        return Ok(None);
    }
    let text = CStr::from_ptr(pointer)
        .to_str()
        .map_err(|_| AbiError::invalid("identity_attribute is not valid UTF-8"))?;
    Ok(Some(text.to_string()))
}

// -- version ---------------------------------------------------------------

/// Returns the C ABI version ([`ABI_VERSION`]).
#[no_mangle]
pub extern "C" fn canon_abi_version() -> u32 {
    ABI_VERSION
}

/// Returns the wrapped canon-rs crate version as a static NUL-terminated
/// string, valid for the process lifetime. Do not free.
#[no_mangle]
pub extern "C" fn canon_version() -> *const c_char {
    static VERSION: OnceLock<Vec<u8>> = OnceLock::new();
    let bytes = VERSION.get_or_init(|| {
        let mut bytes = canon_rs::VERSION.as_bytes().to_vec();
        bytes.push(0);
        bytes
    });
    bytes.as_ptr().cast::<c_char>()
}

// -- canonical forms and digests -------------------------------------------

/// Canonical form of `input` in `format`: Inclusive C14N 1.1 for XML
/// (comments dropped), RFC 8785 JCS for JSON, key-sorted YAML, the HTML
/// canonical form.
#[no_mangle]
pub extern "C" fn canon_canonical_form(
    format: *const c_char,
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let input = unsafe { parse_text(input, input_len, "input") }?;
        canonical_form(format, input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Canonical form as UTF-8 bytes (identical bytes to
/// [`canon_canonical_form`]). The payload is returned through the result
/// handle so embedded NUL bytes, if any, are preserved by `*out_len`.
#[no_mangle]
pub extern "C" fn canon_canonical_bytes(
    format: *const c_char,
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let input = unsafe { parse_text(input, input_len, "input") }?;
        canonical_bytes(format, input).map_err(abi_error)
    })
}

/// Lowercase SHA-256 hex digest of the canonical form of `input` in
/// `format` (64 ASCII bytes, no newline).
#[no_mangle]
pub extern "C" fn canon_canonical_digest(
    format: *const c_char,
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let input = unsafe { parse_text(input, input_len, "input") }?;
        canonical_digest(format, input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Ruby `Canon.format` parity: XML returns C14N with comments dropped,
/// YAML the key-sorted canonical form, JSON Ruby's sorted
/// `JSON.pretty_generate` form (distinct from RFC 8785 JCS), HTML the
/// HTML canonical form.
#[no_mangle]
pub extern "C" fn canon_ruby_canonical_form(
    format: *const c_char,
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let input = unsafe { parse_text(input, input_len, "input") }?;
        ruby_canonical_form(format, input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Ruby `Canon.digest` parity: lowercase SHA-256 hex of
/// [`canon_ruby_canonical_form`].
#[no_mangle]
pub extern "C" fn canon_ruby_canonical_digest(
    format: *const c_char,
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let input = unsafe { parse_text(input, input_len, "input") }?;
        ruby_canonical_digest(format, input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// RFC 8785 JSON Canonicalization Scheme (JCS) canonicalization of JSON
/// text.
#[no_mangle]
pub extern "C" fn canon_jcs_canonicalize(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        jcs_canonicalize(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

// -- deterministic CBOR (RFC 8949 Section 4.2.1) ---------------------------

/// RFC 8949 Section 4.2.1 deterministic encoding of any well-formed CBOR
/// input. The payload is the canonical CBOR bytes (binary; read it with
/// `canon_result_len`, do not treat it as text).
#[no_mangle]
pub extern "C" fn canon_cbor_canonical_form(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_bytes(input, input_len, "input") }?;
        rs_cbor_canonical_form(input).map_err(abi_error)
    })
}

/// Lowercase SHA-256 hex digest of the deterministic encoding of a CBOR
/// document (64 ASCII bytes, no newline).
#[no_mangle]
pub extern "C" fn canon_cbor_canonical_digest(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_bytes(input, input_len, "input") }?;
        rs_cbor_digest(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// True when two CBOR documents share one canonical form. Writes 1 or 0
/// to `out_equivalent`.
#[no_mangle]
pub extern "C" fn canon_cbor_equivalent(
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
    out_equivalent: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_equivalent.is_null() {
            return Err(AbiError::invalid("out_equivalent is NULL"));
        }
        let first = unsafe { parse_bytes(first, first_len, "first") }?;
        let second = unsafe { parse_bytes(second, second_len, "second") }?;
        let equivalent = rs_cbor_equivalent(first, second).map_err(abi_error)?;
        unsafe { *out_equivalent = c_int::from(equivalent) };
        Ok(())
    })
}

/// Structured CBOR comparison as JSON text: `equivalent` and
/// `differences` (each `path`, `kind`, `message`, `value_a`, `value_b`;
/// object keys sorted).
#[no_mangle]
pub extern "C" fn canon_cbor_diff(
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let first = unsafe { parse_bytes(first, first_len, "first") }?;
        let second = unsafe { parse_bytes(second, second_len, "second") }?;
        let result = rs_cbor_diff(first, second).map_err(abi_error)?;
        Ok(cbor_diff_json(&result).into_bytes())
    })
}

// -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ---------------------------

/// W3C RDF Dataset Canonicalization 1.0 (RDFC-1.0) canonical N-Quads
/// form of an N-Quads document (UTF-8 text).
#[no_mangle]
pub extern "C" fn canon_rdfc_canonicalize(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_rdfc_canonicalize(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Lowercase SHA-256 hex digest of the canonical N-Quads form of an
/// N-Quads document (64 ASCII bytes, no newline).
#[no_mangle]
pub extern "C" fn canon_rdfc_canonical_digest(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_rdfc_digest(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// True when two N-Quads documents describe equivalent RDF datasets
/// (same canonical N-Quads form). Writes 1 or 0 to `out_equivalent`.
#[no_mangle]
pub extern "C" fn canon_rdfc_equivalent(
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
    out_equivalent: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_equivalent.is_null() {
            return Err(AbiError::invalid("out_equivalent is NULL"));
        }
        let first = unsafe { parse_text(first, first_len, "first") }?;
        let second = unsafe { parse_text(second, second_len, "second") }?;
        let equivalent = rs_rdfc_equivalent(first, second).map_err(abi_error)?;
        unsafe { *out_equivalent = c_int::from(equivalent) };
        Ok(())
    })
}

/// Structured RDF dataset comparison as JSON text: `equivalent` and
/// `differences` (each `graph`, `kind`, `message`, `statement`; object
/// keys sorted).
#[no_mangle]
pub extern "C" fn canon_rdfc_diff(
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let first = unsafe { parse_text(first, first_len, "first") }?;
        let second = unsafe { parse_text(second, second_len, "second") }?;
        let result = rs_rdfc_diff(first, second).map_err(abi_error)?;
        Ok(rdfc_diff_json(&result).into_bytes())
    })
}

// -- multi-document streams (moxml/canon#447) ------------------------------

fn digest_list_json(digests: Vec<String>) -> Vec<u8> {
    Value::Array(digests.into_iter().map(Value::String).collect())
        .to_string()
        .into_bytes()
}

fn jsonl_options(sorted: c_int) -> JsonlOptions {
    JsonlOptions {
        sorted: sorted != 0,
    }
}

/// Canonical YAML multi-document stream (UTF-8 text: every
/// `---`-separated document canonicalized and concatenated).
#[no_mangle]
pub extern "C" fn canon_yaml_multidoc_canonical_form(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_yaml_multidoc_form(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Lowercase SHA-256 hex digest of the canonical YAML multi-document
/// stream (64 ASCII bytes, no newline).
#[no_mangle]
pub extern "C" fn canon_yaml_multidoc_canonical_digest(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_yaml_multidoc_digest(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Per-document SHA-256 hex digests of a YAML multi-document stream as
/// a JSON array of strings, in stream order.
#[no_mangle]
pub extern "C" fn canon_yaml_multidoc_digests(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        let digests = rs_yaml_multidoc_digests(input).map_err(abi_error)?;
        Ok(digest_list_json(digests))
    })
}

/// Document-count-aware equivalence of two YAML multi-document streams.
/// Writes 1 or 0 to `out_equivalent`.
#[no_mangle]
pub extern "C" fn canon_yaml_multidoc_equivalent(
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
    out_equivalent: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_equivalent.is_null() {
            return Err(AbiError::invalid("out_equivalent is NULL"));
        }
        let first = unsafe { parse_text(first, first_len, "first") }?;
        let second = unsafe { parse_text(second, second_len, "second") }?;
        let equivalent = rs_yaml_multidoc_equivalent(first, second).map_err(abi_error)?;
        unsafe { *out_equivalent = c_int::from(equivalent) };
        Ok(())
    })
}

/// Canonical JSON Lines form: one RFC 8785 JCS record per line, each
/// terminated with `\n`. `sorted` is 0 for order-sensitive (the
/// default) or non-zero for sorted-set dataset mode.
#[no_mangle]
pub extern "C" fn canon_jsonl_canonical_form(
    input: *const c_char,
    input_len: usize,
    sorted: c_int,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_jsonl_form(input, &jsonl_options(sorted))
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Lowercase SHA-256 hex digest of the canonical JSON Lines stream
/// (records joined by `\n` without the final terminator; a one-record
/// stream matches `canon_canonical_digest("json", record)`).
#[no_mangle]
pub extern "C" fn canon_jsonl_canonical_digest(
    input: *const c_char,
    input_len: usize,
    sorted: c_int,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_jsonl_digest(input, &jsonl_options(sorted))
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Per-record SHA-256 hex digests of a JSON Lines stream as a JSON
/// array of strings, in input order.
#[no_mangle]
pub extern "C" fn canon_jsonl_digests(input: *const c_char, input_len: usize) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        let digests = rs_jsonl_digests(input).map_err(abi_error)?;
        Ok(digest_list_json(digests))
    })
}

/// JSON Lines equivalence: order-sensitive when `sorted` is 0, sorted
/// multiset when non-zero. Writes 1 or 0 to `out_equivalent`.
#[no_mangle]
pub extern "C" fn canon_jsonl_equivalent(
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
    sorted: c_int,
    out_equivalent: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_equivalent.is_null() {
            return Err(AbiError::invalid("out_equivalent is NULL"));
        }
        let first = unsafe { parse_text(first, first_len, "first") }?;
        let second = unsafe { parse_text(second, second_len, "second") }?;
        let equivalent =
            rs_jsonl_equivalent(first, second, &jsonl_options(sorted)).map_err(abi_error)?;
        unsafe { *out_equivalent = c_int::from(equivalent) };
        Ok(())
    })
}

// -- JSON-LD 1.1 expansion to RDF (with RDFC-1.0 canonicalization) --------

/// RDFC-1.0 canonical N-Quads form of a JSON-LD 1.1 document's RDF
/// dataset (UTF-8 text). Remote contexts are refused: the C ABI
/// supplies no context loader (no network access).
#[no_mangle]
pub extern "C" fn canon_jsonld_canonical_rdf(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_jsonld_rdf(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Lowercase SHA-256 hex digest of the canonical N-Quads form of a
/// JSON-LD 1.1 document's RDF dataset (64 ASCII bytes, no newline).
#[no_mangle]
pub extern "C" fn canon_jsonld_canonical_digest(
    input: *const c_char,
    input_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let input = unsafe { parse_text(input, input_len, "input") }?;
        rs_jsonld_digest(input)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// True when two JSON-LD 1.1 documents describe equivalent RDF datasets
/// (same RDFC-1.0 canonical N-Quads form). Writes 1 or 0 to
/// `out_equivalent`.
#[no_mangle]
pub extern "C" fn canon_jsonld_equivalent(
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
    out_equivalent: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_equivalent.is_null() {
            return Err(AbiError::invalid("out_equivalent is NULL"));
        }
        let first = unsafe { parse_text(first, first_len, "first") }?;
        let second = unsafe { parse_text(second, second_len, "second") }?;
        let equivalent = rs_jsonld_equivalent(first, second).map_err(abi_error)?;
        unsafe { *out_equivalent = c_int::from(equivalent) };
        Ok(())
    })
}

// -- CBOR-LD 1.0 (moxml/canon-rs#67) ---------------------------------------

/// Reads an optional CBOR-LD options JSON object (`NULL` or empty = the
/// default options).
///
/// # Safety
///
/// When `len > 0`, `pointer` must be non-NULL and point to `len`
/// readable bytes that stay valid for the duration of the call.
unsafe fn parse_cborld_options(
    pointer: *const c_char,
    len: usize,
) -> Result<CborldOptions, AbiError> {
    let text = parse_text(pointer, len, "options_json")?;
    if text.trim().is_empty() {
        return Ok(CborldOptions::default());
    }
    CborldOptions::from_json(text).map_err(abi_error)
}

/// Encodes a JSON-LD document (UTF-8 text) as a CBOR-LD 1.0 payload
/// (binary CBOR output). `options_json` is a UTF-8 JSON options object
/// (`registry_entry`, `registry_entry_id`, `registry`, `contexts`,
/// `type_tables`); NULL or empty selects the published default entry 1
/// with no remote contexts. Remote contexts are only resolved through
/// `contexts` in the options object (no network access).
#[no_mangle]
pub extern "C" fn canon_cborld_encode(
    document: *const c_char,
    document_len: usize,
    options_json: *const c_char,
    options_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let options = unsafe { parse_cborld_options(options_json, options_json_len) }?;
        rs_cborld_encode(document, &options).map_err(abi_error)
    })
}

/// Decodes a CBOR-LD 1.0 payload (binary CBOR) to its JSON-LD document
/// as compact UTF-8 JSON text under `options_json` (as
/// canon_cborld_encode; NULL or empty selects the default options).
#[no_mangle]
pub extern "C" fn canon_cborld_decode(
    payload: *const c_char,
    payload_len: usize,
    options_json: *const c_char,
    options_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let options = unsafe { parse_cborld_options(options_json, options_json_len) }?;
        rs_cborld_decode_json(payload, &options)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

// -- comparison ------------------------------------------------------------

/// True when `first` and `second` are canonically equivalent under
/// `profile`. Writes 1 or 0 to `out_equivalent`.
#[no_mangle]
pub extern "C" fn canon_equivalent(
    format: *const c_char,
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
    profile: *const c_char,
    out_equivalent: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_equivalent.is_null() {
            return Err(AbiError::invalid("out_equivalent is NULL"));
        }
        let format = unsafe { parse_format(format) }?;
        let first = unsafe { parse_text(first, first_len, "first") }?;
        let second = unsafe { parse_text(second, second_len, "second") }?;
        let profile = unsafe { parse_profile(profile) }?;
        let equivalent =
            equivalent_with_profile(format, first, second, profile).map_err(abi_error)?;
        unsafe { *out_equivalent = c_int::from(equivalent) };
        Ok(())
    })
}

/// Structured comparison under `profile`, returned as JSON text:
/// `format`, `profile`, `profile_definition`, `equivalent`, `summary`,
/// `differences` (each `path`, `dimension`, `code`, `reason`, `value_a`,
/// `value_b`, `normative`).
#[no_mangle]
pub extern "C" fn canon_diff(
    format: *const c_char,
    first: *const c_char,
    first_len: usize,
    second: *const c_char,
    second_len: usize,
    profile: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let first = unsafe { parse_text(first, first_len, "first") }?;
        let second = unsafe { parse_text(second, second_len, "second") }?;
        let profile = unsafe { parse_profile(profile) }?;
        let result = diff_with_profile(format, first, second, profile).map_err(abi_error)?;
        Ok(comparison_json(&result).into_bytes())
    })
}

// -- structural three-way merge --------------------------------------------

/// Structural three-way merge of `base`, `ours` and `theirs` in `format`
/// (JSON, YAML, XML or HTML; `string` is refused with
/// [`CanonStatus::Unsupported`]), returned as JSON text: `merged`,
/// `clean`, and `conflicts` (each `path`, `reason`, `base`, `ours`,
/// `theirs`; absent values are `null`). XML/HTML merges use the default
/// identity attribute (`xml:id` for XML, `id` for HTML) and selector
/// conflict paths.
#[no_mangle]
pub extern "C" fn canon_merge(
    format: *const c_char,
    base: *const c_char,
    base_len: usize,
    ours: *const c_char,
    ours_len: usize,
    theirs: *const c_char,
    theirs_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let base = unsafe { parse_text(base, base_len, "base") }?;
        let ours = unsafe { parse_text(ours, ours_len, "ours") }?;
        let theirs = unsafe { parse_text(theirs, theirs_len, "theirs") }?;
        let result = merge(format, base, ours, theirs).map_err(abi_error)?;
        Ok(merge_json(&result).into_bytes())
    })
}

/// Structural three-way merge with an explicit element identity
/// attribute (additive over canon_merge, for XML and HTML). The
/// arguments match canon_merge; `identity_attribute` is a NUL-terminated
/// attribute name (`"xml:id"`, `"id"`, `"{urn:x}id"` …). NULL selects the
/// format default (`xml:id` for XML, `id` for HTML); an empty string
/// disables identity alignment. Ignored by JSON/YAML.
#[no_mangle]
pub extern "C" fn canon_merge_options(
    format: *const c_char,
    base: *const c_char,
    base_len: usize,
    ours: *const c_char,
    ours_len: usize,
    theirs: *const c_char,
    theirs_len: usize,
    identity_attribute: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let base = unsafe { parse_text(base, base_len, "base") }?;
        let ours = unsafe { parse_text(ours, ours_len, "ours") }?;
        let theirs = unsafe { parse_text(theirs, theirs_len, "theirs") }?;
        let options = MergeOptions {
            identity_attribute: unsafe { parse_identity_attribute(identity_attribute) }?,
        };
        let result = merge_with_options(format, base, ours, theirs, &options).map_err(abi_error)?;
        Ok(merge_json(&result).into_bytes())
    })
}

// -- patch -----------------------------------------------------------------

/// Generate a patch taking `from` to `to` in `format`: RFC 6902 JSON
/// Patch operations as compact JSON text for JSON and YAML, an RFC 5261
/// `<diff>` document for XML.
#[no_mangle]
pub extern "C" fn canon_patch_generate(
    format: *const c_char,
    from: *const c_char,
    from_len: usize,
    to: *const c_char,
    to_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let from = unsafe { parse_text(from, from_len, "from") }?;
        let to = unsafe { parse_text(to, to_len, "to") }?;
        let generated = patch::generate(from, to, format).map_err(abi_error)?;
        let text = match generated {
            patch::GeneratedPatch::Operations(ops) => {
                patch::serialize(&ops, false).map_err(abi_error)?
            }
            patch::GeneratedPatch::Xml(document) => document,
        };
        Ok(text.into_bytes())
    })
}

/// Apply a patch to `document` in `format` and return the patched
/// document in the format's canonical form. `patch` is an RFC 6902 JSON
/// operations document for JSON/YAML, an RFC 5261 `<diff>` document for
/// XML.
#[no_mangle]
pub extern "C" fn canon_patch_apply(
    format: *const c_char,
    document: *const c_char,
    document_len: usize,
    patch: *const c_char,
    patch_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let patch = unsafe { parse_text(patch, patch_len, "patch") }?;
        patch::apply(document, patch, format)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Apply an RFC 7396 JSON Merge Patch to `target` in `format` and return
/// the patched document in the format's canonical form.
#[no_mangle]
pub extern "C" fn canon_merge_patch(
    format: *const c_char,
    target: *const c_char,
    target_len: usize,
    patch: *const c_char,
    patch_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let target = unsafe { parse_text(target, target_len, "target") }?;
        let patch = unsafe { parse_text(patch, patch_len, "patch") }?;
        patch::merge_patch(target, patch, format)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Generate the RFC 7396 JSON Merge Patch taking `from` to `to`, as
/// compact JSON text.
#[no_mangle]
pub extern "C" fn canon_merge_generate(
    format: *const c_char,
    from: *const c_char,
    from_len: usize,
    to: *const c_char,
    to_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let format = unsafe { parse_format(format) }?;
        let from = unsafe { parse_text(from, from_len, "from") }?;
        let to = unsafe { parse_text(to, to_len, "to") }?;
        let value = patch::merge_generate(from, to, format).map_err(abi_error)?;
        value.to_json().map(String::into_bytes).map_err(abi_error)
    })
}

// -- result handle accessors -----------------------------------------------

/// Status of a result. A NULL `result` reports
/// [`CanonStatus::InvalidArgument`].
#[no_mangle]
pub extern "C" fn canon_result_status(result: *const CanonResult) -> CanonStatus {
    if result.is_null() {
        return CanonStatus::InvalidArgument;
    }
    unsafe { (*result).status }
}

/// Borrowed pointer to the result payload (on success) or error message
/// (on failure). When `out_len` is non-NULL it receives the payload
/// length in bytes, not counting the NUL terminator at index `len`. The
/// pointer is valid until the result is freed with [`canon_result_free`].
/// A NULL `result` returns NULL and stores 0 in `*out_len`.
#[no_mangle]
pub extern "C" fn canon_result_data(
    result: *const CanonResult,
    out_len: *mut usize,
) -> *const c_char {
    if result.is_null() {
        if !out_len.is_null() {
            unsafe { *out_len = 0 };
        }
        return ptr::null();
    }
    let result = unsafe { &*result };
    if !out_len.is_null() {
        unsafe { *out_len = result.len };
    }
    result.data.as_ptr().cast::<c_char>()
}

/// Payload length in bytes (not counting the trailing NUL terminator).
/// A NULL `result` returns 0.
#[no_mangle]
pub extern "C" fn canon_result_len(result: *const CanonResult) -> usize {
    if result.is_null() {
        return 0;
    }
    unsafe { (*result).len }
}

/// Frees a result handle. NULL is a no-op. The handle must not be used
/// after this call.
#[no_mangle]
pub extern "C" fn canon_result_free(result: *mut CanonResult) {
    if result.is_null() {
        return;
    }
    unsafe { drop(Box::from_raw(result)) };
}

// -- thread-local error message --------------------------------------------

/// Returns a newly allocated copy of the calling thread's last error
/// message, or NULL when the last data-producing or comparison call on
/// this thread succeeded. Free the returned string with
/// [`canon_string_free`]. This call does not clear the last error.
#[no_mangle]
pub extern "C" fn canon_last_error() -> *mut c_char {
    let message = LAST_ERROR.with(|slot| slot.borrow().clone());
    match message {
        Some(message) => CString::new(message)
            .map(CString::into_raw)
            .unwrap_or(ptr::null_mut()),
        None => ptr::null_mut(),
    }
}

/// Frees a string returned by [`canon_last_error`]. NULL is a no-op.
/// Never pass a pointer obtained from any other source (including
/// [`canon_version`], which returns a static string) and never pass the
/// same pointer twice.
#[no_mangle]
pub extern "C" fn canon_string_free(string: *mut c_char) {
    if string.is_null() {
        return;
    }
    unsafe { drop(CString::from_raw(string)) };
}

// -- JSON rendering (mirrors src/wasmface.rs so the C and wasm bindings
//    expose the same diff and merge JSON shapes) ---------------------------

fn diff_value_json(value: &DiffValue) -> Value {
    match value {
        DiffValue::Null => Value::Null,
        DiffValue::Bool(flag) => Value::Bool(*flag),
        DiffValue::Int(number) => serde_json::Number::from_i128(*number)
            .map_or_else(|| Value::String(number.to_string()), Value::Number),
        DiffValue::Float(number) => {
            serde_json::Number::from_f64(*number).map_or(Value::Null, Value::Number)
        }
        DiffValue::String(text) => Value::String(text.clone()),
        DiffValue::Sequence(items) => Value::Array(items.iter().map(diff_value_json).collect()),
        DiffValue::Mapping(entries) => Value::Object(
            entries
                .iter()
                .map(|(key, item)| {
                    let key = match key {
                        DiffValue::String(text) => text.clone(),
                        other => diff_value_json(other).to_string(),
                    };
                    (key, diff_value_json(item))
                })
                .collect(),
        ),
    }
}

fn comparison_json(result: &ComparisonResult) -> String {
    let differences: Vec<Value> = result
        .differences
        .iter()
        .map(|difference| {
            let mut entry = Map::new();
            entry.insert("path".into(), Value::String(difference.path.clone()));
            entry.insert(
                "dimension".into(),
                Value::String(difference.dimension.as_str().into()),
            );
            entry.insert(
                "code".into(),
                Value::String(difference.code.as_str().into()),
            );
            entry.insert("reason".into(), Value::String(difference.reason.clone()));
            entry.insert(
                "value_a".into(),
                difference
                    .value_a
                    .as_ref()
                    .map_or(Value::Null, diff_value_json),
            );
            entry.insert(
                "value_b".into(),
                difference
                    .value_b
                    .as_ref()
                    .map_or(Value::Null, diff_value_json),
            );
            entry.insert("normative".into(), Value::Bool(difference.normative));
            Value::Object(entry)
        })
        .collect();
    json!({
        "format": result.format.as_str(),
        "profile": result.profile.as_str(),
        "profile_definition": result.profile_definition,
        "equivalent": result.equivalent,
        "summary": result.summary(),
        "differences": differences,
    })
    .to_string()
}

fn cbor_diff_json(result: &CborDiffResult) -> String {
    let differences: Vec<Value> = result
        .differences
        .iter()
        .map(|difference| {
            json!({
                "kind": difference.kind.as_str(),
                "message": difference.message.as_str(),
                "path": difference.path.as_str(),
                "value_a": difference.value_a.as_deref(),
                "value_b": difference.value_b.as_deref(),
            })
        })
        .collect();
    json!({
        "differences": differences,
        "equivalent": result.equivalent,
    })
    .to_string()
}

fn rdfc_diff_json(result: &RdfcDiffResult) -> String {
    let differences: Vec<Value> = result
        .differences
        .iter()
        .map(|difference| {
            json!({
                "graph": difference.graph.as_str(),
                "kind": difference.kind.as_str(),
                "message": difference.message.as_str(),
                "statement": difference.statement.as_str(),
            })
        })
        .collect();
    json!({
        "differences": differences,
        "equivalent": result.equivalent,
    })
    .to_string()
}

fn json_value_to_serde(value: &JsonValue) -> Value {
    match value {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(flag) => Value::Bool(*flag),
        JsonValue::Number(JsonNumber::Int(number)) => serde_json::Number::from_i128(*number)
            .map_or_else(|| Value::String(number.to_string()), Value::Number),
        JsonValue::Number(JsonNumber::Float(number)) => {
            serde_json::Number::from_f64(*number).map_or(Value::Null, Value::Number)
        }
        JsonValue::String(text) => Value::String(text.clone()),
        JsonValue::Array(items) => Value::Array(items.iter().map(json_value_to_serde).collect()),
        JsonValue::Object(entries) => Value::Object(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), json_value_to_serde(item)))
                .collect(),
        ),
    }
}

fn patch_value_json(value: &canon_rs::PatchValue) -> Value {
    json_value_to_serde(&value.to_json_value())
}

fn merge_json(result: &MergeResult) -> String {
    let conflicts: Vec<Value> = result
        .conflicts
        .iter()
        .map(|conflict| {
            json!({
                "path": conflict.path.as_str(),
                "reason": conflict.reason.as_str(),
                "base": conflict.base.as_ref().map_or(Value::Null, patch_value_json),
                "ours": conflict.ours.as_ref().map_or(Value::Null, patch_value_json),
                "theirs": conflict.theirs.as_ref().map_or(Value::Null, patch_value_json),
            })
        })
        .collect();
    json!({
        "merged": result.merged.as_str(),
        "clean": result.clean,
        "conflicts": conflicts,
    })
    .to_string()
}

// -- wave-2 signing preimages (moxml/canon-rs#64, #65, #66) ----------------

use std::collections::BTreeMap;

use canon_rs::agent_payload::{agent_card, jws, pq_delegation, signed_receipt};
use canon_rs::cbor::CborValue;
use canon_rs::cose::{c2pa, scitt, sign1};
use canon_rs::data_integrity::{self as rs_data_integrity, DataIntegrityOptions};
use canon_rs::signing::{Backend, TestBackend};

static C_TEST_BACKEND: TestBackend = TestBackend;

fn c_parse_backend(pointer: *const c_char) -> Result<&'static dyn Backend, AbiError> {
    if pointer.is_null() {
        return Err(AbiError {
            status: CanonStatus::Unsupported,
            message: "backend is NULL".to_string(),
        });
    }
    let name = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map_err(|_| AbiError::invalid("backend is not valid UTF-8"))?;
    match name {
        "" | "test" => Ok(&C_TEST_BACKEND),
        other => Err(AbiError {
            status: CanonStatus::Unsupported,
            message: format!("unsupported signature backend '{other}' (available: test)"),
        }),
    }
}

unsafe fn c_optional_text<'a>(
    pointer: *const c_char,
    len: usize,
    name: &str,
) -> Result<Option<&'a str>, AbiError> {
    if len == 0 {
        return Ok(None);
    }
    if pointer.is_null() {
        return Err(AbiError::invalid(format!(
            "{name} is NULL with length {len}"
        )));
    }
    let bytes = slice::from_raw_parts(pointer.cast::<u8>(), len);
    let text = std::str::from_utf8(bytes)
        .map_err(|_| AbiError::invalid(format!("{name} is not valid UTF-8")))?;
    Ok(Some(text))
}

unsafe fn c_optional_bytes<'a>(
    pointer: *const c_char,
    len: usize,
    name: &str,
) -> Result<Option<&'a [u8]>, AbiError> {
    if len == 0 {
        return Ok(None);
    }
    Ok(Some(parse_bytes(pointer, len, name)?))
}

fn c_cbor_map_or_empty(bytes: &[u8], label: &str) -> Result<CborValue, AbiError> {
    if bytes.is_empty() {
        return Ok(CborValue::map(Vec::new()));
    }
    let parsed = canon_rs::cbor::parse(bytes).map_err(|error| AbiError {
        status: CanonStatus::Parse,
        message: format!("{label}: {error}"),
    })?;
    if !matches!(parsed, CborValue::Map(_)) {
        return Err(AbiError::invalid(format!("{label} must be a CBOR map")));
    }
    Ok(parsed)
}

fn c_cbor_map_required(bytes: &[u8], label: &str) -> Result<CborValue, AbiError> {
    if bytes.is_empty() {
        return Err(AbiError::invalid(format!("{label} must be a CBOR map")));
    }
    c_cbor_map_or_empty(bytes, label)
}

fn c_cbor_map_optional(bytes: &[u8], label: &str) -> Result<Option<CborValue>, AbiError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(c_cbor_map_required(bytes, label)?))
}

unsafe fn c_path_hexes(
    paths: *const *const c_char,
    count: usize,
    name: &str,
) -> Result<Vec<Vec<u8>>, AbiError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if paths.is_null() {
        return Err(AbiError::invalid(format!(
            "{name} is NULL with count {count}"
        )));
    }
    let entries = slice::from_raw_parts(paths, count);
    let mut out = Vec::with_capacity(count);
    for (index, entry) in entries.iter().enumerate() {
        if entry.is_null() {
            return Err(AbiError::invalid(format!("{name}[{index}] is NULL")));
        }
        let text = CStr::from_ptr(*entry)
            .to_str()
            .map_err(|_| AbiError::invalid(format!("{name}[{index}] is not valid UTF-8")))?;
        let bytes = canon_rs::data_integrity::multibase::decode_hex(text)
            .map_err(|error| AbiError::invalid(format!("{name}[{index}]: {error}")))?;
        out.push(bytes);
    }
    Ok(out)
}

fn c_verification_params<'a>(
    public_key: &'a [u8],
    external_aad: &'a [u8],
    payload: Option<&'a [u8]>,
) -> sign1::VerifyParams<'a> {
    sign1::VerifyParams {
        public_key: if public_key.is_empty() {
            None
        } else {
            Some(public_key)
        },
        key_resolver: None,
        payload,
        external_aad,
        expected_alg: None,
    }
}

fn c_verification_json(result: &sign1::VerificationResult) -> Vec<u8> {
    json!({
        "valid": result.valid,
        "reason": result.reason,
    })
    .to_string()
    .into_bytes()
}

fn c_claim_verification_json(result: &c2pa::ClaimVerificationResult) -> Vec<u8> {
    json!({
        "valid": result.valid,
        "reason": result.reason,
    })
    .to_string()
    .into_bytes()
}

fn c_contexts_json(text: &str) -> Result<BTreeMap<String, String>, AbiError> {
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let value: Value = serde_json::from_str(text).map_err(|error| AbiError {
        status: CanonStatus::Parse,
        message: format!("invalid contexts JSON: {error}"),
    })?;
    let Some(map) = value.as_object() else {
        return Err(AbiError::invalid("contexts must be a JSON object"));
    };
    let mut contexts = BTreeMap::new();
    for (url, document) in map {
        let text = match document {
            Value::String(text) => text.clone(),
            other => serde_json::to_string(other).map_err(|error| AbiError {
                status: CanonStatus::Parse,
                message: format!("invalid context for {url}: {error}"),
            })?,
        };
        contexts.insert(url.clone(), text);
    }
    Ok(contexts)
}

fn c_data_integrity_options(
    cryptosuite: Option<&str>,
    contexts_json: &str,
) -> Result<DataIntegrityOptions, AbiError> {
    let mut options = DataIntegrityOptions::with_contexts(c_contexts_json(contexts_json)?);
    if let Some(name) = cryptosuite {
        if !name.is_empty() {
            options.cryptosuite = Some(name.to_string());
        }
    }
    Ok(options)
}

fn c_json_value_to_serde(value: &JsonValue) -> Result<Value, AbiError> {
    let text = canon_rs::jcs_serialize(value).map_err(abi_error)?;
    serde_json::from_str(&text).map_err(|error| AbiError {
        status: CanonStatus::Parse,
        message: format!("cannot convert JSON value: {error}"),
    })
}

fn c_did_documents(text: &str) -> Result<BTreeMap<String, String>, AbiError> {
    let mut documents = BTreeMap::new();
    if text.trim().is_empty() {
        return Ok(documents);
    }
    let value: Value = serde_json::from_str(text).map_err(|error| AbiError {
        status: CanonStatus::Parse,
        message: format!("invalid did_documents JSON: {error}"),
    })?;
    let Some(map) = value.as_object() else {
        return Err(AbiError::invalid("did_documents must be a JSON object"));
    };
    for (did, document) in map {
        let text = match document {
            Value::String(text) => text.clone(),
            other => serde_json::to_string(other).map_err(|error| AbiError {
                status: CanonStatus::Parse,
                message: format!("invalid DID document for {did}: {error}"),
            })?,
        };
        documents.insert(did.clone(), text);
    }
    Ok(documents)
}

fn c_trusted_keys(text: &str) -> Result<Option<Vec<String>>, AbiError> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(text).map_err(|error| AbiError {
        status: CanonStatus::Parse,
        message: format!("invalid trusted_public_keys JSON: {error}"),
    })?;
    let Some(array) = value.as_array() else {
        return Err(AbiError::invalid(
            "trusted_public_keys must be a JSON array",
        ));
    };
    let mut keys = Vec::with_capacity(array.len());
    for entry in array {
        keys.push(
            entry
                .as_str()
                .ok_or_else(|| AbiError::invalid("trusted_public_keys entries must be strings"))?
                .to_string(),
        );
    }
    Ok(Some(keys))
}

/// RFC 9052 Section 4.4 `Sig_structure` bytes (deterministic CBOR).
#[no_mangle]
pub extern "C" fn canon_cose_sig_structure(
    payload: *const c_char,
    payload_len: usize,
    protected_header_bytes: *const c_char,
    protected_header_bytes_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let protected = unsafe {
            parse_bytes(
                protected_header_bytes,
                protected_header_bytes_len,
                "protected_header_bytes",
            )
        }?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        sign1::sig_structure(payload, protected, aad).map_err(abi_error)
    })
}

/// Deterministic encoding of a COSE protected header CBOR map.
#[no_mangle]
pub extern "C" fn canon_cose_protected_header_encode(
    header_cbor: *const c_char,
    header_cbor_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let bytes = unsafe { parse_bytes(header_cbor, header_cbor_len, "header_cbor") }?;
        let header = c_cbor_map_or_empty(bytes, "protected header")?;
        sign1::encode_protected_header(&header).map_err(abi_error)
    })
}

/// Builds and signs a COSE_Sign1 message through the pluggable test
/// backend.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_cose_sign1_create(
    payload: *const c_char,
    payload_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    unprotected_header_cbor: *const c_char,
    unprotected_header_cbor_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
    detached: c_int,
    tagged: c_int,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let protected = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let protected = c_cbor_map_or_empty(protected, "protected header")?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let unprotected = unsafe {
            parse_bytes(
                unprotected_header_cbor,
                unprotected_header_cbor_len,
                "unprotected_header_cbor",
            )
        }?;
        let unprotected = c_cbor_map_or_empty(unprotected, "unprotected header")?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let params = sign1::Sign1Params::new(payload, &protected, private_key)
            .unprotected_header(&unprotected)
            .external_aad(aad)
            .detached(detached != 0)
            .tagged(tagged != 0);
        sign1::create(&params, backend).map_err(abi_error)
    })
}

/// Verifies a COSE_Sign1 message (attached payload); returns JSON
/// `{valid, reason}`.
#[no_mangle]
pub extern "C" fn canon_cose_sign1_verify(
    message: *const c_char,
    message_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let message = unsafe { parse_bytes(message, message_len, "message") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let public_key = public_key.unwrap_or(&[]);
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let params = c_verification_params(public_key, aad, None);
        let result = sign1::verify(message, &params, backend);
        Ok(c_verification_json(&result))
    })
}

/// Verifies a detached COSE_Sign1 message against the supplied payload.
#[no_mangle]
pub extern "C" fn canon_cose_sign1_verify_detached(
    message: *const c_char,
    message_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    payload: *const c_char,
    payload_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let message = unsafe { parse_bytes(message, message_len, "message") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let public_key = public_key.unwrap_or(&[]);
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let params = c_verification_params(public_key, aad, Some(payload));
        let result = sign1::verify(message, &params, backend);
        Ok(c_verification_json(&result))
    })
}

/// Deterministic CBOR of a C2PA claim map.
#[no_mangle]
pub extern "C" fn canon_c2pa_claim_cbor(
    claim_cbor: *const c_char,
    claim_cbor_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let bytes = unsafe { parse_bytes(claim_cbor, claim_cbor_len, "claim_cbor") }?;
        let claim = c_cbor_map_required(bytes, "claim")?;
        c2pa::claim_cbor(&claim).map_err(abi_error)
    })
}

/// Lowercase SHA-256 hex digest of the deterministic C2PA claim CBOR.
#[no_mangle]
pub extern "C" fn canon_c2pa_claim_digest(
    claim_cbor: *const c_char,
    claim_cbor_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let bytes = unsafe { parse_bytes(claim_cbor, claim_cbor_len, "claim_cbor") }?;
        let claim = c_cbor_map_required(bytes, "claim")?;
        c2pa::claim_digest(&claim)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// The C2PA `Sig_structure` preimage bytes.
#[no_mangle]
pub extern "C" fn canon_c2pa_sig_structure(
    claim_cbor: *const c_char,
    claim_cbor_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let bytes = unsafe { parse_bytes(claim_cbor, claim_cbor_len, "claim_cbor") }?;
        let claim = c_cbor_map_required(bytes, "claim")?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        c2pa::sig_structure(&claim, &header).map_err(abi_error)
    })
}

/// Signs a C2PA claim as a detached COSE_Sign1_Tagged through the
/// pluggable test backend.
#[no_mangle]
pub extern "C" fn canon_c2pa_sign_claim(
    claim_cbor: *const c_char,
    claim_cbor_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    unprotected_header_cbor: *const c_char,
    unprotected_header_cbor_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let bytes = unsafe { parse_bytes(claim_cbor, claim_cbor_len, "claim_cbor") }?;
        let claim = c_cbor_map_required(bytes, "claim")?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let unprotected = unsafe {
            parse_bytes(
                unprotected_header_cbor,
                unprotected_header_cbor_len,
                "unprotected_header_cbor",
            )
        }?;
        let unprotected = c_cbor_map_or_empty(unprotected, "unprotected header")?;
        c2pa::sign_claim(&claim, &header, private_key, Some(&unprotected), backend)
            .map_err(abi_error)
    })
}

/// Verifies a C2PA claim signature; returns JSON `{valid, reason}`.
#[no_mangle]
pub extern "C" fn canon_c2pa_verify_claim(
    claim_cbor: *const c_char,
    claim_cbor_len: usize,
    signature: *const c_char,
    signature_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let bytes = unsafe { parse_bytes(claim_cbor, claim_cbor_len, "claim_cbor") }?;
        let claim = c_cbor_map_required(bytes, "claim")?;
        let signature = unsafe { parse_bytes(signature, signature_len, "signature") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let public_key = public_key.unwrap_or(&[]);
        let params = c_verification_params(public_key, &[], None);
        let result = c2pa::verify_claim(&claim, signature, &params, backend);
        Ok(c_claim_verification_json(&result))
    })
}

/// RFC 9162 inclusion proof content CBOR with hex path entries.
#[no_mangle]
pub extern "C" fn canon_scitt_inclusion_proof_content(
    tree_size: u64,
    leaf_index: u64,
    inclusion_path_hex: *const *const c_char,
    inclusion_path_hex_count: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let path = unsafe {
            c_path_hexes(
                inclusion_path_hex,
                inclusion_path_hex_count,
                "inclusion_path_hex",
            )
        }?;
        scitt::inclusion_proof_content(tree_size, leaf_index, &path).map_err(abi_error)
    })
}

/// RFC 9162 consistency proof content CBOR with hex path entries.
#[no_mangle]
pub extern "C" fn canon_scitt_consistency_proof_content(
    tree_size_1: u64,
    tree_size_2: u64,
    consistency_path_hex: *const *const c_char,
    consistency_path_hex_count: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let path = unsafe {
            c_path_hexes(
                consistency_path_hex,
                consistency_path_hex_count,
                "consistency_path_hex",
            )
        }?;
        scitt::consistency_proof_content(tree_size_1, tree_size_2, &path).map_err(abi_error)
    })
}

/// The deterministic `Sig_structure` preimage bytes of a SCITT Signed
/// Statement.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_scitt_signed_statement_sig_structure(
    payload: *const c_char,
    payload_len: usize,
    issuer: *const c_char,
    issuer_len: usize,
    subject: *const c_char,
    subject_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    cwt_claims_cbor: *const c_char,
    cwt_claims_cbor_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let issuer = unsafe { parse_text(issuer, issuer_len, "issuer") }?;
        let subject = unsafe { parse_text(subject, subject_len, "subject") }?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        let claims =
            unsafe { parse_bytes(cwt_claims_cbor, cwt_claims_cbor_len, "cwt_claims_cbor") }?;
        let claims = c_cbor_map_optional(claims, "cwt_claims")?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let mut params =
            scitt::StatementParams::new(payload, issuer, subject, &header).external_aad(aad);
        if let Some(claims) = &claims {
            params = params.cwt_claims(claims);
        }
        scitt::signed_statement_sig_structure(&params).map_err(abi_error)
    })
}

/// Builds and signs a SCITT Signed Statement through the pluggable test
/// backend.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_scitt_signed_statement(
    payload: *const c_char,
    payload_len: usize,
    issuer: *const c_char,
    issuer_len: usize,
    subject: *const c_char,
    subject_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    cwt_claims_cbor: *const c_char,
    cwt_claims_cbor_len: usize,
    detached: c_int,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let issuer = unsafe { parse_text(issuer, issuer_len, "issuer") }?;
        let subject = unsafe { parse_text(subject, subject_len, "subject") }?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let claims =
            unsafe { parse_bytes(cwt_claims_cbor, cwt_claims_cbor_len, "cwt_claims_cbor") }?;
        let claims = c_cbor_map_optional(claims, "cwt_claims")?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let mut params = scitt::StatementParams::new(payload, issuer, subject, &header)
            .detached(detached != 0)
            .external_aad(aad);
        if let Some(claims) = &claims {
            params = params.cwt_claims(claims);
        }
        scitt::signed_statement(&params, private_key, backend).map_err(abi_error)
    })
}

/// Verifies a SCITT Signed Statement (attached payload); returns JSON
/// `{valid, reason}`.
#[no_mangle]
pub extern "C" fn canon_scitt_verify_signed_statement(
    message: *const c_char,
    message_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let message = unsafe { parse_bytes(message, message_len, "message") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let public_key = public_key.unwrap_or(&[]);
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let params = c_verification_params(public_key, aad, None);
        let result = scitt::verify_signed_statement_bytes(message, &params, backend);
        Ok(c_verification_json(&result))
    })
}

/// Verifies a detached SCITT Signed Statement against the supplied
/// payload.
#[no_mangle]
pub extern "C" fn canon_scitt_verify_signed_statement_detached(
    message: *const c_char,
    message_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    payload: *const c_char,
    payload_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let message = unsafe { parse_bytes(message, message_len, "message") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let public_key = public_key.unwrap_or(&[]);
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let params = c_verification_params(public_key, aad, Some(payload));
        let result = scitt::verify_signed_statement_bytes(message, &params, backend);
        Ok(c_verification_json(&result))
    })
}

/// The deterministic `Sig_structure` preimage bytes of an RFC 9162
/// inclusion receipt.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_scitt_inclusion_receipt_sig_structure(
    root: *const c_char,
    root_len: usize,
    issuer: *const c_char,
    issuer_len: usize,
    subject: *const c_char,
    subject_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    tree_size: u64,
    leaf_index: u64,
    inclusion_path_hex: *const *const c_char,
    inclusion_path_hex_count: usize,
    cwt_claims_cbor: *const c_char,
    cwt_claims_cbor_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let root = unsafe { parse_bytes(root, root_len, "root") }?;
        let issuer = unsafe { parse_text(issuer, issuer_len, "issuer") }?;
        let subject = unsafe { parse_text(subject, subject_len, "subject") }?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        let path = unsafe {
            c_path_hexes(
                inclusion_path_hex,
                inclusion_path_hex_count,
                "inclusion_path_hex",
            )
        }?;
        let claims =
            unsafe { parse_bytes(cwt_claims_cbor, cwt_claims_cbor_len, "cwt_claims_cbor") }?;
        let claims = c_cbor_map_optional(claims, "cwt_claims")?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let mut params = scitt::InclusionReceiptParams::new(
            root, issuer, subject, &header, tree_size, leaf_index, &path,
        )
        .external_aad(aad);
        if let Some(claims) = &claims {
            params = params.cwt_claims(claims);
        }
        scitt::inclusion_receipt_sig_structure(&params).map_err(abi_error)
    })
}

/// The deterministic `Sig_structure` preimage bytes of an RFC 9162
/// consistency receipt.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_scitt_consistency_receipt_sig_structure(
    newer_root: *const c_char,
    newer_root_len: usize,
    issuer: *const c_char,
    issuer_len: usize,
    subject: *const c_char,
    subject_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    tree_size_1: u64,
    tree_size_2: u64,
    consistency_path_hex: *const *const c_char,
    consistency_path_hex_count: usize,
    cwt_claims_cbor: *const c_char,
    cwt_claims_cbor_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let newer_root = unsafe { parse_bytes(newer_root, newer_root_len, "newer_root") }?;
        let issuer = unsafe { parse_text(issuer, issuer_len, "issuer") }?;
        let subject = unsafe { parse_text(subject, subject_len, "subject") }?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        let path = unsafe {
            c_path_hexes(
                consistency_path_hex,
                consistency_path_hex_count,
                "consistency_path_hex",
            )
        }?;
        let claims =
            unsafe { parse_bytes(cwt_claims_cbor, cwt_claims_cbor_len, "cwt_claims_cbor") }?;
        let claims = c_cbor_map_optional(claims, "cwt_claims")?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let mut params = scitt::ConsistencyReceiptParams::new(
            newer_root,
            issuer,
            subject,
            &header,
            tree_size_1,
            tree_size_2,
            &path,
        )
        .external_aad(aad);
        if let Some(claims) = &claims {
            params = params.cwt_claims(claims);
        }
        scitt::consistency_receipt_sig_structure(&params).map_err(abi_error)
    })
}

/// Builds and signs an RFC 9162 inclusion receipt through the pluggable
/// test backend.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_scitt_inclusion_receipt(
    root: *const c_char,
    root_len: usize,
    issuer: *const c_char,
    issuer_len: usize,
    subject: *const c_char,
    subject_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    tree_size: u64,
    leaf_index: u64,
    inclusion_path_hex: *const *const c_char,
    inclusion_path_hex_count: usize,
    cwt_claims_cbor: *const c_char,
    cwt_claims_cbor_len: usize,
    detached: c_int,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let root = unsafe { parse_bytes(root, root_len, "root") }?;
        let issuer = unsafe { parse_text(issuer, issuer_len, "issuer") }?;
        let subject = unsafe { parse_text(subject, subject_len, "subject") }?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let path = unsafe {
            c_path_hexes(
                inclusion_path_hex,
                inclusion_path_hex_count,
                "inclusion_path_hex",
            )
        }?;
        let claims =
            unsafe { parse_bytes(cwt_claims_cbor, cwt_claims_cbor_len, "cwt_claims_cbor") }?;
        let claims = c_cbor_map_optional(claims, "cwt_claims")?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let mut params = scitt::InclusionReceiptParams::new(
            root, issuer, subject, &header, tree_size, leaf_index, &path,
        )
        .detached(detached != 0)
        .external_aad(aad);
        if let Some(claims) = &claims {
            params = params.cwt_claims(claims);
        }
        scitt::inclusion_receipt(&params, private_key, backend).map_err(abi_error)
    })
}

/// Builds and signs an RFC 9162 consistency receipt through the
/// pluggable test backend.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_scitt_consistency_receipt(
    newer_root: *const c_char,
    newer_root_len: usize,
    issuer: *const c_char,
    issuer_len: usize,
    subject: *const c_char,
    subject_len: usize,
    protected_header_cbor: *const c_char,
    protected_header_cbor_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    tree_size_1: u64,
    tree_size_2: u64,
    consistency_path_hex: *const *const c_char,
    consistency_path_hex_count: usize,
    cwt_claims_cbor: *const c_char,
    cwt_claims_cbor_len: usize,
    detached: c_int,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let newer_root = unsafe { parse_bytes(newer_root, newer_root_len, "newer_root") }?;
        let issuer = unsafe { parse_text(issuer, issuer_len, "issuer") }?;
        let subject = unsafe { parse_text(subject, subject_len, "subject") }?;
        let header = unsafe {
            parse_bytes(
                protected_header_cbor,
                protected_header_cbor_len,
                "protected_header_cbor",
            )
        }?;
        let header = c_cbor_map_or_empty(header, "protected header")?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let path = unsafe {
            c_path_hexes(
                consistency_path_hex,
                consistency_path_hex_count,
                "consistency_path_hex",
            )
        }?;
        let claims =
            unsafe { parse_bytes(cwt_claims_cbor, cwt_claims_cbor_len, "cwt_claims_cbor") }?;
        let claims = c_cbor_map_optional(claims, "cwt_claims")?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let mut params = scitt::ConsistencyReceiptParams::new(
            newer_root,
            issuer,
            subject,
            &header,
            tree_size_1,
            tree_size_2,
            &path,
        )
        .detached(detached != 0)
        .external_aad(aad);
        if let Some(claims) = &claims {
            params = params.cwt_claims(claims);
        }
        scitt::consistency_receipt(&params, private_key, backend).map_err(abi_error)
    })
}

/// Verifies a SCITT or COSE receipt (attached payload); returns JSON
/// `{valid, reason}`.
#[no_mangle]
pub extern "C" fn canon_scitt_verify_receipt(
    receipt: *const c_char,
    receipt_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let receipt = unsafe { parse_bytes(receipt, receipt_len, "receipt") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let public_key = public_key.unwrap_or(&[]);
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let params = c_verification_params(public_key, aad, None);
        let result = scitt::verify_receipt(receipt, &params, backend);
        Ok(c_verification_json(&result))
    })
}

/// Verifies a detached SCITT or COSE receipt against the Merkle root.
#[no_mangle]
pub extern "C" fn canon_scitt_verify_receipt_detached(
    receipt: *const c_char,
    receipt_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    root: *const c_char,
    root_len: usize,
    external_aad: *const c_char,
    external_aad_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let receipt = unsafe { parse_bytes(receipt, receipt_len, "receipt") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let public_key = public_key.unwrap_or(&[]);
        let root = unsafe { parse_bytes(root, root_len, "root") }?;
        let aad = unsafe { parse_bytes(external_aad, external_aad_len, "external_aad") }?;
        let params = c_verification_params(public_key, aad, Some(root));
        let result = scitt::verify_receipt(receipt, &params, backend);
        Ok(c_verification_json(&result))
    })
}

/// Canonical Data Integrity proof configuration.
#[no_mangle]
pub extern "C" fn canon_data_integrity_proof_configuration(
    document: *const c_char,
    document_len: usize,
    proof_options: *const c_char,
    proof_options_len: usize,
    cryptosuite: *const c_char,
    cryptosuite_len: usize,
    contexts_json: *const c_char,
    contexts_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let proof_options =
            unsafe { parse_text(proof_options, proof_options_len, "proof_options") }?;
        let cryptosuite = unsafe { c_optional_text(cryptosuite, cryptosuite_len, "cryptosuite") }?;
        let contexts_json =
            unsafe { parse_text(contexts_json, contexts_json_len, "contexts_json") }?;
        let options = c_data_integrity_options(cryptosuite, contexts_json)?;
        rs_data_integrity::proof_configuration(document, proof_options, &options)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Canonical transformed unsecured Data Integrity document.
#[no_mangle]
pub extern "C" fn canon_data_integrity_transformed_document(
    document: *const c_char,
    document_len: usize,
    cryptosuite: *const c_char,
    cryptosuite_len: usize,
    contexts_json: *const c_char,
    contexts_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let cryptosuite = unsafe { parse_text(cryptosuite, cryptosuite_len, "cryptosuite") }?;
        let contexts_json =
            unsafe { parse_text(contexts_json, contexts_json_len, "contexts_json") }?;
        let options = c_data_integrity_options(None, contexts_json)?;
        rs_data_integrity::transformed_document(document, cryptosuite, &options)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Binary Data Integrity signing preimage.
#[no_mangle]
pub extern "C" fn canon_data_integrity_hash_data(
    document: *const c_char,
    document_len: usize,
    proof_options: *const c_char,
    proof_options_len: usize,
    cryptosuite: *const c_char,
    cryptosuite_len: usize,
    contexts_json: *const c_char,
    contexts_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let proof_options =
            unsafe { parse_text(proof_options, proof_options_len, "proof_options") }?;
        let cryptosuite = unsafe { c_optional_text(cryptosuite, cryptosuite_len, "cryptosuite") }?;
        let contexts_json =
            unsafe { parse_text(contexts_json, contexts_json_len, "contexts_json") }?;
        let options = c_data_integrity_options(cryptosuite, contexts_json)?;
        rs_data_integrity::hash_data(document, proof_options, &options).map_err(abi_error)
    })
}

/// Lowercase hex of the Data Integrity signing preimage.
#[no_mangle]
pub extern "C" fn canon_data_integrity_hash_data_hex(
    document: *const c_char,
    document_len: usize,
    proof_options: *const c_char,
    proof_options_len: usize,
    cryptosuite: *const c_char,
    cryptosuite_len: usize,
    contexts_json: *const c_char,
    contexts_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let proof_options =
            unsafe { parse_text(proof_options, proof_options_len, "proof_options") }?;
        let cryptosuite = unsafe { c_optional_text(cryptosuite, cryptosuite_len, "cryptosuite") }?;
        let contexts_json =
            unsafe { parse_text(contexts_json, contexts_json_len, "contexts_json") }?;
        let options = c_data_integrity_options(cryptosuite, contexts_json)?;
        rs_data_integrity::hash_data_hex(document, proof_options, &options)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Creates a Data Integrity proof through the pluggable test backend;
/// returns the proof JSON object.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_data_integrity_create_proof(
    document: *const c_char,
    document_len: usize,
    proof_options: *const c_char,
    proof_options_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    cryptosuite: *const c_char,
    cryptosuite_len: usize,
    contexts_json: *const c_char,
    contexts_json_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let proof_options =
            unsafe { parse_text(proof_options, proof_options_len, "proof_options") }?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let cryptosuite = unsafe { c_optional_text(cryptosuite, cryptosuite_len, "cryptosuite") }?;
        let contexts_json =
            unsafe { parse_text(contexts_json, contexts_json_len, "contexts_json") }?;
        let options = c_data_integrity_options(cryptosuite, contexts_json)?;
        let proof = rs_data_integrity::create_proof(
            document,
            proof_options,
            private_key,
            backend,
            &options,
        )
        .map_err(abi_error)?;
        canon_rs::jcs_serialize(&proof)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Verifies a Data Integrity proof; returns a JSON object with
/// `verified`, `cryptosuite`, `reason`, the preimage hex values and the
/// canonical artifacts.
#[no_mangle]
pub extern "C" fn canon_data_integrity_verify_proof(
    document: *const c_char,
    document_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    contexts_json: *const c_char,
    contexts_json_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let document = unsafe { parse_text(document, document_len, "document") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let contexts_json =
            unsafe { parse_text(contexts_json, contexts_json_len, "contexts_json") }?;
        let options = c_data_integrity_options(None, contexts_json)?;
        let result = rs_data_integrity::verify_proof(document, public_key, None, backend, &options)
            .map_err(abi_error)?;
        let verified_document = match &result.verified_document {
            Some(document) => c_json_value_to_serde(document)?,
            None => Value::Null,
        };
        Ok(json!({
            "verified": result.verified,
            "cryptosuite": result.cryptosuite,
            "reason": result.reason,
            "proof_configuration": result.proof_configuration,
            "transformed_document": result.transformed_document,
            "hash_data_hex": result.hash_data.as_ref().map(|bytes| canon_rs::data_integrity::multibase::encode_hex(bytes)),
            "proof_bytes_hex": result.proof_bytes.as_ref().map(|bytes| canon_rs::data_integrity::multibase::encode_hex(bytes)),
            "verified_document": verified_document,
        })
        .to_string()
        .into_bytes())
    })
}

/// Encodes a JWS protected header JSON object as
/// `base64url(JCS(header))`.
#[no_mangle]
pub extern "C" fn canon_jws_encode_protected_header(
    header_json: *const c_char,
    header_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let header_json = unsafe { parse_text(header_json, header_json_len, "header_json") }?;
        jws::encode_protected_header(header_json)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Decodes a base64url protected header into canonical JSON text.
#[no_mangle]
pub extern "C" fn canon_jws_decode_protected_header(
    encoded: *const c_char,
    encoded_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let encoded = unsafe { parse_text(encoded, encoded_len, "encoded") }?;
        let header = jws::decode_protected_header(encoded).map_err(abi_error)?;
        canon_rs::jcs_serialize(&header)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// RFC 7515 Section 5.1 signing input over a JCS header and JSON
/// payload.
#[no_mangle]
pub extern "C" fn canon_jws_signing_input(
    header_json: *const c_char,
    header_json_len: usize,
    payload_json: *const c_char,
    payload_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let header_json = unsafe { parse_text(header_json, header_json_len, "header_json") }?;
        let payload_json = unsafe { parse_text(payload_json, payload_json_len, "payload_json") }?;
        jws::compact_signing_input(header_json, payload_json)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// RFC 7515 Section 5.1 signing input over a JCS header and raw payload
/// octets.
#[no_mangle]
pub extern "C" fn canon_jws_signing_input_bytes(
    header_json: *const c_char,
    header_json_len: usize,
    payload: *const c_char,
    payload_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let header_json = unsafe { parse_text(header_json, header_json_len, "header_json") }?;
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        jws::compact_signing_input_bytes(header_json, payload)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Signs a JWS over a JSON payload through the pluggable test backend;
/// returns the `{protected, signature}` JSON object.
#[no_mangle]
pub extern "C" fn canon_jws_sign(
    header_json: *const c_char,
    header_json_len: usize,
    payload_json: *const c_char,
    payload_json_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    backend: *const c_char,
    alg: *const c_char,
    alg_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let header_json = unsafe { parse_text(header_json, header_json_len, "header_json") }?;
        let payload_json = unsafe { parse_text(payload_json, payload_json_len, "payload_json") }?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let alg = unsafe { c_optional_text(alg, alg_len, "alg") }?;
        let signed =
            jws::sign(header_json, payload_json, private_key, backend, alg).map_err(abi_error)?;
        signed.to_json().map(String::into_bytes).map_err(abi_error)
    })
}

/// Signs a JWS over raw payload octets through the pluggable test
/// backend.
#[no_mangle]
pub extern "C" fn canon_jws_sign_bytes(
    header_json: *const c_char,
    header_json_len: usize,
    payload: *const c_char,
    payload_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    backend: *const c_char,
    alg: *const c_char,
    alg_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let header_json = unsafe { parse_text(header_json, header_json_len, "header_json") }?;
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let alg = unsafe { c_optional_text(alg, alg_len, "alg") }?;
        let signed =
            jws::sign_bytes(header_json, payload, private_key, backend, alg).map_err(abi_error)?;
        signed.to_json().map(String::into_bytes).map_err(abi_error)
    })
}

/// Verifies a JWS signature over a JSON payload. Writes 1 or 0 to
/// `out_verified`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_jws_verify(
    protected_header: *const c_char,
    protected_header_len: usize,
    payload_json: *const c_char,
    payload_json_len: usize,
    signature: *const c_char,
    signature_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    backend: *const c_char,
    out_verified: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_verified.is_null() {
            return Err(AbiError::invalid("out_verified is NULL"));
        }
        let backend = c_parse_backend(backend)?;
        let protected_header =
            unsafe { parse_text(protected_header, protected_header_len, "protected_header") }?;
        let payload_json = unsafe { parse_text(payload_json, payload_json_len, "payload_json") }?;
        let signature = unsafe { parse_text(signature, signature_len, "signature") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let verified = jws::verify(
            protected_header,
            payload_json,
            signature,
            public_key,
            None,
            backend,
            None,
        )
        .map_err(abi_error)?;
        unsafe { *out_verified = c_int::from(verified) };
        Ok(())
    })
}

/// Verifies a JWS signature over raw payload octets. Writes 1 or 0 to
/// `out_verified`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_jws_verify_bytes(
    protected_header: *const c_char,
    protected_header_len: usize,
    payload: *const c_char,
    payload_len: usize,
    signature: *const c_char,
    signature_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    backend: *const c_char,
    out_verified: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_verified.is_null() {
            return Err(AbiError::invalid("out_verified is NULL"));
        }
        let backend = c_parse_backend(backend)?;
        let protected_header =
            unsafe { parse_text(protected_header, protected_header_len, "protected_header") }?;
        let payload = unsafe { parse_bytes(payload, payload_len, "payload") }?;
        let signature = unsafe { parse_text(signature, signature_len, "signature") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let verified = jws::verify_bytes(
            protected_header,
            payload,
            signature,
            public_key,
            None,
            backend,
            None,
        )
        .map_err(abi_error)?;
        unsafe { *out_verified = c_int::from(verified) };
        Ok(())
    })
}

/// The canonical A2A Agent Card payload (JCS without `signatures`).
#[no_mangle]
pub extern "C" fn canon_agent_card_canonical_payload(
    card_json: *const c_char,
    card_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let card_json = unsafe { parse_text(card_json, card_json_len, "card_json") }?;
        agent_card::canonical_payload(card_json)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Creates an A2A `AgentCardSignature` JSON object through the
/// pluggable test backend.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_agent_card_sign(
    card_json: *const c_char,
    card_json_len: usize,
    protected_header_json: *const c_char,
    protected_header_json_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    unprotected_header_json: *const c_char,
    unprotected_header_json_len: usize,
    backend: *const c_char,
    alg: *const c_char,
    alg_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let card_json = unsafe { parse_text(card_json, card_json_len, "card_json") }?;
        let protected_header = unsafe {
            parse_text(
                protected_header_json,
                protected_header_json_len,
                "protected_header_json",
            )
        }?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let unprotected = unsafe {
            c_optional_text(
                unprotected_header_json,
                unprotected_header_json_len,
                "unprotected_header_json",
            )
        }?;
        let alg = unsafe { c_optional_text(alg, alg_len, "alg") }?;
        let signature = agent_card::sign(
            card_json,
            protected_header,
            private_key,
            unprotected,
            backend,
            alg,
        )
        .map_err(abi_error)?;
        signature
            .to_json()
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Verifies an A2A `AgentCardSignature` JSON object against an Agent
/// Card. Writes 1 or 0 to `out_verified`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_agent_card_verify(
    card_json: *const c_char,
    card_json_len: usize,
    signature_json: *const c_char,
    signature_json_len: usize,
    public_key: *const c_char,
    public_key_len: usize,
    backend: *const c_char,
    out_verified: *mut c_int,
) -> CanonStatus {
    ffi_status(|| {
        if out_verified.is_null() {
            return Err(AbiError::invalid("out_verified is NULL"));
        }
        let backend = c_parse_backend(backend)?;
        let card_json = unsafe { parse_text(card_json, card_json_len, "card_json") }?;
        let signature_json =
            unsafe { parse_text(signature_json, signature_json_len, "signature_json") }?;
        let public_key = unsafe { c_optional_bytes(public_key, public_key_len, "public_key") }?;
        let verified = agent_card::verify(card_json, signature_json, public_key, None, backend)
            .map_err(abi_error)?;
        unsafe { *out_verified = c_int::from(verified) };
        Ok(())
    })
}

/// Lowercase hex SHA-256 `content_id` of an A2A signed receipt.
#[no_mangle]
pub extern "C" fn canon_signed_receipt_content_id(
    receipt_json: *const c_char,
    receipt_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let receipt_json = unsafe { parse_text(receipt_json, receipt_json_len, "receipt_json") }?;
        signed_receipt::content_id(receipt_json)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// The JCS signature preimage of an A2A signed receipt.
#[no_mangle]
pub extern "C" fn canon_signed_receipt_signature_preimage(
    receipt_json: *const c_char,
    receipt_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let receipt_json = unsafe { parse_text(receipt_json, receipt_json_len, "receipt_json") }?;
        signed_receipt::signature_preimage(receipt_json)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Signs an A2A signed receipt through the pluggable test backend.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn canon_signed_receipt_sign(
    receipt_json: *const c_char,
    receipt_json_len: usize,
    private_key: *const c_char,
    private_key_len: usize,
    kid: *const c_char,
    kid_len: usize,
    signer_public_key: *const c_char,
    signer_public_key_len: usize,
    alg: *const c_char,
    alg_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let receipt_json = unsafe { parse_text(receipt_json, receipt_json_len, "receipt_json") }?;
        let private_key = unsafe { parse_bytes(private_key, private_key_len, "private_key") }?;
        let kid = unsafe { parse_text(kid, kid_len, "kid") }?;
        let signer_public_key = unsafe {
            c_optional_text(
                signer_public_key,
                signer_public_key_len,
                "signer_public_key",
            )
        }?;
        let alg = unsafe { parse_text(alg, alg_len, "alg") }?;
        signed_receipt::sign(
            receipt_json,
            private_key,
            kid,
            signer_public_key,
            alg,
            backend,
        )
        .map(String::into_bytes)
        .map_err(abi_error)
    })
}

/// Verifies an A2A signed receipt; returns JSON `{code, result, reason}`.
#[no_mangle]
pub extern "C" fn canon_signed_receipt_verify(
    receipt_json: *const c_char,
    receipt_json_len: usize,
    did_documents_json: *const c_char,
    did_documents_json_len: usize,
    trusted_public_keys_json: *const c_char,
    trusted_public_keys_json_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let receipt_json = unsafe { parse_text(receipt_json, receipt_json_len, "receipt_json") }?;
        let did_documents_bundle = unsafe {
            parse_text(
                did_documents_json,
                did_documents_json_len,
                "did_documents_json",
            )
        }?;
        let trusted_bundle = unsafe {
            parse_text(
                trusted_public_keys_json,
                trusted_public_keys_json_len,
                "trusted_public_keys_json",
            )
        }?;
        let did_documents = c_did_documents(did_documents_bundle)?;
        let trusted = c_trusted_keys(trusted_bundle)?;
        let result = signed_receipt::verify(
            receipt_json,
            &did_documents,
            trusted.as_deref(),
            None,
            backend,
        );
        Ok(json!({
            "code": result.code(),
            "result": result.result.as_str(),
            "reason": result.reason,
        })
        .to_string()
        .into_bytes())
    })
}

/// The JCS bytes of a PQ hybrid delegation envelope without
/// `signatures`.
#[no_mangle]
pub extern "C" fn canon_pq_delegation_canonical_bytes(
    envelope_json: *const c_char,
    envelope_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let envelope_json =
            unsafe { parse_text(envelope_json, envelope_json_len, "envelope_json") }?;
        pq_delegation::canonical_bytes(envelope_json)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// The binary PQ hybrid delegation signing preimage.
#[no_mangle]
pub extern "C" fn canon_pq_delegation_preimage(
    envelope_json: *const c_char,
    envelope_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let envelope_json =
            unsafe { parse_text(envelope_json, envelope_json_len, "envelope_json") }?;
        pq_delegation::preimage(envelope_json).map_err(abi_error)
    })
}

/// The lowercase hex form of the PQ hybrid delegation signing preimage.
#[no_mangle]
pub extern "C" fn canon_pq_delegation_preimage_hex(
    envelope_json: *const c_char,
    envelope_json_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let envelope_json =
            unsafe { parse_text(envelope_json, envelope_json_len, "envelope_json") }?;
        pq_delegation::preimage_hex(envelope_json)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// The composite `shake256:` key identifier from hex-encoded public
/// keys.
#[no_mangle]
pub extern "C" fn canon_pq_delegation_composite_kid(
    ed25519_public_key_hex: *const c_char,
    ed25519_public_key_hex_len: usize,
    ml_dsa_65_public_key_hex: *const c_char,
    ml_dsa_65_public_key_hex_len: usize,
) -> *mut CanonResult {
    ffi_result(|| {
        let ed = unsafe {
            parse_text(
                ed25519_public_key_hex,
                ed25519_public_key_hex_len,
                "ed25519_public_key_hex",
            )
        }?;
        let ml = unsafe {
            parse_text(
                ml_dsa_65_public_key_hex,
                ml_dsa_65_public_key_hex_len,
                "ml_dsa_65_public_key_hex",
            )
        }?;
        pq_delegation::composite_kid_hex(ed, ml)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Signs a PQ hybrid delegation envelope through the pluggable test
/// backend.
#[no_mangle]
pub extern "C" fn canon_pq_delegation_sign(
    envelope_json: *const c_char,
    envelope_json_len: usize,
    ed25519_private_key: *const c_char,
    ed25519_private_key_len: usize,
    ml_dsa_65_private_key: *const c_char,
    ml_dsa_65_private_key_len: usize,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let envelope_json =
            unsafe { parse_text(envelope_json, envelope_json_len, "envelope_json") }?;
        let ed_private = unsafe {
            parse_bytes(
                ed25519_private_key,
                ed25519_private_key_len,
                "ed25519_private_key",
            )
        }?;
        let ml_private = unsafe {
            parse_bytes(
                ml_dsa_65_private_key,
                ml_dsa_65_private_key_len,
                "ml_dsa_65_private_key",
            )
        }?;
        pq_delegation::sign(envelope_json, ed_private, ml_private, backend)
            .map(String::into_bytes)
            .map_err(abi_error)
    })
}

/// Verifies a PQ hybrid delegation envelope; returns the result string
/// (`VALID`, `MALFORMED`, `KID_MISMATCH`, `SIGNATURE_INVALID` or
/// `EXPIRED`).
#[no_mangle]
pub extern "C" fn canon_pq_delegation_verify(
    envelope_json: *const c_char,
    envelope_json_len: usize,
    ed25519_public_key_hex: *const c_char,
    ed25519_public_key_hex_len: usize,
    ml_dsa_65_public_key_hex: *const c_char,
    ml_dsa_65_public_key_hex_len: usize,
    verification_time: i64,
    backend: *const c_char,
) -> *mut CanonResult {
    ffi_result(|| {
        let backend = c_parse_backend(backend)?;
        let envelope_json =
            unsafe { parse_text(envelope_json, envelope_json_len, "envelope_json") }?;
        let ed_hex = unsafe {
            parse_text(
                ed25519_public_key_hex,
                ed25519_public_key_hex_len,
                "ed25519_public_key_hex",
            )
        }?;
        let ml_hex = unsafe {
            parse_text(
                ml_dsa_65_public_key_hex,
                ml_dsa_65_public_key_hex_len,
                "ml_dsa_65_public_key_hex",
            )
        }?;
        let ed_public =
            canon_rs::data_integrity::multibase::decode_hex(ed_hex).map_err(|error| {
                AbiError::invalid(format!("invalid ed25519 public key hex: {error}"))
            })?;
        let ml_public =
            canon_rs::data_integrity::multibase::decode_hex(ml_hex).map_err(|error| {
                AbiError::invalid(format!("invalid ml_dsa_65 public key hex: {error}"))
            })?;
        let result = pq_delegation::verify(
            envelope_json,
            &ed_public,
            &ml_public,
            verification_time,
            backend,
        );
        Ok(result.as_str().as_bytes().to_vec())
    })
}
