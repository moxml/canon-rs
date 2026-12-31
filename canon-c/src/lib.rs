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
    cbor_equivalent as rs_cbor_equivalent, diff_with_profile, equivalent_with_profile,
    jcs_canonicalize, jsonl_canonical_digest_with as rs_jsonl_digest,
    jsonl_canonical_form_with as rs_jsonl_form, jsonl_digests as rs_jsonl_digests,
    jsonl_equivalent_with as rs_jsonl_equivalent, jsonld_canonical_digest as rs_jsonld_digest,
    jsonld_canonical_rdf as rs_jsonld_rdf, jsonld_equivalent as rs_jsonld_equivalent,
    merge::merge, merge::merge_with_options, patch,
    rdfc_canonical_digest as rs_rdfc_digest, rdfc_canonicalize as rs_rdfc_canonicalize,
    rdfc_diff as rs_rdfc_diff, rdfc_equivalent as rs_rdfc_equivalent, ruby_canonical_digest,
    ruby_canonical_form, yaml_multidoc_canonical_digest as rs_yaml_multidoc_digest,
    yaml_multidoc_canonical_form as rs_yaml_multidoc_form,
    yaml_multidoc_digests as rs_yaml_multidoc_digests,
    yaml_multidoc_equivalent as rs_yaml_multidoc_equivalent, CborDiffResult, ComparisonResult,
    DiffValue, Error, Format, JsonNumber, JsonValue, JsonlOptions, MergeOptions, MergeResult,
    Profile, RdfcDiffResult,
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
        // A CBOR, N-Quads, TOML, multi-document stream or JSON-LD
        // document past a hazard limit is a malformed-input refusal
        // like any other parse failure.
        Error::SizeLimitExceeded { kind, .. }
            if kind.starts_with("cbor_")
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
unsafe fn parse_identity_attribute(
    pointer: *const c_char,
) -> Result<Option<String>, AbiError> {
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
        let result =
            merge_with_options(format, base, ours, theirs, &options).map_err(abi_error)?;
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
