//! moxml-conformance-adapter/1 over the canon-rs crate.
//!
//! Newline-delimited JSON-RPC 2.0 on stdin/stdout (one JSON object per
//! line, UTF-8): `initialize`, `execute` and `shutdown`. The adapter
//! wraps the crate's public API only; capability tokens are declared
//! for the operations, formats, specs, lanes and hazard classes the
//! runtime actually implements, so a case requiring a capability the
//! runtime does not hold is reported `skip` (missing capability) by the
//! runner rather than answered with a fake result.
//!
//! Logs go to stderr only; stdout carries protocol responses exclusively.

use std::io::{self, BufRead, Read, Write};

use canon_rs::{
    agent_payload, canonical_form, canonical_form_with, canonicalize_exclusive_with,
    canonicalize_subset, cbor_canonical_digest, cbor_canonical_form, diff_with_options, digest_io,
    equivalent_with_profile, jcs_canonicalize, jcs_serialize, jsonld, parse_json,
    rdfc_canonical_digest, rdfc_canonicalize, ruby_canonical_digest, ruby_canonical_form,
    semantic_diff_with_options, toml_canonical_digest, toml_canonical_form,
    yaml_multidoc_canonical_form, AttributeOrder, AttributeValues, CanonicalizeOptions,
    CommentsBehavior, CompareOptions, CustomMatchOptions, Error, ExclusiveC14nOptions, Format,
    JsonMatchOptions, JsonNumber, JsonValue, KeyOrderBehavior, Profile, SemanticDiffOptions,
    TextBehavior, TomlMatchOptions, XmlMatchOptions, YamlMatchOptions,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const PROTOCOL: &str = "moxml-conformance-adapter/1";

/// Operations this adapter dispatches (moxml-conformance-adapter/1).
const OPERATIONS: &[&str] = &[
    "canonicalize",
    "digest",
    "preimage",
    "verify",
    "diff",
    "patch",
    "merge",
    "parse",
];

/// Formats the runtime holds. `package` (ZIP) is not implemented by
/// canon-rs, so neither `format/package` nor its hazard classes are
/// claimed and those cases become capability skips.
const FORMATS: &[&str] = &[
    "json", "xml", "html", "yaml", "toml", "cbor", "nquads", "jsonld", "jwk", "jws",
];

/// Specification tokens exercised by the corpus families over the
/// formats above. `profile/spec-bytes` is deliberately not declared:
/// canon-rs emits the canon W1.1 comparison canonical form, not the
/// W3C specification bytes (inter-element whitespace retained, DTD
/// ATTLIST defaults applied).
const SPECS: &[&str] = &[
    "rfc8785",
    "oster-ts-1000",
    "c14n-1.0",
    "c14n-1.1",
    "exc-c14n",
    "c14n-subset",
    "canon-c14n-w1.1",
    "rdfc-1.0",
    "rfc8949",
    "jsonld-1.1",
    "rfc7515",
    "rfc7638",
    "rfc9052",
    "c2pa-2.2",
    "a2a-1.0",
    "scitt",
    "toml-1.1",
    "canon-json-formatter",
    "canon-yaml-canonical",
    "canon-html-canonical",
    "canon-equivalence",
    "rfc6902",
    "rfc7396",
    "rfc5261",
];

/// Streaming digest lane (`digest_io` over the canonical form).
const LANE_FEATURES: &[&str] = &["lane/streaming"];

/// XPath node-set selection for C14N subset and Exclusive C14N.
const SELECTION_FEATURES: &[&str] = &["selection/xpath-subset"];

/// Hazard classes the runtime enforces with structured limit/refusal
/// errors. Classes canon-rs does not enforce with the corpus's
/// structured contract (depth/size/node-count across every format,
/// XML entity expansion, the streaming buffer knob, ZIP packages) are
/// not declared, so those cases are reported as capability skips.
const HAZARD_CLASSES: &[&str] = &[
    "cbor",
    "duplicate-keys",
    "external-entities",
    "integer-range",
    "jsonld-depth",
    "multidoc",
    "non-finite",
    "rdfc-depth",
    "rdfc-poison",
    "rdfc-work-budget",
    "utf8",
];

fn capabilities() -> Value {
    let mut caps: Vec<String> = Vec::new();
    caps.extend(OPERATIONS.iter().map(|op| format!("operation/{op}")));
    caps.extend(FORMATS.iter().map(|format| format!("format/{format}")));
    caps.extend(SPECS.iter().map(|spec| format!("spec/{spec}")));
    caps.extend(LANE_FEATURES.iter().map(|item| (*item).to_string()));
    caps.extend(SELECTION_FEATURES.iter().map(|item| (*item).to_string()));
    caps.extend(HAZARD_CLASSES.iter().map(|class| format!("hazard/{class}")));
    Value::Array(caps.into_iter().map(Value::String).collect())
}

/// SHA-256 over the running adapter artifact: binds the report to the
/// exact binary that produced it.
fn artifact_digest() -> Option<String> {
    let path = std::env::current_exe().ok()?;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!("sha256:{hex}"))
}

// ---------------------------------------------------------------------------
// base64 (standard alphabet, padded)
// ---------------------------------------------------------------------------

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map_or(0, u32::from);
        let third = chunk.get(2).copied().map_or(0, u32::from);
        let packed = (first << 16) | (second << 8) | third;
        out.push(TABLE[((packed >> 18) & 63) as usize] as char);
        out.push(TABLE[((packed >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((packed >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(packed & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in text.bytes() {
        if matches!(byte, b'=' | b'\n' | b'\r' | b' ' | b'\t') {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 {
        // Trailing 6 bits with no complete byte: truncated base64.
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Failures and error mapping
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Failure {
    code: String,
    limit_type: Option<String>,
    message: String,
}

impl Failure {
    fn new(code: &str, limit_type: Option<&str>, message: impl Into<String>) -> Self {
        Failure {
            code: code.to_string(),
            limit_type: limit_type.map(str::to_string),
            message: message.into(),
        }
    }

    fn implementation(message: impl Into<String>) -> Self {
        Failure::new("implementation_error", None, message)
    }

    fn to_json(&self) -> Value {
        let mut error = Map::new();
        error.insert("code".into(), Value::String(self.code.clone()));
        if let Some(limit_type) = &self.limit_type {
            error.insert("limit_type".into(), Value::String(limit_type.clone()));
        }
        error.insert("message".into(), Value::String(self.message.clone()));
        json!({"status": "error", "error": Value::Object(error)})
    }
}

/// Canonical limit code for a `limit_type` (moxml/conformance#5).
fn limit_code(kind: &str) -> String {
    match kind {
        "file_size" => "CANON_MAX_FILE_SIZE",
        "node_count" => "CANON_MAX_NODE_COUNT",
        "document_depth" => "CANON_MAX_DEPTH",
        "entity_expansion" => "CANON_MAX_ENTITY_EXPANSION",
        "cbor_depth" => "CANON_MAX_CBOR_DEPTH",
        "cbor_nodes" => "CANON_MAX_CBOR_NODES",
        "toml_depth" => "CANON_MAX_TOML_DEPTH",
        "toml_nodes" => "CANON_MAX_TOML_NODES",
        "rdfc_quads" => "CANON_MAX_RDFC_QUADS",
        "rdfc_depth" => "CANON_MAX_RDFC_DEPTH",
        "rdfc_work_budget" => "CANON_MAX_RDFC_ITERATIONS",
        "multidoc_documents" => "CANON_MAX_MULTIDOC_DOCUMENTS",
        "jsonl_lines" => "CANON_MAX_JSONL_LINES",
        "jsonl_record_bytes" => "CANON_MAX_JSONL_RECORD_BYTES",
        "jsonld_depth" => "CANON_MAX_JSONLD_DEPTH",
        "jsonld_nodes" => "CANON_MAX_JSONLD_NODES",
        "jsonld_quads" => "CANON_MAX_JSONLD_QUADS",
        "jsonld_context_depth" => "CANON_MAX_JSONLD_CONTEXT_DEPTH",
        other => return format!("CANON_LIMIT_{}", other.to_ascii_uppercase()),
    }
    .to_string()
}

fn has_encoding_wording(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("utf-8")
        || lower.contains("utf8")
        || lower.contains("encoding")
        || lower.contains("invalid byte sequence")
}

fn map_error(error: &Error) -> Failure {
    let message = error.to_string();
    match error {
        Error::XmlParse(text) => {
            if has_encoding_wording(text) {
                Failure::new("invalid_utf8", None, message)
            } else {
                Failure::new("malformed_xml", None, message)
            }
        }
        Error::HtmlParse(text) => {
            if has_encoding_wording(text) {
                Failure::new("invalid_utf8", None, message)
            } else {
                Failure::new("malformed_xml", None, message)
            }
        }
        Error::C14n(text) => {
            let lower = text.to_ascii_lowercase();
            if lower.contains("predicate") || lower.contains("xpath") {
                Failure::new("invalid_xpath", None, message)
            } else {
                Failure::new("malformed_xml", None, message)
            }
        }
        Error::XmlRelativeNamespaceUri(_) => Failure::new("invalid_namespace_uri", None, message),
        Error::JsonParse(text) => {
            if text.to_ascii_lowercase().contains("surrogate") {
                Failure::new("lone_surrogate", None, message)
            } else if has_encoding_wording(text) {
                Failure::new("invalid_utf8", None, message)
            } else {
                Failure::new("malformed_json", None, message)
            }
        }
        Error::JsonDuplicateKey(_) => Failure::new("duplicate_key", None, message),
        Error::JsonNumberOutOfRange(number) => {
            if number.contains(['e', 'E', '.']) {
                Failure::new("non_finite", None, message)
            } else {
                Failure::new("integer_out_of_range", None, message)
            }
        }
        Error::JcsNonFiniteNumber => Failure::new("non_finite", None, message),
        Error::JcsIntegerOutOfRange(_) => Failure::new("integer_out_of_range", None, message),
        Error::JcsInvalidUtf16(_) => Failure::new("lone_surrogate", None, message),
        Error::YamlParse(text) | Error::YamlUnsupported(text) => {
            if has_encoding_wording(text) {
                Failure::new("invalid_utf8", None, message)
            } else {
                Failure::new("malformed_yaml", None, message)
            }
        }
        Error::TomlParse(text) => {
            let lower = text.to_ascii_lowercase();
            if lower.contains("duplicate key")
                || lower.contains("already defined")
                || lower.contains("duplicated")
            {
                Failure::new("duplicate_key", None, message)
            } else {
                Failure::new("malformed_toml", None, message)
            }
        }
        Error::JsonlParse { .. } => Failure::new("malformed_json", None, message),
        Error::CborParse(text) => {
            if has_encoding_wording(text) {
                Failure::new("invalid_utf8", None, message)
            } else {
                Failure::new("malformed_cbor", None, message)
            }
        }
        Error::CborDuplicateKey(_) => Failure::new("duplicate_key", None, message),
        Error::CborNotDeterministic(_) | Error::CborEncode(_) => {
            Failure::new("malformed_cbor", None, message)
        }
        Error::NQuadsParse(_) => Failure::new("malformed_nquads", None, message),
        Error::Rdfc(_) => Failure::new(
            "CANON_MAX_RDFC_ITERATIONS",
            Some("rdfc_work_budget"),
            message,
        ),
        Error::JsonLd(_) | Error::JsonLdRemoteContext(_) => {
            Failure::new("jsonld_error", None, message)
        }
        Error::CborLd { code, .. } => Failure::new(code, None, message),
        Error::Cose { reason, .. }
        | Error::DataIntegrity { reason, .. }
        | Error::AgentPayloadSigning { reason, .. } => Failure::new(reason, None, message),
        Error::Io(_) => Failure::implementation(message),
        Error::UnsupportedFormat(_)
        | Error::UnsupportedPatchFormat(_)
        | Error::UnsupportedMergeFormat(_)
        | Error::UnsupportedProfile { .. }
        | Error::CompareFormatMismatch { .. } => Failure::implementation(message),
        Error::PatchError { .. } => Failure::new("patch_error", None, message),
        Error::PatchUnrepresentable(_) => Failure::new("unrepresentable", None, message),
        Error::SizeLimitExceeded { kind, .. } => {
            Failure::new(&limit_code(kind), Some(kind), message)
        }
    }
}

/// JSON-LD canonicalization maps any processing failure (including
/// malformed JSON and remote-context refusal) to `jsonld_error`, while
/// limits keep their structured limit code.
fn jsonld_failure(error: &Error) -> Failure {
    match error {
        Error::SizeLimitExceeded { .. } => map_error(error),
        _ => Failure::new("jsonld_error", None, error.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Responses and input helpers
// ---------------------------------------------------------------------------

fn ok_response(bytes: &[u8], media_type: &str) -> Value {
    json!({
        "status": "ok",
        "output_b64": base64_encode(bytes),
        "media_type": media_type,
    })
}

fn unsupported(reason: impl Into<String>) -> Value {
    json!({"status": "unsupported", "reason": reason.into()})
}

fn input_bytes(inputs: &Value, name: &str) -> Result<Vec<u8>, Failure> {
    let encoded = inputs
        .get(name)
        .and_then(|item| item.get("data_b64"))
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::implementation(format!("missing input {name:?}")))?;
    base64_decode(encoded)
        .ok_or_else(|| Failure::implementation(format!("input {name:?} is not valid base64")))
}

fn decode_utf8(bytes: &[u8]) -> Result<String, Failure> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| Failure::new("invalid_utf8", None, "input is not valid UTF-8"))
}

fn input_str(inputs: &Value, name: &str) -> Result<String, Failure> {
    let bytes = input_bytes(inputs, name)?;
    decode_utf8(&bytes)
}

fn decode_jsonld_utf8(bytes: &[u8]) -> Result<String, Failure> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| Failure::new("jsonld_error", None, "JSON-LD input is not valid UTF-8"))
}

fn option_str<'a>(options: &'a Value, key: &str) -> Option<&'a str> {
    options.get(key).and_then(Value::as_str)
}

fn option_bool(options: &Value, key: &str) -> bool {
    options.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn format_from(name: &str) -> Option<Format> {
    match name {
        "xml" => Some(Format::Xml),
        "json" => Some(Format::Json),
        "yaml" => Some(Format::Yaml),
        "toml" => Some(Format::Toml),
        "html" => Some(Format::Html),
        "html4" => Some(Format::Html4),
        "html5" => Some(Format::Html5),
        "string" => Some(Format::String),
        _ => None,
    }
}

fn profile_from(name: &str) -> Result<Profile, Failure> {
    match name {
        "default" => Ok(Profile::Default),
        "strict" => Ok(Profile::Strict),
        "rendered" => Ok(Profile::Rendered),
        "spec_friendly" => Ok(Profile::SpecFriendly),
        "content_only" => Ok(Profile::ContentOnly),
        "html4" => Ok(Profile::Html4),
        "html5" => Ok(Profile::Html5),
        other => Err(Failure::implementation(format!(
            "unknown comparison profile {other:?}"
        ))),
    }
}

fn media_for_format(format: Format) -> &'static str {
    match format {
        Format::Json => "application/json",
        Format::Yaml => "application/yaml",
        Format::Xml => "application/xml",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// JSON-LD options
// ---------------------------------------------------------------------------

fn jsonld_options(options: &Value, inputs: &Value) -> Result<jsonld::JsonLdOptions, Failure> {
    let mut result = jsonld::JsonLdOptions::default();
    if let Some(base) = option_str(options, "base") {
        result.document_base = Some(base.to_string());
    }
    match option_str(options, "rdfDirection") {
        Some("i18n-datatype") => result.rdf_direction = jsonld::RdfDirection::I18nDatatype,
        Some("compound-literal") => result.rdf_direction = jsonld::RdfDirection::CompoundLiteral,
        _ => {}
    }
    if let Some(entries) = inputs.as_object() {
        for (name, _) in entries {
            let bytes = input_bytes(inputs, name)?;
            if let Some(url) = name.strip_prefix("context:") {
                result
                    .contexts
                    .insert(url.to_string(), decode_jsonld_utf8(&bytes)?);
            } else if name == "expand_context" {
                result.expand_context = Some(decode_jsonld_utf8(&bytes)?);
            }
        }
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// canonicalize
// ---------------------------------------------------------------------------

fn canonicalize_xml(input: &str, options: &Value) -> Result<String, Failure> {
    let with_comments = option_bool(options, "with_comments");
    let result = match option_str(options, "mode") {
        Some("exclusive") => {
            let inclusive_ns_prefixes: Vec<String> = options
                .get("inclusive_ns_prefixes")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let xpath = option_str(options, "xpath").map(str::to_string);
            canonicalize_exclusive_with(
                input,
                &ExclusiveC14nOptions {
                    with_comments,
                    inclusive_ns_prefixes,
                    xpath,
                },
            )
        }
        Some("subset") => {
            let xpath = option_str(options, "xpath").unwrap_or("");
            canonicalize_subset(input, xpath, with_comments)
        }
        _ => canonical_form_with(Format::Xml, input, &CanonicalizeOptions { with_comments }),
    };
    result.map_err(|error| map_error(&error))
}

fn op_canonicalize(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    let format = option_str(options, "format").unwrap_or("");
    match format {
        "json" => match option_str(options, "lane") {
            Some("jcs") => {
                if option_str(options, "input_kind") == Some("ieee754-double-bits") {
                    let bytes = input_bytes(inputs, "input")?;
                    if bytes.len() != 8 {
                        return Err(Failure::new(
                            "malformed_json",
                            None,
                            format!("IEEE 754 double input must be 8 bytes, got {}", bytes.len()),
                        ));
                    }
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&bytes);
                    let value = f64::from_be_bytes(raw);
                    let json_value = JsonValue::Number(JsonNumber::Float(value));
                    let output = jcs_serialize(&json_value).map_err(|error| map_error(&error))?;
                    return Ok(ok_response(output.as_bytes(), "application/json"));
                }
                let input = input_str(inputs, "input")?;
                let output =
                    agent_payload::jcs_preimage(&input).map_err(|error| map_error(&error))?;
                Ok(ok_response(output.as_bytes(), "application/json"))
            }
            Some("formatter") => {
                let input = input_str(inputs, "input")?;
                let output =
                    ruby_canonical_form(Format::Json, &input).map_err(|error| map_error(&error))?;
                Ok(ok_response(output.as_bytes(), "application/json"))
            }
            _ => {
                let input = input_str(inputs, "input")?;
                let output = jcs_canonicalize(&input).map_err(|error| map_error(&error))?;
                Ok(ok_response(output.as_bytes(), "application/json"))
            }
        },
        "xml" => {
            let input = input_str(inputs, "input")?;
            let output = canonicalize_xml(&input, options)?;
            Ok(ok_response(output.as_bytes(), "application/xml"))
        }
        "cbor" => {
            let bytes = input_bytes(inputs, "input")?;
            let output = cbor_canonical_form(&bytes).map_err(|error| map_error(&error))?;
            Ok(ok_response(&output, "application/cbor"))
        }
        "nquads" => {
            let input = input_str(inputs, "input")?;
            if option_str(options, "output") == Some("identifiers-map") {
                let canonical = canon_rs::rdfc::canonicalize_with_identifiers(
                    &input,
                    &canon_rs::rdfc::RdfcOptions::default(),
                )
                .map_err(|error| map_error(&error))?;
                let map: Map<String, Value> = canonical
                    .issued_identifiers
                    .into_iter()
                    .map(|(label, identifier)| (label, Value::String(identifier)))
                    .collect();
                let text = serde_json::to_string(&Value::Object(map))
                    .map_err(|error| Failure::implementation(error.to_string()))?;
                return Ok(ok_response(text.as_bytes(), "application/json"));
            }
            let output = rdfc_canonicalize(&input).map_err(|error| map_error(&error))?;
            Ok(ok_response(output.as_bytes(), "application/n-quads"))
        }
        "jsonld" => {
            let bytes = input_bytes(inputs, "input")?;
            let input = decode_jsonld_utf8(&bytes)?;
            let jsonld_opts = jsonld_options(options, inputs)?;
            let output = jsonld::canonical_rdf_with(&input, &jsonld_opts)
                .map_err(|error| jsonld_failure(&error))?;
            Ok(ok_response(output.as_bytes(), "application/n-quads"))
        }
        "html" => {
            let input = input_str(inputs, "input")?;
            let output = canonical_form(Format::Html, &input).map_err(|error| map_error(&error))?;
            Ok(ok_response(output.as_bytes(), "text/html"))
        }
        "yaml" => {
            let input = input_str(inputs, "input")?;
            let output = if option_str(options, "lane") == Some("multidoc") {
                yaml_multidoc_canonical_form(&input).map_err(|error| map_error(&error))?
            } else {
                canonical_form(Format::Yaml, &input).map_err(|error| map_error(&error))?
            };
            Ok(ok_response(output.as_bytes(), "application/yaml"))
        }
        "toml" => {
            let input = input_str(inputs, "input")?;
            let output = toml_canonical_form(&input).map_err(|error| map_error(&error))?;
            Ok(ok_response(output.as_bytes(), "application/toml"))
        }
        other => Ok(unsupported(format!("canonicalize format {other:?}"))),
    }
}

// ---------------------------------------------------------------------------
// digest
// ---------------------------------------------------------------------------

fn op_digest(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    match option_str(options, "kind") {
        Some("jwk_thumbprint") => {
            let input = input_str(inputs, "input")?;
            let output =
                agent_payload::jwk_thumbprint(&input).map_err(|error| map_error(&error))?;
            return Ok(ok_response(output.as_bytes(), "text/plain"));
        }
        Some("jcs_digest") => {
            let input = input_str(inputs, "input")?;
            let output = agent_payload::digest(&input).map_err(|error| map_error(&error))?;
            return Ok(ok_response(output.as_bytes(), "text/plain"));
        }
        Some(other) => return Ok(unsupported(format!("digest kind {other:?}"))),
        None => {}
    }
    let format = option_str(options, "format").unwrap_or("");
    if option_bool(options, "streaming") {
        if format == "json" && option_str(options, "lane") == Some("jcs") {
            let input = input_str(inputs, "input")?;
            let output = agent_payload::digest(&input).map_err(|error| map_error(&error))?;
            return Ok(ok_response(output.as_bytes(), "text/plain"));
        }
        let Some(fmt) = format_from(format) else {
            return Ok(unsupported(format!("digest format {format:?}")));
        };
        let bytes = input_bytes(inputs, "input")?;
        let output = digest_io(io::Cursor::new(bytes), fmt).map_err(|error| map_error(&error))?;
        return Ok(ok_response(output.as_bytes(), "text/plain"));
    }
    let bytes = input_bytes(inputs, "input")?;
    let output = match format {
        "json" => {
            let input = decode_utf8(&bytes)?;
            if option_str(options, "lane") == Some("jcs") {
                agent_payload::digest(&input).map_err(|error| map_error(&error))?
            } else {
                ruby_canonical_digest(Format::Json, &input).map_err(|error| map_error(&error))?
            }
        }
        "xml" => {
            let input = decode_utf8(&bytes)?;
            ruby_canonical_digest(Format::Xml, &input).map_err(|error| map_error(&error))?
        }
        "html" => {
            let input = decode_utf8(&bytes)?;
            ruby_canonical_digest(Format::Html, &input).map_err(|error| map_error(&error))?
        }
        "yaml" => {
            let input = decode_utf8(&bytes)?;
            ruby_canonical_digest(Format::Yaml, &input).map_err(|error| map_error(&error))?
        }
        "toml" => {
            let input = decode_utf8(&bytes)?;
            toml_canonical_digest(&input).map_err(|error| map_error(&error))?
        }
        "cbor" => cbor_canonical_digest(&bytes).map_err(|error| map_error(&error))?,
        "nquads" => {
            let input = decode_utf8(&bytes)?;
            rdfc_canonical_digest(&input).map_err(|error| map_error(&error))?
        }
        "jsonld" => {
            let input = decode_jsonld_utf8(&bytes)?;
            let jsonld_opts = jsonld_options(options, inputs)?;
            jsonld::canonical_digest_with(&input, &jsonld_opts)
                .map_err(|error| jsonld_failure(&error))?
        }
        other => return Ok(unsupported(format!("digest format {other:?}"))),
    };
    Ok(ok_response(output.as_bytes(), "text/plain"))
}

// ---------------------------------------------------------------------------
// preimage
// ---------------------------------------------------------------------------

fn op_preimage(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    match option_str(options, "kind") {
        Some("jcs") => {
            let input = input_str(inputs, "input")?;
            let output = agent_payload::jcs_preimage(&input).map_err(|error| map_error(&error))?;
            Ok(ok_response(output.as_bytes(), "application/json"))
        }
        Some("jwk_thumbprint_preimage") => {
            let input = input_str(inputs, "input")?;
            let output = agent_payload::jwk_thumbprint_preimage(&input)
                .map_err(|error| map_error(&error))?;
            Ok(ok_response(output.as_bytes(), "application/json"))
        }
        Some("jws_signing_input") => {
            let header = input_str(inputs, "header")?;
            let payload_bytes = input_bytes(inputs, "payload")?;
            let output = if option_str(options, "payload_kind") == Some("raw") {
                agent_payload::jws_signing_input_bytes(&header, &payload_bytes)
            } else {
                let payload = decode_utf8(&payload_bytes)?;
                agent_payload::jws_signing_input(&header, &payload)
            }
            .map_err(|error| map_error(&error))?;
            Ok(ok_response(output.as_bytes(), "text/plain"))
        }
        Some("cbor") => {
            let bytes = input_bytes(inputs, "input")?;
            let output =
                agent_payload::cbor_canonical_form(&bytes).map_err(|error| map_error(&error))?;
            Ok(ok_response(&output, "application/cbor"))
        }
        other => Ok(unsupported(format!("preimage kind {other:?}"))),
    }
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

fn op_verify(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    let format_name = option_str(options, "format").unwrap_or("");
    let Some(format) = format_from(format_name) else {
        return Ok(unsupported(format!("verify format {format_name:?}")));
    };
    let first = input_str(inputs, "a")?;
    let second = input_str(inputs, "b")?;
    let profiles = options
        .get("profiles")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut results = Map::new();
    for item in profiles {
        let name = item.as_str().unwrap_or("");
        let profile = profile_from(name)?;
        let equivalent = equivalent_with_profile(format, &first, &second, profile)
            .map_err(|error| map_error(&error))?;
        results.insert(name.to_string(), Value::Bool(equivalent));
    }
    let text = serde_json::to_string(&Value::Object(results))
        .map_err(|error| Failure::implementation(error.to_string()))?;
    Ok(ok_response(text.as_bytes(), "application/json"))
}

// ---------------------------------------------------------------------------
// diff
// ---------------------------------------------------------------------------

fn custom_match(
    format: Format,
    profile: Profile,
    match_options: &Map<String, Value>,
) -> Result<CustomMatchOptions, Failure> {
    match format {
        Format::Xml | Format::Html | Format::Html4 | Format::Html5 => {
            let mut options = XmlMatchOptions::from_profile(profile);
            for (key, value) in match_options {
                let text = value.as_str().unwrap_or_default();
                match key.as_str() {
                    "comments" => {
                        options.comments = if text == "ignore" {
                            CommentsBehavior::Ignore
                        } else {
                            CommentsBehavior::Strict
                        };
                    }
                    "attribute_order" => {
                        options.attribute_order = if text == "strict" {
                            AttributeOrder::Strict
                        } else {
                            AttributeOrder::Ignore
                        };
                    }
                    "attribute_values" => {
                        options.attribute_values = if text == "normalize" {
                            AttributeValues::Normalize
                        } else {
                            AttributeValues::Strict
                        };
                    }
                    "text_content" => {
                        options.text_content = if text == "normalize" {
                            TextBehavior::Normalize
                        } else {
                            TextBehavior::Strict
                        };
                    }
                    _ => {}
                }
            }
            Ok(CustomMatchOptions::Xml(options))
        }
        Format::Json => {
            let mut options =
                JsonMatchOptions::from_profile(profile).map_err(|error| map_error(&error))?;
            if let Some(value) = match_options.get("key_order") {
                options.key_order = if value.as_str() == Some("strict") {
                    KeyOrderBehavior::Strict
                } else {
                    KeyOrderBehavior::Ignore
                };
            }
            Ok(CustomMatchOptions::Json(options))
        }
        Format::Yaml => {
            let mut options =
                YamlMatchOptions::from_profile(profile).map_err(|error| map_error(&error))?;
            if let Some(value) = match_options.get("key_order") {
                options.key_order = if value.as_str() == Some("strict") {
                    KeyOrderBehavior::Strict
                } else {
                    KeyOrderBehavior::Ignore
                };
            }
            Ok(CustomMatchOptions::Yaml(options))
        }
        Format::Toml => {
            let mut options =
                TomlMatchOptions::from_profile(profile).map_err(|error| map_error(&error))?;
            if let Some(value) = match_options.get("key_order") {
                options.key_order = if value.as_str() == Some("strict") {
                    KeyOrderBehavior::Strict
                } else {
                    KeyOrderBehavior::Ignore
                };
            }
            Ok(CustomMatchOptions::Toml(options))
        }
        Format::String => Err(Failure::implementation(
            "string has no custom match options",
        )),
    }
}

/// Project the crate's semantic result onto the protocol's Ruby-parity
/// payload (`equivalent`, `operations`, `differences`, `statistics`,
/// `matches`), with `matches` sorted by `(a, b)`.
fn semantic_payload(result: &canon_rs::SemanticDiffResult) -> Result<Value, Failure> {
    let text = result.to_json().map_err(|error| map_error(&error))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| Failure::implementation(format!("semantic result JSON: {error}")))?;
    let Value::Object(mut object) = value else {
        return Err(Failure::implementation(
            "semantic result is not a JSON object",
        ));
    };
    let mut projected = Map::new();
    for key in [
        "equivalent",
        "operations",
        "differences",
        "statistics",
        "matches",
    ] {
        projected.insert(key.to_string(), object.remove(key).unwrap_or(Value::Null));
    }
    if let Some(Value::Array(matches)) = projected.get_mut("matches") {
        matches.sort_by(|left, right| {
            let key = |item: &Value| {
                (
                    item.get("a")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    item.get("b")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                )
            };
            key(left).cmp(&key(right))
        });
    }
    Ok(Value::Object(projected))
}

fn op_diff(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    let format_name = option_str(options, "format").unwrap_or("");
    let Some(format) = format_from(format_name) else {
        return Ok(unsupported(format!("diff format {format_name:?}")));
    };
    let first = input_str(inputs, "a")?;
    let second = input_str(inputs, "b")?;
    let profile = profile_from(option_str(options, "profile").unwrap_or("default"))?;
    let match_options = options.get("match").and_then(Value::as_object);
    let custom = match match_options {
        Some(map) if !map.is_empty() => Some(custom_match(format, profile, map)?),
        _ => None,
    };
    if option_str(options, "algorithm") == Some("semantic") {
        let mut semantic = SemanticDiffOptions::with_profile(profile);
        semantic.custom = custom;
        let result = semantic_diff_with_options(format, &first, &second, &semantic)
            .map_err(|error| map_error(&error))?;
        let payload = semantic_payload(&result)?;
        let text = serde_json::to_string(&payload)
            .map_err(|error| Failure::implementation(error.to_string()))?;
        return Ok(ok_response(text.as_bytes(), "application/json"));
    }
    let mut compare = CompareOptions::new(profile);
    compare.custom = custom;
    let result =
        diff_with_options(format, &first, &second, &compare).map_err(|error| map_error(&error))?;
    // Ruby canon's JSON/YAML/TOML structured differences carry no
    // dimension (the hash entries are {path, diff_code}); XML/HTML
    // difference nodes do.
    let data_model = matches!(
        format,
        Format::Json | Format::Yaml | Format::Toml | Format::String
    );
    let differences: Vec<Value> = result
        .differences
        .iter()
        .map(|difference| {
            let dimension = if data_model {
                Value::Null
            } else {
                Value::String(difference.dimension.as_str().to_string())
            };
            json!({
                "path": difference.path,
                "code": difference.code.as_str(),
                "dimension": dimension,
            })
        })
        .collect();
    let payload = json!({
        "equivalent": result.equivalent,
        "differences": differences,
    });
    let text = serde_json::to_string(&payload)
        .map_err(|error| Failure::implementation(error.to_string()))?;
    Ok(ok_response(text.as_bytes(), "application/json"))
}

// ---------------------------------------------------------------------------
// patch and merge
// ---------------------------------------------------------------------------

fn op_patch(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    let format_name = option_str(options, "format").unwrap_or("");
    let Some(format) = format_from(format_name) else {
        return Ok(unsupported(format!("patch format {format_name:?}")));
    };
    match option_str(options, "kind") {
        Some("generate") => {
            let from = input_str(inputs, "from")?;
            let to = input_str(inputs, "to")?;
            let generated =
                canon_rs::patch::generate(&from, &to, format).map_err(|error| map_error(&error))?;
            let text = generated
                .to_text(false)
                .map_err(|error| map_error(&error))?;
            let media = if format == Format::Xml {
                "application/xml"
            } else {
                "application/json"
            };
            Ok(ok_response(text.as_bytes(), media))
        }
        Some("apply") => {
            let document = input_str(inputs, "document")?;
            let patch_text = input_str(inputs, "patch")?;
            let result = canon_rs::patch::apply(&document, &patch_text, format)
                .map_err(|error| map_error(&error))?;
            Ok(ok_response(result.as_bytes(), media_for_format(format)))
        }
        other => Ok(unsupported(format!("patch kind {other:?}"))),
    }
}

fn op_merge(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    let format_name = option_str(options, "format").unwrap_or("");
    let Some(format) = format_from(format_name) else {
        return Ok(unsupported(format!("merge format {format_name:?}")));
    };
    match option_str(options, "kind") {
        Some("merge_patch_apply") => {
            let target = input_str(inputs, "target")?;
            let patch_text = input_str(inputs, "patch")?;
            let result = canon_rs::patch::merge_patch(&target, &patch_text, format)
                .map_err(|error| map_error(&error))?;
            Ok(ok_response(result.as_bytes(), media_for_format(format)))
        }
        Some("merge_patch_generate") => {
            let from = input_str(inputs, "from")?;
            let to = input_str(inputs, "to")?;
            let value = canon_rs::patch::merge_generate(&from, &to, format)
                .map_err(|error| map_error(&error))?;
            let text = value.to_json().map_err(|error| map_error(&error))?;
            Ok(ok_response(text.as_bytes(), "application/json"))
        }
        other => Ok(unsupported(format!("merge kind {other:?}"))),
    }
}

// ---------------------------------------------------------------------------
// parse
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
fn parse_yaml_input(input: &str) -> Result<(), Failure> {
    canon_rs::parse_yaml(input)
        .map(|_| ())
        .map_err(|error| map_error(&error))
}

#[cfg(target_arch = "wasm32")]
fn parse_yaml_input(_input: &str) -> Result<(), Failure> {
    Err(Failure::new(
        "implementation_error",
        None,
        "YAML is not available in the wasm bundle",
    ))
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn parse_toml_input(input: &str) -> Result<(), Failure> {
    canon_rs::parse_toml(input)
        .map(|_| ())
        .map_err(|error| map_error(&error))
}

#[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
fn parse_toml_input(_input: &str) -> Result<(), Failure> {
    Err(Failure::new(
        "implementation_error",
        None,
        "TOML is not available in this wasm build",
    ))
}

fn op_parse(options: &Value, inputs: &Value) -> Result<Value, Failure> {
    let format = option_str(options, "format").unwrap_or("");
    match format {
        "html" => {
            let input = input_str(inputs, "input")?;
            canonical_form(Format::Html, &input).map_err(|error| map_error(&error))?;
            Ok(ok_response(b"", "text/plain"))
        }
        "xml" => {
            let input = input_str(inputs, "input")?;
            canonical_form(Format::Xml, &input).map_err(|error| map_error(&error))?;
            Ok(ok_response(b"", "application/xml"))
        }
        "json" => {
            let input = input_str(inputs, "input")?;
            parse_json(&input).map_err(|error| map_error(&error))?;
            Ok(ok_response(b"", "application/json"))
        }
        "yaml" => {
            let input = input_str(inputs, "input")?;
            parse_yaml_input(&input)?;
            Ok(ok_response(b"", "application/yaml"))
        }
        "toml" => {
            let input = input_str(inputs, "input")?;
            parse_toml_input(&input)?;
            Ok(ok_response(b"", "application/toml"))
        }
        other => Ok(unsupported(format!("parse format {other:?}"))),
    }
}

// ---------------------------------------------------------------------------
// Dispatch and JSON-RPC loop
// ---------------------------------------------------------------------------

fn dispatch(case: &Value) -> Result<Value, Failure> {
    let operation = option_str(case, "operation").unwrap_or("");
    let options = case
        .get("options")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let inputs = case
        .get("inputs")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    match operation {
        "canonicalize" => op_canonicalize(&options, &inputs),
        "digest" => op_digest(&options, &inputs),
        "preimage" => op_preimage(&options, &inputs),
        "verify" => op_verify(&options, &inputs),
        "diff" => op_diff(&options, &inputs),
        "patch" => op_patch(&options, &inputs),
        "merge" => op_merge(&options, &inputs),
        "parse" => op_parse(&options, &inputs),
        other => Ok(unsupported(format!("operation {other:?}"))),
    }
}

fn execute(case: &Value) -> Value {
    match dispatch(case) {
        Ok(result) => result,
        Err(failure) => failure.to_json(),
    }
}

fn respond(out: &mut impl Write, id: &Value, result: Value) {
    let payload = json!({"jsonrpc": "2.0", "id": id, "result": result});
    if let Ok(text) = serde_json::to_string(&payload) {
        let _ = writeln!(out, "{text}");
        let _ = out.flush();
    }
}

fn respond_error(out: &mut impl Write, id: &Value, code: i64, message: &str) {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    });
    if let Ok(text) = serde_json::to_string(&payload) {
        let _ = writeln!(out, "{text}");
        let _ = out.flush();
    }
}

fn initialize_response() -> Value {
    let mut implementation = json!({
        "name": "canon-rs",
        "version": canon_rs::VERSION,
        "language": "rust",
        "homepage": "https://github.com/moxml/canon-rs",
    });
    if let Some(digest) = artifact_digest() {
        implementation["digest"] = Value::String(digest);
    }
    json!({
        "protocol": PROTOCOL,
        "implementation": implementation,
        "capabilities": capabilities(),
    })
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(line) {
            Ok(request) => request,
            Err(error) => {
                respond_error(
                    &mut out,
                    &Value::Null,
                    -32700,
                    &format!("parse error: {error}"),
                );
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => respond(&mut out, &id, initialize_response()),
            "execute" => {
                let case = params.get("case").cloned().unwrap_or(Value::Null);
                respond(&mut out, &id, execute(&case));
            }
            "shutdown" => {
                respond(&mut out, &id, Value::Null);
                break;
            }
            other => respond_error(&mut out, &id, -32601, &format!("unknown method {other:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip() {
        for sample in [
            &b""[..],
            &b"f"[..],
            &b"fo"[..],
            &b"foo"[..],
            &b"foobar"[..],
            &[0u8, 255, 16, 99, 100][..],
        ] {
            let encoded = base64_encode(sample);
            assert_eq!(base64_decode(&encoded).unwrap(), sample);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert!(base64_decode("!!!").is_none());
    }

    #[test]
    fn json_rpc_initialize_declares_protocol() {
        let response = initialize_response();
        assert_eq!(response["protocol"], PROTOCOL);
        assert_eq!(response["implementation"]["language"], "rust");
        assert!(response["capabilities"].as_array().unwrap().len() > 10);
    }

    #[test]
    fn unknown_operation_is_unsupported() {
        let result = execute(&json!({"operation": "teleport", "options": {}, "inputs": {}}));
        assert_eq!(result["status"], "unsupported");
    }
}
