//! The wasm-bindgen face (wasm32 + `wasm` feature only): every canonical
//! form, digest and comparison surface of canon-rs as a JS module — the
//! bundle `moxml/canon-ts` fetches from this repository's releases.
//!
//! The engines compile into the module (leptris's freestanding wasm
//! build; yeptris's browser build via Emscripten). Every refusal is a
//! JS error carrying the contract's message.

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsError;

use crate::stream::{CanonicalStream as RsCanonicalStream, DigestStream as RsDigestStream};
use crate::{
    canonical_bytes as rs_canonical_bytes, canonical_digest as rs_canonical_digest,
    canonical_form_with as rs_canonical_form_with, canonicalize_exclusive_with,
    canonicalize_subset, cbor_canonical_digest as rs_cbor_canonical_digest,
    cbor_canonical_form as rs_cbor_canonical_form, cbor_diff as rs_cbor_diff,
    cbor_equivalent as rs_cbor_equivalent, diff_with_profile, equivalent_with_profile,
    jcs_canonicalize as rs_jcs_canonicalize,
    jsonld_canonical_digest as rs_jsonld_canonical_digest,
    jsonld_canonical_rdf as rs_jsonld_canonical_rdf, jsonld_equivalent as rs_jsonld_equivalent,
    jsonl_canonical_digest_with as rs_jsonl_canonical_digest_with,
    jsonl_canonical_form_with as rs_jsonl_canonical_form_with, jsonl_digests as rs_jsonl_digests,
    jsonl_equivalent_with as rs_jsonl_equivalent_with,
    rdfc_canonical_digest as rs_rdfc_canonical_digest, rdfc_canonicalize as rs_rdfc_canonicalize,
    rdfc_diff as rs_rdfc_diff, rdfc_equivalent as rs_rdfc_equivalent,
    ruby_canonical_digest as rs_ruby_canonical_digest,
    ruby_canonical_form as rs_ruby_canonical_form, semantic_diff_json_with_options,
    semantic_equivalent_with_options,
    yaml_multidoc_canonical_digest as rs_yaml_multidoc_canonical_digest,
    yaml_multidoc_canonical_form as rs_yaml_multidoc_canonical_form,
    yaml_multidoc_digests as rs_yaml_multidoc_digests,
    yaml_multidoc_equivalent as rs_yaml_multidoc_equivalent, CanonicalizeOptions, ComparisonResult,
    DiffValue, Error, ExclusiveC14nOptions, Format, JsonlOptions, MatchBy, Profile,
    SemanticDiffOptions,
};

/// Every refusal crosses the boundary as a proper JS `Error` carrying
/// the typed error's message.
fn js_err(error: Error) -> JsError {
    JsError::new(&error.to_string())
}

fn format_from(name: &str) -> Result<Format, JsError> {
    name.parse::<Format>().map_err(js_err)
}

fn profile_from(name: &str) -> Result<Profile, JsError> {
    crate::wasm_options::profile_from_name(name).map_err(|message| JsError::new(&message))
}

fn diff_value_json(value: &DiffValue) -> serde_json::Value {
    use serde_json::Value;
    match value {
        DiffValue::Null => Value::Null,
        DiffValue::Bool(flag) => Value::Bool(*flag),
        DiffValue::Int(number) => serde_json::Number::from_i128(*number)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(number.to_string())),
        DiffValue::Float(number) => serde_json::Number::from_f64(*number)
            .map(Value::Number)
            .unwrap_or(Value::Null),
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

fn comparison_json(result: &ComparisonResult) -> serde_json::Value {
    use serde_json::{json, Map, Value};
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
}

/// The canon-rs crate version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The canonical form of `content` in `format` (C14N 1.1 for XML with
/// `with_comments`, RFC 8785 JCS for JSON, key-sorted YAML, the HTML
/// canonical form).
#[wasm_bindgen]
pub fn canonical_form(format: &str, content: &str, with_comments: bool) -> Result<String, JsError> {
    let options = CanonicalizeOptions { with_comments };
    rs_canonical_form_with(format_from(format)?, content, &options).map_err(js_err)
}

/// The canonical form as UTF-8 bytes.
#[wasm_bindgen]
pub fn canonical_bytes(format: &str, content: &str) -> Result<Vec<u8>, JsError> {
    rs_canonical_bytes(format_from(format)?, content).map_err(js_err)
}

/// Lowercase SHA-256 hex of the canonical form.
#[wasm_bindgen]
pub fn canonical_digest(format: &str, content: &str) -> Result<String, JsError> {
    rs_canonical_digest(format_from(format)?, content).map_err(js_err)
}

/// Ruby `Canon.format` parity (JSON: Ruby's sorted pretty formatter).
#[wasm_bindgen]
pub fn ruby_canonical_form(format: &str, content: &str) -> Result<String, JsError> {
    rs_ruby_canonical_form(format_from(format)?, content).map_err(js_err)
}

/// Ruby `Canon.digest` parity.
#[wasm_bindgen]
pub fn ruby_canonical_digest(format: &str, content: &str) -> Result<String, JsError> {
    rs_ruby_canonical_digest(format_from(format)?, content).map_err(js_err)
}

/// W3C Exclusive XML Canonicalization (REC xml-exc-c14n), whole
/// document or an XPath-selected subset: `inclusive_ns_prefixes` is
/// the InclusiveNamespaces PrefixList (`#default` / bare prefixes) and
/// `xpath` the C14N selection expression (null/undefined for the whole
/// document).
#[wasm_bindgen]
pub fn xml_excl_c14n(
    xml: &str,
    with_comments: bool,
    inclusive_ns_prefixes: Vec<String>,
    xpath: Option<String>,
) -> Result<String, JsError> {
    let options = ExclusiveC14nOptions {
        with_comments,
        inclusive_ns_prefixes,
        xpath,
    };
    canonicalize_exclusive_with(xml, &options).map_err(js_err)
}

/// Canonical XML 1.1 node-set (subset) canonicalization selected by an
/// XPath expression.
#[wasm_bindgen]
pub fn xml_c14n_subset(xml: &str, xpath: &str, with_comments: bool) -> Result<String, JsError> {
    canonicalize_subset(xml, xpath, with_comments).map_err(js_err)
}

/// The streaming SHA-256 digest state machine: `new DigestStream(format)`,
/// feed the document in chunks with `update(chunk)`, then `finish()`
/// returns the lowercase SHA-256 hex digest of the canonical form — the
/// same value `canonicalDigest` returns for the concatenated input,
/// computed without holding the document.
#[wasm_bindgen]
pub struct DigestStream {
    inner: Option<RsDigestStream>,
}

#[wasm_bindgen]
impl DigestStream {
    /// Starts a digest stream for `format` (`xml`, `json`, `html`,
    /// `html4`, `html5`; YAML is refused in the wasm bundle).
    #[wasm_bindgen(constructor)]
    pub fn new(format: &str) -> Result<DigestStream, JsError> {
        let inner = RsDigestStream::new(format_from(format)?).map_err(js_err)?;
        Ok(DigestStream { inner: Some(inner) })
    }

    /// Feeds the next chunk of input bytes (`Uint8Array`).
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), JsError> {
        let Some(inner) = self.inner.as_mut() else {
            return Err(JsError::new("DigestStream has already finished"));
        };
        inner.update(chunk).map_err(js_err)
    }

    /// Completes the stream and returns the lowercase SHA-256 hex
    /// digest of the canonical form. The stream cannot be used after
    /// finishing.
    pub fn finish(&mut self) -> Result<String, JsError> {
        let Some(inner) = self.inner.take() else {
            return Err(JsError::new("DigestStream has already finished"));
        };
        inner.finish().map_err(js_err)
    }
}

/// The streaming canonical-form writer state machine:
/// `new CanonicalStream(format)` (or `CanonicalStream.with_comments(format)`),
/// feed the document in chunks — `update(chunk)` returns the canonical
/// bytes that chunk completed — and `finish()` returns the trailing
/// bytes. The concatenation is byte-identical to `canonicalForm` for
/// the concatenated input.
#[wasm_bindgen]
pub struct CanonicalStream {
    inner: Option<RsCanonicalStream>,
}

#[wasm_bindgen]
impl CanonicalStream {
    /// Starts a canonical stream for `format` with the default options
    /// (XML comments dropped).
    #[wasm_bindgen(constructor)]
    pub fn new(format: &str) -> Result<CanonicalStream, JsError> {
        let inner = RsCanonicalStream::new(format_from(format)?).map_err(js_err)?;
        Ok(CanonicalStream { inner: Some(inner) })
    }

    /// Starts a canonical stream retaining XML comments (the
    /// `canonicalForm(format, content, true)` shape).
    pub fn with_comments(format: &str) -> Result<CanonicalStream, JsError> {
        let options = CanonicalizeOptions::with_comments();
        let inner = RsCanonicalStream::new_with(format_from(format)?, &options).map_err(js_err)?;
        Ok(CanonicalStream { inner: Some(inner) })
    }

    /// Feeds the next chunk of input bytes (`Uint8Array`) and returns
    /// the canonical bytes it completed (possibly empty).
    pub fn update(&mut self, chunk: &[u8]) -> Result<Vec<u8>, JsError> {
        let Some(inner) = self.inner.as_mut() else {
            return Err(JsError::new("CanonicalStream has already finished"));
        };
        inner.update(chunk).map_err(js_err)
    }

    /// Completes the stream and returns the remaining canonical bytes
    /// (possibly empty). The stream cannot be used after finishing.
    pub fn finish(&mut self) -> Result<Vec<u8>, JsError> {
        let Some(inner) = self.inner.take() else {
            return Err(JsError::new("CanonicalStream has already finished"));
        };
        inner.finish().map_err(js_err)
    }
}

/// RFC 8785 JCS canonicalization of JSON text.
#[wasm_bindgen]
pub fn jcs_canonicalize(content: &str) -> Result<String, JsError> {
    rs_jcs_canonicalize(content).map_err(js_err)
}

/// True when `first` and `second` are canonically equivalent under
/// `profile`.
#[wasm_bindgen]
pub fn equivalent(format: &str, first: &str, second: &str, profile: &str) -> Result<bool, JsError> {
    equivalent_with_profile(format_from(format)?, first, second, profile_from(profile)?)
        .map_err(js_err)
}

/// The structured comparison as JSON text: `format`, `profile`,
/// `profile_definition`, `equivalent`, `summary`, `differences` (each
/// `path`, `dimension`, `code`, `reason`, `value_a`, `value_b`,
/// `normative`).
#[wasm_bindgen]
pub fn diff(format: &str, first: &str, second: &str, profile: &str) -> Result<String, JsError> {
    let result = diff_with_profile(format_from(format)?, first, second, profile_from(profile)?)
        .map_err(js_err)?;
    Ok(comparison_json(&result).to_string())
}

fn compare_options_from_json(
    format: Format,
    options_json: &str,
) -> Result<crate::CompareOptions, JsError> {
    crate::wasm_options::options_from_json(format, options_json)
        .map_err(|message| JsError::new(&message))
}

/// The structured comparison as JSON text (the same shape `diff`
/// returns) under a JSON options object.
///
/// `options_json` is a JSON object with:
/// * `profile` — optional match profile name (`default`, `strict`,
///   `rendered`, `spec_friendly`, `content_only`, `html4`, `html5`;
///   default `default`);
/// * `match` — optional per-dimension overrides applied over the preset
///   profile's defaults for the compared format (Ruby Canon's `match:`
///   hash):
///   - XML/HTML: `text_content` (`strict`/`normalize`),
///     `attribute_values` (`strict`/`normalize`), `attribute_order`
///     (`strict`/`ignore`), `element_position` (`strict`/`ignore`),
///     `comments` (`strict`/`ignore`), `namespace_prefix`
///     (`significant`/`ignore`), `canonicalize_first` (boolean);
///   - JSON: `key_order` (`strict`/`ignore`).
///
/// Unknown options, match keys that do not apply to the format, and
/// invalid values are refused with a JS error naming the option.
#[wasm_bindgen]
pub fn diff_options(
    format: &str,
    first: &str,
    second: &str,
    options_json: &str,
) -> Result<String, JsError> {
    let format = format_from(format)?;
    let options = compare_options_from_json(format, options_json)?;
    let result = crate::diff_with_options(format, first, second, &options).map_err(js_err)?;
    Ok(comparison_json(&result).to_string())
}

/// True when `first` and `second` are canonically equivalent under the
/// JSON options object (`profile` and `match`; the same schema as
/// `diff_options`).
#[wasm_bindgen]
pub fn equivalent_options(
    format: &str,
    first: &str,
    second: &str,
    options_json: &str,
) -> Result<bool, JsError> {
    let format = format_from(format)?;
    let options = compare_options_from_json(format, options_json)?;
    crate::equivalent_with_options(format, first, second, &options).map_err(js_err)
}

fn semantic_options_from_json(
    format: Format,
    options_json: Option<&str>,
) -> Result<SemanticDiffOptions, JsError> {
    let profile = Profile::Default;
    let mut options = SemanticDiffOptions::with_profile(profile);
    let Some(options_json) = options_json else {
        return Ok(options);
    };
    let value: serde_json::Value = serde_json::from_str(options_json)
        .map_err(|error| JsError::new(&format!("invalid semantic options JSON: {error}")))?;
    let Some(object) = value.as_object() else {
        return Err(JsError::new("semantic options must be a JSON object"));
    };
    if let Some(profile) = object.get("profile").and_then(serde_json::Value::as_str) {
        options.profile = profile_from(profile)?;
    }
    if let Some(threshold) = object
        .get("similarity_threshold")
        .and_then(serde_json::Value::as_f64)
    {
        options.similarity_threshold = threshold;
    }
    if let Some(flag) = object
        .get("hash_matching")
        .and_then(serde_json::Value::as_bool)
    {
        options.hash_matching = flag;
    }
    if let Some(flag) = object
        .get("similarity_matching")
        .and_then(serde_json::Value::as_bool)
    {
        options.similarity_matching = flag;
    }
    if let Some(flag) = object
        .get("propagation")
        .and_then(serde_json::Value::as_bool)
    {
        options.propagation = flag;
    }
    if let Some(spec) = object.get("match_by").and_then(serde_json::Value::as_str) {
        options.match_by = Some(MatchBy::parse(format, spec));
    }
    if let Some(flag) = object
        .get("rename_detection")
        .and_then(serde_json::Value::as_bool)
    {
        options.rename_detection = flag;
    }
    if let Some(threshold) = object
        .get("rename_threshold")
        .and_then(serde_json::Value::as_f64)
    {
        options.rename_threshold = threshold;
    }
    if let Some(flag) = object
        .get("move_matching")
        .and_then(serde_json::Value::as_bool)
    {
        options.move_matching = flag;
    }
    if let Some(limit) = object
        .get("max_node_count")
        .and_then(serde_json::Value::as_u64)
    {
        options.max_node_count = limit as usize;
    }
    if let Some(match_object) = object.get("match").and_then(serde_json::Value::as_object) {
        if !matches!(
            format,
            Format::Json | Format::Yaml | Format::Toml | Format::String
        ) {
            let mut xml = crate::XmlMatchOptions::from_profile(options.profile);
            for (key, value) in match_object {
                let text = value.as_str().unwrap_or_default();
                match key.as_str() {
                    "comments" => {
                        xml.comments = if text == "ignore" {
                            crate::CommentsBehavior::Ignore
                        } else {
                            crate::CommentsBehavior::Strict
                        };
                    }
                    "attribute_order" => {
                        xml.attribute_order = if text == "strict" {
                            crate::AttributeOrder::Strict
                        } else {
                            crate::AttributeOrder::Ignore
                        };
                    }
                    "attribute_values" => {
                        xml.attribute_values = if text == "normalize" {
                            crate::AttributeValues::Normalize
                        } else {
                            crate::AttributeValues::Strict
                        };
                    }
                    "text_content" => {
                        xml.text_content = if text == "normalize" {
                            crate::TextBehavior::Normalize
                        } else {
                            crate::TextBehavior::Strict
                        };
                    }
                    "element_position" => {
                        xml.element_position = if text == "ignore" {
                            crate::ElementPosition::Ignore
                        } else {
                            crate::ElementPosition::Strict
                        };
                    }
                    _ => {}
                }
            }
            options.custom = Some(crate::CustomMatchOptions::Xml(xml));
        }
    }
    Ok(options)
}

/// The semantic tree diff as JSON text: `format`, `algorithm`,
/// `profile`, `profile_definition`, `equivalent`, `summary`,
/// `differences`, `operations`, `statistics`, `matches`, `matcher`.
/// `format` supports `xml`, `json`, `html`/`html4`/`html5`; `yaml` is
/// refused in the wasm bundle.
#[wasm_bindgen]
pub fn semantic_diff(
    format: &str,
    first: &str,
    second: &str,
    profile: &str,
) -> Result<String, JsError> {
    let format = format_from(format)?;
    let options = SemanticDiffOptions::with_profile(profile_from(profile)?);
    semantic_diff_json_with_options(format, first, second, &options).map_err(js_err)
}

/// The semantic tree diff as JSON text with a JSON options object:
/// `profile`, `similarity_threshold`, `hash_matching`,
/// `similarity_matching`, `propagation`, `match_by` (XML attribute
/// name or JSON/YAML field path), `rename_detection`,
/// `rename_threshold`, `move_matching`, `max_node_count`.
#[wasm_bindgen]
pub fn semantic_diff_options(
    format: &str,
    first: &str,
    second: &str,
    options_json: &str,
) -> Result<String, JsError> {
    let format = format_from(format)?;
    let options = semantic_options_from_json(format, Some(options_json))?;
    semantic_diff_json_with_options(format, first, second, &options).map_err(js_err)
}

/// True when `first` and `second` are semantically equivalent under
/// `profile`.
#[wasm_bindgen]
pub fn semantic_equivalent(
    format: &str,
    first: &str,
    second: &str,
    profile: &str,
) -> Result<bool, JsError> {
    let format = format_from(format)?;
    let options = SemanticDiffOptions::with_profile(profile_from(profile)?);
    semantic_equivalent_with_options(format, first, second, &options).map_err(js_err)
}

/// Generate a patch document taking `from` to `to` in `format`:
/// RFC 6902 operations as compact JSON text for JSON/YAML, an RFC 5261
/// `<diff>` document for XML.
#[wasm_bindgen]
pub fn patch_generate(format: &str, from: &str, to: &str) -> Result<String, JsError> {
    let generated = crate::patch::generate(from, to, format_from(format)?).map_err(js_err)?;
    match generated {
        crate::patch::GeneratedPatch::Operations(ops) => {
            crate::patch::serialize(&ops, false).map_err(js_err)
        }
        crate::patch::GeneratedPatch::Xml(document) => Ok(document),
    }
}

/// Apply a patch document to `document` in `format` (`patch` is a JSON
/// operations document for JSON/YAML, an RFC 5261 `<diff>` document for
/// XML) and return the patched document in the format's canonical form.
#[wasm_bindgen]
pub fn patch_apply(format: &str, document: &str, patch: &str) -> Result<String, JsError> {
    crate::patch::apply(document, patch, format_from(format)?).map_err(js_err)
}

/// Apply an RFC 7396 JSON Merge Patch and return the canonical form of
/// the patched document.
#[wasm_bindgen]
pub fn merge_patch(format: &str, target: &str, patch: &str) -> Result<String, JsError> {
    crate::patch::merge_patch(target, patch, format_from(format)?).map_err(js_err)
}

/// Generate the RFC 7396 merge patch taking `from` to `to`, as compact
/// JSON text.
#[wasm_bindgen]
pub fn merge_generate(format: &str, from: &str, to: &str) -> Result<String, JsError> {
    crate::patch::merge_generate(from, to, format_from(format)?)
        .and_then(|value| value.to_json())
        .map_err(js_err)
}

fn patch_value_json(value: &crate::PatchValue) -> serde_json::Value {
    use crate::PatchValue;
    use serde_json::Value;
    match value {
        PatchValue::Null => Value::Null,
        PatchValue::Bool(flag) => Value::Bool(*flag),
        PatchValue::Int(number) => serde_json::Number::from_i128(*number)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(number.to_string())),
        PatchValue::Float(number) => serde_json::Number::from_f64(*number)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        PatchValue::String(text)
        | PatchValue::Date(text)
        | PatchValue::Datetime(text)
        | PatchValue::Symbol(text) => Value::String(text.clone()),
        PatchValue::Sequence(items) => Value::Array(items.iter().map(patch_value_json).collect()),
        PatchValue::Mapping(entries) => Value::Object(
            entries
                .iter()
                .map(|(key, item)| (key.key_token(), patch_value_json(item)))
                .collect(),
        ),
    }
}

/// Structurally merge `base`, `ours` and `theirs` in `format` (JSON,
/// YAML — refused in the wasm bundle — XML or HTML) and return the
/// result as JSON text: `merged`, `clean`, and `conflicts` (each
/// `path`, `reason`, `base`, `ours`, `theirs`; absent values are
/// `null`). XML/HTML use the default identity attribute (`xml:id` for
/// XML, `id` for HTML).
#[wasm_bindgen]
pub fn merge(format: &str, base: &str, ours: &str, theirs: &str) -> Result<String, JsError> {
    merge_result_json(
        format_from(format)?,
        base,
        ours,
        theirs,
        &crate::MergeOptions::default(),
    )
}

/// Structurally merge with a JSON options object: `identity_attribute`
/// (string; `null` or absent selects the format default `xml:id`/`id`,
/// `""` disables identity alignment). Returns the same JSON shape as
/// `merge`.
#[wasm_bindgen]
pub fn merge_options(
    format: &str,
    base: &str,
    ours: &str,
    theirs: &str,
    options_json: &str,
) -> Result<String, JsError> {
    let format = format_from(format)?;
    let options = merge_options_from_json(options_json)?;
    merge_result_json(format, base, ours, theirs, &options)
}

fn merge_options_from_json(options_json: &str) -> Result<crate::MergeOptions, JsError> {
    let mut options = crate::MergeOptions::default();
    if options_json.trim().is_empty() {
        return Ok(options);
    }
    let value: serde_json::Value = serde_json::from_str(options_json)
        .map_err(|error| JsError::new(&format!("invalid merge options JSON: {error}")))?;
    let Some(object) = value.as_object() else {
        return Err(JsError::new("merge options must be a JSON object"));
    };
    match object.get("identity_attribute") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(name)) => options.identity_attribute = Some(name.clone()),
        Some(_) => return Err(JsError::new("identity_attribute must be a string or null")),
    }
    Ok(options)
}

fn merge_result_json(
    format: Format,
    base: &str,
    ours: &str,
    theirs: &str,
    options: &crate::MergeOptions,
) -> Result<String, JsError> {
    let result =
        crate::merge::merge_with_options(format, base, ours, theirs, options).map_err(js_err)?;
    let conflicts: Vec<serde_json::Value> = result
        .conflicts
        .iter()
        .map(|conflict| {
            serde_json::json!({
                "path": conflict.path.as_str(),
                "reason": conflict.reason.as_str(),
                "base": conflict.base.as_ref().map_or(serde_json::Value::Null, patch_value_json),
                "ours": conflict.ours.as_ref().map_or(serde_json::Value::Null, patch_value_json),
                "theirs": conflict.theirs.as_ref().map_or(serde_json::Value::Null, patch_value_json),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "merged": result.merged.as_str(),
        "clean": result.clean,
        "conflicts": conflicts,
    })
    .to_string())
}

// -- deterministic CBOR (RFC 8949 Section 4.2.1) ---------------------------

/// RFC 8949 Section 4.2.1 deterministic encoding of any well-formed CBOR
/// input.
#[wasm_bindgen]
pub fn cbor_canonical_form(input: &[u8]) -> Result<Vec<u8>, JsError> {
    rs_cbor_canonical_form(input).map_err(js_err)
}

/// Lowercase SHA-256 hex digest of the deterministic encoding of a CBOR
/// document.
#[wasm_bindgen]
pub fn cbor_canonical_digest(input: &[u8]) -> Result<String, JsError> {
    rs_cbor_canonical_digest(input).map_err(js_err)
}

/// True when two CBOR documents share one canonical form.
#[wasm_bindgen]
pub fn cbor_equivalent(first: &[u8], second: &[u8]) -> Result<bool, JsError> {
    rs_cbor_equivalent(first, second).map_err(js_err)
}

/// Structured CBOR comparison as JSON text: `equivalent` and
/// `differences` (each `path`, `kind`, `message`, `value_a`, `value_b`).
#[wasm_bindgen]
pub fn cbor_diff(first: &[u8], second: &[u8]) -> Result<String, JsError> {
    let result = rs_cbor_diff(first, second).map_err(js_err)?;
    let differences: Vec<serde_json::Value> = result
        .differences
        .iter()
        .map(|difference| {
            serde_json::json!({
                "path": difference.path.as_str(),
                "kind": difference.kind.as_str(),
                "message": difference.message.as_str(),
                "value_a": difference.value_a.as_deref(),
                "value_b": difference.value_b.as_deref(),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "equivalent": result.equivalent,
        "differences": differences,
    })
    .to_string())
}

// -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ---------------------------

/// W3C RDF Dataset Canonicalization 1.0 canonical N-Quads form of an
/// N-Quads document.
#[wasm_bindgen]
pub fn rdfc_canonicalize(input: &str) -> Result<String, JsError> {
    rs_rdfc_canonicalize(input).map_err(js_err)
}

/// Lowercase SHA-256 hex digest of the canonical N-Quads form of an
/// N-Quads document.
#[wasm_bindgen]
pub fn rdfc_canonical_digest(input: &str) -> Result<String, JsError> {
    rs_rdfc_canonical_digest(input).map_err(js_err)
}

/// True when two N-Quads documents describe equivalent RDF datasets.
#[wasm_bindgen]
pub fn rdfc_equivalent(first: &str, second: &str) -> Result<bool, JsError> {
    rs_rdfc_equivalent(first, second).map_err(js_err)
}

/// Structured RDF dataset comparison as JSON text: `equivalent` and
/// `differences` (each `graph`, `kind`, `message`, `statement`).
#[wasm_bindgen]
pub fn rdfc_diff(first: &str, second: &str) -> Result<String, JsError> {
    let result = rs_rdfc_diff(first, second).map_err(js_err)?;
    let differences: Vec<serde_json::Value> = result
        .differences
        .iter()
        .map(|difference| {
            serde_json::json!({
                "graph": difference.graph.as_str(),
                "kind": difference.kind.as_str(),
                "message": difference.message.as_str(),
                "statement": difference.statement.as_str(),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "equivalent": result.equivalent,
        "differences": differences,
    })
    .to_string())
}

// -- multi-document streams (moxml/canon#447) ------------------------------

/// Canonical YAML multi-document stream (every `---`-separated
/// document canonicalized and concatenated). Refused in the wasm
/// bundle (no YAML engine), like every YAML surface.
#[wasm_bindgen]
pub fn yaml_multidoc_canonical_form(input: &str) -> Result<String, JsError> {
    rs_yaml_multidoc_canonical_form(input).map_err(js_err)
}

/// Lowercase SHA-256 hex digest of the canonical YAML multi-document
/// stream. Refused in the wasm bundle (no YAML engine).
#[wasm_bindgen]
pub fn yaml_multidoc_canonical_digest(input: &str) -> Result<String, JsError> {
    rs_yaml_multidoc_canonical_digest(input).map_err(js_err)
}

/// Per-document SHA-256 hex digests of a YAML multi-document stream.
/// Refused in the wasm bundle (no YAML engine).
#[wasm_bindgen]
pub fn yaml_multidoc_digests(input: &str) -> Result<Vec<String>, JsError> {
    rs_yaml_multidoc_digests(input).map_err(js_err)
}

/// Document-count-aware YAML multi-document stream equivalence.
/// Refused in the wasm bundle (no YAML engine).
#[wasm_bindgen]
pub fn yaml_multidoc_equivalent(first: &str, second: &str) -> Result<bool, JsError> {
    rs_yaml_multidoc_equivalent(first, second).map_err(js_err)
}

/// Canonical JSON Lines form: one RFC 8785 JCS canonical JSON record
/// per line, each terminated with `\n`. `sorted` selects the sorted-set
/// dataset mode (records sorted bytewise); `false` is order-sensitive.
#[wasm_bindgen]
pub fn jsonl_canonical_form(input: &str, sorted: bool) -> Result<String, JsError> {
    let options = JsonlOptions { sorted };
    rs_jsonl_canonical_form_with(input, &options).map_err(js_err)
}

/// Lowercase SHA-256 hex digest of the canonical JSON Lines stream
/// (records joined by `\n` without the final terminator, so a
/// one-record stream matches `canonical_digest("json", record)`).
#[wasm_bindgen]
pub fn jsonl_canonical_digest(input: &str, sorted: bool) -> Result<String, JsError> {
    let options = JsonlOptions { sorted };
    rs_jsonl_canonical_digest_with(input, &options).map_err(js_err)
}

/// Per-record SHA-256 hex digests of the canonical JSON Lines records
/// (input order).
#[wasm_bindgen]
pub fn jsonl_digests(input: &str) -> Result<Vec<String>, JsError> {
    rs_jsonl_digests(input).map_err(js_err)
}

/// JSON Lines equivalence: order-sensitive by default, sorted multiset
/// when `sorted` is true.
#[wasm_bindgen]
pub fn jsonl_equivalent(first: &str, second: &str, sorted: bool) -> Result<bool, JsError> {
    rs_jsonl_equivalent_with(first, second, &JsonlOptions { sorted }).map_err(js_err)
}

// -- JSON-LD 1.1 expansion to RDF (with RDFC-1.0 canonicalization) --------

/// W3C JSON-LD 1.1 expansion to an RDF dataset, RDFC-1.0 canonical
/// N-Quads form of a JSON-LD document (default options: remote contexts
/// are refused, no network access).
#[wasm_bindgen]
pub fn jsonld_canonical_rdf(input: &str) -> Result<String, JsError> {
    rs_jsonld_canonical_rdf(input).map_err(js_err)
}

/// Lowercase SHA-256 hex digest of the canonical N-Quads form of a
/// JSON-LD document's RDF dataset.
#[wasm_bindgen]
pub fn jsonld_canonical_digest(input: &str) -> Result<String, JsError> {
    rs_jsonld_canonical_digest(input).map_err(js_err)
}

/// True when two JSON-LD documents describe equivalent RDF datasets
/// (identical RDFC-1.0 canonical N-Quads forms).
#[wasm_bindgen]
pub fn jsonld_equivalent(first: &str, second: &str) -> Result<bool, JsError> {
    rs_jsonld_equivalent(first, second).map_err(js_err)
}
