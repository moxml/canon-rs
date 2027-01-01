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
    jsonl_canonical_digest_with as rs_jsonl_canonical_digest_with,
    jsonl_canonical_form_with as rs_jsonl_canonical_form_with, jsonl_digests as rs_jsonl_digests,
    jsonl_equivalent_with as rs_jsonl_equivalent_with,
    jsonld_canonical_digest as rs_jsonld_canonical_digest,
    jsonld_canonical_rdf as rs_jsonld_canonical_rdf, jsonld_equivalent as rs_jsonld_equivalent,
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

// -- CBOR-LD 1.0 (moxml/canon-rs#67) ---------------------------------------

fn wasm_cborld_options(options_json: &str) -> Result<crate::cborld::CborldOptions, JsError> {
    if options_json.trim().is_empty() {
        return Ok(crate::cborld::CborldOptions::default());
    }
    crate::cborld::CborldOptions::from_json(options_json).map_err(js_err)
}

/// Encodes a JSON-LD document as a CBOR-LD 1.0 payload. `options_json`
/// is the options object (`registry_entry`, `registry_entry_id`,
/// `registry`, `contexts`, `type_tables`), or empty for the defaults
/// (published registry entry 1, no remote contexts).
#[wasm_bindgen]
pub fn cborld_encode(document: &str, options_json: &str) -> Result<Vec<u8>, JsError> {
    let options = wasm_cborld_options(options_json)?;
    crate::cborld::encode(document, &options).map_err(js_err)
}

/// Decodes a CBOR-LD 1.0 payload to its JSON-LD document as compact
/// JSON text. `options_json` is the options object or empty for the
/// defaults.
#[wasm_bindgen]
pub fn cborld_decode(payload: &[u8], options_json: &str) -> Result<String, JsError> {
    let options = wasm_cborld_options(options_json)?;
    crate::cborld::decode_json(payload, &options).map_err(js_err)
}

// -- wave-2 signing preimages: COSE, SCITT, C2PA (#64) ---------------------

use std::collections::BTreeMap;

use crate::agent_payload::{agent_card, jws, pq_delegation, signed_receipt};
use crate::cbor::{self as rs_cbor, CborValue};
use crate::cose::{c2pa as rs_c2pa, scitt as rs_scitt, sign1 as rs_sign1};
use crate::data_integrity::{self as rs_data_integrity, DataIntegrityOptions};
use crate::signing::{Backend, TestBackend};
use crate::util::hex_encode;

static WASM_TEST_BACKEND: TestBackend = TestBackend;

fn wasm_backend(name: &str) -> Result<&'static dyn Backend, JsError> {
    match name {
        "" | "test" => Ok(&WASM_TEST_BACKEND),
        other => Err(JsError::new(&format!(
            "unsupported signature backend '{other}' (available: test)"
        ))),
    }
}

fn wasm_cbor_map_or_empty(bytes: &[u8], label: &str) -> Result<CborValue, JsError> {
    if bytes.is_empty() {
        return Ok(CborValue::map(Vec::new()));
    }
    let parsed =
        rs_cbor::parse(bytes).map_err(|error| JsError::new(&format!("{label}: {error}")))?;
    if !matches!(parsed, CborValue::Map(_)) {
        return Err(JsError::new(&format!("{label} must be a CBOR map")));
    }
    Ok(parsed)
}

fn wasm_cbor_map_required(bytes: &[u8], label: &str) -> Result<CborValue, JsError> {
    if bytes.is_empty() {
        return Err(JsError::new(&format!("{label} must be a CBOR map")));
    }
    wasm_cbor_map_or_empty(bytes, label)
}

fn wasm_cbor_map_optional(bytes: &[u8], label: &str) -> Result<Option<CborValue>, JsError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(wasm_cbor_map_required(bytes, label)?))
}

fn wasm_path_hex(entries: &[String]) -> Result<Vec<Vec<u8>>, JsError> {
    entries
        .iter()
        .map(|entry| {
            crate::data_integrity::multibase::decode_hex(entry)
                .map_err(|error| JsError::new(&format!("invalid path hex: {error}")))
        })
        .collect()
}

fn wasm_verify_params<'a>(
    public_key: &'a [u8],
    external_aad: &'a [u8],
    payload: Option<&'a [u8]>,
) -> rs_sign1::VerifyParams<'a> {
    rs_sign1::VerifyParams {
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

fn wasm_verification_json(result: &rs_sign1::VerificationResult) -> String {
    serde_json::json!({
        "valid": result.valid,
        "reason": result.reason,
    })
    .to_string()
}

fn wasm_claim_verification_json(result: &rs_c2pa::ClaimVerificationResult) -> String {
    serde_json::json!({
        "valid": result.valid,
        "reason": result.reason,
    })
    .to_string()
}

/// RFC 9052 Section 4.4 `Sig_structure` bytes (deterministic CBOR) for a
/// payload, exact protected-header bytes and external AAD.
#[wasm_bindgen]
pub fn cose_sig_structure(
    payload: &[u8],
    protected_header_bytes: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>, JsError> {
    rs_sign1::sig_structure(payload, protected_header_bytes, external_aad).map_err(js_err)
}

/// Serializes a CBOR header map deterministically for a COSE protected
/// header (an empty map serializes to zero bytes).
#[wasm_bindgen]
pub fn cose_protected_header_encode(header_cbor: &[u8]) -> Result<Vec<u8>, JsError> {
    let header = wasm_cbor_map_or_empty(header_cbor, "protected header")?;
    rs_sign1::encode_protected_header(&header).map_err(js_err)
}

/// Builds and signs a COSE_Sign1 message through the pluggable test
/// backend (no cryptography; structure/tamper testing only).
#[wasm_bindgen]
pub fn cose_sign1_create(
    payload: &[u8],
    protected_header_cbor: &[u8],
    private_key: &[u8],
    unprotected_header_cbor: &[u8],
    external_aad: &[u8],
    detached: bool,
    tagged: bool,
    backend: &str,
) -> Result<Vec<u8>, JsError> {
    let backend = wasm_backend(backend)?;
    let protected = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let unprotected = wasm_cbor_map_or_empty(unprotected_header_cbor, "unprotected header")?;
    let params = rs_sign1::Sign1Params::new(payload, &protected, private_key)
        .unprotected_header(&unprotected)
        .external_aad(external_aad)
        .detached(detached)
        .tagged(tagged);
    rs_sign1::create(&params, backend).map_err(js_err)
}

/// Verifies a COSE_Sign1 message (attached payload) and returns JSON
/// `{valid, reason}`.
#[wasm_bindgen]
pub fn cose_sign1_verify(
    message: &[u8],
    public_key: &[u8],
    external_aad: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let params = wasm_verify_params(public_key, external_aad, None);
    let result = rs_sign1::verify(message, &params, backend);
    Ok(wasm_verification_json(&result))
}

/// Verifies a detached COSE_Sign1 message with the supplied payload.
#[wasm_bindgen]
pub fn cose_sign1_verify_detached(
    message: &[u8],
    public_key: &[u8],
    payload: &[u8],
    external_aad: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let params = wasm_verify_params(public_key, external_aad, Some(payload));
    let result = rs_sign1::verify(message, &params, backend);
    Ok(wasm_verification_json(&result))
}

/// Deterministic CBOR of a C2PA claim map (RFC 8949 Section 4.2.1).
#[wasm_bindgen]
pub fn c2pa_claim_cbor(claim_cbor: &[u8]) -> Result<Vec<u8>, JsError> {
    let claim = wasm_cbor_map_required(claim_cbor, "claim")?;
    rs_c2pa::claim_cbor(&claim).map_err(js_err)
}

/// Lowercase SHA-256 hex digest of the deterministic C2PA claim CBOR.
#[wasm_bindgen]
pub fn c2pa_claim_digest(claim_cbor: &[u8]) -> Result<String, JsError> {
    let claim = wasm_cbor_map_required(claim_cbor, "claim")?;
    rs_c2pa::claim_digest(&claim).map_err(js_err)
}

/// The C2PA `Sig_structure` preimage bytes.
#[wasm_bindgen]
pub fn c2pa_sig_structure(
    claim_cbor: &[u8],
    protected_header_cbor: &[u8],
) -> Result<Vec<u8>, JsError> {
    let claim = wasm_cbor_map_required(claim_cbor, "claim")?;
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    rs_c2pa::sig_structure(&claim, &header).map_err(js_err)
}

/// Signs a C2PA claim as a detached COSE_Sign1_Tagged through the
/// pluggable test backend.
#[wasm_bindgen]
pub fn c2pa_sign_claim(
    claim_cbor: &[u8],
    protected_header_cbor: &[u8],
    private_key: &[u8],
    unprotected_header_cbor: &[u8],
    backend: &str,
) -> Result<Vec<u8>, JsError> {
    let backend = wasm_backend(backend)?;
    let claim = wasm_cbor_map_required(claim_cbor, "claim")?;
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let unprotected = wasm_cbor_map_or_empty(unprotected_header_cbor, "unprotected header")?;
    rs_c2pa::sign_claim(&claim, &header, private_key, Some(&unprotected), backend).map_err(js_err)
}

/// Verifies a C2PA claim signature and returns JSON `{valid, reason}`.
#[wasm_bindgen]
pub fn c2pa_verify_claim(
    claim_cbor: &[u8],
    signature: &[u8],
    public_key: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let claim = wasm_cbor_map_required(claim_cbor, "claim")?;
    let params = wasm_verify_params(public_key, &[], None);
    let result = rs_c2pa::verify_claim(&claim, signature, &params, backend);
    Ok(wasm_claim_verification_json(&result))
}

/// RFC 9162 inclusion proof content CBOR: `[tree_size, leaf_index,
/// [hash, ...]]` with the path entries given as hex strings.
#[wasm_bindgen]
pub fn scitt_inclusion_proof_content(
    tree_size: u32,
    leaf_index: u32,
    inclusion_path_hex: Vec<String>,
) -> Result<Vec<u8>, JsError> {
    let path = wasm_path_hex(&inclusion_path_hex)?;
    rs_scitt::inclusion_proof_content(u64::from(tree_size), u64::from(leaf_index), &path)
        .map_err(js_err)
}

/// RFC 9162 consistency proof content CBOR: `[tree_size_1, tree_size_2,
/// [hash, ...]]` with the path entries given as hex strings.
#[wasm_bindgen]
pub fn scitt_consistency_proof_content(
    tree_size_1: u32,
    tree_size_2: u32,
    consistency_path_hex: Vec<String>,
) -> Result<Vec<u8>, JsError> {
    let path = wasm_path_hex(&consistency_path_hex)?;
    rs_scitt::consistency_proof_content(u64::from(tree_size_1), u64::from(tree_size_2), &path)
        .map_err(js_err)
}

/// The deterministic `Sig_structure` preimage bytes of a SCITT Signed
/// Statement.
#[wasm_bindgen]
pub fn scitt_signed_statement_sig_structure(
    payload: &[u8],
    issuer: &str,
    subject: &str,
    protected_header_cbor: &[u8],
    cwt_claims_cbor: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>, JsError> {
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let claims = wasm_cbor_map_optional(cwt_claims_cbor, "cwt_claims")?;
    let mut params = rs_scitt::StatementParams::new(payload, issuer, subject, &header)
        .external_aad(external_aad);
    if let Some(claims) = &claims {
        params = params.cwt_claims(claims);
    }
    rs_scitt::signed_statement_sig_structure(&params).map_err(js_err)
}

/// Builds and signs a SCITT Signed Statement (`COSE_Sign1_Tagged`)
/// through the pluggable test backend.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn scitt_signed_statement(
    payload: &[u8],
    issuer: &str,
    subject: &str,
    protected_header_cbor: &[u8],
    private_key: &[u8],
    cwt_claims_cbor: &[u8],
    detached: bool,
    external_aad: &[u8],
    backend: &str,
) -> Result<Vec<u8>, JsError> {
    let backend = wasm_backend(backend)?;
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let claims = wasm_cbor_map_optional(cwt_claims_cbor, "cwt_claims")?;
    let mut params = rs_scitt::StatementParams::new(payload, issuer, subject, &header)
        .detached(detached)
        .external_aad(external_aad);
    if let Some(claims) = &claims {
        params = params.cwt_claims(claims);
    }
    rs_scitt::signed_statement(&params, private_key, backend).map_err(js_err)
}

/// Verifies a SCITT Signed Statement (attached payload) and returns JSON
/// `{valid, reason}`.
#[wasm_bindgen]
pub fn scitt_verify_signed_statement(
    message: &[u8],
    public_key: &[u8],
    external_aad: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let params = wasm_verify_params(public_key, external_aad, None);
    let result = rs_scitt::verify_signed_statement_bytes(message, &params, backend);
    Ok(wasm_verification_json(&result))
}

/// Verifies a detached SCITT Signed Statement with the supplied payload.
#[wasm_bindgen]
pub fn scitt_verify_signed_statement_detached(
    message: &[u8],
    public_key: &[u8],
    payload: &[u8],
    external_aad: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let params = wasm_verify_params(public_key, external_aad, Some(payload));
    let result = rs_scitt::verify_signed_statement_bytes(message, &params, backend);
    Ok(wasm_verification_json(&result))
}

/// The deterministic `Sig_structure` preimage bytes of an RFC 9162
/// inclusion receipt.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn scitt_inclusion_receipt_sig_structure(
    root: &[u8],
    issuer: &str,
    subject: &str,
    protected_header_cbor: &[u8],
    tree_size: u32,
    leaf_index: u32,
    inclusion_path_hex: Vec<String>,
    cwt_claims_cbor: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>, JsError> {
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let claims = wasm_cbor_map_optional(cwt_claims_cbor, "cwt_claims")?;
    let path = wasm_path_hex(&inclusion_path_hex)?;
    let mut params = rs_scitt::InclusionReceiptParams::new(
        root,
        issuer,
        subject,
        &header,
        u64::from(tree_size),
        u64::from(leaf_index),
        &path,
    )
    .external_aad(external_aad);
    if let Some(claims) = &claims {
        params = params.cwt_claims(claims);
    }
    rs_scitt::inclusion_receipt_sig_structure(&params).map_err(js_err)
}

/// The deterministic `Sig_structure` preimage bytes of an RFC 9162
/// consistency receipt.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn scitt_consistency_receipt_sig_structure(
    newer_root: &[u8],
    issuer: &str,
    subject: &str,
    protected_header_cbor: &[u8],
    tree_size_1: u32,
    tree_size_2: u32,
    consistency_path_hex: Vec<String>,
    cwt_claims_cbor: &[u8],
    external_aad: &[u8],
) -> Result<Vec<u8>, JsError> {
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let claims = wasm_cbor_map_optional(cwt_claims_cbor, "cwt_claims")?;
    let path = wasm_path_hex(&consistency_path_hex)?;
    let mut params = rs_scitt::ConsistencyReceiptParams::new(
        newer_root,
        issuer,
        subject,
        &header,
        u64::from(tree_size_1),
        u64::from(tree_size_2),
        &path,
    )
    .external_aad(external_aad);
    if let Some(claims) = &claims {
        params = params.cwt_claims(claims);
    }
    rs_scitt::consistency_receipt_sig_structure(&params).map_err(js_err)
}

/// Builds and signs an RFC 9162 inclusion receipt through the pluggable
/// test backend.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn scitt_inclusion_receipt(
    root: &[u8],
    issuer: &str,
    subject: &str,
    protected_header_cbor: &[u8],
    private_key: &[u8],
    tree_size: u32,
    leaf_index: u32,
    inclusion_path_hex: Vec<String>,
    cwt_claims_cbor: &[u8],
    detached: bool,
    external_aad: &[u8],
    backend: &str,
) -> Result<Vec<u8>, JsError> {
    let backend = wasm_backend(backend)?;
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let claims = wasm_cbor_map_optional(cwt_claims_cbor, "cwt_claims")?;
    let path = wasm_path_hex(&inclusion_path_hex)?;
    let mut params = rs_scitt::InclusionReceiptParams::new(
        root,
        issuer,
        subject,
        &header,
        u64::from(tree_size),
        u64::from(leaf_index),
        &path,
    )
    .detached(detached)
    .external_aad(external_aad);
    if let Some(claims) = &claims {
        params = params.cwt_claims(claims);
    }
    rs_scitt::inclusion_receipt(&params, private_key, backend).map_err(js_err)
}

/// Builds and signs an RFC 9162 consistency receipt through the
/// pluggable test backend.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn scitt_consistency_receipt(
    newer_root: &[u8],
    issuer: &str,
    subject: &str,
    protected_header_cbor: &[u8],
    private_key: &[u8],
    tree_size_1: u32,
    tree_size_2: u32,
    consistency_path_hex: Vec<String>,
    cwt_claims_cbor: &[u8],
    detached: bool,
    external_aad: &[u8],
    backend: &str,
) -> Result<Vec<u8>, JsError> {
    let backend = wasm_backend(backend)?;
    let header = wasm_cbor_map_or_empty(protected_header_cbor, "protected header")?;
    let claims = wasm_cbor_map_optional(cwt_claims_cbor, "cwt_claims")?;
    let path = wasm_path_hex(&consistency_path_hex)?;
    let mut params = rs_scitt::ConsistencyReceiptParams::new(
        newer_root,
        issuer,
        subject,
        &header,
        u64::from(tree_size_1),
        u64::from(tree_size_2),
        &path,
    )
    .detached(detached)
    .external_aad(external_aad);
    if let Some(claims) = &claims {
        params = params.cwt_claims(claims);
    }
    rs_scitt::consistency_receipt(&params, private_key, backend).map_err(js_err)
}

/// Verifies a SCITT or COSE receipt (attached payload) and returns JSON
/// `{valid, reason}`.
#[wasm_bindgen]
pub fn scitt_verify_receipt(
    receipt: &[u8],
    public_key: &[u8],
    external_aad: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let params = wasm_verify_params(public_key, external_aad, None);
    let result = rs_scitt::verify_receipt(receipt, &params, backend);
    Ok(wasm_verification_json(&result))
}

/// Verifies a detached SCITT or COSE receipt against the Merkle root.
#[wasm_bindgen]
pub fn scitt_verify_receipt_detached(
    receipt: &[u8],
    public_key: &[u8],
    root: &[u8],
    external_aad: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let params = wasm_verify_params(public_key, external_aad, Some(root));
    let result = rs_scitt::verify_receipt(receipt, &params, backend);
    Ok(wasm_verification_json(&result))
}

// -- wave-2 signing preimages: Data Integrity (#65) ------------------------

fn wasm_contexts(contexts_json: &str) -> Result<BTreeMap<String, String>, JsError> {
    if contexts_json.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let value: serde_json::Value = serde_json::from_str(contexts_json)
        .map_err(|error| JsError::new(&format!("invalid contexts JSON: {error}")))?;
    let Some(map) = value.as_object() else {
        return Err(JsError::new("contexts must be a JSON object"));
    };
    let mut contexts = BTreeMap::new();
    for (url, document) in map {
        let text = match document {
            serde_json::Value::String(text) => text.clone(),
            other => serde_json::to_string(other)
                .map_err(|error| JsError::new(&format!("invalid context for {url}: {error}")))?,
        };
        contexts.insert(url.clone(), text);
    }
    Ok(contexts)
}

fn wasm_data_integrity_options(
    cryptosuite: &str,
    contexts_json: &str,
) -> Result<DataIntegrityOptions, JsError> {
    let mut options = DataIntegrityOptions::with_contexts(wasm_contexts(contexts_json)?);
    if !cryptosuite.is_empty() {
        options.cryptosuite = Some(cryptosuite.to_string());
    }
    Ok(options)
}

fn wasm_json_value_to_serde(value: &crate::JsonValue) -> Result<serde_json::Value, JsError> {
    serde_json::from_str(&crate::jcs_serialize(value).map_err(js_err)?)
        .map_err(|error| JsError::new(&format!("cannot convert JSON value: {error}")))
}

/// Canonical Data Integrity proof configuration (JCS text or canonical
/// N-Quads).
#[wasm_bindgen]
pub fn data_integrity_proof_configuration(
    document: &str,
    proof_options: &str,
    cryptosuite: &str,
    contexts_json: &str,
) -> Result<String, JsError> {
    let options = wasm_data_integrity_options(cryptosuite, contexts_json)?;
    rs_data_integrity::proof_configuration(document, proof_options, &options).map_err(js_err)
}

/// Canonical transformed unsecured document (JCS text or canonical
/// N-Quads).
#[wasm_bindgen]
pub fn data_integrity_transformed_document(
    document: &str,
    cryptosuite: &str,
    contexts_json: &str,
) -> Result<String, JsError> {
    let options = wasm_data_integrity_options("", contexts_json)?;
    rs_data_integrity::transformed_document(document, cryptosuite, &options).map_err(js_err)
}

/// The binary Data Integrity signing preimage (`proofConfigHash ||
/// transformedDocumentHash`).
#[wasm_bindgen]
pub fn data_integrity_hash_data(
    document: &str,
    proof_options: &str,
    cryptosuite: &str,
    contexts_json: &str,
) -> Result<Vec<u8>, JsError> {
    let options = wasm_data_integrity_options(cryptosuite, contexts_json)?;
    rs_data_integrity::hash_data(document, proof_options, &options).map_err(js_err)
}

/// Lowercase hex of the Data Integrity signing preimage.
#[wasm_bindgen]
pub fn data_integrity_hash_data_hex(
    document: &str,
    proof_options: &str,
    cryptosuite: &str,
    contexts_json: &str,
) -> Result<String, JsError> {
    let options = wasm_data_integrity_options(cryptosuite, contexts_json)?;
    rs_data_integrity::hash_data_hex(document, proof_options, &options).map_err(js_err)
}

/// Creates a Data Integrity proof through the pluggable test backend and
/// returns the proof JSON object.
#[wasm_bindgen]
pub fn data_integrity_create_proof(
    document: &str,
    proof_options: &str,
    private_key: &[u8],
    cryptosuite: &str,
    contexts_json: &str,
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let options = wasm_data_integrity_options(cryptosuite, contexts_json)?;
    let proof =
        rs_data_integrity::create_proof(document, proof_options, private_key, backend, &options)
            .map_err(js_err)?;
    crate::jcs_serialize(&proof).map_err(js_err)
}

/// Verifies a Data Integrity proof and returns a JSON object with
/// `verified`, `cryptosuite`, `reason`, the preimage hex values and the
/// canonical artifacts. An empty `public_key` resolves the `did:key`
/// Multikey verificationMethod instead.
#[wasm_bindgen]
pub fn data_integrity_verify_proof(
    document: &str,
    public_key: &[u8],
    contexts_json: &str,
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let options = wasm_data_integrity_options("", contexts_json)?;
    let public_key = if public_key.is_empty() {
        None
    } else {
        Some(public_key)
    };
    let result = rs_data_integrity::verify_proof(document, public_key, None, backend, &options)
        .map_err(js_err)?;
    let verified_document = match &result.verified_document {
        Some(document) => wasm_json_value_to_serde(document)?,
        None => serde_json::Value::Null,
    };
    Ok(serde_json::json!({
        "verified": result.verified,
        "cryptosuite": result.cryptosuite,
        "reason": result.reason,
        "proof_configuration": result.proof_configuration,
        "transformed_document": result.transformed_document,
        "hash_data_hex": result.hash_data.as_ref().map(|bytes| hex_encode(bytes)),
        "proof_bytes_hex": result.proof_bytes.as_ref().map(|bytes| hex_encode(bytes)),
        "verified_document": verified_document,
    })
    .to_string())
}

// -- wave-2 signing preimages: JWS / A2A / PQ delegation (#66) -------------

/// Encodes a JWS protected header JSON object as
/// `base64url(JCS(header))`.
#[wasm_bindgen]
pub fn jws_encode_protected_header(header_json: &str) -> Result<String, JsError> {
    jws::encode_protected_header(header_json).map_err(js_err)
}

/// Decodes a base64url protected header into its canonical JSON text.
#[wasm_bindgen]
pub fn jws_decode_protected_header(encoded: &str) -> Result<String, JsError> {
    let header = jws::decode_protected_header(encoded).map_err(js_err)?;
    crate::jcs_serialize(&header).map_err(js_err)
}

/// RFC 7515 Section 5.1 signing input over a JCS header and JSON
/// payload.
#[wasm_bindgen]
pub fn jws_signing_input(header_json: &str, payload_json: &str) -> Result<String, JsError> {
    jws::compact_signing_input(header_json, payload_json).map_err(js_err)
}

/// RFC 7515 Section 5.1 signing input over a JCS header and raw payload
/// octets.
#[wasm_bindgen]
pub fn jws_signing_input_bytes(header_json: &str, payload: &[u8]) -> Result<String, JsError> {
    jws::compact_signing_input_bytes(header_json, payload).map_err(js_err)
}

/// Signs a JWS over a JSON payload through the pluggable test backend
/// and returns the `{protected, signature}` JSON object.
#[wasm_bindgen]
pub fn jws_sign(
    header_json: &str,
    payload_json: &str,
    private_key: &[u8],
    backend: &str,
    alg: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let expected_alg = if alg.is_empty() { None } else { Some(alg) };
    let signed = jws::sign(
        header_json,
        payload_json,
        private_key,
        backend,
        expected_alg,
    )
    .map_err(js_err)?;
    signed.to_json().map_err(js_err)
}

/// Signs a JWS over raw payload octets through the pluggable test
/// backend.
#[wasm_bindgen]
pub fn jws_sign_bytes(
    header_json: &str,
    payload: &[u8],
    private_key: &[u8],
    backend: &str,
    alg: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let expected_alg = if alg.is_empty() { None } else { Some(alg) };
    let signed = jws::sign_bytes(header_json, payload, private_key, backend, expected_alg)
        .map_err(js_err)?;
    signed.to_json().map_err(js_err)
}

/// Verifies a JWS signature over a JSON payload.
#[wasm_bindgen]
pub fn jws_verify(
    protected_header: &str,
    payload_json: &str,
    signature: &str,
    public_key: &[u8],
    backend: &str,
) -> Result<bool, JsError> {
    let backend = wasm_backend(backend)?;
    let public_key = if public_key.is_empty() {
        None
    } else {
        Some(public_key)
    };
    jws::verify(
        protected_header,
        payload_json,
        signature,
        public_key,
        None,
        backend,
        None,
    )
    .map_err(js_err)
}

/// Verifies a JWS signature over raw payload octets.
#[wasm_bindgen]
pub fn jws_verify_bytes(
    protected_header: &str,
    payload: &[u8],
    signature: &str,
    public_key: &[u8],
    backend: &str,
) -> Result<bool, JsError> {
    let backend = wasm_backend(backend)?;
    let public_key = if public_key.is_empty() {
        None
    } else {
        Some(public_key)
    };
    jws::verify_bytes(
        protected_header,
        payload,
        signature,
        public_key,
        None,
        backend,
        None,
    )
    .map_err(js_err)
}

/// The canonical A2A Agent Card payload (JCS of the card without
/// `signatures`).
#[wasm_bindgen]
pub fn agent_card_canonical_payload(card_json: &str) -> Result<String, JsError> {
    agent_card::canonical_payload(card_json).map_err(js_err)
}

/// Creates an A2A `AgentCardSignature` JSON object through the
/// pluggable test backend.
#[wasm_bindgen]
pub fn agent_card_sign(
    card_json: &str,
    protected_header_json: &str,
    private_key: &[u8],
    unprotected_header_json: &str,
    backend: &str,
    alg: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let unprotected = if unprotected_header_json.is_empty() {
        None
    } else {
        Some(unprotected_header_json)
    };
    let expected_alg = if alg.is_empty() { None } else { Some(alg) };
    let signature = agent_card::sign(
        card_json,
        protected_header_json,
        private_key,
        unprotected,
        backend,
        expected_alg,
    )
    .map_err(js_err)?;
    signature.to_json().map_err(js_err)
}

/// Verifies an A2A `AgentCardSignature` JSON object against an Agent
/// Card.
#[wasm_bindgen]
pub fn agent_card_verify(
    card_json: &str,
    signature_json: &str,
    public_key: &[u8],
    backend: &str,
) -> Result<bool, JsError> {
    let backend = wasm_backend(backend)?;
    let public_key = if public_key.is_empty() {
        None
    } else {
        Some(public_key)
    };
    agent_card::verify(card_json, signature_json, public_key, None, backend).map_err(js_err)
}

/// Lowercase hex SHA-256 `content_id` of an A2A signed receipt.
#[wasm_bindgen]
pub fn signed_receipt_content_id(receipt_json: &str) -> Result<String, JsError> {
    signed_receipt::content_id(receipt_json).map_err(js_err)
}

/// The JCS signature preimage of an A2A signed receipt.
#[wasm_bindgen]
pub fn signed_receipt_signature_preimage(receipt_json: &str) -> Result<String, JsError> {
    signed_receipt::signature_preimage(receipt_json).map_err(js_err)
}

/// Signs an A2A signed receipt through the pluggable test backend and
/// returns the sealed receipt JSON.
#[wasm_bindgen]
pub fn signed_receipt_sign(
    receipt_json: &str,
    private_key: &[u8],
    kid: &str,
    signer_public_key: &str,
    alg: &str,
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let signer_public_key = if signer_public_key.is_empty() {
        None
    } else {
        Some(signer_public_key)
    };
    signed_receipt::sign(
        receipt_json,
        private_key,
        kid,
        signer_public_key,
        alg,
        backend,
    )
    .map_err(js_err)
}

/// Verifies an A2A signed receipt and returns JSON
/// `{code, result, reason}`. `did_documents_json` maps DIDs to DID
/// documents; `trusted_public_keys_json` is a JSON array of base64
/// ML-DSA-65 public keys (empty means none).
#[wasm_bindgen]
pub fn signed_receipt_verify(
    receipt_json: &str,
    did_documents_json: &str,
    trusted_public_keys_json: &str,
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let mut did_documents = BTreeMap::new();
    if !did_documents_json.trim().is_empty() {
        let value: serde_json::Value = serde_json::from_str(did_documents_json)
            .map_err(|error| JsError::new(&format!("invalid did_documents JSON: {error}")))?;
        let Some(map) = value.as_object() else {
            return Err(JsError::new("did_documents must be a JSON object"));
        };
        for (did, document) in map {
            let text = match document {
                serde_json::Value::String(text) => text.clone(),
                other => serde_json::to_string(other).map_err(|error| {
                    JsError::new(&format!("invalid DID document for {did}: {error}"))
                })?,
            };
            did_documents.insert(did.clone(), text);
        }
    }
    let mut trusted_keys = None;
    if !trusted_public_keys_json.trim().is_empty() {
        let value: serde_json::Value = serde_json::from_str(trusted_public_keys_json)
            .map_err(|error| JsError::new(&format!("invalid trusted_public_keys JSON: {error}")))?;
        let Some(array) = value.as_array() else {
            return Err(JsError::new("trusted_public_keys must be a JSON array"));
        };
        let mut keys = Vec::with_capacity(array.len());
        for entry in array {
            keys.push(
                entry
                    .as_str()
                    .ok_or_else(|| JsError::new("trusted_public_keys entries must be strings"))?
                    .to_string(),
            );
        }
        trusted_keys = Some(keys);
    }
    let result = signed_receipt::verify(
        receipt_json,
        &did_documents,
        trusted_keys.as_deref(),
        None,
        backend,
    );
    Ok(serde_json::json!({
        "code": result.code(),
        "result": result.result.as_str(),
        "reason": result.reason,
    })
    .to_string())
}

/// The JCS bytes of a PQ hybrid delegation envelope without
/// `signatures`.
#[wasm_bindgen]
pub fn pq_delegation_canonical_bytes(envelope_json: &str) -> Result<String, JsError> {
    pq_delegation::canonical_bytes(envelope_json).map_err(js_err)
}

/// The binary PQ hybrid delegation signing preimage.
#[wasm_bindgen]
pub fn pq_delegation_preimage(envelope_json: &str) -> Result<Vec<u8>, JsError> {
    pq_delegation::preimage(envelope_json).map_err(js_err)
}

/// The lowercase hex form of the PQ hybrid delegation signing preimage.
#[wasm_bindgen]
pub fn pq_delegation_preimage_hex(envelope_json: &str) -> Result<String, JsError> {
    pq_delegation::preimage_hex(envelope_json).map_err(js_err)
}

/// The composite `shake256:` key identifier from hex-encoded Ed25519 and
/// ML-DSA-65 public keys.
#[wasm_bindgen]
pub fn pq_delegation_composite_kid(
    ed25519_public_key_hex: &str,
    ml_dsa_65_public_key_hex: &str,
) -> Result<String, JsError> {
    pq_delegation::composite_kid_hex(ed25519_public_key_hex, ml_dsa_65_public_key_hex)
        .map_err(js_err)
}

/// Signs a PQ hybrid delegation envelope through the pluggable test
/// backend and returns the signed envelope JSON.
#[wasm_bindgen]
pub fn pq_delegation_sign(
    envelope_json: &str,
    ed25519_private_key: &[u8],
    ml_dsa_65_private_key: &[u8],
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    pq_delegation::sign(
        envelope_json,
        ed25519_private_key,
        ml_dsa_65_private_key,
        backend,
    )
    .map_err(js_err)
}

/// Verifies a PQ hybrid delegation envelope and returns the result
/// string (`VALID`, `MALFORMED`, `KID_MISMATCH`, `SIGNATURE_INVALID`
/// or `EXPIRED`).
#[wasm_bindgen]
pub fn pq_delegation_verify(
    envelope_json: &str,
    ed25519_public_key_hex: &str,
    ml_dsa_65_public_key_hex: &str,
    verification_time: f64,
    backend: &str,
) -> Result<String, JsError> {
    let backend = wasm_backend(backend)?;
    let ed_public = crate::data_integrity::multibase::decode_hex(ed25519_public_key_hex)
        .map_err(|error| JsError::new(&format!("invalid ed25519 public key hex: {error}")))?;
    let ml_public = crate::data_integrity::multibase::decode_hex(ml_dsa_65_public_key_hex)
        .map_err(|error| JsError::new(&format!("invalid ml_dsa_65 public key hex: {error}")))?;
    if !verification_time.is_finite()
        || verification_time.fract() != 0.0
        || verification_time.abs() > 9_007_199_254_740_992.0
    {
        return Err(JsError::new(
            "verification_time must be an integer Unix timestamp",
        ));
    }
    let time = verification_time as i64;
    let result = pq_delegation::verify(&envelope_json, &ed_public, &ml_public, time, backend);
    Ok(result.as_str().to_string())
}
