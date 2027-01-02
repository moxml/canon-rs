//! canon-rs — canonicalization, canonical digests, and equivalence
//! for XML, JSON, YAML and TOML: the Rust port of the Ruby `canon`
//! contract.
//!
//! # Canonical forms
//!
//! * [`Format::Xml`] — Inclusive Canonical XML 1.1 (C14N) with Ruby
//!   canon's per-element blank-run classification
//!   (`WhitespacePolicy.prune_ignorable_blanks`, libxml2 areBlanks: a
//!   whitespace-only run is dropped only as indentation between
//!   elements; it survives as an element's only child, after a text
//!   sibling, or when the element's first kept child is text; CDATA is
//!   literal, and `xml:space="preserve"` suspends the drop until
//!   `xml:space="default"`), matching `Canon.digest_xml` byte-for-byte.
//! * [`Format::Json`] — RFC 8785 JSON Canonicalization Scheme (JCS),
//!   matching `Canon::Json::JCS`.
//! * [`Format::Yaml`] — deterministic key-sorted YAML matching
//!   `Canon::Formatters::YamlFormatter` (see the README for the
//!   matched subset).
//! * [`Format::Toml`] — Canon's deterministic canonical TOML 1.1 form
//!   ([`toml`]): key-sorted tables and arrays of tables, normalized
//!   inline/table surface forms, canonical scalars — shared byte for
//!   byte with Ruby `Canon::Toml`.
//!
//! [`ruby_canonical_form`] / [`ruby_canonical_digest`] expose exact
//! `Canon.format` / `Canon.digest` parity for all three formatter
//! formats (including Ruby's sorted pretty JSON formatter for JSON).
//!
//! # Streaming
//!
//! [`digest_io`] and [`canonicalize_io`] compute the same canonical
//! bytes and SHA-256 digest while reading the document in bounded-size
//! chunks; [`DigestStream`] and [`CanonicalStream`] are the chunk-fed
//! state machines they (and the wasm face) are built on. See the
//! [`stream`] module documentation for the lane semantics and the
//! ledgered engine-level divergences.
//!
//! # Semantic tree diff
//!
//! [`semantic_diff`] / [`semantic_diff_with_options`] are the Rust
//! port of Ruby canon's semantic lane (`Canon::TreeDiff`,
//! `diff_algorithm: :semantic`): a near-linear Merkle-anchor/signature
//! matcher producing INSERT / DELETE / UPDATE / MOVE operations and
//! their DiffNodes ([`SemanticDiffResult`]), with optional keyed
//! matching ([`MatchBy`]), hash-identity move matching and rename
//! detection. [`semantic_diff_json`] emits the Ruby semantic result
//! shape; see the [`semantic`] module documentation for the algorithm,
//! the JSON contract and the Ruby-parity ledger.
//!
//! # Deterministic CBOR
//!
//! [`cbor`] implements RFC 8949 Section 4.2.1 (core deterministic
//! encoding) for the binary CBOR format: [`cbor_canonical_form`]
//! (canonical bytes), [`cbor_canonical_digest`] (SHA-256 hex of the
//! canonical bytes), [`cbor_equivalent`] and [`cbor_diff`] over the
//! decoded data model. CBOR is binary, so it is exposed through these
//! byte-slice functions (and the `cbor::` module) rather than the
//! `&str`-based [`Format`] surface.
//!
//! # RDF Dataset Canonicalization 1.0 (RDFC-1.0)
//!
//! [`rdfc`] implements W3C RDF Dataset Canonicalization 1.0 (formerly
//! URDNA2015) for N-Quads datasets: [`rdfc_canonicalize`] (canonical
//! N-Quads), [`rdfc_canonical_digest`] (SHA-256 hex of the canonical
//! N-Quads), [`rdfc_equivalent`] and [`rdfc_diff`] over canonical
//! datasets. N-Quads is a text format outside canon's XML/JSON/YAML/
//! HTML [`Format`] surface, so it is exposed through these functions
//! (and the `rdfc::` module) rather than a `Format` variant.
//!
//! # Multi-document streams
//!
//! [`multidoc`] canonicalizes stream containers whose documents are
//! existing formats: YAML multi-document streams
//! ([`yaml_multidoc_canonical_form`], [`yaml_multidoc_canonical_digest`],
//! [`yaml_multidoc_digests`], [`yaml_multidoc_equivalent`]) and JSON
//! Lines / NDJSON ([`jsonl_canonical_form`],
//! [`jsonl_canonical_digest`], [`jsonl_digests`],
//! [`jsonl_equivalent`], plus the `JsonlOptions::sorted` sorted-set
//! dataset mode). Each document/record is canonicalized by the
//! single-document canonicalizer; the stream canonical form is the
//! deterministic concatenation (`---`-prefixed canonical YAML
//! documents, or one `\n`-terminated JCS record per line). Bounded
//! memory IO lanes (`yaml_multidoc_digest_io`,
//! `yaml_multidoc_canonicalize_io`, `jsonl_digest_io`,
//! `jsonl_canonicalize_io`) read from a `std::io::Read`.
//!
//! # JSON-LD 1.1 expansion and RDFC-1.0
//!
//! [`jsonld`] expands JSON-LD 1.1 documents to an RDF dataset and
//! canonicalizes it under RDFC-1.0: [`jsonld_canonical_rdf`] (canonical
//! N-Quads), [`jsonld_canonical_digest`] (SHA-256 hex) and
//! [`jsonld_equivalent`], with a static offline context loader (no
//! network by default), hazard limits and the [`jsonld::cbor_ld`] hooks.
//!
//! # CBOR-LD 1.0
//!
//! [`cborld`] implements the W3C CBOR-LD 1.0 Working Draft (tag 51997,
//! deterministic CBOR, semantic compression, registry entries, the
//! URL/XSD/multibase codecs and offline contexts): [`cborld_encode`],
//! [`cborld_decode`] and [`cborld_decode_json`], byte-identical to Ruby
//! `Canon::Cborld` on the vendored specification vectors.

pub mod agent_payload;
pub mod cbor;
pub mod cborld;
mod compare;
pub mod cose;
pub mod data_integrity;
mod error;
mod format;
mod html;
mod json;
pub mod jsonld;
pub mod merge;
pub mod multidoc;
pub mod patch;
pub mod rdfc;
pub mod semantic;
pub mod signing;
pub mod stream;
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
pub mod toml;
mod util;
#[cfg(any(test, all(target_arch = "wasm32", feature = "wasm")))]
mod wasm_options;
#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
mod wasmface;
mod xml;
#[cfg(not(target_arch = "wasm32"))]
mod yaml;

/// The canon-rs crate version (`Cargo.toml`, e.g. `"0.1.6"`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use cbor::{CborDiffResult, CborDifference, CborDifferenceKind, CborValue};
pub use cborld::{CborldOptions, ProcessingModel, Registry, RegistryEntry, TableKey};
pub use compare::{
    AttributeOrder, AttributeValues, CommentsBehavior, CompareOptions, ComparisonResult,
    CustomMatchOptions, DiffCode, DiffValue, Difference, Dimension, ElementPosition,
    JsonMatchOptions, KeyOrderBehavior, NamespacePrefix, Profile, ProfileDefinition, TextBehavior,
    TomlMatchOptions, XmlMatchOptions, YamlMatchOptions,
};
pub use error::{Error, Result};
pub use format::Format;
pub use json::{JsonNumber, JsonValue};
pub use merge::{merge, merge_with_options, Conflict, ConflictReason, MergeOptions, MergeResult};
pub use multidoc::{
    jsonl_canonical_digest, jsonl_canonical_digest_with, jsonl_canonical_form,
    jsonl_canonical_form_with, jsonl_canonicalize_io, jsonl_canonicalize_io_with, jsonl_digest_io,
    jsonl_digest_io_with, jsonl_digests, jsonl_digests_with, jsonl_equivalent,
    jsonl_equivalent_with, yaml_multidoc_canonical_digest, yaml_multidoc_canonical_form,
    yaml_multidoc_canonicalize_io, yaml_multidoc_digest_io, yaml_multidoc_digests,
    yaml_multidoc_equivalent, JsonlOptions,
};
pub use patch::{GeneratedPatch, PatchOperation, PatchValue};
pub use rdfc::{
    RdfcCanonicalization, RdfcDiffResult, RdfcDifference, RdfcDifferenceKind, RdfcOptions,
};
pub use semantic::{
    semantic_diff, semantic_diff_json, semantic_diff_json_with_options, semantic_diff_with_options,
    semantic_equivalent, semantic_equivalent_with_options, AttributeChange, AttributeOrderChange,
    LabelChange, MatchBy, OperationType, SemanticChanges, SemanticDiffOptions, SemanticDiffResult,
    SemanticDifference, SemanticMatch, SemanticNode, SemanticOperation, SemanticStatistics,
    ValueChange,
};
pub use stream::{canonicalize_io, canonicalize_io_with, digest_io, CanonicalStream, DigestStream};
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
pub use toml::{TomlDatetime, TomlDatetimeKind, TomlValue};
#[cfg(not(target_arch = "wasm32"))]
pub use yaml::YamlValue;

pub use xml::{
    canonicalize_exclusive, canonicalize_exclusive_with, canonicalize_subset, ExclusiveC14nOptions,
};

/// The wasm bundle ships without the YAML engine (see the `wasm`
/// feature): every YAML surface refuses explicitly instead of degrading.
#[cfg(target_arch = "wasm32")]
pub(crate) fn yaml_unavailable_in_wasm() -> Error {
    Error::UnsupportedFormat(
        "yaml is not available in the wasm bundle (the yeptris engine has no freestanding wasm build)"
            .to_string(),
    )
}

/// The wasm builds without the `wasm` feature (wasm32-wasip1, the
/// canon-wasi command) link no TOML engine: every TOML surface refuses
/// explicitly instead of degrading.
#[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
pub(crate) fn toml_unavailable_in_wasm() -> Error {
    Error::UnsupportedFormat(
        "toml is not available in the wasm bundle (the wasm32-wasip1 build has no teptris engine)"
            .to_string(),
    )
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn toml_canonical_form_inner(content: &str) -> Result<String> {
    toml::canonical_form(content)
}

#[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
fn toml_canonical_form_inner(_content: &str) -> Result<String> {
    Err(toml_unavailable_in_wasm())
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
fn toml_diff_inner(
    first: &str,
    second: &str,
    options: &CompareOptions,
) -> Result<ComparisonResult> {
    let result = match options.custom {
        Some(CustomMatchOptions::Toml(toml_options)) => {
            toml::compare_with_options(first, second, &toml_options)?
        }
        _ => toml::compare_with(first, second, options.profile)?,
    };
    Ok(ComparisonResult {
        format: Format::Toml,
        profile: options.profile,
        profile_definition: None,
        differences: result.differences,
        equivalent: result.equivalent,
    })
}

#[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
fn toml_diff_inner(
    _first: &str,
    _second: &str,
    _options: &CompareOptions,
) -> Result<ComparisonResult> {
    Err(toml_unavailable_in_wasm())
}

#[cfg(not(target_arch = "wasm32"))]
fn yaml_canonical_form(content: &str) -> Result<String> {
    yaml::canonical_form(content)
}

#[cfg(target_arch = "wasm32")]
fn yaml_canonical_form(_content: &str) -> Result<String> {
    Err(yaml_unavailable_in_wasm())
}

#[cfg(not(target_arch = "wasm32"))]
fn yaml_diff(first: &str, second: &str, options: &CompareOptions) -> Result<ComparisonResult> {
    let result = match options.custom {
        Some(CustomMatchOptions::Yaml(yaml_options)) => {
            yaml::compare_with_options(first, second, &yaml_options)?
        }
        _ => yaml::compare_with(first, second, options.profile)?,
    };
    Ok(ComparisonResult {
        format: Format::Yaml,
        profile: options.profile,
        profile_definition: None,
        differences: result.differences,
        equivalent: result.equivalent,
    })
}

#[cfg(target_arch = "wasm32")]
fn yaml_diff(_first: &str, _second: &str, _options: &CompareOptions) -> Result<ComparisonResult> {
    Err(yaml_unavailable_in_wasm())
}

/// Options controlling canonicalization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalizeOptions {
    /// XML only: include comment nodes in the canonical form. The
    /// default (`false`) drops comments — the canonical digest shape.
    pub with_comments: bool,
}

impl CanonicalizeOptions {
    /// Options with comments retained.
    #[must_use]
    pub const fn with_comments() -> Self {
        CanonicalizeOptions {
            with_comments: true,
        }
    }
}

/// Returns the canonical form of `content` in `format`.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or refusals.
pub fn canonical_form(format: Format, content: &str) -> Result<String> {
    canonical_form_with(format, content, &CanonicalizeOptions::default())
}

/// Returns the canonical form of `content` with explicit options.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or refusals.
pub fn canonical_form_with(
    format: Format,
    content: &str,
    options: &CanonicalizeOptions,
) -> Result<String> {
    match format {
        Format::Xml => xml::canonicalize(content, options.with_comments),
        Format::Json => json::jcs_canonicalize(content),
        Format::Yaml => yaml_canonical_form(content),
        Format::Toml => toml_canonical_form_inner(content),
        Format::Html | Format::Html4 | Format::Html5 => html::canonical_form(content, format),
        Format::String => Err(Error::UnsupportedFormat(
            "string is a comparison-only format with no canonical form".to_string(),
        )),
    }
}

/// Returns the canonical form as UTF-8 bytes.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or refusals.
pub fn canonical_bytes(format: Format, content: &str) -> Result<Vec<u8>> {
    Ok(canonical_form(format, content)?.into_bytes())
}

/// Lowercase SHA-256 hex digest of the canonical form.
///
/// For XML this matches Ruby `Canon.digest_xml`; for YAML it matches
/// `Canon.digest_yaml`; for JSON it is the digest of the RFC 8785 JCS
/// form (see [`ruby_canonical_digest`] for Ruby's formatter digest).
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or refusals.
pub fn canonical_digest(format: Format, content: &str) -> Result<String> {
    let canonical = canonical_form(format, content)?;
    Ok(util::sha256_hex(canonical.as_bytes()))
}

/// Ruby `Canon.format(content, format)` parity.
///
/// XML returns C14N (comments dropped); YAML returns the key-sorted
/// canonical YAML; JSON returns Ruby's sorted `JSON.pretty_generate`
/// form (distinct from RFC 8785 JCS).
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or refusals.
pub fn ruby_canonical_form(format: Format, content: &str) -> Result<String> {
    match format {
        Format::Xml => xml::canonicalize(content, false),
        Format::Json => json::canon_form_formatter(content),
        Format::Yaml => yaml_canonical_form(content),
        Format::Toml => toml_canonical_form_inner(content),
        Format::Html | Format::Html4 | Format::Html5 => html::canonical_form(content, format),
        Format::String => Err(Error::UnsupportedFormat(
            "string is a comparison-only format with no canonical form".to_string(),
        )),
    }
}

/// Ruby `Canon.digest(content, format)` parity: lowercase SHA-256 hex
/// of [`ruby_canonical_form`].
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or refusals.
pub fn ruby_canonical_digest(format: Format, content: &str) -> Result<String> {
    let canonical = ruby_canonical_form(format, content)?;
    Ok(util::sha256_hex(canonical.as_bytes()))
}

/// RFC 8785 JCS canonicalization of JSON text (mirrors
/// `Canon::Json::JCS.canonicalize`).
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input, duplicate keys,
/// lone surrogates, integers beyond 2^53, or non-finite numbers.
pub fn jcs_canonicalize(content: &str) -> Result<String> {
    json::jcs_canonicalize(content)
}

/// RFC 8785 JCS serialization of an already-parsed [`JsonValue`].
///
/// # Errors
///
/// Returns [`Error::JcsIntegerOutOfRange`],
/// [`Error::JcsNonFiniteNumber`], or [`Error::JsonDuplicateKey`].
pub fn jcs_serialize(value: &JsonValue) -> Result<String> {
    json::jcs_serialize(value)
}

/// Parses JSON text into a [`JsonValue`].
///
/// # Errors
///
/// Returns [`Error::JsonParse`] or [`Error::JsonDuplicateKey`].
pub fn parse_json(content: &str) -> Result<JsonValue> {
    json::parse(content)
}

/// Parses YAML text into a [`YamlValue`].
///
/// # Errors
///
/// Returns [`Error::YamlParse`] or [`Error::YamlUnsupported`].
#[cfg(not(target_arch = "wasm32"))]
pub fn parse_yaml(content: &str) -> Result<YamlValue> {
    yaml::parse(content)
}

/// Parses TOML text into a [`TomlValue`] tree (the root is a table).
///
/// Uses the teptris engine's permissive TOML 1.1 grammar; document
/// order is preserved in the tree and comments are dropped.
///
/// # Errors
///
/// Returns [`Error::TomlParse`] for malformed input and
/// [`Error::SizeLimitExceeded`] past the `toml_depth` / `toml_nodes`
/// hazard limits.
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
pub fn parse_toml(content: &str) -> Result<TomlValue> {
    toml::parse(content)
}

/// Canon's canonical TOML 1.1 form of a document (see the [`toml`]
/// module for the rules and limits).
///
/// # Errors
///
/// Returns [`Error::TomlParse`] for malformed input and
/// [`Error::SizeLimitExceeded`] past a hazard limit; on the wasm bundle
/// TOML is unavailable and every call refuses with
/// [`Error::UnsupportedFormat`].
pub fn toml_canonical_form(content: &str) -> Result<String> {
    toml_canonical_form_inner(content)
}

/// Lowercase SHA-256 hex digest of the canonical TOML form of a
/// document.
///
/// # Errors
///
/// As [`toml_canonical_form`].
pub fn toml_canonical_digest(content: &str) -> Result<String> {
    let canonical = toml_canonical_form(content)?;
    Ok(util::sha256_hex(canonical.as_bytes()))
}

/// True when two TOML documents share one canonical form (data-model
/// equivalence across surface forms).
///
/// # Errors
///
/// As [`toml_canonical_form`] for either input.
pub fn toml_equivalent(first: &str, second: &str) -> Result<bool> {
    Ok(toml_diff(first, second)?.equivalent)
}

/// Structured data-model diff of two TOML documents under the default
/// comparison profile.
///
/// # Errors
///
/// As [`toml_canonical_form`] for either input.
pub fn toml_diff(first: &str, second: &str) -> Result<ComparisonResult> {
    toml_diff_inner(first, second, &CompareOptions::default())
}

/// RFC 8949 Section 4.2.1 deterministic encoding of any well-formed CBOR
/// input (see the [`cbor`] module for the rules and limits).
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn cbor_canonical_form(input: &[u8]) -> Result<Vec<u8>> {
    cbor::canonical_form(input)
}

/// Lowercase SHA-256 hex digest of the deterministic encoding of a CBOR
/// document.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn cbor_canonical_digest(input: &[u8]) -> Result<String> {
    cbor::canonical_digest(input)
}

/// True when two CBOR documents are equivalent (same decoded data model,
/// hence the same canonical form).
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn cbor_equivalent(first: &[u8], second: &[u8]) -> Result<bool> {
    cbor::equivalent(first, second)
}

/// Structured comparison of two CBOR documents over the data model.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn cbor_diff(first: &[u8], second: &[u8]) -> Result<CborDiffResult> {
    cbor::diff(first, second)
}

/// W3C RDF Dataset Canonicalization 1.0 (RDFC-1.0) canonical N-Quads
/// form of an N-Quads document (see the [`rdfc`] module for the
/// algorithm and limits).
///
/// # Errors
///
/// Returns [`Error::NQuadsParse`] for malformed N-Quads,
/// [`Error::Rdfc`] when the Hash N-Degree Quads work budget is exhausted,
/// and [`Error::SizeLimitExceeded`] past a hazard limit.
pub fn rdfc_canonicalize(input: &str) -> Result<String> {
    rdfc::canonicalize(input)
}

/// Lowercase SHA-256 hex digest of the canonical N-Quads form of an
/// N-Quads document.
///
/// # Errors
///
/// As [`rdfc_canonicalize`].
pub fn rdfc_canonical_digest(input: &str) -> Result<String> {
    rdfc::canonical_digest(input)
}

/// True when two N-Quads documents describe equivalent RDF datasets
/// (identical canonical N-Quads forms; blank node labels are renamed
/// canonically, every other term must match).
///
/// # Errors
///
/// As [`rdfc_canonicalize`] for either input.
pub fn rdfc_equivalent(first: &str, second: &str) -> Result<bool> {
    rdfc::equivalent(first, second)
}

/// Structured statement-level comparison of two N-Quads documents over
/// their canonical N-Quads forms.
///
/// # Errors
///
/// As [`rdfc_canonicalize`] for either input.
pub fn rdfc_diff(first: &str, second: &str) -> Result<RdfcDiffResult> {
    rdfc::diff(first, second)
}

/// JSON-LD 1.1 expansion to RDF, canonicalized under RDFC-1.0: the
/// canonical N-Quads form of a JSON-LD document (see the [`jsonld`]
/// module for the supported surface, the offline context loader and
/// the hazard limits).
///
/// # Errors
///
/// Returns [`Error::JsonParse`] / [`Error::JsonDuplicateKey`] for
/// malformed JSON, [`Error::JsonLd`] for JSON-LD processing errors,
/// [`Error::JsonLdRemoteContext`] for a remote context, and
/// [`Error::SizeLimitExceeded`] / [`Error::Rdfc`] past the hazard
/// limits.
pub fn jsonld_canonical_rdf(input: &str) -> Result<String> {
    jsonld::canonical_rdf(input)
}

/// Lowercase SHA-256 hex digest of the canonical N-Quads form of a
/// JSON-LD document's RDF dataset.
///
/// # Errors
///
/// As [`jsonld_canonical_rdf`].
pub fn jsonld_canonical_digest(input: &str) -> Result<String> {
    jsonld::canonical_digest(input)
}

/// True when two JSON-LD documents describe the same RDF dataset
/// (identical RDFC-1.0 canonical N-Quads forms).
///
/// # Errors
///
/// As [`jsonld_canonical_rdf`] for either input.
pub fn jsonld_equivalent(first: &str, second: &str) -> Result<bool> {
    jsonld::equivalent(first, second)
}

/// CBOR-LD 1.0 encoding of a JSON-LD document (W3C CBOR-LD 1.0
/// Working Draft; see the [`cborld`] module for the wire form, the
/// registry entries, offline contexts and the hazard limits).
///
/// # Errors
///
/// Returns [`Error::CborLd`] for malformed documents, registry entries,
/// contexts or codecs, and [`Error::SizeLimitExceeded`] past a hazard
/// limit.
pub fn cborld_encode(document: &str, options: &CborldOptions) -> Result<Vec<u8>> {
    cborld::encode(document, options)
}

/// CBOR-LD 1.0 decoding to a JSON-LD document value ([`JsonValue`]).
///
/// # Errors
///
/// As [`cborld_decode_json`].
pub fn cborld_decode(payload: &[u8], options: &CborldOptions) -> Result<JsonValue> {
    cborld::decode(payload, options)
}

/// CBOR-LD 1.0 decoding to compact JSON text.
///
/// # Errors
///
/// Returns [`Error::CborLd`] for a tag mismatch, malformed payload,
/// unknown registry entry, unsupported codec, context failure or
/// unknown term/value, and [`Error::SizeLimitExceeded`] past a hazard
/// limit.
pub fn cborld_decode_json(payload: &[u8], options: &CborldOptions) -> Result<String> {
    cborld::decode_json(payload, options)
}

/// True when `first` and `second` are equivalent under the format's
/// default profile.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn equivalent(format: Format, first: &str, second: &str) -> Result<bool> {
    equivalent_with_options(format, first, second, &CompareOptions::default())
}

/// True when `first` and `second` are equivalent under `profile`.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or an unsupported
/// profile.
pub fn equivalent_with_profile(
    format: Format,
    first: &str,
    second: &str,
    profile: Profile,
) -> Result<bool> {
    equivalent_with_options(format, first, second, &CompareOptions::new(profile))
}

/// True when `first` and `second` are equivalent under `options`.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or an unsupported
/// profile.
pub fn equivalent_with_options(
    format: Format,
    first: &str,
    second: &str,
    options: &CompareOptions,
) -> Result<bool> {
    Ok(diff_with_options(format, first, second, options)?.equivalent)
}

/// Structured comparison result under the format's default profile.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn diff(format: Format, first: &str, second: &str) -> Result<ComparisonResult> {
    diff_with_options(format, first, second, &CompareOptions::default())
}

/// Structured comparison result under `profile`.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or an unsupported
/// profile.
pub fn diff_with_profile(
    format: Format,
    first: &str,
    second: &str,
    profile: Profile,
) -> Result<ComparisonResult> {
    diff_with_options(format, first, second, &CompareOptions::new(profile))
}

/// Structured comparison result under `options` (alias of [`diff_with_options`]).
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or an unsupported
/// profile.
pub fn equivalent_with_diff(
    format: Format,
    first: &str,
    second: &str,
    options: &CompareOptions,
) -> Result<ComparisonResult> {
    diff_with_options(format, first, second, options)
}

/// Structured comparison result under `options`.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input or an unsupported
/// profile.
pub fn diff_with_options(
    format: Format,
    first: &str,
    second: &str,
    options: &CompareOptions,
) -> Result<ComparisonResult> {
    match format {
        Format::Xml => {
            let result = match options.custom {
                Some(CustomMatchOptions::Xml(xml_options)) => {
                    xml::compare_with_options(first, second, &xml_options)?
                }
                _ => xml::compare_with(first, second, options.profile)?,
            };
            Ok(ComparisonResult {
                format,
                profile: options.profile,
                profile_definition: None,
                differences: result.differences,
                equivalent: result.equivalent,
            })
        }
        Format::Json => {
            let result = match options.custom {
                Some(CustomMatchOptions::Json(json_options)) => {
                    json::compare_with_options(first, second, &json_options)?
                }
                _ => json::compare_with(first, second, options.profile)?,
            };
            Ok(ComparisonResult {
                format,
                profile: options.profile,
                profile_definition: None,
                differences: result.differences,
                equivalent: result.equivalent,
            })
        }
        Format::Yaml => yaml_diff(first, second, options),
        Format::Toml => toml_diff_inner(first, second, options),
        Format::String => Ok(string_comparison(format, first, second, options.profile)),
        Format::Html | Format::Html4 | Format::Html5 => {
            let result = match options.custom {
                Some(CustomMatchOptions::Xml(xml_options)) => {
                    html::compare_with_options(first, second, &xml_options)?
                }
                _ => html::compare_with(first, second, options.profile)?,
            };
            Ok(ComparisonResult {
                format,
                profile: options.profile,
                profile_definition: None,
                differences: result.differences,
                equivalent: result.equivalent,
            })
        }
    }
}

fn string_comparison(
    format: Format,
    first: &str,
    second: &str,
    profile: Profile,
) -> ComparisonResult {
    let equivalent = first == second;
    let differences = if equivalent {
        Vec::new()
    } else {
        vec![Difference {
            path: String::new(),
            dimension: Dimension::TextContent,
            code: DiffCode::UnequalTextContents,
            reason: "strings differ".to_string(),
            value_a: Some(DiffValue::String(first.to_string())),
            value_b: Some(DiffValue::String(second.to_string())),
            normative: true,
        }]
    };
    ComparisonResult {
        format,
        profile,
        profile_definition: None,
        differences,
        equivalent,
    }
}

/// Structured comparison under custom per-dimension match options
/// (Ruby Canon's `match:` hash).
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn diff_with_match_options(
    format: Format,
    first: &str,
    second: &str,
    options: &CustomMatchOptions,
) -> Result<ComparisonResult> {
    diff_with_options(
        format,
        first,
        second,
        &CompareOptions::default().with_custom(*options),
    )
}

/// True when the two documents are equivalent under custom
/// per-dimension match options.
///
/// # Errors
///
/// Returns a typed [`Error`] for malformed input.
pub fn equivalent_with_match_options(
    format: Format,
    first: &str,
    second: &str,
    options: &CustomMatchOptions,
) -> Result<bool> {
    Ok(diff_with_match_options(format, first, second, options)?.equivalent)
}

/// Compares two documents, returning an incompatibility error if
/// callers explicitly supply mismatched formats.
///
/// # Errors
///
/// Returns [`Error::CompareFormatMismatch`] when the format hints
/// differ.
pub fn compare(
    format_a: Format,
    first: &str,
    format_b: Format,
    second: &str,
    options: &CompareOptions,
) -> Result<ComparisonResult> {
    if format_a != format_b {
        return Err(Error::CompareFormatMismatch {
            first: format_a,
            second: format_b,
        });
    }
    diff_with_options(format_a, first, second, options)
}
