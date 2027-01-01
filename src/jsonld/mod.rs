//! JSON-LD 1.1 expansion to an RDF dataset, canonicalized under
//! RDFC-1.0 (moxml/canon#486).
//!
//! The lane turns a JSON-LD document into an RDF dataset, then runs the
//! same W3C RDF Dataset Canonicalization 1.0 pipeline as
//! [`crate::rdfc`] over it: canonical N-Quads, the canonical SHA-256
//! digest and dataset equivalence (only blank node labels are renamed).
//!
//! # Entry points
//!
//! * [`expand`] / [`expand_with`] / [`expand_with_loader`] — the
//!   expanded document to RDF dataset ([`Dataset`] of
//!   [`crate::rdfc::Quad`]s), with deterministic blank node labels
//!   (`_:b0`, `_:b1`, ... in processing order).
//! * [`canonical_rdf`] / [`canonical_rdf_with`] /
//!   [`canonical_rdf_with_loader`] — the canonical N-Quads form of the
//!   dataset, via RDFC-1.0.
//! * [`canonical_digest`] / [`canonical_digest_with`] /
//!   [`canonical_digest_with_loader`] — lowercase SHA-256 hex digest of
//!   the canonical N-Quads.
//! * [`equivalent`] / [`equivalent_with`] / [`equivalent_with_loader`]
//!   — true when two JSON-LD documents describe the same RDF dataset
//!   (identical canonical N-Quads).
//!
//! # Supported JSON-LD surface
//!
//! Expansion follows the W3C JSON-LD 1.1 Processing Algorithms and API
//! (Recommendation of 2020) Expansion Algorithm (Section 5.1) and
//! Deserialize JSON-LD to RDF algorithm (Section 8.1): `@context`
//! processing with `@base`, `@vocab`, `@language`, `@direction`,
//! `@version`, `@import`, `@propagate` and `@protected`; term
//! definitions with `@id`, `@type` (including `@json`, `@id`, `@vocab`
//! and `@none`), `@reverse`, `@container` (`@list`, `@set`, `@index`,
//! `@language`, `@id`, `@type`, `@graph` and the legal combinations),
//! `@index` (property-valued indexes), `@language`, `@direction`,
//! `@nest`, `@prefix` and scoped `@context` (property-scoped and
//! type-scoped); `@id`, `@type`, `@value`, `@graph`, `@list`, `@set`,
//! `@reverse`, `@included`; native JSON values (booleans, integer and
//! double numbers in canonical XSD lexical form per Section 8.6),
//! language-tagged strings, typed literals, `rdf:JSON` literals (JCS
//! canonical form, RFC 8785), `i18n-datatype` and `compound-literal`
//! `@direction` output. Named graphs, blank nodes, list-to-RDF
//! (`rdf:first`/`rdf:rest`/`rdf:nil`) and the well-formedness filter
//! (malformed IRIs, language tags and blank node labels are dropped
//! from quads) follow the specification.
//!
//! # JSON-LD 1.2 draft compatibility
//!
//! The JSON-LD 1.2 drafts (targeted Q4 2027) are backward compatible
//! with 1.1; the 1.1 surface above is unchanged. Two draft deltas are
//! implemented:
//!
//! * `@version` accepts `1.2` in addition to `1.1` (JSON-LD 1.2
//!   Processing Algorithms and API draft, Context Processing step
//!   5.3), producing results identical to the equivalent 1.1 context;
//!   `1.0` and any other value remain invalid.
//! * `"@container": null` in a term definition is equivalent to having
//!   no `@container` entry (w3c/json-ld-api issue #750 / PR #770).
//!
//! One open draft delta is a documented, ledgered divergence: the
//! `graph_container_array` rows (`#t0200`-`#t0203`, w3c/json-ld-api
//! PR #585) place plain-literal or IRI arrays in a `@graph` container
//! and expect the values dropped (empty N-Quads), while canon keeps
//! the 1.1 expansion/Node Map Generation behavior of wrapping each
//! item in a blank-node graph object (two blank-node reference quads).
//! See `tests/fixtures/jsonld12/PROVENANCE.md` and `tests/jsonld12.rs`.
//!
//! # Context loading (no network, no SSRF)
//!
//! Remote contexts (`@context` string values, `@import` URLs) are
//! **never fetched over the network**. They are resolved against the
//! document base URL and looked up in the caller-supplied static
//! context map ([`JsonLdOptions::contexts`]: URL → JSON context
//! document text with a top-level `@context`). A remote context that
//! is not in the map is refused with
//! [`crate::Error::JsonLdRemoteContext`]. A caller that wants other
//! sources supplies an explicit resolver closure to the `*_with_loader`
//! functions — the only way a URL is ever dereferenced is the caller's
//! own code.
//!
//! # Hazard limits
//!
//! * [`MAX_DEPTH`] (128) — maximum JSON nesting depth walked by
//!   expansion and node map generation; past it, [`crate::Error::SizeLimitExceeded`]
//!   (`kind: "jsonld_depth"`).
//! * [`MAX_NODES`] (1,000,000) — maximum JSON values visited by
//!   expansion; past it, `SizeLimitExceeded` (`kind: "jsonld_nodes"`).
//! * [`MAX_QUADS`] (1,000,000) — maximum distinct quads produced;
//!   past it, `SizeLimitExceeded` (`kind: "jsonld_quads"`).
//! * [`MAX_CONTEXT_DEPTH`] (16) — maximum remote-context chaining
//!   depth (the specification's "context overflow" guard: a remote
//!   context cycle exhausts it); past it, `SizeLimitExceeded`
//!   (`kind: "jsonld_context_depth"`).
//! * RDFC-1.0's own work budget (`rdfc::RdfcOptions`) applies to the
//!   canonicalization step.
//!
//! The limits are configurable per call on [`JsonLdOptions`].
//!
//! # CBOR-LD 1.0 readiness
//!
//! The W3C JSON-LD Working Group's CBOR-LD 1.0 specification is
//! expected in Q1 2027. canon does not invent encoding rules ahead of
//! the specification: the [`cbor_ld`] module exposes the tracking
//! status, `cbor_ld::available()` (currently `false`) and the
//! refusal-shaped hook `cbor_ld::decode` / `cbor_ld::encode` that a
//! future standards-based codec plugs into. A CBOR-LD payload decoded
//! by such a codec is a JSON-LD document and enters this same
//! pipeline.
//!
//! # Out of scope
//!
//! Generalised RDF (blank node predicates are dropped, as the 1.1
//! default requires), the JSON-LD 1.0 processing mode, framing
//! (`frameExpansion`), `produceGeneralizedRdf`, remote document
//! loading over the network, compaction/flattening APIs, JSON-LD-star
//! and RDF 1.2 triple terms, and dropping the values of a
//! plain-literal/IRI array in a `@graph` container (the ledgered
//! `graph_container_array` JSON-LD 1.2 draft divergence).

mod context;
mod expand;
mod iri;
mod node_map;

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::json::JsonValue;
use crate::rdfc::{self, Dataset, NQuads, RdfcOptions};
use crate::util::sha256_hex;

/// Maximum JSON nesting depth walked by expansion and node map
/// generation (a hazard limit; configured per call through
/// [`JsonLdOptions::max_depth`]).
pub const MAX_DEPTH: usize = 128;

/// Maximum number of JSON values visited by expansion (configured per
/// call through [`JsonLdOptions::max_nodes`]).
pub const MAX_NODES: usize = 1_000_000;

/// Maximum number of distinct quads produced (configured per call
/// through [`JsonLdOptions::max_quads`]).
pub const MAX_QUADS: usize = 1_000_000;

/// Maximum remote-context chaining depth (the specification's context
/// overflow guard; configured per call through
/// [`JsonLdOptions::max_context_depth`]).
pub const MAX_CONTEXT_DEPTH: usize = 16;

/// How `@direction` values are rendered in the RDF output (the
/// specification's `rdfDirection` option).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RdfDirection {
    /// `@direction` is ignored when converting to RDF (the default).
    #[default]
    None,
    /// The literal datatype becomes
    /// `https://www.w3.org/ns/i18n#<language>_<direction>`.
    I18nDatatype,
    /// A blank node with `rdf:value`, `rdf:language` and
    /// `rdf:direction` triples.
    CompoundLiteral,
}

/// Options controlling JSON-LD expansion and canonicalization.
#[derive(Debug, Clone)]
pub struct JsonLdOptions {
    /// Static, offline context loader: remote context URL (absolute,
    /// resolved against the document base) → the context document
    /// JSON text (a JSON object with a top-level `@context` entry).
    /// Looked up for remote `@context` references and `@import`; a
    /// miss is refused with [`Error::JsonLdRemoteContext`]. No network
    /// access happens.
    pub contexts: BTreeMap<String, String>,
    /// The document base URL (the JSON-LD API's `base` option): used to
    /// resolve relative IRIs, relative remote context URLs and an
    /// absent `@base`.
    pub document_base: Option<String>,
    /// A JSON context document applied before the document's own
    /// `@context` (the API's `expandContext` option): JSON text with a
    /// top-level `@context` entry.
    pub expand_context: Option<String>,
    /// How `@direction` values are rendered in RDF output.
    pub rdf_direction: RdfDirection,
    /// Maximum JSON nesting depth ([`MAX_DEPTH`]).
    pub max_depth: usize,
    /// Maximum JSON values visited by expansion ([`MAX_NODES`]).
    pub max_nodes: usize,
    /// Maximum distinct quads produced ([`MAX_QUADS`]).
    pub max_quads: usize,
    /// Maximum remote-context chaining depth ([`MAX_CONTEXT_DEPTH`]).
    pub max_context_depth: usize,
}

impl Default for JsonLdOptions {
    fn default() -> Self {
        JsonLdOptions {
            contexts: BTreeMap::new(),
            document_base: None,
            expand_context: None,
            rdf_direction: RdfDirection::None,
            max_depth: MAX_DEPTH,
            max_nodes: MAX_NODES,
            max_quads: MAX_QUADS,
            max_context_depth: MAX_CONTEXT_DEPTH,
        }
    }
}

/// CBOR-LD 1.0 tracking hook.
///
/// The W3C JSON-LD Working Group was rechartered in January 2026 to
/// deliver CBOR-LD 1.0 (expected Q1 2027). Until the specification is
/// published canon defines no CBOR-LD encoding: [`available`] is
/// `false` and [`decode`] / [`encode`] refuse with a clear error.
///
/// The hook is the seam a future standards-based codec fills:
/// [`decode`] maps CBOR-LD bytes to a JSON-LD document (JSON text, as
/// a compressed representation can expand to one) and [`encode`] does
/// the reverse. A decoded JSON-LD document enters [`canonical_rdf`]
/// unchanged, so CBOR-LD canonical digests become available without an
/// API change.
pub mod cbor_ld {
    use crate::error::{Error, Result};

    /// Human-readable specification status.
    pub const SPEC_STATUS: &str =
        "W3C CBOR-LD 1.0 is expected Q1 2027; canon implements no CBOR-LD \
         encoding until the specification is published";

    /// False: no CBOR-LD codec is available yet.
    #[must_use]
    pub const fn available() -> bool {
        false
    }

    fn unavailable() -> Error {
        Error::JsonLd(SPEC_STATUS.to_string())
    }

    /// Decodes a CBOR-LD payload to a JSON-LD document (JSON text).
    ///
    /// # Errors
    ///
    /// Always refuses while CBOR-LD 1.0 is unpublished.
    pub fn decode(_input: &[u8]) -> Result<String> {
        Err(unavailable())
    }

    /// Encodes a JSON-LD document into CBOR-LD bytes.
    ///
    /// # Errors
    ///
    /// Always refuses while CBOR-LD 1.0 is unpublished. Validation of
    /// the JSON-LD input runs only once a codec exists.
    pub fn encode(_jsonld: &str) -> Result<Vec<u8>> {
        Err(unavailable())
    }
}

/// Returns the RDF dataset a JSON-LD document expands to, under the
/// default options (no remote contexts).
///
/// # Errors
///
/// Returns [`Error::JsonParse`] / [`Error::JsonDuplicateKey`] for
/// malformed JSON, [`Error::JsonLd`] for JSON-LD processing errors,
/// [`Error::JsonLdRemoteContext`] for a remote context, and
/// [`Error::SizeLimitExceeded`] past a hazard limit.
pub fn expand(input: &str) -> Result<Dataset> {
    expand_with(input, &JsonLdOptions::default())
}

/// As [`expand`] with explicit options and the static context loader
/// ([`JsonLdOptions::contexts`]).
///
/// # Errors
///
/// As [`expand`].
pub fn expand_with(input: &str, options: &JsonLdOptions) -> Result<Dataset> {
    let loader = |url: &str| options.contexts.get(url).cloned();
    expand_with_loader(input, options, &loader)
}

/// As [`expand`] with an explicit context resolver closure (the only
/// way a remote context URL is resolved outside the static map; canon
/// never performs network I/O itself).
///
/// # Errors
///
/// As [`expand`].
pub fn expand_with_loader<F>(input: &str, options: &JsonLdOptions, loader: &F) -> Result<Dataset>
where
    F: Fn(&str) -> Option<String>,
{
    let document = crate::json::parse(input)?;
    expand::expand_document(&document, options, loader)
}

/// Returns the RDFC-1.0 canonical N-Quads form of a JSON-LD document's
/// RDF dataset, under the default options.
///
/// # Errors
///
/// As [`expand`], plus [`Error::Rdfc`] when the RDFC-1.0 work budget
/// is exhausted.
pub fn canonical_rdf(input: &str) -> Result<String> {
    canonical_rdf_with(input, &JsonLdOptions::default())
}

/// As [`canonical_rdf`] with explicit options and the static context
/// loader.
///
/// # Errors
///
/// As [`canonical_rdf`].
pub fn canonical_rdf_with(input: &str, options: &JsonLdOptions) -> Result<String> {
    let loader = |url: &str| options.contexts.get(url).cloned();
    canonical_rdf_with_loader(input, options, &loader)
}

/// As [`canonical_rdf`] with an explicit context resolver closure.
///
/// # Errors
///
/// As [`canonical_rdf`].
pub fn canonical_rdf_with_loader<F>(
    input: &str,
    options: &JsonLdOptions,
    loader: &F,
) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let dataset = expand_with_loader(input, options, loader)?;
    canonicalize_dataset(&dataset)
}

/// Lowercase SHA-256 hex digest of [`canonical_rdf`].
///
/// # Errors
///
/// As [`expand`] and [`canonical_rdf`].
pub fn canonical_digest(input: &str) -> Result<String> {
    canonical_digest_with(input, &JsonLdOptions::default())
}

/// As [`canonical_digest`] with explicit options and the static context
/// loader.
///
/// # Errors
///
/// As [`canonical_digest`].
pub fn canonical_digest_with(input: &str, options: &JsonLdOptions) -> Result<String> {
    let loader = |url: &str| options.contexts.get(url).cloned();
    canonical_digest_with_loader(input, options, &loader)
}

/// As [`canonical_digest`] with an explicit context resolver closure.
///
/// # Errors
///
/// As [`canonical_digest`].
pub fn canonical_digest_with_loader<F>(
    input: &str,
    options: &JsonLdOptions,
    loader: &F,
) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let canonical = canonical_rdf_with_loader(input, options, loader)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// True when two JSON-LD documents describe the same RDF dataset: their
/// RDFC-1.0 canonical N-Quads forms are identical (blank node labels are
/// renamed; every other term must match).
///
/// # Errors
///
/// As [`expand`] for either input.
pub fn equivalent(first: &str, second: &str) -> Result<bool> {
    equivalent_with(first, second, &JsonLdOptions::default())
}

/// As [`equivalent`] with explicit options and the static context
/// loader.
///
/// # Errors
///
/// As [`equivalent`].
pub fn equivalent_with(first: &str, second: &str, options: &JsonLdOptions) -> Result<bool> {
    let loader = |url: &str| options.contexts.get(url).cloned();
    equivalent_with_loader(first, second, options, &loader)
}

/// As [`equivalent`] with an explicit context resolver closure.
///
/// # Errors
///
/// As [`equivalent`].
pub fn equivalent_with_loader<F>(
    first: &str,
    second: &str,
    options: &JsonLdOptions,
    loader: &F,
) -> Result<bool>
where
    F: Fn(&str) -> Option<String>,
{
    Ok(canonical_rdf_with_loader(first, options, loader)?
        == canonical_rdf_with_loader(second, options, loader)?)
}

/// Canonicalizes an expanded RDF dataset with RDFC-1.0 and serializes
/// it in canonical N-Quads form.
pub(crate) fn canonicalize_dataset(dataset: &Dataset) -> Result<String> {
    let relabeled = rdfc::canonicalize_dataset(dataset, &RdfcOptions::default())?;
    Ok(NQuads::serialize(&relabeled))
}

/// Parses a JSON context document with a top-level `@context` entry.
pub(crate) fn context_document(value: &JsonValue, what: &str) -> Result<JsonValue> {
    match value {
        JsonValue::Object(entries) => entries
            .iter()
            .find(|(key, _)| key == "@context")
            .map(|(_, context)| context.clone())
            .ok_or_else(|| {
                Error::JsonLd(format!(
                    "{what} has no top-level @context entry (invalid remote context)"
                ))
            }),
        _ => Err(Error::JsonLd(format!(
            "{what} is not a JSON object with a @context entry"
        ))),
    }
}
