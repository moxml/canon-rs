//! CBOR-LD 1.0 (moxml/canon-rs#67): a compact CBOR representation of a
//! JSON-LD document built from semantic compression (context-derived
//! term identifiers), typed-value codecs and registry dictionaries, on
//! top of the deterministic CBOR lane in [`crate::cbor`].
//!
//! The implementation follows the W3C CBOR-LD 1.0 Working Draft
//! (Editor's Draft of 2026-12-29, `w3c/cbor-ld` commit
//! `df52dbaa5ff8be0c5d76c2caad139fded1be0397`): the JSON-LD to CBOR-LD
//! Encoding Algorithm, the CBOR-LD to JSON-LD Decoding Algorithm, the
//! conversion algorithms, active context processing, context loading,
//! and the codecs (context, value, URL family, XSD date/dateTime and
//! multibase). This is the Rust port of Ruby `Canon::Cborld`
//! (moxml/canon#528), byte-identical on the vendored specification
//! vectors in `tests/fixtures/cborld/`.
//!
//! # Wire form
//!
//! A CBOR-LD payload is a CBOR tag 51997 (`0xCB1D`) whose content is a
//! two-element array `[registry_entry_id, document]`; the registry entry
//! ID selects the CBOR-LD Registry Entry (processing model and registry
//! dictionaries). Output is encoded in RFC 8949 Section 4.2.1 core
//! deterministic CBOR through [`crate::cbor`]; the decoder accepts any
//! well-formed CBOR payload with that tag.
//!
//! # Entry points
//!
//! * [`encode`] — convert a JSON-LD document (JSON text) to CBOR-LD
//!   bytes for a registry entry.
//! * [`decode`] — convert CBOR-LD bytes back to the JSON-LD document as
//!   a [`JsonValue`].
//! * [`decode_json`] — the decoded document as compact JSON text.
//! * [`encode_with_loader`] / [`decode_with_loader`] /
//!   [`decode_json_with_loader`] — explicit context resolver closures
//!   (the only way a context URL is dereferenced outside the static
//!   [`CborldOptions::contexts`] map; canon never performs network I/O).
//!
//! Crate-root aliases [`crate::cborld_encode`], [`crate::cborld_decode`]
//! and [`crate::cborld_decode_json`] mirror the other binary-format lanes.
//!
//! # Offline contexts and registry entries
//!
//! Both directions resolve registry entries offline: either from the
//! built-in snapshot of the published CBOR-LD Registry
//! (`json-ld/cborld-registry` commit
//! `c7ece75bae6ef40c23e19ce111b5c51f3cf38950`, see [`Registry::default`]),
//! from a caller-supplied [`Registry`], or as an explicit
//! [`RegistryEntry`]. Contexts are supplied offline through
//! [`CborldOptions::contexts`] (URL → context document JSON text) or an
//! explicit resolver closure.
//!
//! # Codec surface
//!
//! The default processing model enables semantic compression and the
//! `url`, `xsd-date`, `xsd-date-time` and `multibase` codecs. The
//! published registry entries (including the uncompressed entry 0, the
//! default compressed entry 1, and the provisional entries 100 and
//! 10001-32000000) are bundled as data. [`CborldOptions::type_tables`]
//! supplies caller-provided registry dictionaries (the specification's
//! `callerProvidedTable`) or overrides a registry entry's tables.
//!
//! # Hazard limits
//!
//! The CBOR decoder's limits apply to payloads: nesting deeper than
//! [`MAX_DEPTH`] (128) or more than [`MAX_NODES`] (1,000,000) data items
//! fail with [`crate::Error::SizeLimitExceeded`] (`kind: "cbor_depth"` /
//! `"cbor_nodes"`). Conversion enforces the same nesting limit with
//! `kind: "cborld_depth"`, and remote-context chaining is bounded by
//! [`MAX_CONTEXT_DEPTH`] (16, `kind: "cborld_context_depth"`). Only
//! contexts supplied by the caller are ever read (no network, no SSRF).

mod active_context;
mod base58;
mod codecs;
mod context;
mod converter;
mod registry;
mod state;
mod timestamp;
mod value;
mod value_codec;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::error::{Error, Result};
use crate::json::JsonValue;

pub use registry::{ProcessingModel, Registry, RegistryEntry, TableKey, TypeTables};

/// CBOR tag number for CBOR-LD payloads (IANA CBOR Tags registry: 51997,
/// hexadecimal `0xCB1D`).
pub const TAG: u64 = 0xCB1D;

/// The four-byte prefix of a CBOR-LD payload before the registry entry
/// ID: tag 51997 encoded with a 16-bit tag argument (major type 6,
/// additional information 25), followed by the array(2) header. This is
/// the `0xD9CB1D82` byte string of the Get CBOR Tag Structure Algorithm.
pub const PREFIX: [u8; 4] = [0xD9, 0xCB, 0x1D, 0x82];

/// First automatically assigned term identifier (increments by 2).
pub const FIRST_TERM_ID: u64 = 100;

/// Largest integer represented exactly as an ECMAScript Number
/// (2^53 - 1). Numbers that are safe integers serialize as CBOR
/// integers; other numbers serialize as CBOR floating-point values.
pub const MAX_SAFE_INTEGER: i128 = 9_007_199_254_740_991;

/// Maximum nesting depth for payloads and conversion.
pub const MAX_DEPTH: usize = crate::cbor::MAX_DEPTH;

/// Maximum number of data items in a payload.
pub const MAX_NODES: usize = crate::cbor::MAX_NODES;

/// Maximum remote-context chaining depth (including `@import`).
pub const MAX_CONTEXT_DEPTH: usize = 16;

/// Registry entry used when `encode` is called without an explicit
/// entry: the published "Compressed CBOR-LD" entry (default processing
/// model, empty registry dictionaries).
pub const DEFAULT_REGISTRY_ENTRY_ID: u64 = 1;

/// Machine-readable CBOR-LD error codes (the `code` carried by
/// [`Error::CborLd`]; identical to Ruby `Canon::CborLdError#code`).
pub mod codes {
    /// Malformed JSON-LD document passed to encode.
    pub const ERR_INVALID_DOCUMENT: &str = "ERR_INVALID_DOCUMENT";
    /// A JSON value outside the JSON-LD data model (non-finite number).
    pub const ERR_UNSUPPORTED_JSON_TYPE: &str = "ERR_UNSUPPORTED_JSON_TYPE";
    /// A registry entry definition is malformed.
    pub const ERR_INVALID_REGISTRY_ENTRY: &str = "ERR_INVALID_REGISTRY_ENTRY";
    /// The payload names a registry entry ID the registry does not hold.
    pub const ERR_UNKNOWN_REGISTRY_ENTRY: &str = "ERR_UNKNOWN_REGISTRY_ENTRY";
    /// An explicit registry entry ID disagrees with the requested/payload ID.
    pub const ERR_REGISTRY_ENTRY_MISMATCH: &str = "ERR_REGISTRY_ENTRY_MISMATCH";
    /// A `callerProvidedTable` type table was not supplied.
    pub const ERR_MISSING_TYPE_TABLE: &str = "ERR_MISSING_TYPE_TABLE";
    /// The processing model names a codec this implementation lacks.
    pub const ERR_UNSUPPORTED_CODEC: &str = "ERR_UNSUPPORTED_CODEC";
    /// A context value or context document is malformed.
    pub const ERR_INVALID_CONTEXT: &str = "ERR_INVALID_CONTEXT";
    /// A remote context URL was not supplied offline.
    pub const ERR_REMOTE_CONTEXT_REFUSED: &str = "ERR_REMOTE_CONTEXT_REFUSED";
    /// Remote contexts form a cycle.
    pub const ERR_CONTEXT_CYCLE: &str = "ERR_CONTEXT_CYCLE";
    /// Encoded singular/plural `@context` identifiers are malformed.
    pub const ERR_INVALID_ENCODED_CONTEXT: &str = "ERR_INVALID_ENCODED_CONTEXT";
    /// A compressed context code has no dictionary entry.
    pub const ERR_UNDEFINED_COMPRESSED_CONTEXT: &str = "ERR_UNDEFINED_COMPRESSED_CONTEXT";
    /// A protected term was redefined with a different definition.
    pub const ERR_PROTECTED_TERM_REDEFINITION: &str = "ERR_PROTECTED_TERM_REDEFINITION";
    /// A JSON-LD term definition is malformed.
    pub const ERR_INVALID_TERM_DEFINITION: &str = "ERR_INVALID_TERM_DEFINITION";
    /// A payload carries an unknown or malformed term identifier.
    pub const ERR_UNKNOWN_CBORLD_TERM_ID: &str = "ERR_UNKNOWN_CBORLD_TERM_ID";
    /// A compressed value cannot be decoded or encoded.
    pub const ERR_UNKNOWN_COMPRESSED_VALUE: &str = "ERR_UNKNOWN_COMPRESSED_VALUE";
    /// A compressed integer does not fit the byte encoding.
    pub const ERR_COMPRESSION_VALUE_TOO_LARGE: &str = "ERR_COMPRESSION_VALUE_TOO_LARGE";
    /// A multibase body is not canonical for its prefix.
    pub const ERR_INVALID_MULTIBASE: &str = "ERR_INVALID_MULTIBASE";
    /// A lowercase `urn:uuid:` value is not a UUID.
    pub const ERR_INVALID_UUID: &str = "ERR_INVALID_UUID";
    /// The top-level CBOR tag is missing or not 51997.
    pub const ERR_NON_CBOR_LD_TAG: &str = "ERR_NON_CBOR_LD_TAG";
    /// The payload structure or a decoded value has no JSON-LD form.
    pub const ERR_INVALID_PAYLOAD_STRUCTURE: &str = "ERR_INVALID_PAYLOAD_STRUCTURE";
    /// The options JSON supplied to [`CborldOptions::from_json`] is malformed.
    pub const ERR_INVALID_OPTIONS: &str = "ERR_INVALID_OPTIONS";
}

/// Human-readable specification status.
pub const SPEC_STATUS: &str = "W3C CBOR-LD 1.0 Working Draft (Editor's Draft of 2026-12-29); \
the W3C CBOR-LD test suite has not been published yet; \
the specification's compressed-ticket examples are the vendored \
byte-exact vectors";

/// Upstream W3C CBOR-LD editor's draft revision the algorithms follow.
pub const UPSTREAM_REVISION: &str = "df52dbaa5ff8be0c5d76c2caad139fded1be0397";

/// Upstream CBOR-LD Registry revision the bundled snapshot mirrors.
pub const REGISTRY_REVISION: &str = "c7ece75bae6ef40c23e19ce111b5c51f3cf38950";

/// Fixed JSON-LD keyword to term identifier table (Initialize Context
/// Loader Algorithm), in identifier order.
pub const KEYWORDS_TABLE: &[(&str, u64)] = &[
    ("@context", 0),
    ("@type", 2),
    ("@id", 4),
    ("@value", 6),
    ("@direction", 8),
    ("@graph", 10),
    ("@included", 12),
    ("@index", 14),
    ("@json", 16),
    ("@language", 18),
    ("@list", 20),
    ("@nest", 22),
    ("@reverse", 24),
    ("@base", 26),
    ("@container", 28),
    ("@default", 30),
    ("@embed", 32),
    ("@explicit", 34),
    ("@none", 36),
    ("@omitDefault", 38),
    ("@prefix", 40),
    ("@preserve", 42),
    ("@protected", 44),
    ("@requireAll", 46),
    ("@set", 48),
    ("@version", 50),
    ("@vocab", 52),
    ("@propagate", 54),
];

/// The URL Prefix Table (URL Codec), in matching order.
pub const URL_PREFIX_TABLE: &[(&str, u64)] = &[
    ("http://", 1),
    ("https://", 2),
    ("urn:uuid:", 3),
    ("data:", 4),
    ("did:v1:nym:", 1024),
    ("did:key:", 1025),
];

/// Codec bindings of the default processing model (codec identifier by
/// JSON-LD type; `url` is the reserved binding for node references and
/// `@id`-typed terms).
pub const DEFAULT_CODECS: &[(&str, &str)] = &[
    ("url", "url"),
    ("http://www.w3.org/2001/XMLSchema#date", "xsd-date"),
    ("http://www.w3.org/2001/XMLSchema#dateTime", "xsd-date-time"),
    ("https://w3id.org/security#multibase", "multibase"),
];

/// Type-table types whose dictionary entries are encoded as CBOR byte
/// sequences (`typesEncodedAsBytes` in the specification).
pub const TYPES_ENCODED_AS_BYTES: &[&str] = &[
    "none",
    "http://www.w3.org/2001/XMLSchema#date",
    "http://www.w3.org/2001/XMLSchema#dateTime",
    "url",
];

/// An explicit context resolver closure: URL -> context document JSON
/// text. The only way a context URL is dereferenced outside
/// [`CborldOptions::contexts`]; canon never performs network I/O.
pub(crate) type Resolver<'a> = &'a dyn Fn(&str) -> Option<String>;

pub(crate) fn err(code: &str, message: impl Into<String>) -> Error {
    Error::CborLd {
        code: code.to_string(),
        message: message.into(),
    }
}

/// The keyword term identifier table as a map.
pub(crate) fn keywords_map() -> BTreeMap<String, u64> {
    KEYWORDS_TABLE
        .iter()
        .map(|(name, id)| ((*name).to_string(), *id))
        .collect()
}

/// Reverse URL prefix table lookup.
pub(crate) fn url_prefix_id(prefix: &str) -> Option<u64> {
    URL_PREFIX_TABLE
        .iter()
        .find(|(name, _)| *name == prefix)
        .map(|(_, id)| *id)
}

/// URL Prefix Table reverse lookup (identifier → prefix).
pub(crate) fn url_prefix_name(id: u64) -> Option<&'static str> {
    URL_PREFIX_TABLE
        .iter()
        .find(|(_, prefix_id)| *prefix_id == id)
        .map(|(name, _)| *name)
}

/// The default processing-model codecs as a map.
pub(crate) fn default_codecs() -> BTreeMap<String, String> {
    DEFAULT_CODECS
        .iter()
        .map(|(type_name, identifier)| ((*type_name).to_string(), (*identifier).to_string()))
        .collect()
}

/// Whether dictionary codes for `table_type` encode as CBOR byte strings.
pub(crate) fn types_encoded_as_bytes(table_type: &str) -> bool {
    TYPES_ENCODED_AS_BYTES.contains(&table_type)
}

/// Options controlling CBOR-LD 1.0 encoding and decoding.
///
/// The defaults (`CborldOptions::default()`) use the published
/// "Compressed CBOR-LD" registry entry (ID 1) from the bundled registry
/// snapshot and supply no remote contexts.
#[derive(Debug, Clone, Default)]
pub struct CborldOptions {
    /// An explicit registry entry definition; when given, its ID must
    /// match [`Self::registry_entry_id`] (encode) or the payload's ID
    /// (decode).
    pub registry_entry: Option<RegistryEntry>,
    /// The registry entry ID to encode with (defaults to
    /// [`DEFAULT_REGISTRY_ENTRY_ID`] = 1) or the expected registry entry
    /// ID to decode (must match the payload's ID when given).
    pub registry_entry_id: Option<u64>,
    /// The registry to resolve [`Self::registry_entry_id`] (encode) or
    /// the payload's ID (decode) from; `None` uses the bundled
    /// published registry snapshot ([`Registry::default`]).
    pub registry: Option<Registry>,
    /// Static offline context loader: context URL → context document
    /// JSON text (a JSON object with a top-level `@context` entry).
    /// Looked up for remote `@context` references and `@import`; a miss
    /// is refused with `ERR_REMOTE_CONTEXT_REFUSED`. No network access
    /// happens.
    pub contexts: BTreeMap<String, String>,
    /// Caller-provided registry dictionaries (the specification's
    /// `callerProvidedTable`), merged over the registry entry's
    /// `typeTables`.
    pub type_tables: TypeTables,
}

impl CborldOptions {
    /// Options with the default registry entry and no remote contexts.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets an explicit registry entry.
    #[must_use]
    pub fn with_registry_entry(mut self, entry: RegistryEntry) -> Self {
        self.registry_entry = Some(entry);
        self
    }

    /// Sets the registry entry ID (encode) or expected payload ID (decode).
    #[must_use]
    pub fn with_registry_entry_id(mut self, id: u64) -> Self {
        self.registry_entry_id = Some(id);
        self
    }

    /// Sets the registry to resolve entries from.
    #[must_use]
    pub fn with_registry(mut self, registry: Registry) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Adds a static offline context document (JSON text with a
    /// top-level `@context` entry) for `url`.
    #[must_use]
    pub fn with_context(
        mut self,
        url: impl Into<String>,
        document_json: impl Into<String>,
    ) -> Self {
        self.contexts.insert(url.into(), document_json.into());
        self
    }

    /// Sets the caller-provided type tables.
    #[must_use]
    pub fn with_type_tables(mut self, tables: TypeTables) -> Self {
        self.type_tables = tables;
        self
    }

    /// Parses an options JSON object (the wasm and C ABI options shape):
    ///
    /// ```json
    /// {
    ///   "registry_entry": { "id": 1, "processingModel": { ... }, "typeTables": { ... } },
    ///   "registry_entry_id": 1,
    ///   "registry": { "1": { ... } },
    ///   "contexts": { "https://example.org/ctx": { "@context": { ... } } },
    ///   "type_tables": { "context": { "https://example.org/ctx": 1 } }
    /// }
    /// ```
    ///
    /// Every key is optional. `contexts` values may be context objects
    /// or JSON text strings. Unknown keys are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CborLd`] (`ERR_INVALID_OPTIONS` for malformed
    /// options JSON; the registry codes for malformed registry entries).
    pub fn from_json(text: &str) -> Result<Self> {
        let parsed = crate::json::parse(text).map_err(|error| {
            err(
                codes::ERR_INVALID_OPTIONS,
                format!("invalid CBOR-LD options JSON: {error}"),
            )
        })?;
        let value = value::normalize_json_value(&parsed, "$").map_err(|error| {
            err(
                codes::ERR_INVALID_OPTIONS,
                format!("invalid CBOR-LD options JSON: {error}"),
            )
        })?;
        if !matches!(value, value::Value::Map(_)) {
            return Err(err(
                codes::ERR_INVALID_OPTIONS,
                "CBOR-LD options must be a JSON object",
            ));
        }
        let mut options = CborldOptions::default();

        if let Some(raw) = value::map_get(&value, "registry_entry_id") {
            if !raw.is_null() {
                options.registry_entry_id = Some(parse_options_id(raw, "registry_entry_id")?);
            }
        }
        if let Some(raw) = value::map_get(&value, "registry_entry") {
            if !raw.is_null() {
                let entry = RegistryEntry::from_value(raw, options.registry_entry_id, true)?;
                options.registry_entry = Some(entry);
            }
        }
        if let Some(raw) = value::map_get(&value, "registry") {
            if !raw.is_null() {
                options.registry = Some(Registry::from_value(raw)?);
            }
        }
        if let Some(raw) = value::map_get(&value, "contexts") {
            if !raw.is_null() {
                let value::Value::Map(entries) = raw else {
                    return Err(err(
                        codes::ERR_INVALID_OPTIONS,
                        "options contexts must be a JSON object",
                    ));
                };
                for (url_key, document) in entries {
                    let value::Value::Text(url) = url_key else {
                        return Err(err(
                            codes::ERR_INVALID_OPTIONS,
                            "options contexts keys must be strings",
                        ));
                    };
                    let text = match document {
                        value::Value::Text(text) => text.clone(),
                        other => other.to_json_compact().map_err(|error| {
                            err(
                                codes::ERR_INVALID_OPTIONS,
                                format!("options context for {url:?}: {error}"),
                            )
                        })?,
                    };
                    options.contexts.insert(url.clone(), text);
                }
            }
        }
        if let Some(raw) = value::map_get(&value, "type_tables") {
            if !raw.is_null() {
                options.type_tables = registry::normalize_overrides(raw)?;
            }
        }
        Ok(options)
    }
}

fn parse_options_id(value: &value::Value, field: &str) -> Result<u64> {
    match value {
        value::Value::Integer(id) if *id >= 0 && *id <= u64::MAX as i128 => Ok(*id as u64),
        other => Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!(
                "{field} must be a non-negative integer, got {}",
                other.inspect_ruby()
            ),
        )),
    }
}

/// Encodes a JSON-LD document as a CBOR-LD 1.0 payload under `options`.
///
/// # Errors
///
/// Returns [`Error::CborLd`] for malformed documents, registry entries,
/// contexts or codecs, and [`Error::SizeLimitExceeded`] past a hazard
/// limit.
pub fn encode(document: &str, options: &CborldOptions) -> Result<Vec<u8>> {
    converter::encode_document(document, options, None)
}

/// As [`encode`] with an explicit context resolver closure: the only way
/// a context URL is dereferenced outside [`CborldOptions::contexts`].
///
/// # Errors
///
/// As [`encode`].
pub fn encode_with_loader<F>(document: &str, options: &CborldOptions, loader: &F) -> Result<Vec<u8>>
where
    F: Fn(&str) -> Option<String>,
{
    converter::encode_document(document, options, Some(loader))
}

/// Decodes a CBOR-LD 1.0 payload to its JSON-LD document.
///
/// # Errors
///
/// Returns [`Error::CborLd`] for a tag mismatch, malformed payload,
/// unknown registry entry, unsupported codec, context failure or
/// unknown term/value, and [`Error::SizeLimitExceeded`] past a hazard
/// limit.
pub fn decode(payload: &[u8], options: &CborldOptions) -> Result<JsonValue> {
    converter::decode_document_json_value(payload, options, None)
}

/// As [`decode`] with an explicit context resolver closure.
///
/// # Errors
///
/// As [`decode`].
pub fn decode_with_loader<F>(
    payload: &[u8],
    options: &CborldOptions,
    loader: &F,
) -> Result<JsonValue>
where
    F: Fn(&str) -> Option<String>,
{
    converter::decode_document_json_value(payload, options, Some(loader))
}

/// Decodes a CBOR-LD 1.0 payload to compact JSON text.
///
/// # Errors
///
/// As [`decode`].
pub fn decode_json(payload: &[u8], options: &CborldOptions) -> Result<String> {
    converter::decode_document_json_text(payload, options, None)
}

/// As [`decode_json`] with an explicit context resolver closure.
///
/// # Errors
///
/// As [`decode`].
pub fn decode_json_with_loader<F>(
    payload: &[u8],
    options: &CborldOptions,
    loader: &F,
) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    converter::decode_document_json_text(payload, options, Some(loader))
}

/// The published-registry snapshot used by [`Registry::default`].
static PUBLISHED_REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::build_published);

/// The published CBOR-LD Registry snapshot.
pub(crate) fn published_registry() -> &'static Registry {
    &PUBLISHED_REGISTRY
}
