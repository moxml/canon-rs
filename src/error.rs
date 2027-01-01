//! Typed error enum for every canon-rs failure.

use std::fmt;

use crate::format::Format;

/// Every failure mode of the canon-rs contract is explicit and typed;
/// nothing degrades silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed XML input (parse failure or unsupported XML construct).
    XmlParse(String),
    /// Malformed HTML input (HTML/XHTML parse failure).
    HtmlParse(String),
    /// XML canonicalization (C14N) refused the document.
    C14n(String),
    /// A namespace declaration carries a relative URI; canon's XML
    /// contract refuses relative namespace URIs.
    XmlRelativeNamespaceUri(String),
    /// Malformed JSON input.
    JsonParse(String),
    /// A JSON object repeats a key. Canon's strict JSON surface
    /// refuses duplicate object keys.
    JsonDuplicateKey(String),
    /// A JSON number could not be represented (integer beyond the
    /// supported `i128` range).
    JsonNumberOutOfRange(String),
    /// RFC 8785 JCS refuses non-finite numbers (NaN, infinities).
    JcsNonFiniteNumber,
    /// RFC 8785 JCS I-JSON refusal: an integer exceeds the IEEE 754
    /// double exact-integer range (abs > 2^53).
    JcsIntegerOutOfRange(String),
    /// RFC 8785 JCS refuses strings with lone surrogates (for keys).
    JcsInvalidUtf16(String),
    /// Malformed YAML input.
    YamlParse(String),
    /// YAML construct outside the supported canonical subset (see the
    /// README for the exact matched subset).
    YamlUnsupported(String),
    /// Malformed TOML input: a TOML 1.1 grammar or semantic violation
    /// reported by the teptris engine, with its 1-based line and
    /// column.
    TomlParse(String),
    /// Malformed JSON Lines input: a record failed to parse or
    /// canonicalize. `line` is the 1-based line number of the failing
    /// record; `message` carries the underlying refusal.
    JsonlParse {
        /// 1-based line number of the failing record.
        line: usize,
        /// Underlying refusal message.
        message: String,
    },
    /// Malformed CBOR input: a truncated item, invalid UTF-8 in a text
    /// string, reserved additional information, an invalid simple value,
    /// a break stop code outside an indefinite-length item, or trailing
    /// bytes.
    CborParse(String),
    /// A CBOR map repeats a key: two keys encode to identical
    /// deterministic bytes.
    CborDuplicateKey(String),
    /// `cbor::parse_strict` refused input that is valid CBOR but not
    /// deterministically encoded (indefinite-length item, non-preferred
    /// argument or floating-point encoding, or unsorted map keys).
    CborNotDeterministic(String),
    /// A CBOR value model could not be deterministically encoded
    /// (reserved simple value `24..=31`).
    CborEncode(String),
    /// Malformed N-Quads input: a grammar violation, an invalid escape,
    /// a non-absolute IRI, a blank node label outside the N-Quads
    /// productions, an unterminated literal or IRI, or unexpected
    /// content after the statement terminator.
    NQuadsParse(String),
    /// RDFC-1.0 canonicalization refused the dataset: the Hash
    /// N-Degree Quads work budget was exhausted (dataset poisoning
    /// defense) or an internal invariant failed.
    Rdfc(String),
    /// JSON-LD processing refused the document: a malformed expanded
    /// value object, an invalid keyword combination, an unsupported
    /// term definition, a non-finite JSON number, or any other
    /// specification-defined expansion or toRDF error.
    JsonLd(String),
    /// A JSON-LD remote context (`@context` URL or `@import`) was
    /// refused: the resolved URL is not available from the static
    /// context loader (`JsonLdOptions::contexts`) and no explicit
    /// resolver supplied it, or its document is not a valid context.
    /// canon never performs network access.
    JsonLdRemoteContext(String),
    /// A CBOR-LD 1.0 operation was refused. `code` is the machine-readable
    /// failure code (`ERR_NON_CBOR_LD_TAG`, `ERR_INVALID_PAYLOAD_STRUCTURE`,
    /// `ERR_UNKNOWN_REGISTRY_ENTRY`, `ERR_UNSUPPORTED_CODEC`, ...); `message`
    /// is the human-readable diagnostic.
    CborLd {
        /// Machine-readable failure code.
        code: String,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// An I/O error from the reader or writer of a streaming call
    /// ([`crate::digest_io`] / [`crate::canonicalize_io`]).
    Io(String),
    /// An unsupported format name was requested.
    UnsupportedFormat(String),
    /// A format without a patch layer was requested.
    UnsupportedPatchFormat(Format),
    /// A format without a structural merge was requested (moxml/canon#442,
    /// moxml/canon-rs#41: JSON, YAML, XML and HTML merge; `string` is
    /// comparison-only).
    UnsupportedMergeFormat(Format),
    /// A patch operation failed (Ruby `Canon::PatchError`): a pointer
    /// that does not resolve, an index out of range, a failed `test`
    /// operation, a malformed operation, or an XML patch selector that
    /// failed. `operation` carries the failing RFC 6902 operation in
    /// JSON spelling when one is known.
    PatchError {
        /// Human-readable failure message.
        message: String,
        /// The failing operation in JSON spelling, when known.
        operation: Option<String>,
    },
    /// The documents cannot be expressed as a patch of the requested
    /// format (Ruby `Canon::PatchUnrepresentableError`): an RFC 7396
    /// merge patch cannot carry a null value, and a YAML mapping whose
    /// keys share a pointer spelling has no unambiguous RFC 6901 form.
    PatchUnrepresentable(String),
    /// An unsupported format/profile combination was requested.
    UnsupportedProfile {
        /// Requested format.
        format: Format,
        /// Requested profile name.
        profile: String,
    },
    /// A configured size limit was exceeded (Ruby
    /// `Canon::SizeLimitExceededError`): the semantic tree diff's
    /// `max_node_count` guard, or a format hazard limit (`cbor_depth`,
    /// `cbor_nodes`, `rdfc_quads`, `rdfc_depth`, `toml_depth`,
    /// `toml_nodes`, `multidoc_documents`, `jsonl_lines`,
    /// `jsonl_record_bytes`, `jsonld_depth`, `jsonld_nodes`,
    /// `jsonld_quads`, `jsonld_context_depth`, `cborld_depth`,
    /// `cborld_context_depth`).
    SizeLimitExceeded {
        /// Limit kind (`node_count`, `cbor_depth`, `cbor_nodes`,
        /// `rdfc_quads`, `rdfc_depth`, `toml_depth`, `toml_nodes`,
        /// `multidoc_documents`, `jsonl_lines`, `jsonl_record_bytes`,
        /// `jsonld_depth`, `jsonld_nodes`, `jsonld_quads`,
        /// `jsonld_context_depth`, `cborld_depth`,
        /// `cborld_context_depth`).
        kind: String,
        /// Actual observed size.
        actual: usize,
        /// Configured limit.
        limit: usize,
    },
    /// A COSE, SCITT or C2PA structure or signing operation was refused
    /// (Ruby `Canon::Cose::Error`). `reason` is the machine-readable
    /// failure category (for example `malformed_structure`,
    /// `unsupported_algorithm` or `missing_payload`).
    Cose {
        /// Machine-readable failure category.
        reason: String,
        /// Human-readable message.
        message: String,
    },
    /// A W3C Data Integrity proof operation was refused (Ruby
    /// `Canon::DataIntegrity::Error`). `reason` is the machine-readable
    /// failure category (for example `unsupported_cryptosuite`,
    /// `invalid_proof` or `invalid_multikey`).
    DataIntegrity {
        /// Machine-readable failure category.
        reason: String,
        /// Human-readable message.
        message: String,
    },
    /// An agent-payload signing operation (JWS, Agent Card, signed
    /// receipt or PQ hybrid delegation) was refused (Ruby
    /// `Canon::AgentPayload::Error`). `reason` is the machine-readable
    /// failure category (for example `invalid_jws_header` or
    /// `unsupported_jws_algorithm`).
    AgentPayloadSigning {
        /// Machine-readable failure category.
        reason: String,
        /// Human-readable message.
        message: String,
    },
    /// The two compared inputs declared incompatible formats.
    CompareFormatMismatch {
        /// First format.
        first: Format,
        /// Second format.
        second: Format,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::XmlParse(message) => write!(f, "XML parse error: {message}"),
            Error::HtmlParse(message) => write!(f, "HTML parse error: {message}"),
            Error::C14n(message) => write!(f, "XML canonicalization error: {message}"),
            Error::XmlRelativeNamespaceUri(uri) => {
                write!(f, "Relative namespace URI not allowed: {uri}")
            }
            Error::JsonParse(message) => write!(f, "JSON parse error: {message}"),
            Error::JsonDuplicateKey(key) => write!(f, "duplicate key \"{key}\""),
            Error::JsonNumberOutOfRange(number) => {
                write!(f, "JSON number out of supported range: {number}")
            }
            Error::JcsNonFiniteNumber => {
                write!(f, "JCS input must be finite numbers")
            }
            Error::JcsIntegerOutOfRange(value) => write!(
                f,
                "JCS input must be I-JSON: {value} exceeds the IEEE 754 double range for exact integers"
            ),
            Error::JcsInvalidUtf16(key) => write!(
                f,
                "JCS keys must be valid UTF-16 (no lone surrogates): {key:?}"
            ),
            Error::YamlParse(message) => write!(f, "YAML parse error: {message}"),
            Error::YamlUnsupported(message) => {
                write!(f, "unsupported YAML construct: {message}")
            }
            Error::TomlParse(message) => write!(f, "TOML parse error: {message}"),
            Error::JsonlParse { line, message } => {
                write!(f, "JSON Lines parse error on line {line}: {message}")
            }
            Error::CborParse(message) => write!(f, "CBOR parse error: {message}"),
            Error::CborDuplicateKey(key) => {
                write!(f, "CBOR duplicate map key: {key}")
            }
            Error::CborNotDeterministic(message) => {
                write!(f, "CBOR not deterministically encoded: {message}")
            }
            Error::CborEncode(message) => write!(f, "CBOR encode error: {message}"),
            Error::NQuadsParse(message) => write!(f, "N-Quads parse error: {message}"),
            Error::Rdfc(message) => write!(f, "RDFC-1.0 error: {message}"),
            Error::JsonLd(message) => write!(f, "JSON-LD error: {message}"),
            Error::JsonLdRemoteContext(message) => {
                write!(f, "JSON-LD remote context error: {message}")
            }
            Error::CborLd { message, .. } => write!(f, "CBOR-LD error: {message}"),
            Error::Io(message) => write!(f, "I/O error: {message}"),
            Error::UnsupportedFormat(name) => write!(f, "Unsupported format: {name}"),
            Error::UnsupportedPatchFormat(format) => {
                write!(f, "Unsupported patch format: {format}")
            }
            Error::UnsupportedMergeFormat(format) => {
                write!(f, "Unsupported merge format: {format}")
            }
            Error::PatchError { message, .. } => f.write_str(message),
            Error::PatchUnrepresentable(message) => f.write_str(message),
            Error::UnsupportedProfile { format, profile } => write!(
                f,
                "unsupported match profile for {format}: {profile}"
            ),
            Error::SizeLimitExceeded {
                kind,
                actual,
                limit,
            } => {
                if kind == "node_count" {
                    write!(
                        f,
                        "Tree node count ({actual}) exceeds limit ({limit}). Increase limit via CANON_MAX_NODE_COUNT or config.diff.max_node_count"
                    )
                } else {
                    write!(f, "{kind} ({actual}) exceeds limit ({limit})")
                }
            }
            Error::Cose { message, .. } => write!(f, "COSE error: {message}"),
            Error::DataIntegrity { message, .. } => {
                write!(f, "Data Integrity error: {message}")
            }
            Error::AgentPayloadSigning { message, .. } => {
                write!(f, "agent payload error: {message}")
            }
            Error::CompareFormatMismatch { first, second } => {
                write!(f, "Cannot compare different formats: {first} vs {second}")
            }
        }
    }
}

impl Error {
    /// Machine-readable failure category for the signing errors
    /// ([`Error::Cose`], [`Error::DataIntegrity`] and
    /// [`Error::AgentPayloadSigning`]) and for [`Error::CborLd`] (the
    /// `ERR_*` CBOR-LD failure code). Other variants return `None`.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match self {
            Error::Cose { reason, .. }
            | Error::DataIntegrity { reason, .. }
            | Error::AgentPayloadSigning { reason, .. } => Some(reason.as_str()),
            Error::CborLd { code, .. } => Some(code.as_str()),
            _ => None,
        }
    }
}

impl std::error::Error for Error {}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, Error>;
