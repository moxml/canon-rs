//! RDF Dataset Canonicalization 1.0 (RDFC-1.0, W3C Recommendation 2024,
//! formerly URDNA2015) for N-Quads datasets: canonical N-Quads, canonical
//! digest, dataset equivalence and structured statement-level diff
//! (moxml/canon#446).
//!
//! # Supported surface
//!
//! * [`canonicalize`] (`canonicalize(&str) -> Result<String>`) — parse a
//!   strict N-Quads document and return its canonical N-Quads form
//!   (deterministic blank node relabeling `_:c14n0`, `_:c14n1`, ...,
//!   statements sorted into code point order, canonical escaping and
//!   literal formatting, one statement per line ending ` .\n`).
//! * [`canonicalize_with`] — as [`canonicalize`] with [`RdfcOptions`].
//! * [`canonicalize_with_identifiers`] — also returns the issued
//!   identifiers map (`input blank node label -> c14nN`).
//! * [`canonical_digest`] — lowercase SHA-256 hex of the canonical
//!   N-Quads document.
//! * [`equivalent`] — true when two N-Quads documents are isomorphic as
//!   RDF datasets (same canonical N-Quads form). IRIs, literals,
//!   datatypes and language tags must match term-for-term; only blank
//!   node labels are renamed.
//! * [`diff`] — structured [`RdfcDiffResult`] over the canonical
//!   datasets: quads only in the first (`missing_quad`) or only in the
//!   second (`extra_quad`), grouped by graph.
//! * [`NQuads`] / [`Dataset`] / [`Quad`] / [`Term`] / [`Literal`] — the
//!   strict N-Quads parser and canonical serializer.
//!
//! # Algorithm (RDFC-1.0 Section 4)
//!
//! 1. **Create the canonicalization state** — the blank node to quads
//!    map and the canonical issuer (prefix `c14n`).
//! 2. **Compute first-degree hashes** (Section 4.6) — each blank node's
//!    mention set is serialized in canonical N-Quads form with the
//!    reference node replaced by `_:a` and every other blank node by
//!    `_:z`, sorted into code point order, concatenated and hashed with
//!    SHA-256.
//! 3. **Canonically label unique nodes** — blank nodes whose first-degree
//!    hash is unique receive canonical identifiers in code point order
//!    of the hash.
//! 4. **Compute N-degree hashes for non-unique nodes** (Section 4.8) —
//!    for each shared first-degree hash, the Hash N-Degree Quads
//!    algorithm builds related hashes (Section 4.7) for the blank node
//!    components of the mention set, then for each related hash explores
//!    every permutation of its related blank node list with a temporary
//!    issuer (prefix `b`), recursively hashing newly reached nodes, and
//!    keeps the shortest then code point least gossip path. The hash of
//!    the concatenated data is the N-degree hash.
//! 5. **Canonically label remaining nodes** — results are sorted by
//!    N-degree hash and the temporary issuers' identifiers are issued in
//!    order by the canonical issuer.
//! 6. **Serialize** — relabel the dataset, serialize every quad in
//!    canonical N-Quads form and sort the statements into code point
//!    order.
//!
//! SHA-256 is the hash algorithm (as specified by RDFC-1.0). Literal
//! lexical forms are preserved exactly (RDF 1.1 literal term equality is
//! lexical, so `"01"^^xsd:integer` and `"1"^^xsd:integer` are distinct);
//! IRIs are never rewritten. Datatypes and language tags are untouched.
//! `xsd:string` datatype IRIs are omitted on output, per Canonical
//! N-Quads.
//!
//! # Canonical N-Quads (Appendix A)
//!
//! One statement per line, single spaces after subject, predicate,
//! object and graph label, terminated by ` .\n`. Inside literals `BS`,
//! `HT`, `LF`, `FF`, `CR`, `"` and `\` use `ECHAR`; `U+0000..=U+0007`,
//! `U+000B`, `U+000E..=U+001F`, `U+007F` and `U+FFFE`/`U+FFFF` use
//! uppercase `UCHAR`; everything else is native. Inside `IRIREF`
//! characters outside the grammar production are uppercase `UCHAR` and
//! everything else is native. Language tags are preserved as written
//! (no case folding — the spec leaves `xx-YY` vs `xx-yy` to the user
//! community).
//!
//! # Hazard limits
//!
//! * More than [`MAX_QUADS`] (1,000,000) distinct quads is refused with
//!   [`crate::Error::SizeLimitExceeded`] (`kind: "rdfc_quads"`).
//! * Recursion of Hash N-Degree Quads deeper than
//!   [`MAX_RECURSION_DEPTH`] (512) is refused with
//!   [`crate::Error::SizeLimitExceeded`] (`kind: "rdfc_depth"`).
//! * Dataset poisoning defense (Section 7.1): the number of Hash
//!   N-Degree Quads calls is capped. The default cap is the cube of the
//!   number of blank nodes sharing a first-degree hash (the W3C test
//!   suite's "high" complexity tier, rdf-canonize's `maxWorkFactor = 3`),
//!   which admits every positive dataset in the W3C RDFC-1.0 test suite
//!   (including the computable poison graphs) and refuses the
//!   poison-clique negative test with [`crate::Error::Rdfc`]. Override
//!   with [`RdfcOptions::max_deep_iterations`].
//!
//! # Out of scope
//!
//! * JSON-LD expansion to an RDF dataset: see the [`crate::jsonld`]
//!   module, which expands JSON-LD 1.1 documents and feeds the
//!   resulting dataset through this canonicalizer.
//! * Alternative hash algorithms (RDFC-1.0 uses SHA-256; the W3C
//!   `SHA384` test is not exercised).
//! * JSON-LD `rdf:JSON` canonical literal normalization in this module
//!   (the [`crate::jsonld`] expansion emits RFC 8785 canonical
//!   `rdf:JSON` literals before canonicalization), generalized RDF,
//!   and RDF-star (`<<...>>`) triple terms.
//!
//! # Idempotence
//!
//! `canonicalize(canonicalize(x)) == canonicalize(x)` for every valid
//! N-Quads document `x`: the canonical output is itself valid N-Quads
//! whose blank node labels are the canonical labels, and re-canonicalizing
//! reproduces it byte-for-byte.

mod canonicalize;
mod compare;
mod nquads;

pub use nquads::{Dataset, Literal, NQuads, Quad, Term, RDF_LANGSTRING, XSD_STRING};

use std::collections::BTreeMap;

use crate::error::Result;
use crate::util::sha256_hex;

/// Maximum number of distinct quads accepted in one N-Quads document.
pub const MAX_QUADS: usize = 1_000_000;

/// Maximum recursion depth of the Hash N-Degree Quads algorithm.
pub const MAX_RECURSION_DEPTH: usize = 512;

/// Hash algorithm used by RDFC-1.0 canonicalization.
///
/// RDFC-1.0 Section 4 specifies SHA-256; the W3C post-quantum Data
/// Integrity cryptosuites (`mldsa65-rdfc-2024`, `mldsa87-rdfc-2024`)
/// canonicalize with SHA-384 and SHA-512 respectively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RdfcDigest {
    /// SHA-256, the RDFC-1.0 Recommendation hash (the default).
    #[default]
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl RdfcDigest {
    /// The lowercase digest name (for example `"sha256"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            RdfcDigest::Sha256 => "sha256",
            RdfcDigest::Sha384 => "sha384",
            RdfcDigest::Sha512 => "sha512",
        }
    }

    /// The raw digest length in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            RdfcDigest::Sha256 => 32,
            RdfcDigest::Sha384 => 48,
            RdfcDigest::Sha512 => 64,
        }
    }

    /// The raw digest of `bytes`.
    #[must_use]
    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            RdfcDigest::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
            RdfcDigest::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
            RdfcDigest::Sha512 => sha2::Sha512::digest(bytes).to_vec(),
        }
    }

    /// The lowercase hex digest of `bytes`.
    #[must_use]
    pub fn hexdigest(self, bytes: &[u8]) -> String {
        crate::util::hex_encode(&self.digest(bytes))
    }
}

/// Options controlling RDFC-1.0 canonicalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RdfcOptions {
    /// Maximum number of Hash N-Degree Quads calls (the dataset
    /// poisoning defense). `None` (the default) caps the count at the
    /// cube of the number of blank nodes sharing a first-degree hash
    /// (`maxWorkFactor = 3`, the W3C suite's "high" complexity tier);
    /// `Some(n)` caps it at `n`; `Some(usize::MAX)` disables the cap in
    /// practice.
    pub max_deep_iterations: Option<usize>,
    /// Hash algorithm for first-degree, N-degree and related hashes
    /// (default SHA-256, the RDFC-1.0 Recommendation algorithm).
    pub digest: RdfcDigest,
}

/// Result of canonicalizing an N-Quads document: the canonical N-Quads
/// document and the issued identifiers map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdfcCanonicalization {
    /// The serialized canonical form: canonical N-Quads statements in
    /// code point order, blank nodes labeled `c14n0`, `c14n1`, ...,
    /// each statement ending with ` .\n` (empty input gives `""`).
    pub canonical_nquads: String,
    /// The issued identifiers map: each input blank node label (without
    /// `_:`) mapped to its canonical label (`c14n0`, `c14n1`, ...).
    pub issued_identifiers: BTreeMap<String, String>,
}

/// Kind of a single RDF dataset difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdfcDifferenceKind {
    /// The quad is present in `first` and absent in `second`.
    MissingQuad,
    /// The quad is absent in `first` and present in `second`.
    ExtraQuad,
}

impl RdfcDifferenceKind {
    /// Stable snake_case identifier used in JSON renderings.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RdfcDifferenceKind::MissingQuad => "missing_quad",
            RdfcDifferenceKind::ExtraQuad => "extra_quad",
        }
    }
}

/// One statement-level difference between two RDF datasets, expressed
/// over their canonical N-Quads forms (blank nodes carry the canonical
/// `c14n` labels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdfcDifference {
    /// Graph the statement belongs to: `""` for the default graph,
    /// otherwise the canonical N-Quads graph term (`<iri>` or `_:c14nN`).
    pub graph: String,
    /// Difference kind.
    pub kind: RdfcDifferenceKind,
    /// The canonical N-Quads statement without the trailing newline
    /// (e.g. `<s> <p> <o> .` or `<s> <p> <o> <g> .`).
    pub statement: String,
    /// Human-readable explanation.
    pub message: String,
}

/// Result of comparing two RDF datasets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdfcDiffResult {
    /// True when the two datasets are equivalent (same canonical
    /// N-Quads form).
    pub equivalent: bool,
    /// Differences, in deterministic `(graph, statement)` order.
    pub differences: Vec<RdfcDifference>,
}

impl RdfcDiffResult {
    /// True when the two datasets are equivalent.
    #[must_use]
    pub fn is_equivalent(&self) -> bool {
        self.equivalent
    }
}

/// Returns the RDFC-1.0 canonical N-Quads form of an N-Quads document.
///
/// # Errors
///
/// Returns [`crate::Error::NQuadsParse`] for malformed N-Quads,
/// [`crate::Error::Rdfc`] when the Hash N-Degree Quads work budget is
/// exhausted (dataset poisoning defense), and
/// [`crate::Error::SizeLimitExceeded`] past [`MAX_QUADS`] or
/// [`MAX_RECURSION_DEPTH`].
pub fn canonicalize(input: &str) -> Result<String> {
    canonicalize_with(input, &RdfcOptions::default())
}

/// Returns the RDFC-1.0 canonical N-Quads form of an N-Quads document
/// under `options`.
///
/// # Errors
///
/// As [`canonicalize`].
pub fn canonicalize_with(input: &str, options: &RdfcOptions) -> Result<String> {
    Ok(canonicalize_document(input, options)?.0)
}

/// Returns the canonical N-Quads form and the issued identifiers map
/// (each input blank node label and its canonical `c14n` label).
///
/// # Errors
///
/// As [`canonicalize`].
pub fn canonicalize_with_identifiers(
    input: &str,
    options: &RdfcOptions,
) -> Result<RdfcCanonicalization> {
    let (canonical_nquads, issued_identifiers) = canonicalize_document(input, options)?;
    Ok(RdfcCanonicalization {
        canonical_nquads,
        issued_identifiers,
    })
}

/// Canonicalizes an in-memory RDF dataset with RDFC-1.0, returning
/// the relabeled dataset (blank nodes carry their canonical `c14nN`
/// labels).
///
/// # Errors
///
/// Returns [`crate::Error::Rdfc`] when the Hash N-Degree Quads work
/// budget is exhausted (dataset poisoning defense).
pub fn canonicalize_dataset(dataset: &Dataset, options: &RdfcOptions) -> Result<Dataset> {
    let (quads, _issued) = canonicalize::canonicalize_dataset(dataset, options)?;
    Ok(quads)
}

/// Lowercase SHA-256 hex digest of the canonical N-Quads form of an
/// N-Quads document.
///
/// # Errors
///
/// As [`canonicalize`].
pub fn canonical_digest(input: &str) -> Result<String> {
    Ok(sha256_hex(canonicalize(input)?.as_bytes()))
}

/// True when two N-Quads documents describe equivalent RDF datasets:
/// their canonical N-Quads forms are identical (blank node labels are
/// renamed canonically; every other term must match).
///
/// # Errors
///
/// As [`canonicalize`] for either input.
pub fn equivalent(first: &str, second: &str) -> Result<bool> {
    Ok(canonicalize(first)? == canonicalize(second)?)
}

/// Structured statement-level comparison of two N-Quads documents over
/// their canonical N-Quads forms.
///
/// # Errors
///
/// As [`canonicalize`] for either input.
pub fn diff(first: &str, second: &str) -> Result<RdfcDiffResult> {
    let options = RdfcOptions::default();
    let first_dataset = canonicalize_relabeled(first, &options)?;
    let second_dataset = canonicalize_relabeled(second, &options)?;
    Ok(compare::diff_datasets(&first_dataset, &second_dataset))
}

/// Canonicalizes `input` and returns the canonical N-Quads string plus
/// the issued identifiers map.
fn canonicalize_document(
    input: &str,
    options: &RdfcOptions,
) -> Result<(String, BTreeMap<String, String>)> {
    let dataset = Dataset::parse(input)?;
    canonicalize::canonicalize_document(&dataset, options)
}

/// Canonicalizes `input` and returns the relabeled dataset (blank nodes
/// carry their canonical labels).
fn canonicalize_relabeled(input: &str, options: &RdfcOptions) -> Result<Dataset> {
    let dataset = Dataset::parse(input)?;
    let (quads, _issued) = canonicalize::canonicalize_dataset(&dataset, options)?;
    Ok(quads)
}
