//! RDF Dataset Canonicalization 1.0 (RDFC-1.0) tests.
//!
//! Vector provenance:
//!
//! * `w3c_rdfc10_*` drive the vendored W3C RDF Dataset Canonicalization
//!   test suite (`tests/fixtures/rdfc10/`, upstream
//!   `w3c/rdf-canon` commit `5ffaaa13c0e19a2a2f9e60d0ecd9efaf3edab633`,
//!   see `PROVENANCE.md` there): 63 SHA-256 eval tests (`-in.nq` ->
//!   `-rdfc10.nq`, byte-for-byte), the `test074` poison-clique negative
//!   test (must be refused), and 20 issued-identifiers-map tests
//!   (`-rdfc10map.json`). `test075` is skipped: the manifest marks it
//!   `SHA384` and RDFC-1.0 specifies SHA-256.
//! * `spec_example_*` transcribe the informative examples of the W3C
//!   RDF Dataset Canonicalization 1.0 Recommendation (Section 4.4.2
//!   Examples 2 and 3: unique and shared hashes, including the
//!   first-degree and N-degree hash values and the issued identifiers
//!   map printed in the spec's execution tables).
//! * `double_circle_*` follows Section 9.2 of the recommendation
//!   (two blank nodes connected by `next` and `prev` in both
//!   directions; the serialized canonical form is fixed by symmetry).
//! * The remaining tests pin the canonical N-Quads serialization rules
//!   of Appendix A (escaping, `xsd:string` omission, sorting), the
//!   strict N-Quads parser's refusals, the dataset/diff API and the
//!   hazard limits.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use canon_rs::rdfc::{
    self, Dataset, NQuads, Quad, RdfcCanonicalization, RdfcDifferenceKind, RdfcOptions, Term,
    MAX_QUADS, MAX_RECURSION_DEPTH, RDF_LANGSTRING, XSD_STRING,
};
use canon_rs::{rdfc_canonical_digest, rdfc_canonicalize, rdfc_diff, rdfc_equivalent, Error};
use sha2::{Digest, Sha256};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rdfc10")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn fixture_inputs() -> Vec<(String, PathBuf)> {
    let dir = fixture_dir();
    let mut inputs: Vec<(String, PathBuf)> = fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with("-in.nq"))
        })
        .map(|path| {
            let name = path.file_name().unwrap().to_str().unwrap();
            (name.trim_end_matches("-in.nq").to_string(), path)
        })
        .collect();
    inputs.sort();
    inputs
}

fn read_fixture(name: &str) -> String {
    let path = fixture_dir().join(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

// -- W3C RDFC-1.0 test suite ------------------------------------------------

#[test]
fn w3c_rdfc10_eval_tests_are_byte_identical() {
    let inputs = fixture_inputs();
    assert_eq!(inputs.len(), 65, "vendored W3C suite has 65 input files");
    let mut compared = 0;
    for (test, input_path) in &inputs {
        if test == "test075" {
            // The manifest marks test075 SHA384; RDFC-1.0 specifies SHA-256.
            continue;
        }
        let input = fs::read_to_string(input_path).unwrap();
        if test == "test074" {
            // NegativeEvalTest: "poison - Clique Graph" must exhaust the
            // Hash N-Degree Quads work budget.
            let error =
                rdfc_canonicalize(&input).expect_err("test074 (poison clique) must be refused");
            assert!(
                matches!(error, Error::Rdfc(_)),
                "test074: expected Error::Rdfc, got {error:?}"
            );
            assert!(
                error.to_string().contains("Hash N-Degree Quads iterations"),
                "test074: unexpected message: {error}"
            );
            continue;
        }
        let expected = read_fixture(&format!("{test}-rdfc10.nq"));
        let canonical = rdfc_canonicalize(&input)
            .unwrap_or_else(|error| panic!("{test}: canonicalize failed: {error}"));
        assert_eq!(canonical, expected, "{test}: canonical N-Quads mismatch");

        // Idempotence: the canonical form is a fixed point.
        assert_eq!(
            rdfc_canonicalize(&expected).unwrap(),
            expected,
            "{test}: canonical form is not a fixed point"
        );

        // The canonical form describes the same dataset as the input.
        assert!(
            rdfc_equivalent(&input, &expected).unwrap(),
            "{test}: input and canonical form are not equivalent"
        );
        let diff = rdfc_diff(&input, &expected).unwrap();
        assert!(diff.equivalent && diff.differences.is_empty(), "{test}");

        // Digest is SHA-256 of the canonical N-Quads bytes, and stable.
        let digest = rdfc_canonical_digest(&input).unwrap();
        assert_eq!(digest, sha256_hex(expected.as_bytes()), "{test}: digest");
        assert_eq!(rdfc_canonical_digest(&expected).unwrap(), digest, "{test}");
        assert_eq!(digest.len(), 64);
        assert!(digest
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));

        // Property: relabeling every blank node and reordering the quads
        // yields the same canonical form.
        let relabeled = relabel_dataset(&input, "alt");
        assert_eq!(
            rdfc_canonicalize(&relabeled).unwrap(),
            expected,
            "{test}: canonical form is not invariant under blank node relabeling"
        );
        assert!(
            rdfc_equivalent(&input, &relabeled).unwrap(),
            "{test}: relabeled dataset is not equivalent"
        );
        assert!(
            rdfc_diff(&input, &relabeled)
                .unwrap()
                .differences
                .is_empty(),
            "{test}: relabeled dataset diff is not empty"
        );

        // The canonical output is sorted in code point order.
        let lines: Vec<&str> = canonical.split_inclusive('\n').collect();
        let mut sorted = lines.clone();
        sorted.sort();
        assert_eq!(lines, sorted, "{test}: canonical output is not sorted");
        assert!(
            canonical.is_empty() || canonical.ends_with(" .\n"),
            "{test}: final newline"
        );

        compared += 1;
    }
    assert_eq!(compared, 63, "63 SHA-256 eval tests compared");
}

#[test]
fn w3c_rdfc10_issued_identifiers_map_tests() {
    let dir = fixture_dir();
    let mut maps: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with("-rdfc10map.json"))
        })
        .map(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .trim_end_matches("-rdfc10map.json")
                .to_string()
        })
        .collect();
    maps.sort();
    assert_eq!(maps.len(), 21, "vendored W3C suite has 21 map tests");
    let mut compared = 0;
    for test in &maps {
        if test == "test075" {
            continue;
        }
        let input = read_fixture(&format!("{test}-in.nq"));
        let expected_json = read_fixture(&format!("{test}-rdfc10map.json"));
        let expected: BTreeMap<String, String> =
            serde_json::from_str(&expected_json).expect("map fixture is a JSON object");
        let result: RdfcCanonicalization =
            rdfc::canonicalize_with_identifiers(&input, &RdfcOptions::default())
                .unwrap_or_else(|error| panic!("{test}: {error}"));
        assert_eq!(
            result.issued_identifiers, expected,
            "{test}: issued identifiers map mismatch"
        );

        // The map keys are exactly the blank node labels in the input,
        // and every value is a canonical `c14n` label.
        let dataset = Dataset::parse(&input).unwrap();
        let input_labels: BTreeSet<String> =
            dataset.quads.iter().flat_map(blank_node_labels).collect();
        let map_keys: BTreeSet<String> = result.issued_identifiers.keys().cloned().collect();
        assert_eq!(map_keys, input_labels, "{test}: map keys");
        assert!(
            result
                .issued_identifiers
                .values()
                .all(|label| label.starts_with("c14n")),
            "{test}: map values"
        );
        assert_eq!(
            result.canonical_nquads,
            read_fixture(&format!("{test}-rdfc10.nq")),
            "{test}"
        );
        compared += 1;
    }
    assert_eq!(compared, 20, "20 map tests compared");
}

fn blank_node_labels(quad: &Quad) -> Vec<String> {
    [Some(&quad.subject), Some(&quad.object), quad.graph.as_ref()]
        .into_iter()
        .flatten()
        .filter_map(|term| match term {
            Term::BlankNode(label) => Some(label.clone()),
            _ => None,
        })
        .collect()
}

/// Rewrites every blank node label to `<prefix><n>` (assigned in
/// first-appearance order) and reverses the quad order, producing an
/// isomorphic dataset under a different serialization.
fn relabel_dataset(input: &str, prefix: &str) -> String {
    let dataset = Dataset::parse(input).expect("valid N-Quads input");
    let mut mapping: BTreeMap<String, String> = BTreeMap::new();
    let mut next = 0usize;
    let mut relabel = |term: &Term| -> Term {
        match term {
            Term::BlankNode(label) => {
                if !mapping.contains_key(label) {
                    mapping.insert(label.clone(), format!("{prefix}{next}"));
                    next += 1;
                }
                Term::BlankNode(mapping[label].clone())
            }
            other => other.clone(),
        }
    };
    let mut quads: Vec<Quad> = dataset
        .quads
        .iter()
        .map(|quad| Quad {
            subject: relabel(&quad.subject),
            predicate: quad.predicate.clone(),
            object: relabel(&quad.object),
            graph: quad.graph.as_ref().map(&mut relabel),
        })
        .collect();
    quads.reverse();
    NQuads::serialize(&Dataset { quads })
}

// -- W3C spec informative examples -----------------------------------------

/// Example 2 of the RDFC-1.0 Recommendation (Section 4.4.2, "Unique
/// hashes"): e0 hashes to 21d1dd5b... and e1 to 6fa0b9bd..., so e0 is
/// issued c14n0 and e1 c14n1.
#[test]
fn spec_example_unique_hashes() {
    let input = "\
<http://example.com/#p> <http://example.com/#q> _:e0 .
<http://example.com/#p> <http://example.com/#r> _:e1 .
_:e0 <http://example.com/#s> <http://example.com/#u> .
_:e1 <http://example.com/#t> <http://example.com/#u> .
";
    let expected = "\
<http://example.com/#p> <http://example.com/#q> _:c14n0 .
<http://example.com/#p> <http://example.com/#r> _:c14n1 .
_:c14n0 <http://example.com/#s> <http://example.com/#u> .
_:c14n1 <http://example.com/#t> <http://example.com/#u> .
";
    assert_canonical(input, expected);
    let result = rdfc::canonicalize_with_identifiers(input, &RdfcOptions::default()).unwrap();
    assert_eq!(
        result.issued_identifiers,
        BTreeMap::from([
            ("e0".to_string(), "c14n0".to_string()),
            ("e1".to_string(), "c14n1".to_string()),
        ])
    );
}

/// Example 3 of the RDFC-1.0 Recommendation (Section 4.4.2, "Shared
/// hashes"): e0 and e1 share first-degree hash 3b261428...; the
/// N-degree hashes are 2c0b377b... (e1) and fbc300de... (e0) after the
/// unique e2 (15973d39...) and e3 (7e790a99...) are labeled c14n0 and
/// c14n1, so e1 -> c14n2 and e0 -> c14n3 (Table 9 of the spec).
#[test]
fn spec_example_shared_hashes_n_degree() {
    let input = "\
<http://example.com/#p> <http://example.com/#q> _:e0 .
<http://example.com/#p> <http://example.com/#q> _:e1 .
_:e0 <http://example.com/#p> _:e2 .
_:e1 <http://example.com/#p> _:e3 .
_:e2 <http://example.com/#r> _:e3 .
";
    let expected = "\
<http://example.com/#p> <http://example.com/#q> _:c14n2 .
<http://example.com/#p> <http://example.com/#q> _:c14n3 .
_:c14n0 <http://example.com/#r> _:c14n1 .
_:c14n2 <http://example.com/#p> _:c14n1 .
_:c14n3 <http://example.com/#p> _:c14n0 .
";
    assert_canonical(input, expected);
    let result = rdfc::canonicalize_with_identifiers(input, &RdfcOptions::default()).unwrap();
    assert_eq!(
        result.issued_identifiers,
        BTreeMap::from([
            ("e0".to_string(), "c14n3".to_string()),
            ("e1".to_string(), "c14n2".to_string()),
            ("e2".to_string(), "c14n0".to_string()),
            ("e3".to_string(), "c14n1".to_string()),
        ])
    );
}

/// Section 9.2, "Double Circle": two blank nodes linked to each other by
/// `next` and `prev` are symmetric; the canonical serialized form is
/// fixed by that symmetry.
#[test]
fn double_circle_canonical_form() {
    let input = "\
_:e0 <http://example.org/vocab#next> _:e1 .
_:e0 <http://example.org/vocab#prev> _:e1 .
_:e1 <http://example.org/vocab#next> _:e0 .
_:e1 <http://example.org/vocab#prev> _:e0 .
";
    let expected = "\
_:c14n0 <http://example.org/vocab#next> _:c14n1 .
_:c14n0 <http://example.org/vocab#prev> _:c14n1 .
_:c14n1 <http://example.org/vocab#next> _:c14n0 .
_:c14n1 <http://example.org/vocab#prev> _:c14n0 .
";
    let canonical = assert_canonical(input, expected);
    let result = rdfc::canonicalize_with_identifiers(input, &RdfcOptions::default()).unwrap();
    assert_eq!(result.canonical_nquads, canonical);
    let issued: BTreeSet<String> = result.issued_identifiers.into_values().collect();
    assert_eq!(
        issued,
        BTreeSet::from(["c14n0".to_string(), "c14n1".to_string()])
    );
}

// -- Canonical N-Quads serialization (Appendix A) --------------------------

/// Checks `canonicalize`, idempotence, equivalence and digest agreement
/// for a hand-derived vector and returns the canonical form.
fn assert_canonical(input: &str, expected: &str) -> String {
    let canonical = rdfc_canonicalize(input).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(canonical, expected);
    assert_eq!(rdfc_canonicalize(expected).unwrap(), expected);
    assert!(rdfc_equivalent(input, expected).unwrap());
    assert!(rdfc_equivalent(expected, input).unwrap());
    assert_eq!(
        rdfc_canonical_digest(input).unwrap(),
        sha256_hex(expected.as_bytes())
    );
    assert_eq!(
        rdfc_canonical_digest(expected).unwrap(),
        rdfc_canonical_digest(input).unwrap()
    );
    canonical
}

#[test]
fn canonical_literal_escaping_and_datatypes() {
    // Appendix A: ECHAR for BS HT LF FF CR " \ ; uppercase UCHAR for
    // U+0000..=U+0007, U+000B, U+000E..=U+001F, U+007F; xsd:string
    // datatype IRI omitted; language tags preserved.
    let input = concat!(
        "<urn:s> <urn:p> \"plain\" .\n",
        "<urn:s> <urn:p> \"plain2\"^^<http://www.w3.org/2001/XMLSchema#string> .\n",
        "<urn:s> <urn:p> \"tagged\"@en .\n",
        "<urn:s> <urn:p> \"\\u0000\\u0007\\b\\t\\n\\u000B\\f\\r\\u000E\\u001F\\u007f\" .\n",
    );
    let expected = concat!(
        "<urn:s> <urn:p> \"\\u0000\\u0007\\b\\t\\n\\u000B\\f\\r\\u000E\\u001F\\u007F\" .\n",
        "<urn:s> <urn:p> \"plain\" .\n",
        "<urn:s> <urn:p> \"plain2\" .\n",
        "<urn:s> <urn:p> \"tagged\"@en .\n",
    );
    assert_canonical(input, expected);
}

#[test]
fn canonical_literal_unicode_and_noncharacters() {
    // Native characters stay native; XML 1.1 non-characters use UCHAR.
    let input = concat!(
        "<urn:s> <urn:p> \"\\U0001F303\" .\n",
        "<urn:s> <urn:p> \"\\uFFFE\\uFFFF\" .\n",
        "<urn:s> <urn:p> \"\\u00e9\" .\n",
    );
    let expected = concat!(
        "<urn:s> <urn:p> \"\\uFFFE\\uFFFF\" .\n",
        "<urn:s> <urn:p> \"\u{00e9}\" .\n",
        "<urn:s> <urn:p> \"\u{1F303}\" .\n",
    );
    assert_canonical(input, expected);
}

#[test]
fn canonical_literal_lexical_forms_are_preserved() {
    // RDF literal term equality is lexical: "01" and "1" are distinct.
    let input = concat!(
        "<urn:s> <urn:p> \"1\"^^<urn:int> .\n",
        "<urn:s> <urn:p> \"01\"^^<urn:int> .\n",
    );
    let expected = concat!(
        "<urn:s> <urn:p> \"01\"^^<urn:int> .\n",
        "<urn:s> <urn:p> \"1\"^^<urn:int> .\n",
    );
    assert_canonical(input, expected);
}

#[test]
fn canonical_literal_langstring_datatype_without_language_is_kept() {
    // Only xsd:string datatypes are omitted; an explicit rdf:langString
    // datatype without a language tag is not a language-tagged literal
    // and keeps its datatype IRI.
    let input =
        "<urn:s> <urn:p> \"x\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#langString> .\n";
    assert_canonical(input, input);
}

#[test]
fn canonical_iri_escaping() {
    // IRIs: characters outside the IRIREF production are uppercase UCHAR
    // escapes; characters allowed natively are native.
    let input = concat!(
        "<urn:ex:a\\u0020b> <urn:p> <urn:ex:\\u0065> .\n",
        "<urn:ex:\\u003c> <urn:p> <urn:ex:\u{00e9}> .\n",
    );
    let expected = concat!(
        "<urn:ex:\\u003C> <urn:p> <urn:ex:\u{00e9}> .\n",
        "<urn:ex:a\\u0020b> <urn:p> <urn:ex:e> .\n",
    );
    assert_canonical(input, expected);
}

#[test]
fn canonical_output_is_sorted_and_normalized() {
    let input = concat!(
        "<urn:b>\t<urn:p>\t<urn:o> .\n",
        "<urn:a> <urn:p> <urn:o> <urn:g> .\n",
        "<urn:a> <urn:p> <urn:o>.\n",
    );
    let expected = concat!(
        "<urn:a> <urn:p> <urn:o> .\n",
        "<urn:a> <urn:p> <urn:o> <urn:g> .\n",
        "<urn:b> <urn:p> <urn:o> .\n",
    );
    assert_canonical(input, expected);
}

#[test]
fn canonical_comments_blank_lines_and_crlf() {
    let input = "# leading comment\r\n<urn:s> <urn:p> <urn:o> . # trailing\r\n\r\n# end";
    assert_canonical(input, "<urn:s> <urn:p> <urn:o> .\n");
}

#[test]
fn canonical_language_tag_and_datatype_whitespace() {
    // Whitespace between tokens is allowed; the canonical form has none.
    let input = "<urn:s> <urn:p> \"x\" @en .\n<urn:s> <urn:p> \"y\" ^^ <urn:dt> .\n";
    let expected = "<urn:s> <urn:p> \"x\"@en .\n<urn:s> <urn:p> \"y\"^^<urn:dt> .\n";
    assert_canonical(input, expected);
}

// -- Blank nodes, graphs, duplicates ----------------------------------------

#[test]
fn single_blank_node_becomes_c14n0() {
    assert_canonical("_:x <urn:p> \"v\" .\n", "_:c14n0 <urn:p> \"v\" .\n");
}

#[test]
fn blank_node_graph_label() {
    // A blank node used as subject, object and graph label is one node.
    assert_canonical(
        "_:g <urn:p> <urn:o> _:g .\n",
        "_:c14n0 <urn:p> <urn:o> _:c14n0 .\n",
    );
}

#[test]
fn blank_node_label_grammar() {
    for label in ["a", "a.b", "0", "A-b_1", "\u{00e9}"] {
        let input = format!("_:{label} <urn:p> <urn:o> .\n");
        assert_eq!(
            rdfc_canonicalize(&input).unwrap(),
            "_:c14n0 <urn:p> <urn:o> .\n",
            "label {label:?}"
        );
    }
}

#[test]
fn duplicate_quads_are_deduplicated() {
    assert_canonical(
        "<urn:s> <urn:p> <urn:o> .\n<urn:s> <urn:p> <urn:o> .\n",
        "<urn:s> <urn:p> <urn:o> .\n",
    );
    assert_canonical(
        "_:o <urn:p> _:o .\n_:o <urn:p> _:o .\n",
        "_:c14n0 <urn:p> _:c14n0 .\n",
    );
    // Escaped and native spellings of the same term are one quad.
    assert_canonical(
        "<urn:s> <urn:p> \"\\u0061\" .\n<urn:s> <urn:p> \"a\" .\n",
        "<urn:s> <urn:p> \"a\" .\n",
    );
    // Plain literal and explicit xsd:string datatype are the same term.
    assert_canonical(
        "<urn:s> <urn:p> \"a\" .\n<urn:s> <urn:p> \"a\"^^<http://www.w3.org/2001/XMLSchema#string> .\n",
        "<urn:s> <urn:p> \"a\" .\n",
    );
}

#[test]
fn empty_input_has_empty_canonical_form() {
    assert_eq!(rdfc_canonicalize("").unwrap(), "");
    assert_eq!(rdfc_canonicalize("\n\n# only a comment\n").unwrap(), "");
    assert_eq!(
        rdfc_canonical_digest("").unwrap(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(rdfc_equivalent("", "# nothing here\n").unwrap());
    assert!(rdfc_diff("", "").unwrap().equivalent);
    assert!(rdfc_diff("", "").unwrap().differences.is_empty());
}

// -- Equivalence and diff ----------------------------------------------------

#[test]
fn isomorphic_datasets_are_equivalent() {
    let original = "\
<http://example.com/#p> <http://example.com/#q> _:e0 .
<http://example.com/#p> <http://example.com/#r> _:e1 .
_:e0 <http://example.com/#s> <http://example.com/#u> .
_:e1 <http://example.com/#t> <http://example.com/#u> .
";
    let renamed = "\
_:zz1 <http://example.com/#s> <http://example.com/#u> .
_:zz2 <http://example.com/#t> <http://example.com/#u> .
<http://example.com/#p> <http://example.com/#r> _:zz2 .
<http://example.com/#p> <http://example.com/#q> _:zz1 .
";
    assert!(rdfc_equivalent(original, renamed).unwrap());
    assert_eq!(
        rdfc_canonicalize(original).unwrap(),
        rdfc_canonicalize(renamed).unwrap()
    );
    let diff = rdfc_diff(original, renamed).unwrap();
    assert!(diff.equivalent);
    assert!(diff.differences.is_empty());
}

#[test]
fn differing_literals_are_not_equivalent() {
    let first = "<urn:s> <urn:p> \"a\" .\n";
    let second = "<urn:s> <urn:p> \"b\" .\n";
    assert!(!rdfc_equivalent(first, second).unwrap());
    let diff = rdfc_diff(first, second).unwrap();
    assert!(!diff.is_equivalent());
    assert_eq!(diff.differences.len(), 2);
    assert_eq!(diff.differences[0].kind, RdfcDifferenceKind::MissingQuad);
    assert_eq!(diff.differences[0].graph, "");
    assert_eq!(diff.differences[0].statement, "<urn:s> <urn:p> \"a\" .");
    assert!(diff.differences[0].message.contains("first dataset"));
    assert_eq!(diff.differences[1].kind, RdfcDifferenceKind::ExtraQuad);
    assert_eq!(diff.differences[1].graph, "");
    assert_eq!(diff.differences[1].statement, "<urn:s> <urn:p> \"b\" .");
    assert!(diff.differences[1].message.contains("second dataset"));
}

#[test]
fn blank_node_label_change_inside_a_triple_is_equivalent() {
    // The blank node is in the same structural position; only its label
    // differs.
    let first = "_:a <urn:p> <urn:o> .\n";
    let second = "_:zzz <urn:p> <urn:o> .\n";
    assert!(rdfc_equivalent(first, second).unwrap());
    assert_eq!(
        rdfc_canonicalize(first).unwrap(),
        "_:c14n0 <urn:p> <urn:o> .\n"
    );
    assert_eq!(
        rdfc_canonicalize(second).unwrap(),
        "_:c14n0 <urn:p> <urn:o> .\n"
    );
    // Adding a second blank node connected differently is not equivalent.
    let third = "_:a <urn:p> <urn:o> .\n_:b <urn:p> <urn:o> .\n";
    assert!(!rdfc_equivalent(first, third).unwrap());
}

#[test]
fn diff_is_grouped_by_graph() {
    let first = "<urn:s> <urn:p> <urn:o> <urn:g> .\n<urn:s> <urn:p> <urn:o2> .\n";
    let second = "<urn:s> <urn:p> <urn:o1> .\n<urn:s> <urn:p> <urn:o3> <urn:g> .\n";
    let diff = rdfc_diff(first, second).unwrap();
    assert!(!diff.equivalent);
    let entries: Vec<(&str, RdfcDifferenceKind, &str)> = diff
        .differences
        .iter()
        .map(|difference| {
            (
                difference.graph.as_str(),
                difference.kind,
                difference.statement.as_str(),
            )
        })
        .collect();
    // Sorted by graph then statement: default graph ("") first, then
    // `<urn:g>`; within a graph the statements sort in code point order
    // (`o1` < `o2`, and `o3` before `o>` because `3` < `>`).
    assert_eq!(
        entries,
        vec![
            (
                "",
                RdfcDifferenceKind::ExtraQuad,
                "<urn:s> <urn:p> <urn:o1> ."
            ),
            (
                "",
                RdfcDifferenceKind::MissingQuad,
                "<urn:s> <urn:p> <urn:o2> ."
            ),
            (
                "<urn:g>",
                RdfcDifferenceKind::ExtraQuad,
                "<urn:s> <urn:p> <urn:o3> <urn:g> ."
            ),
            (
                "<urn:g>",
                RdfcDifferenceKind::MissingQuad,
                "<urn:s> <urn:p> <urn:o> <urn:g> ."
            ),
        ]
    );
}

// -- N-Quads parser refusals -------------------------------------------------

fn parse_error(input: &str) -> String {
    match rdfc_canonicalize(input) {
        Ok(canonical) => panic!("expected a parse error for {input:?}, got {canonical:?}"),
        Err(Error::NQuadsParse(message)) => message,
        Err(other) => panic!("expected Error::NQuadsParse for {input:?}, got {other:?}"),
    }
}

#[test]
fn malformed_nquads_is_rejected() {
    let cases: &[(&str, &str)] = &[
        ("<urn:s> <urn:p> <urn:o>", "expected '.' terminator"),
        ("<urn:s> <urn:p> <urn:o> . extra", "unexpected content"),
        (
            "<urn:s> <urn:p> <urn:o> .\n_:a <urn:p> <urn:o> . _:b <urn:p> <urn:o> .\n",
            "unexpected content",
        ),
        (
            "\"lit\" <urn:p> <urn:o> .",
            "literal is not allowed as subject",
        ),
        ("<urn:s> _:p <urn:o> .", "IRI predicate"),
        ("<urn:s> <urn:p> <urn:o> \"x\" .", "graph label"),
        (
            "<urn:s> <urn:p> \"unterminated .",
            "unterminated string literal",
        ),
        ("<urn:s> <urn:p> \"bad\\q\" .", "invalid escape"),
        (
            "<urn:s> <urn:p> \"\\uD800\" .",
            "not a Unicode scalar value",
        ),
        (
            "<urn:s> <urn:p> \"\\U00110000\" .",
            "not a Unicode scalar value",
        ),
        ("<urn:s> <urn:p> \"\\u12\" .", "invalid hex digit"),
        ("<urn:s> <urn:p> <relative> .", "invalid IRI"),
        ("<urn:s> <urn:p> <> .", "invalid IRI"),
        ("<urn:s> <urn:p> <http://a b> .", "invalid character"),
        ("<urn:s> <urn:p> <urn:o", "unterminated IRI"),
        ("_: <urn:p> <urn:o> .", "blank node label"),
        ("<urn:s> <urn:p> \"x\"@ .", "invalid language tag"),
        ("<urn:s> <urn:p> \"x\"@en- .", "empty subtag"),
        (
            "<urn:s> <urn:p> \"x\"@en^^<urn:dt> .",
            "unexpected character",
        ),
        ("<urn:s> <urn:p> \"x\"^^ .", "expected an IRI"),
        ("<urn:s> <urn:p> \"x\"^^<urn:dt", "unterminated IRI"),
        ("<urn:s>", "expected predicate"),
        ("<urn:s> # comment", "expected predicate"),
        ("<urn:s> <urn:p> <urn:o> <urn:g>", "expected '.' terminator"),
        ("_:a.. <urn:p> <urn:o> .", "unexpected character"),
    ];
    for (input, needle) in cases {
        let message = parse_error(input);
        assert!(
            message.contains(needle),
            "input {input:?}: message {message:?} lacks {needle:?}"
        );
        assert!(
            message.starts_with("line "),
            "input {input:?}: message carries a position: {message:?}"
        );
    }
}

#[test]
fn parse_error_reports_line_number() {
    let input = "<urn:s> <urn:p> <urn:o> .\n<urn:s> <urn:p> <urn:o> .\nbroken line\n";
    let message = parse_error(input);
    assert!(message.starts_with("line 3, column 1:"), "{message}");
}

#[test]
fn invalid_utf8_is_impossible_for_str_but_null_bytes_are_handled() {
    // A raw NUL inside a literal is accepted by the grammar and escaped
    // on output as UCHAR; a raw NUL in an IRI is rejected.
    assert_canonical(
        "<urn:s> <urn:p> \"a\u{0}b\" .\n",
        "<urn:s> <urn:p> \"a\\u0000b\" .\n",
    );
    let message = parse_error("<urn:s> <urn:p> <urn:a\u{0}b> .");
    assert!(message.contains("invalid character"), "{message}");
}

// -- Dataset / NQuads types ---------------------------------------------------

#[test]
fn dataset_parse_and_serialize() {
    let input = concat!(
        "_:x <urn:p> \"v\"@en .\n",
        "<urn:s> <urn:p> <urn:o> <urn:g> .\n",
        "<urn:s> <urn:p> <urn:o> <urn:g> .\n",
    );
    let dataset = Dataset::parse(input).unwrap();
    assert_eq!(dataset.len(), 2);
    assert!(!dataset.is_empty());
    assert_eq!(dataset.quads[0].subject, Term::BlankNode("x".to_string()));
    assert_eq!(dataset.quads[0].predicate, "urn:p");
    match &dataset.quads[0].object {
        Term::Literal(literal) => {
            assert_eq!(literal.lexical_form, "v");
            assert_eq!(literal.datatype, RDF_LANGSTRING);
            assert_eq!(literal.language.as_deref(), Some("en"));
        }
        other => panic!("unexpected object: {other:?}"),
    }
    assert_eq!(dataset.quads[0].graph, None);
    assert_eq!(dataset.quads[1].graph, Some(Term::Iri("urn:g".to_string())));
    assert_eq!(
        NQuads::serialize(&dataset),
        "<urn:s> <urn:p> <urn:o> <urn:g> .\n_:x <urn:p> \"v\"@en .\n"
    );
    assert_eq!(
        NQuads::serialize_term(&Term::Iri("urn:ex:a b".to_string())),
        "<urn:ex:a\\u0020b>"
    );
    let empty = Dataset::parse("").unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(NQuads::serialize(&empty), "");
}

#[test]
fn plain_literal_dataset_uses_xsd_string_datatype() {
    let dataset = Dataset::parse("<urn:s> <urn:p> \"v\" .\n").unwrap();
    match &dataset.quads[0].object {
        Term::Literal(literal) => {
            assert_eq!(literal.lexical_form, "v");
            assert_eq!(literal.datatype, XSD_STRING);
            assert_eq!(literal.language, None);
        }
        other => panic!("unexpected object: {other:?}"),
    }
}

// -- Hazard limits ------------------------------------------------------------

#[test]
fn hazard_limit_constants_are_pinned() {
    assert_eq!(MAX_QUADS, 1_000_000);
    assert_eq!(MAX_RECURSION_DEPTH, 512);
}

#[test]
fn hash_n_degree_quads_work_budget_is_enforced() {
    let poison = read_fixture("test074-in.nq");
    let error = rdfc_canonicalize(&poison).expect_err("default budget refuses the clique");
    assert!(matches!(error, Error::Rdfc(_)), "{error:?}");

    // A positive suite vector that needs N-degree hashing passes under the
    // default budget but is refused under a zero budget.
    let shared = read_fixture("test044-in.nq");
    assert!(rdfc_canonicalize(&shared).is_ok());
    let error = rdfc::canonicalize_with(
        &shared,
        &RdfcOptions {
            max_deep_iterations: Some(0),
            ..RdfcOptions::default()
        },
    )
    .expect_err("zero work budget refuses N-degree hashing");
    assert!(
        matches!(&error, Error::Rdfc(message) if message.contains("Hash N-Degree Quads iterations exceeded (0)")),
        "{error:?}"
    );

    // A generous explicit budget lets a poisoned graph complete or fail
    // only by its own cost; the poison clique still exceeds even a large
    // budget.
    let error = rdfc::canonicalize_with(
        &poison,
        &RdfcOptions {
            max_deep_iterations: Some(1_000),
            ..RdfcOptions::default()
        },
    )
    .expect_err("clique exceeds a 1000-call budget");
    assert!(matches!(error, Error::Rdfc(_)), "{error:?}");
}

#[test]
fn rdfc_digest_parameterization_matches_sha384_vector() {
    use canon_rs::rdfc::RdfcDigest;

    assert_eq!(RdfcDigest::default(), RdfcDigest::Sha256);
    assert_eq!(RdfcDigest::Sha256.name(), "sha256");
    assert_eq!(RdfcDigest::Sha384.name(), "sha384");
    assert_eq!(RdfcDigest::Sha512.name(), "sha512");
    assert_eq!(RdfcDigest::Sha256.size(), 32);
    assert_eq!(RdfcDigest::Sha384.size(), 48);
    assert_eq!(RdfcDigest::Sha512.size(), 64);

    // FIPS 180-4 "abc" vectors.
    assert_eq!(
        RdfcDigest::Sha256.hexdigest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        RdfcDigest::Sha384.hexdigest(b"abc"),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        RdfcDigest::Sha512.hexdigest(b"abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(RdfcDigest::Sha384.digest(b"abc").len(), 48);

    // W3C RDFC-1.0 evaluation test075 is the SHA-384 parameterization of
    // the test020 diamond graph: the input is identical, the issued
    // labels differ because SHA-384 orders the blank nodes differently.
    let input = read_fixture("test075-in.nq");
    let expected_384 = read_fixture("test075-rdfc10.nq");
    let expected_256 = read_fixture("test020-rdfc10.nq");
    let actual_384 = rdfc::canonicalize_with(
        &input,
        &RdfcOptions {
            digest: RdfcDigest::Sha384,
            ..RdfcOptions::default()
        },
    )
    .expect("SHA-384 canonicalization");
    assert_eq!(actual_384, expected_384);
    let actual_256 = rdfc_canonicalize(&input).expect("SHA-256 canonicalization");
    assert_eq!(actual_256, expected_256);
    assert_ne!(actual_384, actual_256);

    // SHA-512 produces stable output of the same shape.
    let actual_512 = rdfc::canonicalize_with(
        &input,
        &RdfcOptions {
            digest: RdfcDigest::Sha512,
            ..RdfcOptions::default()
        },
    )
    .expect("SHA-512 canonicalization");
    assert_eq!(actual_512.lines().count(), expected_384.lines().count());
}
