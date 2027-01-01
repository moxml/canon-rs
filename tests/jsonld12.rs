//! W3C JSON-LD 1.2 draft `toRdf` delta subset (moxml/canon-rs#68).
//!
//! The JSON-LD 1.2 drafts are backward compatible with 1.1: existing
//! 1.1 documents must produce isomorphic results. The W3C 1.2 test
//! suite is being assembled from open draft PRs on
//! `w3c/json-ld-api`; the December 2026 draft delta rows are vendored
//! at `tests/fixtures/jsonld12/` alongside the pinned 1.1 subset in
//! `tests/fixtures/jsonld/`.
//!
//! Every expected output is compared as RDFC-1.0 canonical N-Quads.
//!
//! * Rows without a `ledger_family` must pass: `#t0135` (the 1.2 draft
//!   clarification that `"@container": null` equals no container
//!   mapping, w3c/json-ld-api#750 / PR #770), and the three 1.1 erratum
//!   rows `#tc039`, `#tc040` (type-scoped context in an embedded
//!   context and its interaction with a property-scoped context null
//!   reset, PR #720) and `#tpr44` (protected term redefinition across
//!   equivalent IRI spellings, PR #721).
//! * Rows with a `ledger_family` must reproduce their recorded
//!   divergence (a stale ledger entry fails this gate): `#t0200`-`#t0203`
//!   (`graph_container_array`, PR #585) hold plain-literal/IRI arrays
//!   in a `@graph` container; canon aggregates them into blank-node
//!   graph objects where the draft expects them dropped (empty
//!   N-Quads). See `tests/fixtures/jsonld12/PROVENANCE.md`.
//!
//! The optional `tests/jsonld12_w3c.rs` runner extends the same
//! contract to a full W3C `tests/` checkout via
//! `CANON_JSONLD12_W3C_TESTS`.

use std::fs;
use std::path::PathBuf;

use canon_rs::jsonld::{self, JsonLdOptions};
use canon_rs::rdfc;
use canon_rs::Error;
use serde_json::Value;

const BASE_IRI: &str = "https://w3c.github.io/json-ld-api/tests/";

/// The recorded `graph_container_array` divergence (#t0200-#t0203):
/// canon wraps each plain-literal/IRI array item in a `@graph`
/// container into a blank-node graph object, emitting two blank-node
/// reference quads where the draft expects the values dropped (empty
/// N-Quads). Pinned so the ledger cannot silently drift to a
/// different failure.
const GRAPH_CONTAINER_ARRAY_DIVERGENCE: &str =
    "<ex:outer> <ex:p> _:c14n0 .\n<ex:outer> <ex:p> _:c14n1 .\n";

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/jsonld12")
}

fn read_fixture(rel: &str) -> String {
    let path = fixture_dir().join(rel);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn manifest() -> Value {
    serde_json::from_str(&read_fixture("manifest.json")).expect("manifest is JSON")
}

fn options_for(entry: &Value) -> JsonLdOptions {
    let input_rel = entry["input"].as_str().expect("input path");
    let base = entry["option"]["base"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("{BASE_IRI}{input_rel}"));
    JsonLdOptions {
        document_base: Some(base),
        ..JsonLdOptions::default()
    }
}

fn canonical_outcome(entry: &Value) -> Result<String, Error> {
    let input = read_fixture(entry["input"].as_str().expect("input path"));
    jsonld::canonical_rdf_with(&input, &options_for(entry))
}

fn expected_canonical(entry: &Value) -> String {
    let raw = read_fixture(entry["expect"].as_str().expect("expect path"));
    if raw.trim().is_empty() {
        String::new()
    } else {
        rdfc::canonicalize(&raw).expect("expected N-Quads is valid")
    }
}

#[test]
fn w3c_jsonld12_draft_to_rdf_subset_passes_or_ledgers() {
    let manifest = manifest();
    let tests = manifest["tests"].as_array().expect("tests array");
    assert_eq!(tests.len(), 8, "vendored JSON-LD 1.2 draft subset size");

    let mut passed: Vec<String> = Vec::new();
    let mut ledgered: Vec<(String, String)> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for entry in tests {
        let id = entry["id"].as_str().unwrap_or("");
        let name = entry["name"].as_str().unwrap_or("");
        let family = entry["ledger_family"].as_str();
        let expected = expected_canonical(entry);
        match (family, canonical_outcome(entry)) {
            (None, Ok(actual)) if actual == expected => passed.push(id.to_string()),
            (None, Ok(actual)) => failures.push(format!(
                "{id} {name}: mismatch\n--- expected\n{expected}--- actual\n{actual}"
            )),
            (None, Err(error)) => failures.push(format!("{id} {name}: {error}")),
            (Some("graph_container_array"), Ok(actual))
                if expected.is_empty() && actual == GRAPH_CONTAINER_ARRAY_DIVERGENCE =>
            {
                ledgered.push((id.to_string(), "graph_container_array".to_string()));
            }
            (Some(family), outcome) => failures.push(format!(
                "{id} {name}: ledgered {family} divergence changed; expected \
                 {GRAPH_CONTAINER_ARRAY_DIVERGENCE:?} (draft expects {expected:?}), got {outcome:?}"
            )),
        }
    }

    assert!(
        failures.is_empty(),
        "W3C JSON-LD 1.2 draft subset failures: {failures:#?}"
    );
    assert_eq!(
        passed,
        ["#t0135", "#tc039", "#tc040", "#tpr44"],
        "expected-pass draft rows"
    );
    assert_eq!(
        ledgered,
        [
            ("#t0200".to_string(), "graph_container_array".to_string()),
            ("#t0201".to_string(), "graph_container_array".to_string()),
            ("#t0202".to_string(), "graph_container_array".to_string()),
            ("#t0203".to_string(), "graph_container_array".to_string()),
        ],
        "ledgered draft rows and families"
    );
}

#[test]
fn jsonld12_draft_fixtures_record_provenance() {
    let manifest = manifest();
    assert_eq!(
        manifest["upstream_repository"].as_str(),
        Some("https://github.com/w3c/json-ld-api")
    );
    let tests = manifest["tests"].as_array().expect("tests array");
    for entry in tests {
        let id = entry["id"].as_str().unwrap_or("");
        let repository = entry["repository"].as_str().unwrap_or("");
        assert!(
            repository.starts_with("https://github.com/"),
            "{id}: missing upstream repository"
        );
        let commit = entry["commit"].as_str().unwrap_or("");
        assert_eq!(commit.len(), 40, "{id}: missing 40-hex upstream commit");
        assert!(
            commit.chars().all(|ch| ch.is_ascii_hexdigit()),
            "{id}: commit is not hex: {commit}"
        );
        assert!(
            entry["source"].as_str().is_some_and(|s| s.contains("PR #")),
            "{id}: missing draft PR source"
        );
        let input_rel = entry["input"].as_str().expect("input path");
        let expect_rel = entry["expect"].as_str().expect("expect path");
        assert!(
            fixture_dir().join(input_rel).is_file(),
            "{id}: input fixture missing"
        );
        assert!(
            fixture_dir().join(expect_rel).is_file(),
            "{id}: expected fixture missing"
        );
    }
}

#[test]
fn jsonld12_container_null_is_equivalent_to_no_container_mapping() {
    let with_null = r#"{"@context":{"term":{"@id":"http://example.com/term","@container":null}},"@id":"http://example.com/id","term":["v1","v2"]}"#;
    let without = r#"{"@context":{"term":"http://example.com/term"},"@id":"http://example.com/id","term":["v1","v2"]}"#;
    let expected = "<http://example.com/id> <http://example.com/term> \"v1\" .\n\
                    <http://example.com/id> <http://example.com/term> \"v2\" .\n";
    assert_eq!(jsonld::canonical_rdf(with_null).unwrap(), expected);
    assert_eq!(
        jsonld::canonical_rdf(with_null).unwrap(),
        jsonld::canonical_rdf(without).unwrap()
    );

    // Reverse terms already allow @container: null (set/index); the
    // 1.2 draft makes the general term rule match.
    let reverse = r#"{"@context":{"rev":{"@reverse":"http://example.com/rev","@container":null}},"@id":"http://example.com/a","rev":{"@id":"http://example.com/b"}}"#;
    assert_eq!(
        jsonld::canonical_rdf(reverse).unwrap(),
        "<http://example.com/b> <http://example.com/rev> <http://example.com/a> .\n"
    );

    // Other invalid @container values stay rejected.
    for bad in ["[]", "true", "5", "\"@unknown\""] {
        let doc = format!(
            r#"{{"@context":{{"term":{{"@id":"http://example.com/term","@container":{bad}}}}},"@id":"http://example.com/id","term":"v"}}"#
        );
        assert!(
            matches!(jsonld::canonical_rdf(&doc).unwrap_err(), Error::JsonLd(_)),
            "@container: {bad} must be refused"
        );
    }
}

#[test]
fn jsonld12_context_version_1_2_is_accepted_with_1_1_results() {
    let doc_11 = r#"{"@context":{"@version":1.1,"ex":"http://example.org/"},"@id":"http://example.org/a","ex:name":"Alice"}"#;
    let doc_12 = r#"{"@context":{"@version":1.2,"ex":"http://example.org/"},"@id":"http://example.org/a","ex:name":"Alice"}"#;
    let expected = "<http://example.org/a> <http://example.org/name> \"Alice\" .\n";
    assert_eq!(jsonld::canonical_rdf(doc_11).unwrap(), expected);
    assert_eq!(jsonld::canonical_rdf(doc_12).unwrap(), expected);

    // Everything else (including the 1.1 suite's ep03 @version 1.0
    // negative case) remains refused.
    for bad in ["1.0", "1.3", "2.0", "1", "\"1.2\""] {
        let doc = format!(
            r#"{{"@context":{{"@version":{bad}}},"@id":"http://example.org/a","name":"Alice"}}"#
        );
        let error = jsonld::canonical_rdf(&doc).unwrap_err();
        assert!(
            matches!(error, Error::JsonLd(_)),
            "@version: {bad} must be refused, got {error:?}"
        );
    }
}
