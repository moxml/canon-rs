//! JSON-LD 1.1 expansion to RDF and RDFC-1.0 canonicalization
//! (moxml/canon#486) tests.
//!
//! Vector provenance:
//!
//! * The W3C JSON-LD 1.1 Processing Algorithms and API `toRdf`
//!   evaluation-suite subset vendored at `tests/fixtures/jsonld/`
//!   (upstream `w3c/json-ld-api` commit
//!   `fd4f7eb41f679fb73a54923143c473c3a1d06093`, see `PROVENANCE.md`
//!   there): every `manifest.json` entry must produce canonical N-Quads
//!   identical to the RDFC-1.0 canonical form of its expected output,
//!   and every negative entry must raise an error.
//! * The `@json` literal vector transcribes Example 22 of the W3C
//!   JSON-LD 1.1 API Recommendation, Section 8.6 (canonicalized JSON
//!   literal `[56,{"1":[],"10":null,"d":true}]`).
//! * The fixed digest vectors are SHA-256 digests of canonical N-Quads
//!   strings written out literally in the test and hashed
//!   independently (e.g. `printf '...' | shasum -a 256`).
//! * The remaining examples pin the module API, the offline context
//!   loader, the hazard limits and the CBOR-LD tracking hook. Mirrors
//!   `spec/canon/jsonld_spec.rb` in the Ruby canon gem.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use canon_rs::jsonld::{self, cbor_ld, JsonLdOptions, RdfDirection};
use canon_rs::rdfc;
use canon_rs::{jsonld_canonical_digest, jsonld_canonical_rdf, jsonld_equivalent, Error};
use serde_json::Value;
use sha2::{Digest, Sha256};

const BASE_IRI: &str = "https://w3c.github.io/json-ld-api/tests/";

const SIMPLE_NQUADS: &str = "<http://example.org/a> <http://example.org/name> \"Alice\" .\n";
const SIMPLE_DIGEST: &str = "25004c257c0e7f52a66392c785deafc1d8e8826dfda0cc3796df1bce05b6cf00";
const INTEGER_NQUADS: &str = "_:c14n0 <http://example/chem#protons> \
    \"12\"^^<http://www.w3.org/2001/XMLSchema#integer> .\n";
const INTEGER_DIGEST: &str = "9952c019ab9f0b3a4b4f6ee0b5a352d79c00511ca945131a8506b99d59f3ae05";
const EMPTY_LIST_NQUADS: &str = "<http://example.org/a> <http://example.org/list> \
    <http://www.w3.org/1999/02/22-rdf-syntax-ns#nil> .\n";
const EMPTY_LIST_DIGEST: &str = "238b9023f43709a693c530cfafb16dc165b7c0ed9a0a86d64dc98e1d18b40db9";

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/jsonld")
}

fn read_fixture(rel: &str) -> String {
    let path = fixture_dir().join(rel);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn collect_contexts(dir: &Path, root: &Path, contexts: &mut BTreeMap<String, String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_contexts(&path, root, contexts);
        } else if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            if name.contains("context") && name.ends_with(".jsonld") {
                let relative = path
                    .strip_prefix(root)
                    .expect("path under root")
                    .to_string_lossy()
                    .replace('\\', "/");
                contexts.insert(
                    format!("{BASE_IRI}{relative}"),
                    fs::read_to_string(&path).expect("context fixture readable"),
                );
            }
        }
    }
}

fn contexts_map() -> BTreeMap<String, String> {
    let root = fixture_dir();
    let mut contexts = BTreeMap::new();
    collect_contexts(&root.join("toRdf"), &root, &mut contexts);
    contexts
}

fn simple_doc() -> String {
    r#"{"@context":{"ex":"http://example.org/"},"@id":"http://example.org/a","ex:name":"Alice"}"#
        .to_string()
}

#[test]
fn w3c_jsonld11_to_rdf_suite_subset_passes() {
    let manifest: Value =
        serde_json::from_str(&read_fixture("manifest.json")).expect("manifest is JSON");
    let base_iri = manifest["baseIri"].as_str().expect("baseIri").to_string();
    let contexts = contexts_map();
    let tests = manifest["tests"].as_array().expect("tests array");
    assert_eq!(tests.len(), 78, "vendored W3C subset size");
    let mut failures = Vec::new();
    for entry in tests {
        let id = entry["id"].as_str().unwrap_or("");
        let input_rel = entry["input"].as_str().expect("input path");
        let input = read_fixture(input_rel);
        let option = &entry["option"];
        let base = option["base"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("{base_iri}{input_rel}"));
        let mut options = JsonLdOptions {
            contexts: contexts.clone(),
            document_base: Some(base),
            ..JsonLdOptions::default()
        };
        match option["rdfDirection"].as_str() {
            Some("i18n-datatype") => {
                options.rdf_direction = RdfDirection::I18nDatatype;
            }
            Some("compound-literal") => {
                options.rdf_direction = RdfDirection::CompoundLiteral;
            }
            _ => {}
        }
        if let Some(expand_context) = option["expandContext"].as_str() {
            options.expand_context = Some(read_fixture(expand_context));
        }
        if let Some(expect_rel) = entry["expect"].as_str() {
            let expected_nq = read_fixture(expect_rel);
            let expected = rdfc::canonicalize(&expected_nq)
                .unwrap_or_else(|error| panic!("{id}: expected N-Quads invalid: {error}"));
            match jsonld::canonical_rdf_with(&input, &options) {
                Ok(actual) if actual == expected => {}
                Ok(actual) => failures.push(format!(
                    "{id} {}: mismatch\n--- expected\n{expected}--- actual\n{actual}",
                    entry["name"].as_str().unwrap_or("")
                )),
                Err(error) => failures.push(format!(
                    "{id} {}: {error}",
                    entry["name"].as_str().unwrap_or("")
                )),
            }
        } else if let Ok(actual) = jsonld::canonical_rdf_with(&input, &options) {
            failures.push(format!(
                "{id} {}: expected {} but succeeded:\n{actual}",
                entry["name"].as_str().unwrap_or(""),
                entry["expect_error"].as_str().unwrap_or("error")
            ));
        }
    }
    assert!(failures.is_empty(), "W3C subset failures: {failures:#?}");
}

#[test]
fn expands_to_a_dataset_of_quads() {
    let dataset = jsonld::expand(&simple_doc()).expect("valid JSON-LD");
    assert_eq!(dataset.quads.len(), 1);
    let quad = &dataset.quads[0];
    assert_eq!(
        quad.subject,
        rdfc::Term::Iri("http://example.org/a".to_string())
    );
    assert_eq!(quad.predicate, "http://example.org/name");
    match &quad.object {
        rdfc::Term::Literal(literal) => {
            assert_eq!(literal.lexical_form, "Alice");
            assert_eq!(literal.datatype, rdfc::XSD_STRING);
        }
        other => panic!("expected a literal object, got {other:?}"),
    }
}

#[test]
fn produces_canonical_nquads_and_the_fixed_sha256_digest() {
    assert_eq!(jsonld::canonical_rdf(&simple_doc()).unwrap(), SIMPLE_NQUADS);
    assert_eq!(
        jsonld::canonical_digest(&simple_doc()).unwrap(),
        SIMPLE_DIGEST
    );
    assert_eq!(jsonld_canonical_rdf(&simple_doc()).unwrap(), SIMPLE_NQUADS);
    assert_eq!(
        jsonld_canonical_digest(&simple_doc()).unwrap(),
        SIMPLE_DIGEST
    );
}

#[test]
fn pins_the_integer_canonical_literal_digest() {
    let doc = r#"{"@context":{"chem":"http://example/chem#"},"chem:protons":12}"#;
    assert_eq!(jsonld::canonical_rdf(doc).unwrap(), INTEGER_NQUADS);
    assert_eq!(jsonld::canonical_digest(doc).unwrap(), INTEGER_DIGEST);
}

#[test]
fn pins_the_empty_list_canonical_digest() {
    let doc = r#"{"@context":{"ex":"http://example.org/"},"@id":"http://example.org/a","ex:list":{"@list":[]}}"#;
    assert_eq!(jsonld::canonical_rdf(doc).unwrap(), EMPTY_LIST_NQUADS);
    assert_eq!(jsonld::canonical_digest(doc).unwrap(), EMPTY_LIST_DIGEST);
}

#[test]
fn is_deterministic_and_idempotent_under_rdfc() {
    let canonical = jsonld::canonical_rdf(&simple_doc()).unwrap();
    assert_eq!(jsonld::canonical_rdf(&simple_doc()).unwrap(), canonical);
    assert_eq!(rdfc::canonicalize(&canonical).unwrap(), canonical);
    assert_eq!(
        jsonld::canonical_digest(&simple_doc()).unwrap(),
        sha256_hex(&canonical)
    );
}

#[test]
fn treats_relabeled_blank_nodes_and_reordered_properties_as_equivalent() {
    let first = r#"{"@context":{"ex":"http://example.org/"},"ex:knows":[{"@id":"_:a"},{"@id":"_:b"}],"ex:owner":{"ex:name":"Alice"}}"#;
    let second = r#"{"@context":{"ex":"http://example.org/"},"ex:owner":{"ex:name":"Alice"},"ex:knows":[{"@id":"_:x"},{"@id":"_:y"}]}"#;
    assert!(jsonld::equivalent(first, second).unwrap());
    assert!(jsonld_equivalent(first, second).unwrap());
    assert_eq!(
        jsonld::canonical_digest(first).unwrap(),
        jsonld::canonical_digest(second).unwrap()
    );
    let different = r#"{"@context":{"ex":"http://example.org/"},"@id":"_:x","ex:name":{"@value":"Bob","@language":"en"},"ex:knows":{"@id":"_:target"}}"#;
    assert!(!jsonld::equivalent(first, different).unwrap());
}

#[test]
fn relabels_the_same_blank_node_consistently() {
    let doc =
        r#"{"@context":{"ex":"http://example.org/"},"ex:a":{"@id":"_:b0"},"ex:b":{"@id":"_:b0"}}"#;
    let canonical = jsonld::canonical_rdf(doc).unwrap();
    assert_eq!(canonical.matches("_:c14n0").count(), 2);
}

#[test]
fn round_trips_booleans_integers_and_doubles_in_canonical_xsd_form() {
    let doc = r#"{
        "@context": {
            "ex": "http://example.org/",
            "double": {"@id": "http://example.org/double", "@type": "http://www.w3.org/2001/XMLSchema#double"}
        },
        "@id": "http://example.org/n",
        "ex:flag": [true, false],
        "ex:int": [8, 1.0, -0.0],
        "ex:float": [5.3, 2.2, 1e21],
        "double": 1
    }"#;
    let canonical = jsonld::canonical_rdf(doc).unwrap();
    assert!(canonical.contains(
        "<http://example.org/n> <http://example.org/flag> \"true\"^^<http://www.w3.org/2001/XMLSchema#boolean> ."
    ));
    assert!(canonical.contains("\"8\"^^<http://www.w3.org/2001/XMLSchema#integer>"));
    assert!(canonical.contains("\"1\"^^<http://www.w3.org/2001/XMLSchema#integer>"));
    assert!(!canonical.contains("-0"));
    assert!(canonical.contains("\"5.3E0\"^^<http://www.w3.org/2001/XMLSchema#double>"));
    assert!(canonical.contains("\"2.2E0\"^^<http://www.w3.org/2001/XMLSchema#double>"));
    assert!(canonical.contains("\"1.0E21\"^^<http://www.w3.org/2001/XMLSchema#double>"));
    assert!(canonical.contains("\"1.0E0\"^^<http://www.w3.org/2001/XMLSchema#double>"));
}

#[test]
fn canonicalizes_json_literals_with_rfc8785_jcs() {
    // W3C JSON-LD 1.1 API Recommendation, Section 8.6 Example 22.
    let doc = r#"{
        "@context": {
            "@version": 1.1,
            "e": {"@id": "http://example.org/vocab#json", "@type": "@json"}
        },
        "e": [56.0, {"d": true, "10": null, "1": []}]
    }"#;
    let dataset = jsonld::expand(doc).unwrap();
    assert_eq!(dataset.quads.len(), 1);
    match &dataset.quads[0].object {
        rdfc::Term::Literal(literal) => {
            assert_eq!(literal.lexical_form, r#"[56,{"1":[],"10":null,"d":true}]"#);
            assert_eq!(
                literal.datatype,
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON"
            );
        }
        other => panic!("expected a literal, got {other:?}"),
    }
}

#[test]
fn renders_direction_as_i18n_datatype_and_compound_literal() {
    let doc = r#"{"http://example.org/label":{"@value":"no language","@direction":"rtl"}}"#;
    let i18n = jsonld::canonical_rdf_with(
        doc,
        &JsonLdOptions {
            rdf_direction: RdfDirection::I18nDatatype,
            ..JsonLdOptions::default()
        },
    )
    .unwrap();
    assert!(i18n.contains("\"no language\"^^<https://www.w3.org/ns/i18n#_rtl>"));
    let compound = jsonld::canonical_rdf_with(
        doc,
        &JsonLdOptions {
            rdf_direction: RdfDirection::CompoundLiteral,
            ..JsonLdOptions::default()
        },
    )
    .unwrap();
    assert!(
        compound.contains("<http://www.w3.org/1999/02/22-rdf-syntax-ns#value> \"no language\" .")
    );
    assert!(compound.contains("<http://www.w3.org/1999/02/22-rdf-syntax-ns#direction> \"rtl\" ."));
    let plain = jsonld::canonical_rdf(doc).unwrap();
    assert!(!plain.contains("i18n"));
}

#[test]
fn refuses_remote_contexts_by_default_with_a_clear_error() {
    let doc = r#"{"@context":"https://example.org/ctx.jsonld","@id":"http://example.org/a","name":"Alice"}"#;
    let error = jsonld::canonical_rdf(doc).unwrap_err();
    match error {
        Error::JsonLdRemoteContext(message) => {
            assert!(
                message.contains("remote context refused: https://example.org/ctx.jsonld"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected JsonLdRemoteContext, got {other:?}"),
    }
}

#[test]
fn resolves_remote_contexts_from_the_static_context_map() {
    let doc = r#"{"@context":"https://example.org/ctx.jsonld","@id":"http://example.org/a","name":"Alice"}"#;
    let mut contexts = BTreeMap::new();
    contexts.insert(
        "https://example.org/ctx.jsonld".to_string(),
        r#"{"@context":{"name":"http://example.org/name"}}"#.to_string(),
    );
    let options = JsonLdOptions {
        contexts,
        ..JsonLdOptions::default()
    };
    assert_eq!(
        jsonld::canonical_rdf_with(doc, &options).unwrap(),
        SIMPLE_NQUADS
    );
}

#[test]
fn accepts_an_explicit_loader_and_refuses_a_none_answer() {
    let doc = r#"{"@context":"https://example.org/ctx.jsonld","@id":"http://example.org/a","name":"Alice"}"#;
    let options = JsonLdOptions::default();
    let loader = |url: &str| {
        (url == "https://example.org/ctx.jsonld")
            .then(|| r#"{"@context":{"name":"http://example.org/name"}}"#.to_string())
    };
    assert_eq!(
        jsonld::canonical_rdf_with_loader(doc, &options, &loader).unwrap(),
        SIMPLE_NQUADS
    );
    let empty = |_url: &str| None;
    let error = jsonld::canonical_rdf_with_loader(doc, &options, &empty).unwrap_err();
    assert!(matches!(error, Error::JsonLdRemoteContext(_)));
}

#[test]
fn resolves_relative_context_urls_against_the_document_base() {
    let doc = r#"{"@context":"ctx.jsonld","@id":"http://example.org/a","name":"Alice"}"#;
    let mut contexts = BTreeMap::new();
    contexts.insert(
        "https://example.org/dir/ctx.jsonld".to_string(),
        r#"{"@context":{"name":"http://example.org/name"}}"#.to_string(),
    );
    let options = JsonLdOptions {
        contexts,
        document_base: Some("https://example.org/dir/doc.jsonld".to_string()),
        ..JsonLdOptions::default()
    };
    assert_eq!(
        jsonld::canonical_rdf_with(doc, &options).unwrap(),
        SIMPLE_NQUADS
    );
}

#[test]
fn applies_expand_context_before_the_document_context() {
    let doc = r#"{"@id":"http://example.org/a","name":"Alice"}"#;
    let options = JsonLdOptions {
        expand_context: Some(r#"{"@context":{"name":"http://example.org/name"}}"#.to_string()),
        ..JsonLdOptions::default()
    };
    assert_eq!(
        jsonld::canonical_rdf_with(doc, &options).unwrap(),
        SIMPLE_NQUADS
    );
}

#[test]
fn refuses_documents_nested_deeper_than_max_depth() {
    let nested = format!("{}1{}", "[".repeat(12), "]".repeat(12));
    let doc = format!(r#"{{"@context":{{"ex":"http://example.org/"}},"ex:p":{nested}}}"#);
    let options = JsonLdOptions {
        max_depth: 4,
        ..JsonLdOptions::default()
    };
    match jsonld::canonical_rdf_with(&doc, &options).unwrap_err() {
        Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        } => {
            assert_eq!(kind, "jsonld_depth");
            assert_eq!(limit, 4);
            assert!(actual > 4);
        }
        other => panic!("expected SizeLimitExceeded, got {other:?}"),
    }
}

#[test]
fn refuses_documents_past_max_nodes() {
    let doc = r#"{"@context":{"ex":"http://example.org/"},"ex:p":[1,2,3,4,5,6,7,8,9,10]}"#;
    let options = JsonLdOptions {
        max_nodes: 3,
        ..JsonLdOptions::default()
    };
    match jsonld::canonical_rdf_with(doc, &options).unwrap_err() {
        Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        } => {
            assert_eq!(kind, "jsonld_nodes");
            assert_eq!(limit, 3);
            assert_eq!(actual, 4);
        }
        other => panic!("expected SizeLimitExceeded, got {other:?}"),
    }
}

#[test]
fn refuses_documents_producing_more_quads_than_max_quads() {
    let doc = r#"{"@context":{"ex":"http://example.org/"},"@id":"http://example.org/a","ex:p":["one","two","three"]}"#;
    let allowed = JsonLdOptions {
        max_quads: 3,
        ..JsonLdOptions::default()
    };
    assert_eq!(jsonld::expand_with(doc, &allowed).unwrap().quads.len(), 3);
    let options = JsonLdOptions {
        max_quads: 2,
        ..JsonLdOptions::default()
    };
    match jsonld::canonical_rdf_with(doc, &options).unwrap_err() {
        Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        } => {
            assert_eq!(kind, "jsonld_quads");
            assert_eq!(limit, 2);
            assert_eq!(actual, 3);
        }
        other => panic!("expected SizeLimitExceeded, got {other:?}"),
    }
}

#[test]
fn bounds_remote_context_chaining_with_max_context_depth() {
    let cyclic = r#"{"@context":"https://example.org/loop.jsonld"}"#;
    let doc = r#"{"@context":"https://example.org/loop.jsonld"}"#;
    let contexts = BTreeMap::from([(
        "https://example.org/loop.jsonld".to_string(),
        cyclic.to_string(),
    )]);
    let options = JsonLdOptions {
        contexts: contexts.clone(),
        ..JsonLdOptions::default()
    };
    match jsonld::canonical_rdf_with(doc, &options).unwrap_err() {
        Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        } => {
            assert_eq!(kind, "jsonld_context_depth");
            assert_eq!(limit, jsonld::MAX_CONTEXT_DEPTH);
            assert_eq!(actual, jsonld::MAX_CONTEXT_DEPTH + 1);
        }
        other => panic!("expected SizeLimitExceeded, got {other:?}"),
    }
    let options = JsonLdOptions {
        contexts,
        max_context_depth: 2,
        ..JsonLdOptions::default()
    };
    match jsonld::canonical_rdf_with(doc, &options).unwrap_err() {
        Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        } => {
            assert_eq!(kind, "jsonld_context_depth");
            assert_eq!(limit, 2);
            assert_eq!(actual, 3);
        }
        other => panic!("expected SizeLimitExceeded, got {other:?}"),
    }
}

#[test]
fn exports_the_default_limits() {
    assert_eq!(jsonld::MAX_DEPTH, 128);
    assert_eq!(jsonld::MAX_NODES, 1_000_000);
    assert_eq!(jsonld::MAX_QUADS, 1_000_000);
    assert_eq!(jsonld::MAX_CONTEXT_DEPTH, 16);
}

#[test]
fn refuses_malformed_json_and_duplicate_keys() {
    assert!(matches!(
        jsonld::canonical_rdf("{not json").unwrap_err(),
        Error::JsonParse(_)
    ));
    assert!(matches!(
        jsonld::canonical_rdf(r#"{"a": 1, "a": 2}"#).unwrap_err(),
        Error::JsonDuplicateKey(_)
    ));
}

#[test]
fn refuses_invalid_value_objects_keywords_and_type_mappings() {
    let invalid_docs = [
        r#"{"@context":{"ex":"http://example.org/"},"ex:bad":{"@value":"x","@id":"http://example.org/i"}}"#,
        r#"{"@context":{"ex":"http://example.org/"},"ex:bad":{"@value":"x","@language":"en","@type":"http://example.org/t"}}"#,
        r#"{"@context":{"ex":"http://example.org/"},"ex:bad":{"@value":"x","@type":"http://example.org/a b"}}"#,
        r#"{"@context":{"ex":"http://example.org/"},"@id":5}"#,
        r#"{"@context":{"ex":{"@id":"http://example.org/p"},"@type":{}}}"#,
        r#"{"@context":{"@version":1.1,"@vocab":"http://example.org/"},"@included":"string"}"#,
    ];
    for doc in invalid_docs {
        let error = jsonld::canonical_rdf(doc).unwrap_err();
        assert!(
            matches!(error, Error::JsonLd(_)),
            "expected JsonLd error for {doc}, got {error:?}"
        );
    }
}

#[test]
fn refuses_protected_term_redefinition() {
    let doc = r#"{
        "@context": [
            {"@version": 1.1, "@protected": true, "protected": "http://example.org/p"},
            {"protected": "http://example.org/other"}
        ],
        "protected": "x"
    }"#;
    match jsonld::canonical_rdf(doc).unwrap_err() {
        Error::JsonLd(message) => {
            assert!(
                message.contains("protected term redefinition"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected JsonLd error, got {other:?}"),
    }
}

#[test]
fn cbor_ld_hooks_delegate_to_the_cborld_codec() {
    assert!(cbor_ld::available());
    assert!(cbor_ld::SPEC_STATUS.contains("CBOR-LD 1.0"));
    assert!(cbor_ld::SPEC_STATUS.contains("Working Draft"));
    let bytes = cbor_ld::encode("{}").unwrap();
    assert_eq!(
        bytes,
        vec![0xd9, 0xcb, 0x1d, 0x82, 0x01, 0xa0],
        "default entry 1 payload"
    );
    assert_eq!(cbor_ld::decode(&bytes).unwrap(), "{}");
    match cbor_ld::decode(&[0]) {
        Err(Error::CborLd { code, .. }) => assert_eq!(code, "ERR_NON_CBOR_LD_TAG"),
        other => panic!("expected CborLd tag error, got {other:?}"),
    }
    match cbor_ld::encode("123") {
        Err(Error::CborLd { code, .. }) => assert_eq!(code, "ERR_INVALID_DOCUMENT"),
        other => panic!("expected CborLd invalid-document error, got {other:?}"),
    }
}
