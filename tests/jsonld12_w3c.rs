//! Optional full W3C JSON-LD 1.2 draft `toRdf` suite runner.
//!
//! This test is skipped unless `CANON_JSONLD12_W3C_TESTS` points at a
//! `tests/` directory of a W3C JSON-LD test-suite checkout that
//! includes the JSON-LD 1.2 draft rows (for example a `w3c/json-ld-api`
//! checkout on `prepare-json-ld12` or `main`, with the December 2026
//! draft PR rows from w3c/json-ld-api#770, #585, #720 and #721 merged
//! in; those draft rows are the subset vendored at
//! `tests/fixtures/jsonld12/`). It extends the pinned regression gate
//! in `tests/jsonld12.rs` to the whole suite, mirroring the 1.1 runner
//! in `tests/jsonld_w3c.rs`.
//!
//! The filters mirror `tests/jsonld_w3c.rs`:
//!
//! * tests with `specVersion: "json-ld-1.0"` or
//!   `processingMode: "json-ld-1.0"` are skipped (the JSON-LD 1.0
//!   processing mode is out of scope);
//! * `produceGeneralizedRdf` tests are skipped (generalised RDF is out
//!   of scope);
//! * `PositiveSyntaxTest` entries are skipped (they exercise
//!   expansion syntax only, without an expected RDF dataset).
//!
//! Every other `PositiveEvaluationTest` must produce canonical N-Quads
//! identical to the RDFC-1.0 canonical form of its expected output, and
//! every `NegativeEvaluationTest` must raise an error — except the four
//! ledgered `graph_container_array` draft rows (`#t0200`-`#t0203`),
//! whose recorded divergence is pinned by `tests/jsonld12.rs` and the
//! ledger in `tests/fixtures/jsonld12/PROVENANCE.md`: they must keep
//! producing the documented blank-node aggregation (a stale ledger
//! entry, or a ledgered row drifting to a different failure, fails the
//! run).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use canon_rs::jsonld::JsonLdOptions;
use canon_rs::{rdfc, Error};
use serde_json::Value;

const BASE_IRI: &str = "https://w3c.github.io/json-ld-api/tests/";

const GRAPH_CONTAINER_ARRAY_LEDGER_IDS: [&str; 4] = ["#t0200", "#t0201", "#t0202", "#t0203"];
const GRAPH_CONTAINER_ARRAY_DIVERGENCE: &str =
    "<ex:outer> <ex:p> _:c14n0 .\n<ex:outer> <ex:p> _:c14n1 .\n";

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
                let text = fs::read_to_string(&path).expect("context fixture readable");
                contexts.insert(format!("{BASE_IRI}{relative}"), text);
            }
        }
    }
}

fn canonicalize_expected(raw: &str) -> String {
    if raw.trim().is_empty() {
        String::new()
    } else {
        rdfc::canonicalize(raw).expect("expected N-Quads is valid")
    }
}

#[test]
fn w3c_jsonld12_draft_to_rdf_suite() {
    let Ok(tests_dir) = std::env::var("CANON_JSONLD12_W3C_TESTS") else {
        eprintln!("CANON_JSONLD12_W3C_TESTS unset; skipping the optional W3C 1.2 draft suite run");
        return;
    };
    let tests_dir = PathBuf::from(tests_dir);
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(tests_dir.join("toRdf-manifest.jsonld")).expect("manifest readable"),
    )
    .expect("manifest is JSON");
    let mut contexts = BTreeMap::new();
    collect_contexts(&tests_dir.join("toRdf"), &tests_dir, &mut contexts);

    let mut pass = 0usize;
    let mut ledgered = 0usize;
    let mut present_ledgered = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut skipped = 0usize;
    for test in manifest["sequence"].as_array().expect("sequence array") {
        let id = test["@id"].as_str().unwrap_or("");
        let types: Vec<&str> = test["@type"]
            .as_array()
            .map(|items| items.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let positive = types.contains(&"jld:PositiveEvaluationTest");
        let negative = types.contains(&"jld:NegativeEvaluationTest");
        let option = &test["option"];
        if option["processingMode"] == "json-ld-1.0"
            || option["specVersion"] == "json-ld-1.0"
            || option["produceGeneralizedRdf"] == true
            || types.contains(&"jld:PositiveSyntaxTest")
        {
            skipped += 1;
            continue;
        }
        if !positive && !negative {
            skipped += 1;
            continue;
        }
        let is_ledgered = GRAPH_CONTAINER_ARRAY_LEDGER_IDS.contains(&id);
        if is_ledgered {
            present_ledgered += 1;
        }
        let input_rel = test["input"].as_str().expect("input path");
        let input = fs::read_to_string(tests_dir.join(input_rel)).expect("input readable");
        let base = option["base"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("{BASE_IRI}{input_rel}"));
        let mut options = JsonLdOptions {
            contexts: contexts.clone(),
            document_base: Some(base),
            ..JsonLdOptions::default()
        };
        match option["rdfDirection"].as_str() {
            Some("i18n-datatype") => {
                options.rdf_direction = canon_rs::jsonld::RdfDirection::I18nDatatype;
            }
            Some("compound-literal") => {
                options.rdf_direction = canon_rs::jsonld::RdfDirection::CompoundLiteral;
            }
            _ => {}
        }
        if let Some(expand_context) = option["expandContext"].as_str() {
            options.expand_context = Some(
                fs::read_to_string(tests_dir.join(expand_context)).expect("expandContext readable"),
            );
        }

        if positive {
            let expect_rel = test["expect"].as_str().expect("expect path");
            let expected_raw =
                fs::read_to_string(tests_dir.join(expect_rel)).expect("expected readable");
            let expected = canonicalize_expected(&expected_raw);
            match canon_rs::jsonld::canonical_rdf_with(&input, &options) {
                Ok(actual)
                    if is_ledgered
                        && expected.is_empty()
                        && actual == GRAPH_CONTAINER_ARRAY_DIVERGENCE =>
                {
                    ledgered += 1;
                }
                Ok(actual) if !is_ledgered && actual == expected => pass += 1,
                Ok(actual) if is_ledgered => failures.push(format!(
                    "{id} {}: ledgered graph_container_array divergence changed; expected \
                     {GRAPH_CONTAINER_ARRAY_DIVERGENCE:?} (draft expects {expected:?}), got {actual:?}",
                    test["name"].as_str().unwrap_or("")
                )),
                Ok(actual) => failures.push(format!(
                    "{id} {}: mismatch\n--- expected\n{expected}--- actual\n{actual}",
                    test["name"].as_str().unwrap_or("")
                )),
                Err(error) => failures.push(format!(
                    "{id} {}: {error}",
                    test["name"].as_str().unwrap_or("")
                )),
            }
        } else {
            match canon_rs::jsonld::canonical_rdf_with(&input, &options) {
                Err(Error::JsonLd(_))
                | Err(Error::JsonLdRemoteContext(_))
                | Err(Error::SizeLimitExceeded { .. })
                | Err(Error::JsonParse(_))
                | Err(Error::JsonDuplicateKey(_)) => pass += 1,
                Err(other) => failures.push(format!(
                    "{id} {}: unexpected error {other}",
                    test["name"].as_str().unwrap_or("")
                )),
                Ok(actual) => failures.push(format!(
                    "{id} {}: expected error {}, produced:\n{actual}",
                    test["name"].as_str().unwrap_or(""),
                    test["expectErrorCode"].as_str().unwrap_or("")
                )),
            }
        }
    }

    eprintln!(
        "W3C JSON-LD 1.2 draft toRdf suite: pass={pass} ledgered={ledgered} fail={} skip={skipped}",
        failures.len()
    );
    for failure in failures.iter() {
        eprintln!("FAIL {failure}");
    }
    assert!(
        failures.is_empty(),
        "{} W3C JSON-LD 1.2 draft toRdf tests failed",
        failures.len()
    );
    assert_eq!(
        ledgered, present_ledgered,
        "every present graph_container_array draft row must reproduce its ledgered divergence"
    );
}
