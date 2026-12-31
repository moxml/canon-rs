//! JCS conformance vectors (RFC 8785 and OSTERA TS 1000 v1.0) shared with
//! moxml/canon (`spec/fixtures/jcs_vectors/vectors.json`). Both repositories
//! carry byte-identical copies of `vectors.json` and `PROVENANCE.txt`; every
//! vector must produce the same canonical bytes and refusal kind as the
//! Ruby `Canon::Json::JCS` implementation.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use canon_rs::{jcs_canonicalize, jcs_serialize, Error, JsonNumber, JsonValue};
use serde_json::Value;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/jcs_vectors")
}

fn load_fixture() -> Value {
    let path = fixture_dir().join("vectors.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read fixture {}: {error}", path.display()));
    serde_json::from_str(&raw).expect("vectors.json is valid JSON")
}

fn cases(fixture: &Value) -> &[Value] {
    fixture["cases"]
        .as_array()
        .expect("vectors.json carries a cases array")
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0, "hex length must be even: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex byte"))
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn fixture_has_provenance_and_unique_ids() {
    let fixture = load_fixture();
    assert_eq!(fixture["schema"], "canon-jcs-vectors/1");

    let provenance_path = fixture_dir().join("PROVENANCE.txt");
    let provenance = fs::read_to_string(&provenance_path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", provenance_path.display()));
    for token in ["RFC 8785", "OSTERA TS 1000", "2026-12-30"] {
        assert!(
            provenance.contains(token),
            "PROVENANCE.txt must cite {token:?}"
        );
    }
    let pdf_sha512 = fixture["provenance"]["oster_ts_1000"]["pdf_sha512"]
        .as_str()
        .expect("OSTERA PDF SHA-512 recorded");
    assert!(
        provenance.contains(pdf_sha512),
        "PROVENANCE.txt must record the verified OSTERA PDF SHA-512"
    );
    assert_eq!(pdf_sha512.len(), 128, "SHA-512 hex length");

    let mut ids: Vec<&str> = cases(&fixture)
        .iter()
        .map(|case| case["id"].as_str().expect("case id"))
        .collect();
    let total = ids.len();
    assert!(total >= 80, "expected the full vector set, found {total}");
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), total, "case ids must be unique");
}

#[test]
fn fixture_covers_every_kind_and_refusal_kind() {
    let fixture = load_fixture();
    let mut kinds = BTreeSet::new();
    let mut error_kinds = BTreeSet::new();
    for case in cases(&fixture) {
        kinds.insert(case["kind"].as_str().unwrap().to_string());
        if let Some(kind) = case["error_kind"].as_str() {
            error_kinds.insert(kind.to_string());
        }
        assert!(case["spec"].is_string(), "case {} has spec", case["id"]);
        assert!(case["source"].is_string(), "case {} has source", case["id"]);
    }
    assert_eq!(
        kinds,
        BTreeSet::from([
            "canonicalize".to_string(),
            "canonicalize_number".to_string(),
            "refuse_bytes".to_string(),
            "refuse_json".to_string(),
            "refuse_number".to_string(),
        ])
    );
    assert_eq!(
        error_kinds,
        BTreeSet::from([
            "duplicate_key".to_string(),
            "integer_out_of_range".to_string(),
            "invalid_utf8".to_string(),
            "lone_surrogate".to_string(),
            "non_finite".to_string(),
        ])
    );
}

#[test]
fn canonicalize_vectors_match_expected_bytes() {
    let fixture = load_fixture();
    // Canonical outputs whose integer-shaped literal lies beyond ±2^53
    // are valid JCS serializations of IEEE 754 doubles but re-parse as
    // JSON integer text beyond the strict I-JSON exact-integer range, so
    // canon refuses the re-parse (see PROVENANCE.txt). These are the only
    // non-idempotent rows.
    let integer_reparse = ["exponent-threshold-1e20-fixed", "number-ecmascript-array"];
    let mut count = 0;
    for case in cases(&fixture) {
        if case["kind"] != "canonicalize" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let actual =
            jcs_canonicalize(input).unwrap_or_else(|error| panic!("{id}: JCS failed: {error}"));
        assert_eq!(actual, expected, "{id}: canonical form");
        if let Some(hex) = case["expected_hex"].as_str() {
            assert_eq!(to_hex(actual.as_bytes()), hex, "{id}: expected_hex");
        }
        if integer_reparse.contains(&id) {
            let error = jcs_canonicalize(&actual)
                .expect_err("re-parse must be refused by the strict integer rule");
            assert!(
                matches!(error, Error::JcsIntegerOutOfRange(_)),
                "{id}: expected JcsIntegerOutOfRange, got {error:?}"
            );
        } else {
            assert_eq!(
                jcs_canonicalize(&actual).unwrap(),
                actual,
                "{id}: fixed point"
            );
        }
        count += 1;
    }
    assert!(count >= 25, "canonicalize vector count {count}");
}

#[test]
fn number_vectors_match_ecmascript_serialization() {
    let fixture = load_fixture();
    let mut count = 0;
    for case in cases(&fixture) {
        if case["kind"] != "canonicalize_number" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        let bits = u64::from_str_radix(case["bits"].as_str().unwrap(), 16).unwrap();
        let expected = case["expected"].as_str().unwrap();
        let actual = jcs_serialize(&JsonValue::Number(JsonNumber::Float(f64::from_bits(bits))))
            .unwrap_or_else(|error| panic!("{id}: serialization failed: {error}"));
        assert_eq!(actual, expected, "{id} ({bits:016x})");
        count += 1;
    }
    assert!(count >= 30, "number vector count {count}");

    // OSTERA Annex A 4430000000000000 serializes to an integer-shaped
    // decimal beyond ±2^53; as JSON integer text it is refused.
    let two_pow_68 = f64::from_bits(0x4430_0000_0000_0000);
    assert_eq!(
        jcs_serialize(&JsonValue::Number(JsonNumber::Float(two_pow_68))).unwrap(),
        "295147905179352830000"
    );
    let error = jcs_canonicalize("295147905179352830000")
        .expect_err("strict integer rule refuses integer text beyond 2^53");
    assert!(matches!(error, Error::JcsIntegerOutOfRange(_)), "{error:?}");
}

#[test]
fn refuse_json_vectors_are_typed_refusals() {
    let fixture = load_fixture();
    let mut seen = BTreeSet::new();
    for case in cases(&fixture) {
        if case["kind"] != "refuse_json" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected_kind = case["error_kind"].as_str().unwrap();
        let error = jcs_canonicalize(input).expect_err(&format!("{id}: expected refusal"));
        let actual_kind = match error {
            Error::JsonDuplicateKey(_) => "duplicate_key",
            Error::JsonParse(_) => "lone_surrogate",
            Error::JcsNonFiniteNumber => "non_finite",
            Error::JcsIntegerOutOfRange(_) => "integer_out_of_range",
            other => panic!("{id}: unexpected error variant {other:?}"),
        };
        assert_eq!(actual_kind, expected_kind, "{id}: refusal kind");
        seen.insert(actual_kind.to_string());
    }
    assert_eq!(
        seen,
        BTreeSet::from([
            "duplicate_key".to_string(),
            "integer_out_of_range".to_string(),
            "lone_surrogate".to_string(),
            "non_finite".to_string(),
        ])
    );
}

#[test]
fn refuse_number_vectors_are_non_finite() {
    let fixture = load_fixture();
    let mut count = 0;
    for case in cases(&fixture) {
        if case["kind"] != "refuse_number" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        let bits = u64::from_str_radix(case["bits"].as_str().unwrap(), 16).unwrap();
        assert_eq!(case["error_kind"], "non_finite", "{id}: kind");
        let error = jcs_serialize(&JsonValue::Number(JsonNumber::Float(f64::from_bits(bits))))
            .expect_err(&format!("{id}: expected non-finite refusal"));
        assert!(
            matches!(error, Error::JcsNonFiniteNumber),
            "{id}: expected JcsNonFiniteNumber, got {error:?}"
        );
        count += 1;
    }
    assert!(count >= 4, "refuse_number vector count {count}");
}

#[test]
fn refuse_bytes_vectors_are_invalid_utf8_at_the_str_boundary() {
    // `jcs_canonicalize` takes `&str`: valid UTF-8 by construction, so an
    // invalid UTF-8 byte sequence cannot cross the Rust API boundary — the
    // refusal is the UTF-8 validity check itself. The byte-oriented
    // bindings (canon-py `bytes`, Ruby `String`) refuse inside JCS.
    let fixture = load_fixture();
    let mut count = 0;
    for case in cases(&fixture) {
        if case["kind"] != "refuse_bytes" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        assert_eq!(case["error_kind"], "invalid_utf8", "{id}: kind");
        let bytes = from_hex(case["input_hex"].as_str().unwrap());
        assert!(
            std::str::from_utf8(&bytes).is_err(),
            "{id}: fixture bytes must be invalid UTF-8"
        );
        assert!(
            String::from_utf8(bytes).is_err(),
            "{id}: String::from_utf8 must refuse the bytes"
        );
        count += 1;
    }
    assert!(count >= 6, "refuse_bytes vector count {count}");
}
