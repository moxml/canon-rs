//! Self-contained conformance tests against goldens generated from the
//! Ruby `canon` gem and its spec fixtures. No Ruby runtime is needed.

use std::fs;
use std::path::PathBuf;

use canon_rs::patch::{self, GeneratedPatch};
use canon_rs::{
    canonical_bytes, canonical_digest, canonical_form, canonical_form_with,
    canonicalize_exclusive_with, canonicalize_io, canonicalize_subset, cbor_canonical_digest,
    cbor_canonical_form, compare, diff_with_profile, digest_io, equivalent,
    equivalent_with_profile, jcs_canonicalize, jcs_serialize, rdfc_canonical_digest,
    rdfc_canonicalize, ruby_canonical_digest, ruby_canonical_form, semantic_diff_json_with_options,
    toml_canonical_digest, toml_canonical_form, AttributeOrder, AttributeValues,
    CanonicalizeOptions, CommentsBehavior, CompareOptions, CustomMatchOptions, DiffCode, DiffValue,
    Dimension, Error, ExclusiveC14nOptions, Format, JsonNumber, JsonValue, Profile,
    SemanticDiffOptions, TextBehavior, XmlMatchOptions,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fixture_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(relative)
}

fn read_fixture(relative: &str) -> String {
    fs::read_to_string(fixture_path(relative))
        .unwrap_or_else(|error| panic!("cannot read fixture {relative}: {error}"))
}

fn goldens() -> Value {
    let raw = read_fixture("conformance.json");
    serde_json::from_str(&raw).expect("conformance.json is valid JSON")
}

fn profile_from(name: &str) -> Profile {
    match name {
        "default" => Profile::Default,
        "strict" => Profile::Strict,
        "rendered" => Profile::Rendered,
        "spec_friendly" => Profile::SpecFriendly,
        "content_only" => Profile::ContentOnly,
        other => panic!("unknown profile {other}"),
    }
}

fn patch_format(name: &str) -> Format {
    match name {
        "json" => Format::Json,
        "yaml" => Format::Yaml,
        "xml" => Format::Xml,
        other => panic!("unknown patch format {other}"),
    }
}

fn assert_patch_error(error: &Error, kind: Option<&str>, expected: &str, label: &str) {
    match kind {
        Some("unrepresentable") => assert!(
            matches!(error, Error::PatchUnrepresentable(_)),
            "{label}: unexpected error variant {error:?}"
        ),
        _ => assert!(
            matches!(error, Error::PatchError { .. }),
            "{label}: unexpected error variant {error:?}"
        ),
    }
    let message = error.to_string();
    assert!(
        message.contains(expected),
        "{label}: error message {message:?} lacks {expected:?}"
    );
}

#[test]
fn xml_c14n_goldens_match_ruby_canon() {
    let gold = goldens();
    for (name, case) in gold["xml_c14n"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        let with_comments = case["with_comments"].as_bool().unwrap_or(false);
        let options = CanonicalizeOptions { with_comments };

        if case.get("error").is_some() || case["canonical"].is_object() {
            let error = canonical_form_with(Format::Xml, input, &options)
                .expect_err("expected canonicalization error");
            assert!(
                matches!(error, Error::XmlRelativeNamespaceUri(_)),
                "{name}: unexpected error variant {error:?}"
            );
            continue;
        }

        let expected = case["canonical"].as_str().unwrap();
        let actual = canonical_form_with(Format::Xml, input, &options)
            .unwrap_or_else(|error| panic!("{name}: canonicalization failed: {error}"));
        assert_eq!(actual, expected, "{name}: canonical form");

        if let Some(digest) = case["digest"].as_str() {
            let actual_digest = canonical_digest(Format::Xml, input)
                .unwrap_or_else(|error| panic!("{name}: digest failed: {error}"));
            assert_eq!(actual_digest, digest, "{name}: canonical digest");
        }
    }
}

#[test]
fn xml_excl_c14n_goldens_match_ruby_canon() {
    let gold = goldens();
    for (name, case) in gold["xml_excl_c14n"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        let options = ExclusiveC14nOptions {
            with_comments: case["with_comments"].as_bool().unwrap_or(false),
            inclusive_ns_prefixes: case["inclusive_ns_prefixes"]
                .as_array()
                .map(|prefixes| {
                    prefixes
                        .iter()
                        .map(|prefix| prefix.as_str().unwrap().to_string())
                        .collect()
                })
                .unwrap_or_default(),
            xpath: case["xpath"].as_str().map(str::to_string),
        };
        if case.get("error").is_some() {
            let error = canonicalize_exclusive_with(input, &options)
                .expect_err("expected exclusive C14N refusal");
            assert!(
                matches!(error, Error::XmlRelativeNamespaceUri(_) | Error::C14n(_)),
                "{name}: unexpected error variant {error:?}"
            );
            continue;
        }
        let expected = case["canonical"].as_str().unwrap();
        let actual = canonicalize_exclusive_with(input, &options)
            .unwrap_or_else(|error| panic!("{name}: exclusive C14N failed: {error}"));
        assert_eq!(actual, expected, "{name}: exclusive C14N");
    }
}

#[test]
fn xml_c14n_subset_goldens_match_ruby_canon() {
    let gold = goldens();
    for (name, case) in gold["xml_c14n_subset"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        let xpath = case["xpath"].as_str().unwrap();
        let with_comments = case["with_comments"].as_bool().unwrap_or(false);
        if case.get("error").is_some() {
            let error = canonicalize_subset(input, xpath, with_comments)
                .expect_err("expected subset C14N refusal");
            assert!(
                matches!(error, Error::XmlRelativeNamespaceUri(_) | Error::C14n(_)),
                "{name}: unexpected error variant {error:?}"
            );
            continue;
        }
        let expected = case["canonical"].as_str().unwrap();
        let actual = canonicalize_subset(input, xpath, with_comments)
            .unwrap_or_else(|error| panic!("{name}: subset C14N failed: {error}"));
        assert_eq!(actual, expected, "{name}: subset C14N");
    }
}

#[test]
fn digest_stability_pins_match_ruby_canon() {
    let gold = goldens();
    for (format_name, case) in gold["digest_stability"].as_object().unwrap() {
        let doc = case["doc"].as_str().unwrap();
        let expected = case["digest"].as_str().unwrap();
        let (format, actual) = match format_name.as_str() {
            "xml" => (Format::Xml, canonical_digest(Format::Xml, doc).unwrap()),
            "yaml" => (Format::Yaml, canonical_digest(Format::Yaml, doc).unwrap()),
            "json" => (
                Format::Json,
                ruby_canonical_digest(Format::Json, doc).unwrap(),
            ),
            other => panic!("unexpected format {other}"),
        };
        assert_eq!(actual, expected, "{format_name}: pinned digest");

        let form = if format == Format::Json {
            ruby_canonical_form(format, doc).unwrap()
        } else {
            canonical_form(format, doc).unwrap()
        };
        let digest_of_form = if format == Format::Json {
            ruby_canonical_digest(format, &form).unwrap()
        } else {
            canonical_digest(format, &form).unwrap()
        };
        assert_eq!(digest_of_form, expected, "{format_name}: fixed point");
    }

    let json_doc =
        "{\"library\":{\"books\":[{\"title\":\"Alpha\",\"author\":\"Zed\"},{\"title\":\"Beta\"}]}}";
    assert_eq!(
        canonical_form(Format::Json, json_doc).unwrap(),
        "{\"library\":{\"books\":[{\"author\":\"Zed\",\"title\":\"Alpha\"},{\"title\":\"Beta\"}]}}"
    );
    assert_eq!(
        canonical_digest(Format::Json, json_doc).unwrap(),
        "fd7a0dcca841e115f645ba53643df11a8245f8bc1209a9277d2b8012a39ab7c7"
    );
}

#[test]
fn digests_match_ruby_canon() {
    let gold = goldens();
    for (name, case) in gold["digests"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        let expected = case["digest"].as_str().unwrap();
        let format = match case["format"].as_str().unwrap() {
            "xml" => Format::Xml,
            "json" => Format::Json,
            "yaml" => Format::Yaml,
            "html" => Format::Html,
            other => panic!("{name}: unexpected format {other}"),
        };
        let actual = if case["lane"].as_str() == Some("jcs") {
            canonical_digest(Format::Json, input)
        } else {
            ruby_canonical_digest(format, input)
        }
        .unwrap_or_else(|error| panic!("{name}: digest failed: {error}"));
        assert_eq!(actual, expected, "{name}: canonical digest");
    }
}

/// The streaming digest section (moxml/canon-rs#18): every
/// `streaming_digests` row is re-derived with the released Ruby canon
/// gem's `Canon::Digest.digest_io` (the `jcs` lane for JSON) in
/// `scripts/cross_runtime_identity.rb` and asserted here through the
/// chunked Rust lane — the identity gate's Rust leg runs this test
/// target.
#[test]
fn streaming_digest_goldens_match_ruby_canon() {
    let gold = goldens();
    let rows = gold["streaming_digests"].as_object().unwrap();
    assert!(rows.len() >= 60, "streaming_digests corpus shrank");
    for (name, case) in rows {
        let input = case["input"].as_str().unwrap();
        let format = match case["format"].as_str().unwrap() {
            "xml" => Format::Xml,
            "json" => Format::Json,
            "yaml" => Format::Yaml,
            "html" => Format::Html,
            other => panic!("{name}: unexpected format {other}"),
        };
        let expected = case["digest"].as_str().unwrap();
        let actual = digest_io(std::io::Cursor::new(input.as_bytes()), format)
            .unwrap_or_else(|error| panic!("{name}: streaming digest failed: {error}"));
        assert_eq!(actual, expected, "{name}: streaming digest");

        let mut out = Vec::new();
        canonicalize_io(std::io::Cursor::new(input.as_bytes()), &mut out, format)
            .unwrap_or_else(|error| panic!("{name}: canonicalize_io failed: {error}"));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            canonical_form(format, input).unwrap(),
            "{name}: streaming canonical form"
        );
    }
}

fn hex_bytes(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "hex length is even: {text}");
    (0..text.len() / 2)
        .map(|index| {
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
                .unwrap_or_else(|_| panic!("invalid hex in {text}"))
        })
        .collect()
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The deterministic CBOR identity section (RFC 8949 Section 4.2.1):
/// JSON has no byte strings, so every row carries hex-encoded
/// `input_hex` and `canonical_hex` plus the SHA-256 hex `digest` of the
/// canonical bytes. The rows are re-derived with the released Ruby canon
/// gem in `scripts/cross_runtime_identity.rb` and asserted here through
/// the crate-root CBOR surface.
#[test]
fn cbor_canonical_goldens_match_ruby_canon() {
    let gold = goldens();
    let rows = gold["cbor_canonical"].as_object().unwrap();
    assert!(rows.len() >= 12, "cbor_canonical corpus shrank");
    for (name, case) in rows {
        let input = hex_bytes(case["input_hex"].as_str().unwrap());
        let expected_hex = case["canonical_hex"].as_str().unwrap();
        let expected_digest = case["digest"].as_str().unwrap();
        let canonical = cbor_canonical_form(&input)
            .unwrap_or_else(|error| panic!("{name}: CBOR canonicalization failed: {error}"));
        assert_eq!(
            hex_string(&canonical),
            expected_hex,
            "{name}: canonical CBOR bytes"
        );
        let digest = cbor_canonical_digest(&input)
            .unwrap_or_else(|error| panic!("{name}: CBOR digest failed: {error}"));
        assert_eq!(digest, expected_digest, "{name}: CBOR canonical digest");
        assert_eq!(
            sha256_hex(&canonical),
            expected_digest,
            "{name}: digest is SHA-256 of the canonical bytes"
        );
        assert_eq!(
            cbor_canonical_form(&canonical).unwrap(),
            canonical,
            "{name}: canonical CBOR is a fixed point"
        );
    }
}

/// The RDFC-1.0 identity section: every row carries UTF-8 N-Quads
/// `input`, canonical N-Quads `canonical` and the SHA-256 hex `digest`
/// of the canonical bytes; `error` rows (the W3C poison-clique negative
/// test) must be refused. Re-derived with the released Ruby canon gem
/// in `scripts/cross_runtime_identity.rb`.
#[test]
fn rdfc_canonical_goldens_match_ruby_canon() {
    let gold = goldens();
    let rows = gold["rdfc_canonical"].as_object().unwrap();
    assert!(rows.len() >= 8, "rdfc_canonical corpus shrank");
    for (name, case) in rows {
        let input = case["input"].as_str().unwrap();
        if case.get("error").is_some() {
            let error = rdfc_canonicalize(input).expect_err("expected RDFC refusal");
            assert!(
                matches!(error, Error::Rdfc(_)),
                "{name}: unexpected error variant {error:?}"
            );
            continue;
        }
        let expected = case["canonical"].as_str().unwrap();
        let expected_digest = case["digest"].as_str().unwrap();
        let canonical = rdfc_canonicalize(input)
            .unwrap_or_else(|error| panic!("{name}: RDFC canonicalization failed: {error}"));
        assert_eq!(canonical, expected, "{name}: canonical N-Quads");
        let digest = rdfc_canonical_digest(input)
            .unwrap_or_else(|error| panic!("{name}: RDFC digest failed: {error}"));
        assert_eq!(digest, expected_digest, "{name}: RDFC canonical digest");
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            expected_digest,
            "{name}: digest is SHA-256 of the canonical N-Quads"
        );
        assert_eq!(
            rdfc_canonicalize(&canonical).unwrap(),
            canonical,
            "{name}: canonical N-Quads are a fixed point"
        );
    }
}

/// The TOML identity section (moxml/canon#444): every row carries a
/// TOML `input`, canonical TOML `canonical` and the SHA-256 hex
/// `digest` of the canonical bytes; `error` rows must be refused with
/// a typed parse error. Re-derived with `Canon::Toml` in
/// `scripts/cross_runtime_identity.rb`.
#[test]
fn toml_canonical_goldens_match_ruby_canon() {
    let gold = goldens();
    let rows = gold["toml_canonical"].as_object().unwrap();
    assert!(rows.len() >= 10, "toml_canonical corpus shrank");
    for (name, case) in rows {
        let input = case["input"].as_str().unwrap();
        if case.get("error").is_some() {
            let error = toml_canonical_form(input).expect_err("expected TOML refusal");
            assert!(
                matches!(error, Error::TomlParse(_)),
                "{name}: unexpected error variant {error:?}"
            );
            continue;
        }
        let expected = case["canonical"].as_str().unwrap();
        let expected_digest = case["digest"].as_str().unwrap();
        let canonical = toml_canonical_form(input)
            .unwrap_or_else(|error| panic!("{name}: TOML canonicalization failed: {error}"));
        assert_eq!(canonical, expected, "{name}: canonical TOML");
        let digest = toml_canonical_digest(input)
            .unwrap_or_else(|error| panic!("{name}: TOML digest failed: {error}"));
        assert_eq!(digest, expected_digest, "{name}: TOML canonical digest");
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            expected_digest,
            "{name}: digest is SHA-256 of the canonical TOML"
        );
        assert_eq!(
            toml_canonical_form(&canonical).unwrap(),
            canonical,
            "{name}: canonical TOML is a fixed point"
        );
    }
}

#[test]
fn jcs_goldens_match_ruby_canon() {
    let gold = goldens();
    for (name, case) in gold["jcs"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        if let Some(expected) = case["canonical"].as_str() {
            let actual = jcs_canonicalize(input)
                .unwrap_or_else(|error| panic!("{name}: JCS failed: {error}"));
            assert_eq!(actual, expected, "{name}: JCS form");
        } else {
            assert!(
                jcs_canonicalize(input).is_err(),
                "{name}: expected JCS refusal"
            );
        }
    }

    // Idempotence across the Ruby JCS spec's idempotence corpus.
    for doc in [
        "{\"a\":1,\"b\":[true,null],\"c\":{\"d\":\"e\"}}",
        "[1e21,1e-7]",
        "[1,2,3]",
        "{}",
        "[]",
        "{\"unicode\":\"héllo 日本語 ✓\",\"astral\":\"😀\"}",
    ] {
        let once = jcs_canonicalize(doc).unwrap();
        assert_eq!(jcs_canonicalize(&once).unwrap(), once, "idempotence: {doc}");
    }
}

#[test]
fn jcs_refusals_are_typed() {
    let duplicate = jcs_canonicalize("{\"a\":1,\"a\":2}").unwrap_err();
    assert!(matches!(duplicate, Error::JsonDuplicateKey(ref key) if key == "a"));

    let lone_surrogate = jcs_canonicalize("[\"\\ud800\"]").unwrap_err();
    assert!(matches!(lone_surrogate, Error::JsonParse(_)));

    let big_int = jcs_canonicalize("[9007199254740993]").unwrap_err();
    assert!(matches!(big_int, Error::JcsIntegerOutOfRange(_)));

    let infinite = jcs_serialize(&JsonValue::Number(JsonNumber::Float(f64::INFINITY))).unwrap_err();
    assert!(matches!(infinite, Error::JcsNonFiniteNumber));

    let nan = jcs_serialize(&JsonValue::Number(JsonNumber::Float(f64::NAN))).unwrap_err();
    assert!(matches!(nan, Error::JcsNonFiniteNumber));

    let at_limit = jcs_canonicalize("[9007199254740992]").unwrap();
    assert_eq!(at_limit, "[9007199254740992]");

    // -0.0 serializes as 0 per RFC 8785.
    assert_eq!(jcs_canonicalize("[-0.0]").unwrap(), "[0]");
}

#[test]
fn json_formatter_goldens_match_ruby_canon() {
    let gold = goldens();
    for (name, case) in gold["json_formatter"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        if let Some(expected) = case["form"].as_str() {
            let actual = ruby_canonical_form(Format::Json, input)
                .unwrap_or_else(|error| panic!("{name}: formatter failed: {error}"));
            assert_eq!(actual, expected, "{name}: Ruby formatter form");
        }
        if let Some(expected) = case["digest"].as_str() {
            let actual = ruby_canonical_digest(Format::Json, input)
                .unwrap_or_else(|error| panic!("{name}: formatter digest failed: {error}"));
            assert_eq!(actual, expected, "{name}: Ruby formatter digest");
        }
    }

    let error = ruby_canonical_form(Format::Json, "[1e400]").unwrap_err();
    assert!(matches!(error, Error::JsonNumberOutOfRange(_)));
    let malformed = ruby_canonical_form(Format::Json, "{").unwrap_err();
    assert!(matches!(malformed, Error::JsonParse(_)));
}

#[test]
fn yaml_canonical_goldens_match_ruby_canon() {
    let gold = goldens();
    for (name, case) in gold["yaml_canon"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        if case.get("error").is_some() || case["form"].is_object() {
            assert!(
                canonical_form(Format::Yaml, input).is_err(),
                "{name}: expected YAML canonicalization error"
            );
            continue;
        }
        let form = case["form"].as_str().unwrap();
        let actual = canonical_form(Format::Yaml, input)
            .unwrap_or_else(|error| panic!("{name}: YAML canonicalization failed: {error}"));
        assert_eq!(actual, form, "{name}: canonical YAML form");
        if name != "hetero-keys" {
            assert_eq!(
                canonical_form(Format::Yaml, &actual).unwrap(),
                actual,
                "{name}: canonical YAML is a fixed point"
            );
        }
        let digest = case["digest"].as_str().unwrap();
        assert_eq!(
            canonical_digest(Format::Yaml, input).unwrap(),
            digest,
            "{name}: canonical YAML digest"
        );
    }

    let unsupported = canonical_form(Format::Yaml, "t: 2020-01-02T03:04:05Z\n").unwrap_err();
    assert!(matches!(unsupported, Error::YamlUnsupported(_)));
    let malformed = canonical_form(Format::Yaml, "a: [1, 2\n").unwrap_err();
    assert!(matches!(malformed, Error::YamlParse(_)));
}

#[test]
fn equivalence_goldens_match_ruby_canon() {
    let gold = goldens();
    for (section, format) in [
        ("xml_equivalence", Format::Xml),
        ("yaml_equivalence", Format::Yaml),
        ("json_equivalence", Format::Json),
    ] {
        for (name, case) in gold[section].as_object().unwrap() {
            let first = case["a"].as_str().unwrap();
            let second = case["b"].as_str().unwrap();
            for (profile_name, expected) in case["results"].as_object().unwrap() {
                let profile = profile_from(profile_name);
                let actual = equivalent_with_profile(format, first, second, profile);
                if let Some(want) = expected.as_bool() {
                    let actual = actual
                        .unwrap_or_else(|error| panic!("{section}/{name}/{profile_name}: {error}"));
                    assert_eq!(actual, want, "{section}/{name}/{profile_name}: equivalence");
                } else {
                    assert!(
                        actual.is_err(),
                        "{section}/{name}/{profile_name}: expected error"
                    );
                }
            }
        }
    }
}

fn diff_pairs(result: &canon_rs::ComparisonResult) -> Vec<(String, String)> {
    result
        .differences
        .iter()
        .map(|difference| {
            (
                difference.path.clone(),
                difference.code.as_str().to_string(),
            )
        })
        .collect()
}

#[test]
fn structured_diff_goldens_match_ruby_canon() {
    let gold = goldens();
    for (section, format) in [("json_diffs", Format::Json), ("yaml_diffs", Format::Yaml)] {
        for (name, case) in gold[section].as_object().unwrap() {
            let first = case["a"].as_str().unwrap();
            let second = case["b"].as_str().unwrap();
            let profile = profile_from(case["profile"].as_str().unwrap());
            let expected_equivalent = case["equivalent"].as_bool().unwrap();
            let expected_differences: Vec<(String, String)> = case["differences"]
                .as_array()
                .unwrap()
                .iter()
                .map(|difference| {
                    (
                        difference["path"].as_str().unwrap_or("").to_string(),
                        difference["code"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect();
            let result = diff_with_profile(format, first, second, profile)
                .unwrap_or_else(|error| panic!("{section}/{name}: {error}"));
            assert_eq!(
                result.equivalent, expected_equivalent,
                "{section}/{name}: equivalent"
            );
            assert_eq!(
                result.equivalent,
                result.is_equivalent(),
                "{section}/{name}: is_equivalent"
            );
            assert_eq!(
                diff_pairs(&result),
                expected_differences,
                "{section}/{name}: differences"
            );
        }
    }

    // Structured values ride the difference.
    let result = diff_with_profile(
        Format::Json,
        "{\"key\":\"value1\"}",
        "{\"key\":\"value2\"}",
        Profile::Default,
    )
    .unwrap();
    let difference = &result.differences[0];
    assert_eq!(difference.path, "key");
    assert_eq!(difference.dimension, Dimension::Value);
    assert_eq!(difference.code, DiffCode::UnequalPrimitives);
    assert_eq!(difference.value_a, Some(DiffValue::String("value1".into())));
    assert_eq!(difference.value_b, Some(DiffValue::String("value2".into())));
    assert!(difference.normative);
    assert!(!result.is_equivalent());
    assert_eq!(
        result.summary(),
        "Not equivalent: primitives differ: \"value1\" vs \"value2\" at key"
    );

    // XML informative comment difference under spec_friendly.
    let xml_result = diff_with_profile(
        Format::Xml,
        "<root><!-- one --><item>Test</item></root>",
        "<root><item>Test</item></root>",
        Profile::SpecFriendly,
    )
    .unwrap();
    assert!(xml_result.is_equivalent());
    assert!(!xml_result.differences.is_empty());
    assert!(xml_result.differences.iter().all(|d| !d.normative));
    assert_eq!(xml_result.differences[0].dimension, Dimension::Comments);
    assert_eq!(xml_result.summary(), "Equivalent");
}

#[test]
fn ruby_spec_fixtures_match() {
    let raw_yaml = read_fixture("yaml/sample.raw.yaml");
    let canonical_yaml = read_fixture("yaml/sample.c14n.yaml");
    assert_eq!(
        canonical_form(Format::Yaml, &raw_yaml).unwrap(),
        canonical_yaml
    );

    let raw_json = read_fixture("json/sample.raw.json");
    let canonical_json = read_fixture("json/sample.c14n.json");
    let formatted_json = ruby_canonical_form(Format::Json, &raw_json).unwrap();
    assert_eq!(formatted_json.trim_end(), canonical_json.trim_end());
    assert_eq!(
        canonical_form(Format::Json, &raw_json).unwrap(),
        jcs_canonicalize(&raw_json).unwrap()
    );

    let ex33_input = read_fixture("c14n/example-3.3-start-end-tags.input.xml");
    let ex33_canonical = read_fixture("c14n/example-3.3-start-end-tags.canonical.xml");
    let ex33_actual = canonical_form(Format::Xml, &ex33_input).unwrap();
    assert_eq!(ex33_actual.trim(), ex33_canonical.trim());
    assert_eq!(
        canonical_digest(Format::Xml, &ex33_input).unwrap(),
        canonical_digest(Format::Xml, &ex33_canonical).unwrap()
    );

    let config1 = read_fixture("json/config1.json");
    let config2 = read_fixture("json/config2.json");
    assert!(!equivalent(Format::Json, &config1, &config2).unwrap());
    assert!(equivalent(Format::Json, &config1, &config1).unwrap());
    assert_ne!(
        canonical_digest(Format::Json, &config1).unwrap(),
        canonical_digest(Format::Json, &config2).unwrap()
    );
    let result = diff_with_profile(Format::Json, &config1, &config2, Profile::Default).unwrap();
    assert!(result
        .differences
        .iter()
        .any(|difference| difference.path == "version"));
    assert!(result.differences.iter().any(|difference| {
        difference.path == "config.cache" && difference.code == DiffCode::MissingHashKey
    }));
}

#[test]
fn canonical_digest_contract() {
    // Equivalent documents share a digest; distinct documents differ.
    assert_eq!(
        canonical_digest(Format::Xml, "<root x=\"1\" y=\"2\"><a/></root>").unwrap(),
        canonical_digest(Format::Xml, "<root y=\"2\" x=\"1\"><a></a></root>").unwrap()
    );
    assert_eq!(
        canonical_digest(Format::Yaml, "b: 2\na: 1\n").unwrap(),
        canonical_digest(Format::Yaml, "a: 1\nb: 2\n").unwrap()
    );
    assert_eq!(
        canonical_digest(Format::Json, "{\"a\":1,\"b\":[1,2]}").unwrap(),
        canonical_digest(Format::Json, "{ \"b\" : [ 1, 2 ], \"a\" : 1 }").unwrap()
    );
    assert_ne!(
        canonical_digest(Format::Xml, "<r><a/><b/></r>").unwrap(),
        canonical_digest(Format::Xml, "<r><b/><a/></r>").unwrap()
    );
    assert_ne!(
        canonical_digest(Format::Yaml, "a: 1\n").unwrap(),
        canonical_digest(Format::Yaml, "a: 2\n").unwrap()
    );

    let digest = canonical_digest(Format::Xml, "<root/>").unwrap();
    assert_eq!(digest.len(), 64);
    assert!(digest
        .chars()
        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
    assert_eq!(
        canonical_bytes(Format::Xml, "<root/>").unwrap(),
        canonical_form(Format::Xml, "<root/>").unwrap().into_bytes()
    );
}

#[test]
fn canonical_form_options_and_profiles() {
    // Comments toggle for XML.
    let xml = "<root><!-- c --><a/></root>";
    assert_eq!(
        canonical_form(Format::Xml, xml).unwrap(),
        "<root><a></a></root>"
    );
    assert_eq!(
        canonical_form_with(Format::Xml, xml, &CanonicalizeOptions::with_comments()).unwrap(),
        "<root><!-- c --><a></a></root>"
    );
    assert_eq!(
        ruby_canonical_form(Format::Xml, xml).unwrap(),
        canonical_form(Format::Xml, xml).unwrap()
    );
    assert_eq!(
        ruby_canonical_digest(Format::Xml, xml).unwrap(),
        canonical_digest(Format::Xml, xml).unwrap()
    );
    assert_eq!(
        ruby_canonical_digest(Format::Yaml, "a: 1\n").unwrap(),
        canonical_digest(Format::Yaml, "a: 1\n").unwrap()
    );
    assert_ne!(
        ruby_canonical_digest(Format::Json, "{\"a\":1}").unwrap(),
        canonical_digest(Format::Json, "{\"a\":1}").unwrap()
    );

    // JSON/YAML reject the XML-only rendered profile; XML accepts all.
    for format in [Format::Json, Format::Yaml] {
        let error = equivalent_with_profile(format, "{}", "{}", Profile::Rendered).unwrap_err();
        assert!(matches!(error, Error::UnsupportedProfile { .. }));
    }
    assert!(equivalent_with_profile(Format::Xml, "<r/>", "<r></r>", Profile::Rendered).unwrap());

    // Format parsing.
    assert_eq!("xml".parse::<Format>().unwrap(), Format::Xml);
    assert_eq!("JSON".parse::<Format>().unwrap(), Format::Json);
    assert_eq!("yml".parse::<Format>().unwrap(), Format::Yaml);
    assert_eq!("toml".parse::<Format>().unwrap(), Format::Toml);
    assert!(matches!(
        "ini".parse::<Format>().unwrap_err(),
        Error::UnsupportedFormat(_)
    ));

    // Format mismatch error.
    let mismatch = compare(
        Format::Xml,
        "<r/>",
        Format::Json,
        "{}",
        &CompareOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        mismatch,
        Error::CompareFormatMismatch {
            first: Format::Xml,
            second: Format::Json
        }
    ));
}

#[test]
fn xml_document_level_siblings_participate_in_comparison() {
    // Prolog/epilog comments and PIs are part of XML equivalence
    // (Ruby Canon's compare_document_siblings).
    assert!(equivalent(Format::Xml, "<?pi a?><root/>", "<?pi a?><root/>").unwrap());
    let pi_diff = diff_with_profile(
        Format::Xml,
        "<?pi before?><root/>",
        "<?pi after?><root/>",
        Profile::Default,
    )
    .unwrap();
    assert!(!pi_diff.equivalent);
    assert!(pi_diff.differences.iter().any(|d| d.normative
        && d.code == DiffCode::UnequalTextContents
        && d.dimension == Dimension::TextContent));

    let count_diff = diff_with_profile(
        Format::Xml,
        "<root/><!-- post -->",
        "<root/>",
        Profile::Default,
    )
    .unwrap();
    assert!(!count_diff.equivalent);
    assert!(count_diff.differences.iter().any(|d| d.normative
        && d.code == DiffCode::MissingNode
        && d.dimension == Dimension::TextContent));

    let comment_diff = diff_with_profile(
        Format::Xml,
        "<root/><!-- a -->",
        "<root/><!-- b -->",
        Profile::Default,
    )
    .unwrap();
    assert!(!comment_diff.equivalent);
    assert!(comment_diff
        .differences
        .iter()
        .any(|d| d.normative && d.code == DiffCode::UnequalNodeTypes));
    // Profiles that ignore comments accept document-level comment changes.
    assert!(equivalent_with_profile(
        Format::Xml,
        "<root/><!-- a -->",
        "<root/><!-- b -->",
        Profile::SpecFriendly
    )
    .unwrap());

    let type_diff = diff_with_profile(
        Format::Xml,
        "<!-- x --><root/>",
        "<?pi x?><root/>",
        Profile::Default,
    )
    .unwrap();
    assert!(!type_diff.equivalent);
    assert!(type_diff
        .differences
        .iter()
        .any(|d| d.normative && d.code == DiffCode::UnequalNodeTypes));
}

#[test]
fn custom_match_options_and_profile_definitions() {
    use canon_rs::{
        equivalent_with_match_options, AttributeOrder, CommentsBehavior, CustomMatchOptions,
        JsonMatchOptions, KeyOrderBehavior, ProfileDefinition,
    };

    // Custom XML option hash: ignore comments, keep strict otherwise.
    let mut xml_options = canon_rs::XmlMatchOptions::from_profile(Profile::Default);
    xml_options.comments = CommentsBehavior::Ignore;
    let comment_options = CustomMatchOptions::Xml(xml_options);
    let xml_a = "<root><!-- a --><x/></root>";
    let xml_b = "<root><!-- b --><x/></root>";
    assert!(equivalent_with_match_options(Format::Xml, xml_a, xml_b, &comment_options).unwrap());
    assert!(!equivalent(Format::Xml, xml_a, xml_b).unwrap());

    // Strict preset rejects reordered attributes; the custom hash
    // with attribute_order ignored accepts them.
    let attr_a = "<r b=\"2\" a=\"1\"/>";
    let attr_b = "<r a=\"1\" b=\"2\"/>";
    assert!(!equivalent_with_profile(Format::Xml, attr_a, attr_b, Profile::Strict).unwrap());
    let mut xml_options = canon_rs::XmlMatchOptions::from_profile(Profile::Strict);
    xml_options.attribute_order = AttributeOrder::Ignore;
    let attr_options = CustomMatchOptions::Xml(xml_options);
    assert!(equivalent_with_match_options(Format::Xml, attr_a, attr_b, &attr_options).unwrap());

    // JSON custom key-order option.
    let json_a = "{\"a\":1,\"b\":2}";
    let json_b = "{\"b\":2,\"a\":1}";
    assert!(equivalent(Format::Json, json_a, json_b).unwrap());
    let strict_json = CustomMatchOptions::Json(JsonMatchOptions {
        key_order: KeyOrderBehavior::Strict,
    });
    assert!(!equivalent_with_match_options(Format::Json, json_a, json_b, &strict_json).unwrap());

    // A named custom profile definition carries the profile name on
    // its results.
    let profile = ProfileDefinition::new("comments_ignored_xml", comment_options);
    assert_eq!(profile.name(), "comments_ignored_xml");
    let result = profile.diff(Format::Xml, xml_a, xml_b).unwrap();
    assert!(result.is_equivalent());
    assert_eq!(
        result.profile_definition.as_deref(),
        Some("comments_ignored_xml")
    );
    assert!(profile.equivalent(Format::Xml, xml_a, xml_b).unwrap());
}

#[test]
fn string_format_compares_plain_text() {
    assert_eq!("string".parse::<Format>().unwrap(), Format::String);
    assert_eq!(Format::String.as_str(), "string");
    assert!(equivalent(Format::String, "same text", "same text").unwrap());
    assert!(!equivalent(Format::String, "a", "b").unwrap());

    let result = diff_with_profile(Format::String, "a", "b", Profile::Default).unwrap();
    assert!(!result.equivalent);
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].code, DiffCode::UnequalTextContents);
    assert_eq!(result.differences[0].dimension, Dimension::TextContent);

    // Comparison-only: no canonical form in either the JCS or the Ruby
    // formatter lane.
    assert!(matches!(
        canonical_form(Format::String, "x").unwrap_err(),
        Error::UnsupportedFormat(_)
    ));
    assert!(matches!(
        ruby_canonical_form(Format::String, "x").unwrap_err(),
        Error::UnsupportedFormat(_)
    ));
}

fn html_goldens() -> Value {
    let raw = read_fixture("html_conformance.json");
    serde_json::from_str(&raw).expect("html_conformance.json is valid JSON")
}

#[test]
fn patch_goldens_match_ruby_canon() {
    let gold = goldens();
    let section = &gold["patch"];

    for (name, case) in section["patch_generate"].as_object().unwrap() {
        let format = patch_format(case["format"].as_str().unwrap());
        let generated = patch::generate(
            case["from"].as_str().unwrap(),
            case["to"].as_str().unwrap(),
            format,
        );
        if let Some(expected) = case["error"].as_str() {
            let error = generated.expect_err("expected patch generation error");
            assert_patch_error(
                &error,
                case["error_kind"].as_str(),
                expected,
                &format!("patch_generate/{name}"),
            );
            continue;
        }
        let generated = generated.unwrap_or_else(|error| panic!("patch_generate/{name}: {error}"));
        match generated {
            GeneratedPatch::Operations(ops) => {
                let text = patch::serialize(&ops, false).unwrap();
                let actual: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(actual, case["patch"], "patch_generate/{name}: operations");
            }
            GeneratedPatch::Xml(diff) => {
                assert_eq!(
                    Value::String(diff),
                    case["patch"],
                    "patch_generate/{name}: XML diff"
                );
            }
        }
    }

    for (name, case) in section["patch_apply"].as_object().unwrap() {
        let format = patch_format(case["format"].as_str().unwrap());
        let patch_text = match &case["patch"] {
            Value::String(text) => text.clone(),
            other => serde_json::to_string(other).unwrap(),
        };
        let actual = patch::apply(case["document"].as_str().unwrap(), &patch_text, format);
        if let Some(expected) = case["error"].as_str() {
            let error = actual.expect_err("expected patch apply error");
            assert_patch_error(
                &error,
                case["error_kind"].as_str(),
                expected,
                &format!("patch_apply/{name}"),
            );
        } else {
            let actual = actual.unwrap_or_else(|error| panic!("patch_apply/{name}: {error}"));
            assert_eq!(
                actual,
                case["result"].as_str().unwrap(),
                "patch_apply/{name}: result"
            );
        }
    }

    for (name, case) in section["merge_apply"].as_object().unwrap() {
        let format = patch_format(case["format"].as_str().unwrap());
        let patch_text = serde_json::to_string(&case["patch"]).unwrap();
        let actual = patch::merge_patch(case["target"].as_str().unwrap(), &patch_text, format)
            .unwrap_or_else(|error| panic!("merge_apply/{name}: {error}"));
        assert_eq!(
            actual,
            case["result"].as_str().unwrap(),
            "merge_apply/{name}"
        );
    }

    for (name, case) in section["merge_generate"].as_object().unwrap() {
        let format = patch_format(case["format"].as_str().unwrap());
        let generated = patch::merge_generate(
            case["from"].as_str().unwrap(),
            case["to"].as_str().unwrap(),
            format,
        );
        if let Some(expected) = case["error"].as_str() {
            let error = generated.expect_err("expected merge_generate error");
            assert_patch_error(
                &error,
                case["error_kind"].as_str(),
                expected,
                &format!("merge_generate/{name}"),
            );
        } else {
            let value = generated.unwrap_or_else(|error| panic!("merge_generate/{name}: {error}"));
            let actual: Value = serde_json::from_str(&value.to_json().unwrap()).unwrap();
            assert_eq!(actual, case["patch"], "merge_generate/{name}: patch");
        }
    }
}

#[test]
fn html_canonical_goldens_match_ruby_canon() {
    assert_eq!("html".parse::<Format>().unwrap(), Format::Html);
    assert_eq!("html4".parse::<Format>().unwrap(), Format::Html4);
    assert_eq!("html5".parse::<Format>().unwrap(), Format::Html5);
    for (name, case) in html_goldens()["html_canon"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        let actual = canonical_form(Format::Html, input)
            .unwrap_or_else(|error| panic!("{name}: HTML canonicalization failed: {error}"));
        assert_eq!(
            actual,
            case["form"].as_str().unwrap(),
            "{name}: HTML canonical form"
        );
        assert_eq!(
            ruby_canonical_form(Format::Html, input).unwrap(),
            actual,
            "{name}: ruby_canonical_form agrees for HTML"
        );
        if !is_xhtml_input(input) {
            assert_eq!(
                canonical_form(Format::Html4, input).unwrap(),
                actual,
                "{name}: Html4 canonical form agrees for non-XHTML input"
            );
        }
    }
}

/// Ruby `Canon::Formatters::HtmlFormatter.xhtml?`: XHTML input is
/// treated as XML; `Format::Html4` / `Format::Html5` always take the
/// WHATWG HTML lane.
fn is_xhtml_input(input: &str) -> bool {
    if input.contains("XHTML") || input.contains("xmlns=\"http://www.w3.org/1999/xhtml\"") {
        return true;
    }
    input.match_indices("xmlns:").any(|(index, _)| {
        input
            .as_bytes()
            .get(index + "xmlns:".len())
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    })
}

#[test]
fn html_equivalence_goldens_match_ruby_canon() {
    for (name, case) in html_goldens()["html_equivalence"].as_object().unwrap() {
        let first = case["a"].as_str().unwrap();
        let second = case["b"].as_str().unwrap();
        for (profile_name, expected) in case["results"].as_object().unwrap() {
            let profile = match profile_name.as_str() {
                "default" => Profile::Default,
                "strict" => Profile::Strict,
                "rendered" => Profile::Rendered,
                "spec_friendly" => Profile::SpecFriendly,
                "content_only" => Profile::ContentOnly,
                "html4" => Profile::Html4,
                "html5" => Profile::Html5,
                other => panic!("unknown HTML profile {other}"),
            };
            let actual = equivalent_with_profile(Format::Html, first, second, profile);
            if let Some(want) = expected.as_bool() {
                let actual =
                    actual.unwrap_or_else(|error| panic!("html/{name}/{profile_name}: {error}"));
                assert_eq!(actual, want, "html/{name}/{profile_name}: equivalence");
            } else {
                assert!(
                    actual.is_err(),
                    "html/{name}/{profile_name}: expected an error"
                );
            }
        }
    }
}

fn semantic_options_from_case(case: &Value) -> SemanticDiffOptions {
    let profile = profile_from(case["profile"].as_str().unwrap_or("default"));
    let mut options = SemanticDiffOptions::with_profile(profile);
    if let Some(match_options) = case.get("match").and_then(Value::as_object) {
        let mut xml = XmlMatchOptions::from_profile(profile);
        for (key, value) in match_options {
            let value = value.as_str().unwrap_or_default();
            match key.as_str() {
                "comments" => {
                    xml.comments = if value == "ignore" {
                        CommentsBehavior::Ignore
                    } else {
                        CommentsBehavior::Strict
                    };
                }
                "attribute_order" => {
                    xml.attribute_order = if value == "strict" {
                        AttributeOrder::Strict
                    } else {
                        AttributeOrder::Ignore
                    };
                }
                "attribute_values" => {
                    xml.attribute_values = if value == "normalize" {
                        AttributeValues::Normalize
                    } else {
                        AttributeValues::Strict
                    };
                }
                "text_content" => {
                    xml.text_content = if value == "normalize" {
                        TextBehavior::Normalize
                    } else {
                        TextBehavior::Strict
                    };
                }
                other => panic!("unsupported semantic match option {other} in corpus"),
            }
        }
        options.custom = Some(CustomMatchOptions::Xml(xml));
    }
    options
}

fn sorted_semantic_matches(value: &Value) -> Vec<Value> {
    let mut entries: Vec<Value> = value
        .as_array()
        .expect("matches is an array")
        .iter()
        .map(|entry| {
            serde_json::json!({
                "a": entry["a"],
                "b": entry["b"],
                "a_label": entry["a_label"],
                "b_label": entry["b_label"],
            })
        })
        .collect();
    entries.sort_by(|left, right| {
        let key = |value: &Value| {
            (
                value["a"].as_str().unwrap_or("").to_string(),
                value["b"].as_str().unwrap_or("").to_string(),
            )
        };
        key(left).cmp(&key(right))
    });
    entries
}

#[test]
fn semantic_diff_goldens_match_ruby_canon() {
    let gold = goldens();
    let section = gold["semantic_diff"]
        .as_object()
        .expect("semantic_diff corpus section");
    assert!(!section.is_empty());
    let mut failures: Vec<String> = Vec::new();
    for (name, case) in section {
        let format = case["format"]
            .as_str()
            .expect("semantic corpus format")
            .parse::<Format>()
            .expect("known format");
        let options = semantic_options_from_case(case);
        let json = match semantic_diff_json_with_options(
            format,
            case["a"].as_str().unwrap(),
            case["b"].as_str().unwrap(),
            &options,
        ) {
            Ok(json) => json,
            Err(error) => {
                failures.push(format!("{name}: error {error}"));
                continue;
            }
        };
        let actual: Value = serde_json::from_str(&json).expect("valid JSON output");
        let expected_equivalent = case["equivalent"].as_bool().unwrap();
        if actual["equivalent"] != Value::Bool(expected_equivalent) {
            failures.push(format!(
                "{name}: equivalent expected {expected_equivalent}, got {}",
                actual["equivalent"]
            ));
        }
        if actual["operations"] != case["operations"] {
            failures.push(format!(
                "{name}: operations\n  expected {}\n  actual   {}",
                case["operations"], actual["operations"]
            ));
        }
        if actual["differences"] != case["differences"] {
            failures.push(format!(
                "{name}: differences\n  expected {}\n  actual   {}",
                case["differences"], actual["differences"]
            ));
        }
        let expected_matches = sorted_semantic_matches(&case["matches"]);
        let actual_matches = sorted_semantic_matches(&actual["matches"]);
        if actual_matches != expected_matches {
            failures.push(format!(
                "{name}: matches\n  expected {expected_matches:?}\n  actual   {actual_matches:?}"
            ));
        }
        // Ruby statistics keys are pinned; canon-rs phase counters live
        // under `matcher`.
        let expected_stats = case["statistics"].as_object().unwrap();
        let actual_stats = actual["statistics"].as_object().unwrap();
        for (key, expected) in expected_stats {
            if actual_stats.get(key) != Some(expected) {
                failures.push(format!(
                    "{name}: statistics.{key} expected {expected}, got {:?}",
                    actual_stats.get(key)
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} semantic_diff corpus mismatch(es):\n{}",
        failures.len(),
        failures.join("\n")
    );
    // The wasm/shape extras stay out of the Ruby statistics object.
    let probe = semantic_diff_json_with_options(
        Format::Xml,
        "<root><a>1</a></root>",
        "<root><a>1</a></root>",
        &SemanticDiffOptions::default(),
    )
    .expect("json runs");
    let probe: Value = serde_json::from_str(&probe).unwrap();
    assert_eq!(probe["algorithm"], "semantic");
    assert_eq!(probe["statistics"].as_object().unwrap().len(), 9);
    assert_eq!(probe["matcher"]["keyed_matches"], 0);
}
