//! CBOR-LD 1.0 tests (moxml/canon-rs#67).
//!
//! The vendored vectors in `tests/fixtures/cborld/` are the W3C CBOR-LD
//! 1.0 Editor's Draft (2026-12-29) event-ticket encoded examples across
//! all eight strategy combinations of the specification's Results
//! table, the published CBOR-LD Registry YAML snapshot and the
//! specification's ticket document/context, copied byte-for-byte from
//! Ruby canon (`spec/fixtures/cborld`, moxml/canon#528). The Rust core
//! must produce the same bytes deterministically and round-trip.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use canon_rs::cborld::{self, CborldOptions, ProcessingModel, Registry, RegistryEntry, TableKey};
use canon_rs::{cbor, Error, JsonValue};
use serde_json::Value as Json;

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cborld")
}

fn fixture_bytes(relative: &str) -> Vec<u8> {
    let path = fixture_root().join(relative);
    fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn fixture_text(relative: &str) -> String {
    String::from_utf8(fixture_bytes(relative)).expect("fixture is UTF-8")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

fn parse_doc(text: &str) -> Json {
    serde_json::from_str(text).expect("valid JSON")
}

fn ticket_document() -> String {
    fixture_text("documents/ticket.json")
}

fn ticket_context() -> String {
    fixture_text("contexts/ticket-v1.jsonld")
}

fn error_code(error: &Error) -> &str {
    error
        .reason()
        .unwrap_or_else(|| panic!("expected a CBOR-LD error, got {error:?}"))
}

fn assert_error_code<T: std::fmt::Debug>(
    result: Result<T, Error>,
    expected_code: &str,
    label: &str,
) {
    match result {
        Err(error) => assert_eq!(error_code(&error), expected_code, "{label}: {error}"),
        Ok(value) => panic!("{label}: expected error {expected_code}, got {value:?}"),
    }
}

fn assert_error_contains<T: std::fmt::Debug>(
    result: Result<T, Error>,
    expected_code: &str,
    needle: &str,
) {
    match result {
        Err(error) => {
            assert_eq!(error_code(&error), expected_code, "{error}");
            let text = error.to_string();
            assert!(
                text.contains(needle),
                "expected message to contain {needle:?}, got {text:?}"
            );
        }
        Ok(value) => panic!("expected error {expected_code}, got {value:?}"),
    }
}

fn spec_vector_file() -> Json {
    serde_json::from_str(&fixture_text("spec-encoded-examples.json")).expect("vector JSON")
}

fn vector_options(vector: &Json) -> CborldOptions {
    let entry: RegistryEntry =
        RegistryEntry::from_json(&vector["registry_entry"].to_string()).expect("registry entry");
    let mut options = CborldOptions::default().with_registry_entry(entry);
    if let Some(contexts) = vector["contexts"].as_object() {
        for (url, relative) in contexts {
            options = options.with_context(url.clone(), fixture_text(relative.as_str().unwrap()));
        }
    }
    options
}

// ---------------------------------------------------------------------------
// W3C CBOR-LD 1.0 specification vectors
// ---------------------------------------------------------------------------

#[test]
fn passes_every_vendored_spec_vector_byte_for_byte() {
    let file = spec_vector_file();
    let vectors = file["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 8);
    let document = ticket_document();
    let mut expected_sizes = Vec::new();
    for vector in vectors {
        let id = vector["id"].as_str().unwrap();
        let options = vector_options(vector);
        let payload = cborld::encode(&document, &options)
            .unwrap_or_else(|error| panic!("{id}: encode failed: {error}"));
        assert_eq!(
            hex(&payload),
            vector["expected_payload_hex"].as_str().unwrap(),
            "{id}: payload bytes"
        );
        assert_eq!(
            cbor::canonical_form(&payload).unwrap(),
            payload,
            "{id}: payload is deterministic CBOR"
        );

        let parsed = cbor::parse(&payload).unwrap();
        let cbor::CborValue::Tag(tag, content) = &parsed else {
            panic!("{id}: payload is not tagged");
        };
        assert_eq!(*tag, cborld::TAG, "{id}: tag 51997");
        let cbor::CborValue::Array(items) = content.as_ref() else {
            panic!("{id}: tag content is not an array");
        };
        assert_eq!(items.len(), 2, "{id}: [registry_entry_id, document]");
        assert_eq!(
            items[0],
            cbor::CborValue::Unsigned(vector["registry_entry"]["id"].as_u64().unwrap())
        );
        let suffix_bytes = cbor::encode_deterministic(&items[1]).unwrap();
        assert_eq!(
            hex(&suffix_bytes),
            vector["expected_suffix_hex"].as_str().unwrap(),
            "{id}: suffix bytes"
        );
        assert_eq!(
            suffix_bytes.len(),
            vector["expected_suffix_size"].as_u64().unwrap() as usize,
            "{id}: suffix size"
        );
        assert_eq!(
            cbor::canonical_form(&suffix_bytes).unwrap(),
            suffix_bytes,
            "{id}: suffix is deterministic CBOR"
        );
        assert_eq!(
            cbor::parse(&suffix_bytes).unwrap().to_string(),
            vector["expected_diagnostic_notation"].as_str().unwrap(),
            "{id}: diagnostic notation"
        );
        expected_sizes.push(suffix_bytes.len());

        let decoded = cborld::decode_json(
            &unhex(vector["expected_payload_hex"].as_str().unwrap()),
            &options,
        )
        .unwrap_or_else(|error| panic!("{id}: decode failed: {error}"));
        let decoded_json: Json = serde_json::from_str(&decoded).unwrap();
        let document_json: Json = serde_json::from_str(&document).unwrap();
        assert_eq!(decoded_json, document_json, "{id}: decoded document");
        let decoded_value = cborld::decode(
            &unhex(vector["expected_payload_hex"].as_str().unwrap()),
            &options,
        )
        .unwrap();
        let document_value = json_to_value(&serde_json::from_str::<Json>(&document).unwrap());
        assert_eq!(
            canon_rs::jcs_serialize(&decoded_value).unwrap(),
            canon_rs::jcs_serialize(&document_value).unwrap(),
            "{id}: decode value"
        );

        // Decoding and re-encoding reproduces the identical payload.
        let reencoded = cborld::encode(&decoded, &options).unwrap();
        assert_eq!(
            hex(&reencoded),
            vector["expected_payload_hex"].as_str().unwrap(),
            "{id}: re-encode"
        );
    }
    assert_eq!(expected_sizes, vec![400, 337, 356, 299, 231, 236, 255, 136]);
}

fn json_to_value(value: &Json) -> JsonValue {
    match value {
        Json::Null => JsonValue::Null,
        Json::Bool(flag) => JsonValue::Bool(*flag),
        Json::Number(number) => {
            if let Some(integer) = number.as_i64() {
                JsonValue::Number(canon_rs::JsonNumber::Int(i128::from(integer)))
            } else {
                JsonValue::Number(canon_rs::JsonNumber::Float(number.as_f64().unwrap()))
            }
        }
        Json::String(text) => JsonValue::String(text.clone()),
        Json::Array(items) => JsonValue::Array(items.iter().map(json_to_value).collect()),
        Json::Object(entries) => JsonValue::Object(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), json_to_value(item)))
                .collect(),
        ),
    }
}

#[test]
fn records_the_upstream_specification_revision_and_pending_suite() {
    let manifest: Json = serde_json::from_str(&fixture_text("manifest.json")).unwrap();
    assert_eq!(manifest["format"], "canon-cborld-vectors/1");
    let upstream = &manifest["upstream"];
    assert_eq!(
        upstream["specification_revision"],
        cborld::UPSTREAM_REVISION
    );
    assert_eq!(upstream["registry_revision"], cborld::REGISTRY_REVISION);
    assert_eq!(
        upstream["specification_repository"],
        "https://github.com/w3c/cbor-ld"
    );
    assert_eq!(
        upstream["registry_repository"],
        "https://github.com/json-ld/cborld-registry"
    );
    let pending = manifest["pending_suites"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0]["name"].as_str().unwrap().contains("W3C CBOR-LD"));
    assert_eq!(pending[0]["status"], "pending");
    assert!(manifest["vector_schema"]
        .get("expected_payload_hex")
        .is_some());
    assert!(fixture_root().join("PROVENANCE.md").is_file());
    assert!(fixture_root().join("LICENSE.md").is_file());
    assert_eq!(ticket_document().trim_end().len(), 435);
}

#[test]
fn specification_diagnostic_notation_matches_the_four_displayed_stages() {
    let file = spec_vector_file();
    let vector = |id: &str| {
        file["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vector| vector["id"] == id)
            .unwrap_or_else(|| panic!("missing vector {id}"))
            .clone()
    };
    let semantic = vector("semantic");
    assert!(semantic["spec_diagnostic_notation"]
        .as_str()
        .unwrap()
        .contains("114: \"EventTicket\""));
    assert_eq!(semantic["expected_suffix_size"], 337);
    let codecs = vector("semantic-codecs");
    let notation = codecs["spec_diagnostic_notation"].as_str().unwrap();
    assert!(notation.contains(
        "102: h'7a1220a8780b7af7226216552a7da2c7b3acdc808d10637d19e009ecdb6d1fc624532a'"
    ));
    assert!(notation.contains("104: [2, \"events.example/2027/annual-conference\"]"));
    assert!(notation.contains("108: [3, h'188e8450269e11ebb545d3692cf35398']"));
    assert!(notation.contains("114: 100"));
    assert!(notation.contains("116: 1803891600"));
    assert_eq!(codecs["expected_suffix_size"], 231);
    let all = vector("all-strategies");
    assert!(all["spec_diagnostic_notation"]
        .as_str()
        .unwrap()
        .contains("0: 1"));
    assert_eq!(all["expected_suffix_size"], 136);
    assert_eq!(vector("no-strategies")["expected_suffix_size"], 400);
}

// ---------------------------------------------------------------------------
// Test helpers for registry entries and payloads
// ---------------------------------------------------------------------------

fn default_codecs_json() -> Json {
    serde_json::json!({
        "url": "url",
        "http://www.w3.org/2001/XMLSchema#date": "xsd-date",
        "http://www.w3.org/2001/XMLSchema#dateTime": "xsd-date-time",
        "https://w3id.org/security#multibase": "multibase"
    })
}

fn entry_from_value(value: Json) -> RegistryEntry {
    RegistryEntry::from_json(&value.to_string())
        .unwrap_or_else(|error| panic!("invalid test registry entry: {error}"))
}

fn spec_entry(id: u64, type_tables: Json, semantic: bool, codecs: Json) -> RegistryEntry {
    entry_from_value(serde_json::json!({
        "id": id,
        "typeTables": type_tables,
        "processingModel": {
            "semanticCompression": semantic,
            "codecs": codecs
        }
    }))
}

fn default_model_entry(id: u64, type_tables: Json) -> RegistryEntry {
    spec_entry(id, type_tables, true, default_codecs_json())
}

fn encode_json(doc: &Json, options: &CborldOptions) -> Vec<u8> {
    cborld::encode(&doc.to_string(), options)
        .unwrap_or_else(|error| panic!("encode failed: {error}"))
}

fn decode_json_value(payload: &[u8], options: &CborldOptions) -> Json {
    let text = cborld::decode_json(payload, options)
        .unwrap_or_else(|error| panic!("decode failed: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("decoded text not JSON: {error}"))
}

fn wire(id: u64, document: cbor::CborValue) -> Vec<u8> {
    cbor::encode_deterministic(&cbor::CborValue::Tag(
        51997,
        Box::new(cbor::CborValue::Array(vec![
            cbor::CborValue::Unsigned(id),
            document,
        ])),
    ))
    .unwrap()
}

fn payload_suffix_map(payload: &[u8]) -> Vec<(cbor::CborValue, cbor::CborValue)> {
    let parsed = cbor::parse(payload).unwrap();
    let cbor::CborValue::Tag(_, content) = parsed else {
        panic!("not tagged");
    };
    let cbor::CborValue::Array(items) = *content else {
        panic!("not array");
    };
    let cbor::CborValue::Map(entries) = &items[1] else {
        panic!("suffix is not a map");
    };
    entries.clone()
}

fn yaml_to_json_text(value: &canon_rs::YamlValue) -> String {
    match value {
        canon_rs::YamlValue::Null => "null".to_string(),
        canon_rs::YamlValue::Bool(flag) => flag.to_string(),
        canon_rs::YamlValue::Int(number) => number.to_string(),
        canon_rs::YamlValue::Float(number) => number.to_string(),
        canon_rs::YamlValue::String(text) | canon_rs::YamlValue::Date(text) => {
            serde_json::to_string(text).unwrap()
        }
        canon_rs::YamlValue::Symbol(name) => serde_json::to_string(name).unwrap(),
        canon_rs::YamlValue::Sequence(items) => {
            let parts: Vec<String> = items.iter().map(yaml_to_json_text).collect();
            format!("[{}]", parts.join(","))
        }
        canon_rs::YamlValue::Mapping(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(key, item)| {
                    let key_text = match key {
                        canon_rs::YamlValue::Int(number) => number.to_string(),
                        canon_rs::YamlValue::String(text) => text.clone(),
                        canon_rs::YamlValue::Bool(flag) => flag.to_string(),
                        other => panic!("unexpected YAML mapping key {other:?}"),
                    };
                    format!(
                        "{}:{}",
                        serde_json::to_string(&key_text).unwrap(),
                        yaml_to_json_text(item)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

// ---------------------------------------------------------------------------
// Published registry snapshot
// ---------------------------------------------------------------------------

#[test]
fn mirrors_the_vendored_published_registry_yaml_snapshot() {
    let registry_dir = fixture_root().join("registry");
    let registry = Registry::default();
    let mut ids = Vec::new();
    for entry in fs::read_dir(&registry_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("yml") {
            continue;
        }
        let id: u64 = path.file_stem().unwrap().to_str().unwrap().parse().unwrap();
        ids.push(id);
        let raw = fs::read_to_string(&path).unwrap();
        let yaml = canon_rs::parse_yaml(&raw)
            .unwrap_or_else(|error| panic!("cannot parse {}: {error}", path.display()));
        let json_text = yaml_to_json_text(&yaml);
        let from_yaml = RegistryEntry::from_json_with_id(&json_text, id).unwrap();
        let bundled = registry.fetch(id).unwrap();
        assert_eq!(bundled.domain, from_yaml.domain, "{id}: domain");
        assert_eq!(bundled.contact, from_yaml.contact, "{id}: contact");
        assert_eq!(
            bundled.provisional, from_yaml.provisional,
            "{id}: provisional"
        );
        assert_eq!(
            bundled.type_tables, from_yaml.type_tables,
            "{id}: type_tables"
        );
        assert_eq!(
            bundled.processing_model, from_yaml.processing_model,
            "{id}: processing_model"
        );
    }
    ids.sort();
    assert_eq!(
        ids,
        vec![0, 1, 100, 10001, 10002, 10003, 31000000, 31000001, 32000000]
    );
    assert_eq!(ids, Registry::default().ids());
}

#[test]
fn normalizes_the_published_registry_entries() {
    let registry = Registry::default();
    let entry_zero = registry.fetch(0).unwrap();
    assert_eq!(entry_zero.domain.as_deref(), Some("Uncompressed CBOR-LD"));
    assert_eq!(
        entry_zero.processing_model,
        Some(ProcessingModel {
            semantic_compression: Some(false),
            codecs: Some(BTreeMap::new()),
        })
    );
    let entry_one = registry.fetch(1).unwrap();
    assert_eq!(entry_one.processing_model, None);
    assert!(entry_one.type_tables.is_empty());

    let entry_barcodes = registry.fetch(100).unwrap();
    assert!(entry_barcodes.provisional);
    let context = entry_barcodes.type_tables.get("context").unwrap();
    assert_eq!(
        context.get(&TableKey::text("https://www.w3.org/ns/credentials/v2")),
        Some(&32768)
    );
    assert_eq!(
        context.get(&TableKey::text("https://w3id.org/vc-barcodes/v1")),
        Some(&32769)
    );
    let cryptosuite = entry_barcodes
        .type_tables
        .get("https://w3id.org/security#cryptosuiteString")
        .unwrap();
    assert_eq!(
        cryptosuite.get(&TableKey::text("ecdsa-rdfc-2019")),
        Some(&1)
    );
    assert_eq!(cryptosuite.get(&TableKey::text("ecdsa-xi-2023")), Some(&4));

    let entry_dmv = registry.fetch(10001).unwrap();
    let url = entry_dmv.type_tables.get("url").unwrap();
    assert_eq!(
        url.get(&TableKey::text(
            "https://dmv.ca.gov/statuses/12345/status-lists"
        )),
        Some(&3)
    );
    let reverse = entry_dmv.reverse_type_tables.get("context").unwrap();
    assert_eq!(
        reverse.get(&1),
        Some(&TableKey::text("https://www.w3.org/ns/credentials/v2"))
    );
}

#[test]
fn encodes_with_the_published_uncompressed_and_default_entries() {
    let document = ticket_document();
    let contexts = CborldOptions::default()
        .with_context("https://example.org/contexts/ticket/v1", ticket_context());

    let raw = cborld::encode(&document, &contexts.clone().with_registry_entry_id(0)).unwrap();
    assert!(hex(&raw).starts_with("d9cb1d8200"));
    let suffix = payload_suffix_map(&raw);
    let suffix_cbor = cbor::CborValue::Map(suffix);
    assert_eq!(cbor::encode_deterministic(&suffix_cbor).unwrap().len(), 400);

    let compressed = cborld::encode(&document, &contexts).unwrap();
    let suffix = cbor::CborValue::Map(payload_suffix_map(&compressed));
    assert_eq!(cbor::encode_deterministic(&suffix).unwrap().len(), 231);
    let decoded = decode_json_value(&compressed, &contexts);
    assert_eq!(decoded, parse_doc(&document));
}

#[test]
fn encodes_with_published_entry_100_context_and_cryptosuite_tables() {
    let url = "https://www.w3.org/ns/credentials/v2";
    let context = serde_json::json!({
        "@context": {
            "@protected": true,
            "id": "@id",
            "type": "@type",
            "issuer": {
                "@id": "https://www.w3.org/2018/credentials#issuer",
                "@type": "@id"
            },
            "cryptosuite": {
                "@id": "https://w3id.org/security#cryptosuiteString",
                "@type": "https://w3id.org/security#cryptosuiteString"
            }
        }
    });
    let doc = serde_json::json!({
        "@context": url,
        "id": "urn:uuid:188e8450-269e-11eb-b545-d3692cf35398",
        "type": "VerifiableCredential",
        "issuer": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "cryptosuite": "ecdsa-rdfc-2019"
    });
    let options = CborldOptions::default()
        .with_registry_entry_id(100)
        .with_context(url, context.to_string());
    let bytes = encode_json(&doc, &options);
    let entries = payload_suffix_map(&bytes);
    let lookup = |key: cbor::CborValue| {
        entries
            .iter()
            .find(|(candidate, _)| candidate == &key)
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| panic!("missing key {key:?}"))
    };
    assert_eq!(
        lookup(cbor::CborValue::Unsigned(0)),
        cbor::CborValue::Unsigned(32768)
    );
    assert_eq!(
        lookup(cbor::CborValue::Unsigned(100)),
        cbor::CborValue::Unsigned(1)
    );
    assert_eq!(decode_json_value(&bytes, &options), doc);
}

// ---------------------------------------------------------------------------
// Encoding and decoding
// ---------------------------------------------------------------------------

#[test]
fn encodes_json_text_hash_and_array_documents_identically() {
    let doc = serde_json::json!({
        "@context": {"foo": "ex:foo"},
        "foo": ["a", 1, true, null, 1.5]
    });
    let from_text = cborld::encode(&doc.to_string(), &CborldOptions::default()).unwrap();
    let from_compact = cborld::encode(
        &serde_json::to_string(&doc).unwrap(),
        &CborldOptions::default(),
    )
    .unwrap();
    assert_eq!(from_text, from_compact);
    // Input key order does not affect the deterministic encoding.
    let reordered = serde_json::json!({
        "foo": ["a", 1, true, null, 1.5],
        "@context": {"foo": "ex:foo"}
    });
    assert_eq!(
        encode_json(&reordered, &CborldOptions::default()),
        from_text
    );
    assert_eq!(
        decode_json_value(&from_text, &CborldOptions::default()),
        doc
    );
}

#[test]
fn uses_the_cbor_ld_tag_and_tag_array_wire_structure() {
    let options = CborldOptions::default();
    let payload = cborld::encode(r#"{"@context":{"foo":"ex:foo"},"foo":"bar"}"#, &options).unwrap();
    assert!(hex(&payload).starts_with("d9cb1d8201"));
    let parsed = cbor::parse(&payload).unwrap();
    let cbor::CborValue::Tag(tag, content) = parsed else {
        panic!("not tagged");
    };
    assert_eq!(tag, 51_997);
    let cbor::CborValue::Array(items) = *content else {
        panic!("content not array");
    };
    assert_eq!(items.len(), 2);
    assert_eq!(items[0], cbor::CborValue::Unsigned(1));
    assert_eq!(
        cborld::decode_json(&payload, &options).unwrap(),
        r#"{"@context":{"foo":"ex:foo"},"foo":"bar"}"#
    );
}

#[test]
fn produces_deterministic_cbor_that_parses_strictly() {
    let file = spec_vector_file();
    let vector = file["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["id"] == "all-strategies")
        .unwrap()
        .clone();
    let options = vector_options(&vector);
    let payload = cborld::encode(&ticket_document(), &options).unwrap();
    let parsed = cbor::parse_strict(&payload).unwrap();
    let cbor::CborValue::Tag(tag, _) = parsed else {
        panic!("not tagged");
    };
    assert_eq!(tag, 51_997);
    assert_eq!(cbor::canonical_form(&payload).unwrap(), payload);
}

#[test]
fn accepts_well_formed_non_deterministic_cbor_payloads() {
    // Unsorted map keys and an indefinite-length array/map.
    let payload: Vec<u8> = vec![
        0xd9, 0xcb, 0x1d, 0x9f, 0x00, 0xbf, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02, 0xff, 0xff,
    ];
    let decoded = cborld::decode_json(
        &payload,
        &CborldOptions::default().with_registry_entry_id(0),
    )
    .unwrap();
    assert_eq!(parse_doc(&decoded), serde_json::json!({"b": 1, "a": 2}));

    // Non-preferred registry entry ID argument encoding (1 as uint8).
    let non_preferred: Vec<u8> = vec![0xd9, 0xcb, 0x1d, 0x82, 0x18, 0x01, 0xa0];
    assert_eq!(
        cborld::decode_json(&non_preferred, &CborldOptions::default()).unwrap(),
        "{}"
    );
}

#[test]
fn encodes_an_empty_document_with_the_default_and_uncompressed_entries() {
    assert_eq!(
        hex(&cborld::encode("{}", &CborldOptions::default()).unwrap()),
        "d9cb1d8201a0"
    );
    assert_eq!(
        hex(&cborld::encode("{}", &CborldOptions::default().with_registry_entry_id(0)).unwrap()),
        "d9cb1d8200a0"
    );
    assert_eq!(
        hex(&cborld::encode(
            "{}",
            &CborldOptions::default()
                .with_registry_entry(entry_from_value(serde_json::json!({"id": 128})))
        )
        .unwrap()),
        "d9cb1d821880a0"
    );
    assert_eq!(
        hex(&cborld::encode(
            "{}",
            &CborldOptions::default()
                .with_registry_entry(entry_from_value(serde_json::json!({"id": 16})))
        )
        .unwrap()),
        "d9cb1d8210a0"
    );
}

#[test]
fn encodes_a_top_level_array_document_and_array_values() {
    let doc = serde_json::json!([
        {"@context": {"foo": "ex:foo"}, "foo": "a"},
        {"@context": {"bar": "ex:bar"}, "bar": ["b", "c"]}
    ]);
    let payload = encode_json(&doc, &CborldOptions::default());
    assert_eq!(decode_json_value(&payload, &CborldOptions::default()), doc);
}

#[test]
fn jsonld_cbor_ld_hooks_delegate_to_the_codec() {
    assert!(canon_rs::jsonld::cbor_ld::available());
    let doc = serde_json::json!({
        "@context": {"ex": "http://example.org/"},
        "@id": "http://example.org/a",
        "ex:name": "Alice"
    });
    let text = doc.to_string();
    let bytes = canon_rs::jsonld::cbor_ld::encode(&text).unwrap();
    assert_eq!(
        bytes,
        cborld::encode(&text, &CborldOptions::default()).unwrap()
    );
    let decoded = canon_rs::jsonld::cbor_ld::decode(&bytes).unwrap();
    let decoded_json: Json = serde_json::from_str(&decoded).unwrap();
    assert_eq!(decoded_json, doc);
    assert_eq!(
        canon_rs::jsonld::canonical_rdf(&decoded).unwrap(),
        canon_rs::jsonld::canonical_rdf(&text).unwrap()
    );
}

#[test]
fn pushes_a_decoded_document_through_canonical_rdf_unchanged() {
    let url = "https://example.org/contexts/ticket/v1";
    let options = CborldOptions::default().with_context(url, ticket_context());
    let payload = cborld::encode(&ticket_document(), &options).unwrap();
    let decoded = cborld::decode_json(&payload, &options).unwrap();

    let mut jsonld_options = canon_rs::jsonld::JsonLdOptions::default();
    jsonld_options
        .contexts
        .insert(url.to_string(), ticket_context());
    let decoded_rdf = canon_rs::jsonld::canonical_rdf_with(&decoded, &jsonld_options).unwrap();
    let original_rdf =
        canon_rs::jsonld::canonical_rdf_with(&ticket_document(), &jsonld_options).unwrap();
    assert_eq!(decoded_rdf, original_rdf);
    assert!(!decoded_rdf.is_empty());
}

// ---------------------------------------------------------------------------
// Contexts and registry entries
// ---------------------------------------------------------------------------

#[test]
fn accepts_contexts_as_json_text_and_through_an_explicit_resolver() {
    let context_url = "urn:test:context";
    let context_json = r#"{"@context":{"foo":"ex:foo"}}"#;
    let doc = r#"{"@context":"urn:test:context","foo":"bar"}"#;
    let from_text = cborld::encode(
        doc,
        &CborldOptions::default().with_context(context_url, context_json),
    )
    .unwrap();
    let resolved = cborld::encode_with_loader(doc, &CborldOptions::default(), &|url: &str| {
        if url == context_url {
            Some(context_json.to_string())
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(from_text, resolved);
}

#[test]
fn refuses_contexts_that_are_not_supplied_offline() {
    let result = cborld::encode(
        r#"{"@context":"https://example.org/ctx","foo":"bar"}"#,
        &CborldOptions::default(),
    );
    assert_error_contains(
        result,
        "ERR_REMOTE_CONTEXT_REFUSED",
        "remote context refused",
    );
    if let Err(error) = cborld::encode(
        r#"{"@context":"https://example.org/ctx","foo":"bar"}"#,
        &CborldOptions::default(),
    ) {
        assert!(error.to_string().contains("no network access"));
    }
}

#[test]
fn loads_import_chains_and_detects_cycles_and_depth() {
    let base_url = "urn:base";
    let main_url = "urn:main";
    let options = CborldOptions::default()
        .with_context(base_url, r#"{"@context":{"foo":"ex:foo"}}"#)
        .with_context(
            main_url,
            r#"{"@context":{"@import":"urn:base","bar":"ex:bar"}}"#,
        );
    let doc = r#"{"@context":"urn:main","foo":"a","bar":"b"}"#;
    let bytes = cborld::encode(doc, &options).unwrap();
    assert_eq!(
        decode_json_value(&bytes, &options),
        serde_json::json!({"@context": "urn:main", "foo": "a", "bar": "b"})
    );

    let cyclic_options = CborldOptions::default()
        .with_context("urn:a", r#"{"@context":{"@import":"urn:b"}}"#)
        .with_context("urn:b", r#"{"@context":{"@import":"urn:a"}}"#);
    let result = cborld::encode(r#"{"@context":"urn:a","x":1}"#, &cyclic_options);
    assert_error_contains(result, "ERR_CONTEXT_CYCLE", "cyclic remote context");

    let mut chain = CborldOptions::default();
    for index in 0..=17 {
        let url = format!("urn:c:{index}");
        let next = if index == 0 {
            None
        } else {
            Some(format!("urn:c:{}", index - 1))
        };
        let document = match next {
            Some(next_url) => format!(r#"{{"@context":{{"@import":"{next_url}"}}}}"#),
            None => r#"{"@context":{}}"#.to_string(),
        };
        chain = chain.with_context(url, document);
    }
    match cborld::encode(r#"{"@context":"urn:c:17","x":1}"#, &chain) {
        Err(Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        }) => {
            assert_eq!(kind, "cborld_context_depth");
            assert_eq!(actual, 17);
            assert_eq!(limit, 16);
        }
        other => panic!("expected context depth limit, got {other:?}"),
    }
}

#[test]
fn supports_remote_context_documents_whose_context_is_an_array() {
    let url = "urn:array";
    let options = CborldOptions::default()
        .with_context(url, r#"{"@context":[{"foo":"ex:foo"},{"bar":"ex:bar"}]}"#);
    let doc = serde_json::json!({"@context": url, "foo": 1, "bar": 2});
    let bytes = encode_json(&doc, &options);
    assert_eq!(decode_json_value(&bytes, &options), doc);
}

#[test]
fn supplies_caller_provided_table_type_tables() {
    let context_url = "urn:test:context";
    let entry = spec_entry(
        2,
        serde_json::json!({"context": "callerProvidedTable"}),
        true,
        serde_json::json!({}),
    );
    let doc = serde_json::json!({"@context": context_url, "foo": "bar"});
    let contexts = CborldOptions::default()
        .with_context(context_url, r#"{"@context":{"foo":"ex:foo"}}"#)
        .with_registry_entry(entry.clone());
    assert_error_contains(
        encode_json_try(&doc, &contexts),
        "ERR_MISSING_TYPE_TABLE",
        "caller-provided type tables",
    );

    let mut table = BTreeMap::new();
    table.insert(TableKey::text(context_url), 7);
    let mut tables = BTreeMap::new();
    tables.insert("context".to_string(), table);
    let options = contexts.with_type_tables(tables);
    let bytes = encode_json(&doc, &options);
    let entries = payload_suffix_map(&bytes);
    assert!(entries
        .iter()
        .any(|(key, value)| key == &cbor::CborValue::Unsigned(0)
            && value == &cbor::CborValue::Unsigned(7)));
    assert_eq!(decode_json_value(&bytes, &options), doc);
}

fn encode_json_try(doc: &Json, options: &CborldOptions) -> Result<Vec<u8>, Error> {
    cborld::encode(&doc.to_string(), options)
}

#[test]
fn normalizes_spec_shaped_and_published_shaped_registry_entries() {
    let spec_entry = serde_json::json!({
        "id": 42,
        "typeTables": {
            "context": {"urn:c": 5},
            "url": {"https://example.org/a": 3},
            "https://example.org/Type": {"a": 1, "b": 2}
        },
        "processingModel": {
            "semanticCompression": true,
            "codecs": default_codecs_json()
        }
    });
    let entry = RegistryEntry::from_json(&spec_entry.to_string()).unwrap();
    assert_eq!(entry.id, 42);
    assert_eq!(
        entry
            .type_tables
            .get("context")
            .unwrap()
            .get(&TableKey::text("urn:c")),
        Some(&5)
    );
    assert_eq!(
        entry.reverse_type_tables.get("url").unwrap().get(&3),
        Some(&TableKey::text("https://example.org/a"))
    );

    let published = serde_json::json!({
        "id": 43,
        "mode": "default",
        "compressionTable": [
            {"type": "context", "table": {"1": "urn:a"}},
            {"type": "url", "table": {"2": "https://e.org/b"}}
        ]
    });
    let entry2 = RegistryEntry::from_json(&published.to_string()).unwrap();
    assert_eq!(
        entry2
            .type_tables
            .get("context")
            .unwrap()
            .get(&TableKey::text("urn:a")),
        Some(&1)
    );
    assert_eq!(
        entry2
            .type_tables
            .get("url")
            .unwrap()
            .get(&TableKey::text("https://e.org/b")),
        Some(&2)
    );
    assert_eq!(entry2.processing_model, None);

    let array_tables = serde_json::json!({
        "id": 44,
        "typeTables": [
            {"type": "context", "table": {"urn:x": 9}}
        ]
    });
    let entry3 = RegistryEntry::from_json(&array_tables.to_string()).unwrap();
    assert_eq!(
        entry3
            .type_tables
            .get("context")
            .unwrap()
            .get(&TableKey::text("urn:x")),
        Some(&9)
    );
}

#[test]
fn refuses_malformed_registry_entries_and_unknown_entries() {
    assert_error_contains(
        RegistryEntry::from_json(
            &serde_json::json!({"id": 1, "typeTables": {"context": {"a": -1}}}).to_string(),
        ),
        "ERR_INVALID_REGISTRY_ENTRY",
        "non-negative integer",
    );
    assert_error_contains(
        RegistryEntry::from_json(
            &serde_json::json!({"id": 1, "typeTables": {"context": {"1": "a", "2": "a"}}})
                .to_string(),
        ),
        "ERR_INVALID_REGISTRY_ENTRY",
        "same value",
    );
    assert_error_contains(
        RegistryEntry::from_json(&serde_json::json!({"id": 1, "mode": "mystery"}).to_string()),
        "ERR_INVALID_REGISTRY_ENTRY",
        "unknown registry entry mode",
    );
    assert_error_contains(
        RegistryEntry::from_json(
            &serde_json::json!({"id": 1, "processingModel": "bad"}).to_string(),
        ),
        "ERR_INVALID_REGISTRY_ENTRY",
        "processingModel must be a map",
    );

    let unknown = unhex("d9cb1d8218ffa0");
    assert_error_contains(
        cborld::decode(&unknown, &CborldOptions::default()),
        "ERR_UNKNOWN_REGISTRY_ENTRY",
        "unknown CBOR-LD registry entry",
    );

    let unsupported = entry_from_value(serde_json::json!({
        "id": 9,
        "processingModel": {"codecs": {"url": "bogus"}}
    }));
    assert_error_contains(
        cborld::encode(
            "{}",
            &CborldOptions::default().with_registry_entry(unsupported),
        ),
        "ERR_UNSUPPORTED_CODEC",
        "unsupported CBOR-LD codec",
    );

    let mismatch = unhex("d9cb1d8201a0");
    assert_error_contains(
        cborld::decode(
            &mismatch,
            &CborldOptions::default()
                .with_registry_entry(entry_from_value(serde_json::json!({"id": 2}))),
        ),
        "ERR_REGISTRY_ENTRY_MISMATCH",
        "names registry entry",
    );
}

// ---------------------------------------------------------------------------
// URL codec
// ---------------------------------------------------------------------------

const CONTEXT_URL: &str = "urn:foo";

fn url_context() -> Json {
    serde_json::json!({
        "@context": {
            "id": "@id",
            "arbitraryPrefix": "http://www.w3.org/2001/XMLSchema#",
            "foo": {"@id": "ex:foo", "@type": "arbitraryPrefix:dateTime"}
        }
    })
}

fn did_context() -> Json {
    serde_json::json!({
        "@context": {
            "id": "@id",
            "event": {"@id": "ex:event", "@type": "@id"}
        }
    })
}

fn context_entry() -> RegistryEntry {
    default_model_entry(2, serde_json::json!({"context": {CONTEXT_URL: 0x8000}}))
}

fn url_options(context: &Json) -> CborldOptions {
    CborldOptions::default()
        .with_registry_entry(context_entry())
        .with_context(CONTEXT_URL, context.to_string())
}

fn roundtrip_url(doc: &Json, options: &CborldOptions) -> Vec<u8> {
    let bytes = encode_json(doc, options);
    assert_eq!(decode_json_value(&bytes, options), *doc);
    bytes
}

#[test]
fn encodes_https_and_http_urls() {
    let options = url_options(&url_context());
    let https = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": "https://test.example",
        "foo": "2021-04-09T20:38:55Z"
    });
    assert_eq!(
        hex(&roundtrip_url(&https, &options)),
        "d9cb1d8202a30019800018661a6070bb5f186882026c746573742e6578616d706c65"
    );
    let http = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": "http://test.example",
        "foo": "2021-04-09T20:38:55Z"
    });
    assert_eq!(
        hex(&roundtrip_url(&http, &options)),
        "d9cb1d8202a30019800018661a6070bb5f186882016c746573742e6578616d706c65"
    );
}

#[test]
fn prioritizes_the_url_dictionary_and_writes_table_codes_as_bytes() {
    let entry = default_model_entry(
        2,
        serde_json::json!({
            "context": {CONTEXT_URL: 0x8000},
            "url": {"https://test.example": 0x8001}
        }),
    );
    let options = CborldOptions::default()
        .with_registry_entry(entry)
        .with_context(CONTEXT_URL, url_context().to_string());
    let doc = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": "https://test.example",
        "foo": "2021-04-09T20:38:55Z"
    });
    assert_eq!(
        hex(&roundtrip_url(&doc, &options)),
        "d9cb1d8202a30019800018661a6070bb5f1868428001"
    );
}

#[test]
fn encodes_and_decodes_urn_uuid_lowercase_binary_uppercase_text() {
    let options = url_options(&url_context());
    let lower = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": "urn:uuid:188e8450-269e-11eb-b545-d3692cf35398"
    });
    assert!(
        hex(&roundtrip_url(&lower, &options)).contains("820350188e8450269e11ebb545d3692cf35398")
    );

    let upper = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": "urn:uuid:75EF3FCC-9AE3-11EB-8E3E-10BF48838A41"
    });
    assert!(hex(&roundtrip_url(&upper, &options)).contains(
        "8203782437354546334643432d394145332d313145422d384533452d313042463438383338413431"
    ));

    let invalid = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": "urn:uuid:not-a-uuid"
    });
    assert_error_contains(
        encode_json_try(&invalid, &options),
        "ERR_INVALID_UUID",
        "invalid UUID",
    );
}

#[test]
fn encodes_and_decodes_did_key_and_did_v1_nym_base58btc_did_urls() {
    let options = url_options(&did_context());
    let key = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
    let did_doc = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": key,
        "event": format!("{key}#{key}")
    });
    assert!(hex(&roundtrip_url(&did_doc, &options)).contains(
        "821904015822ed0194966b7c08e405775f8de6cc1c4508f6eb227403e1025b2c8ad2d7477398c5b2"
    ));

    let nym = "did:v1:nym:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
    let nym_doc = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": nym,
        "event": format!("{nym}#not-base58-0")
    });
    assert!(hex(&roundtrip_url(&nym_doc, &options)).contains("821904005822ed019496"));

    let other = serde_json::json!({
        "@context": CONTEXT_URL,
        "id": "did:web:example.org"
    });
    assert!(hex(&roundtrip_url(&other, &options)).contains("7765623a6578616d706c652e6f7267"));
}

#[test]
fn encodes_and_decodes_data_urls() {
    let url = "https://example.org/context/v1";
    let data_url_context = serde_json::json!({
        "@context": {"data": {"@id": "ex:data", "@type": "@id"}}
    });
    let options = CborldOptions::default()
        .with_registry_entry(default_model_entry(
            2,
            serde_json::json!({"context": {url: 0x8000}}),
        ))
        .with_context(url, data_url_context.to_string());
    let vectors: Vec<(Json, &str)> = vec![
        (serde_json::json!("data:"), "d9cb1d8202a2001980001864820460"),
        (serde_json::json!("data:,"), "d9cb1d8202a20019800018648204612c"),
        (
            serde_json::json!(["data:", "data:"]),
            "d9cb1d8202a200198000186582820460820460",
        ),
        (
            serde_json::json!("data:;base64,"),
            "d9cb1d8202a200198000186483046040",
        ),
        (
            serde_json::json!("data:image/gif;base64,"),
            "d9cb1d8202a2001980001864830469696d6167652f67696640",
        ),
        (
            serde_json::json!("data:image/gif;base64,R0lGODdhAQABAIABAAAAAAAAACwAAAAAAQABAAACAkwBADs="),
            "d9cb1d8202a2001980001864830469696d6167652f6769665823474946383761010001008001000000000000002c00000000010001000002024c01003b",
        ),
        (
            serde_json::json!("data:text/plain,test"),
            "d9cb1d8202a200198000186482046f746578742f706c61696e2c74657374",
        ),
        (
            serde_json::json!("data:image/gif;base64,R0lGODdhAQABAIABAAAAAAAAACwAAAAAAQABAAACAkwBADs"),
            "d9cb1d8202a200198000186482047840696d6167652f6769663b6261736536342c52306c474f4464684151414241494142414141414141414141437741414141414151414241414143416b7742414473",
        ),
        (
            serde_json::json!("data:,A%20brief%20note"),
            "d9cb1d8202a20019800018648204712c4125323062726965662532306e6f7465",
        ),
        (
            serde_json::json!("data:text/plain;base64,SGVsbG8sIFdvcmxkIQ=="),
            "d9cb1d8202a200198000186483046a746578742f706c61696e4d48656c6c6f2c20576f726c6421",
        ),
    ];
    for (data, expected) in vectors {
        let doc = serde_json::json!({"@context": url, "data": data});
        let bytes = encode_json(&doc, &options);
        assert_eq!(hex(&bytes), expected, "data URL {data}");
        assert_eq!(
            decode_json_value(&bytes, &options),
            doc,
            "round-trip {data}"
        );
    }
}

// ---------------------------------------------------------------------------
// XSD date and dateTime codecs
// ---------------------------------------------------------------------------

fn date_context() -> Json {
    serde_json::json!({
        "@context": {
            "arbitraryPrefix": "http://www.w3.org/2001/XMLSchema#",
            "date": {"@id": "ex:date", "@type": "arbitraryPrefix:date"},
            "when": {"@id": "ex:when", "@type": "arbitraryPrefix:dateTime"}
        }
    })
}

fn date_options() -> CborldOptions {
    url_options(&date_context())
}

fn roundtrip_date(doc: &Json, options: &CborldOptions) -> Vec<u8> {
    let bytes = encode_json(doc, options);
    assert_eq!(decode_json_value(&bytes, options), *doc);
    bytes
}

#[test]
fn encodes_xsd_date_and_date_time_with_prefix_contexts() {
    let options = date_options();
    let date = serde_json::json!({"@context": CONTEXT_URL, "date": "2021-04-09"});
    assert_eq!(
        hex(&roundtrip_date(&date, &options)),
        "d9cb1d8202a20019800018661a606f9900"
    );
    let date_time = serde_json::json!({"@context": CONTEXT_URL, "when": "2021-04-09T20:38:55Z"});
    assert_eq!(
        hex(&roundtrip_date(&date_time, &options)),
        "d9cb1d8202a20019800018681a6070bb5f"
    );
}

#[test]
fn encodes_pre_epoch_and_millisecond_timestamps_losslessly() {
    let options = date_options();
    let pre = serde_json::json!({"@context": CONTEXT_URL, "date": "1969-12-31"});
    assert!(hex(&roundtrip_date(&pre, &options)).contains("3a0001517f"));

    let gregorian = serde_json::json!({"@context": CONTEXT_URL, "date": "1000-01-01"});
    let bytes = roundtrip_date(&gregorian, &options);
    let entries = payload_suffix_map(&bytes);
    assert!(entries
        .iter()
        .any(|(_, value)| value == &cbor::CborValue::Negative((30610224000i128 - 1) as u64)));

    let millis = serde_json::json!({"@context": CONTEXT_URL, "when": "2021-04-09T20:38:55.123Z"});
    let bytes = roundtrip_date(&millis, &options);
    let seconds = 1_618_000_735u64; // 2021-04-09T20:38:55Z
    let array_hex = hex(&cbor::encode_deterministic(&cbor::CborValue::Array(vec![
        cbor::CborValue::Unsigned(seconds),
        cbor::CborValue::Unsigned(123),
    ]))
    .unwrap());
    assert!(hex(&bytes).contains(&format!("1868{array_hex}")));
}

#[test]
fn leaves_lossy_or_non_canonical_date_values_as_strings() {
    let options = date_options();
    let values = [
        "2021-04-09T20:38:55+01:00",
        "2021-04-09T20:38:55.5Z",
        "2021-04-09T20:38:55.1234Z",
        "2021-02-30",
        "2021-04-09T20:38:55",
        "-1000-01-01",
        "10000-01-01",
        "not-a-date",
    ];
    for value in values {
        let doc = serde_json::json!({"@context": CONTEXT_URL, "when": value});
        let bytes = roundtrip_date(&doc, &options);
        let entries = payload_suffix_map(&bytes);
        let found = entries.iter().any(|(_, item)| match item {
            cbor::CborValue::Text(text) => text == value,
            _ => false,
        });
        assert!(found, "{value} should remain a text string");
    }
}

#[test]
fn round_trips_a_wide_date_and_date_time_range() {
    let options = date_options();
    let doc = serde_json::json!({
        "@context": CONTEXT_URL,
        "date": ["-1000-01-01", "0-01-01", "1000-01-01", "1969-12-31",
                 "1970-01-01", "2000-01-01", "3000-01-01", "10000-01-01"],
        "when": ["-1000-01-01T00:00:00Z", "0-01-01T00:00:00Z",
                 "1000-01-01T00:00:00Z", "1960-01-01T00:00:00Z",
                 "1969-12-31T23:59:59Z", "1970-01-01T00:00:00Z",
                 "1000-01-01T00:00:00.123Z", "10000-01-01T00:00:00Z"]
    });
    let bytes = roundtrip_date(&doc, &options);
    assert!(!bytes.is_empty());
}

#[test]
fn uses_dictionary_entries_before_the_codec_and_encodes_them_as_bytes() {
    let entry = default_model_entry(
        2,
        serde_json::json!({
            "context": {CONTEXT_URL: 0x8000},
            "http://www.w3.org/2001/XMLSchema#dateTime": {
                "2021-04-09T20:38:55Z": 0x8001
            }
        }),
    );
    let options = CborldOptions::default()
        .with_registry_entry(entry)
        .with_context(CONTEXT_URL, date_context().to_string());
    let doc = serde_json::json!({"@context": CONTEXT_URL, "when": "2021-04-09T20:38:55Z"});
    assert_eq!(
        hex(&roundtrip_date(&doc, &options)),
        "d9cb1d8202a2001980001868428001"
    );
}

// ---------------------------------------------------------------------------
// Multibase codec and scoped contexts
// ---------------------------------------------------------------------------

fn multibase_context() -> Json {
    serde_json::json!({
        "@context": {
            "foo": {"@id": "ex:foo", "@type": "https://w3id.org/security#multibase"}
        }
    })
}

fn scoped_roundtrip(doc: &Json, context: &Json, entry: RegistryEntry) -> Vec<u8> {
    let options = CborldOptions::default()
        .with_registry_entry(entry)
        .with_context(CONTEXT_URL, context.to_string());
    let bytes = encode_json(doc, &options);
    assert_eq!(decode_json_value(&bytes, &options), *doc);
    bytes
}

#[test]
fn encodes_base58btc_base64url_and_base64pad_multibase_values() {
    let doc = serde_json::json!({"@context": CONTEXT_URL, "foo": ["MAQID", "zLdp", "uAQID"]});
    assert_eq!(
        hex(&scoped_roundtrip(
            &doc,
            &multibase_context(),
            context_entry()
        )),
        "d9cb1d8202a200198000186583444d010203447a0102034475010203"
    );
}

#[test]
fn compresses_scoped_context_values_exactly_like_the_reference_impl() {
    let type_scope = serde_json::json!({
        "@context": {
            "Foo": {
                "@id": "ex:Foo",
                "@context": {
                    "foo": {"@id": "ex:foo", "@type": "https://w3id.org/security#multibase"}
                }
            },
            "other": "ex:other"
        }
    });
    let doc = serde_json::json!({
        "@context": CONTEXT_URL,
        "@type": "Foo",
        "other": {"foo": ["MAQID", "zLdp", "uAQID"]}
    });
    assert_eq!(
        hex(&scoped_roundtrip(&doc, &type_scope, context_entry())),
        "d9cb1d8202a3001980000218641866a1186983654d41514944647a4c6470657541514944"
    );

    let property_scope = serde_json::json!({
        "@context": {
            "nest": {
                "@id": "ex:nest",
                "@context": {
                    "foo": {"@id": "ex:foo", "@type": "https://w3id.org/security#multibase"}
                }
            }
        }
    });
    let property_doc = serde_json::json!({
        "@context": CONTEXT_URL,
        "nest": {"foo": ["MAQID", "zLdp", "uAQID"]}
    });
    assert_eq!(
        hex(&scoped_roundtrip(
            &property_doc,
            &property_scope,
            context_entry()
        )),
        "d9cb1d8202a2001980001864a1186783444d010203447a0102034475010203"
    );
}

#[test]
fn honors_propagate_false_and_reverts_type_scoped_terms() {
    let context = serde_json::json!({
        "@context": {
            "foo": "ex:foo",
            "other": "ex:other",
            "nest": {
                "@id": "ex:nest",
                "@context": {
                    "@propagate": false,
                    "foo": {"@id": "ex:foo", "@type": "https://w3id.org/security#multibase"}
                }
            }
        }
    });
    let doc = serde_json::json!({
        "@context": CONTEXT_URL,
        "nest": {
            "foo": ["MAQID", "zLdp", "uAQID"],
            "other": {"foo": ["MAQID", "zLdp", "uAQID"]}
        }
    });
    assert_eq!(
        hex(&scoped_roundtrip(&doc, &context, context_entry())),
        "d9cb1d8202a2001980001866a2186583444d010203447a0102034475010203\
         1868a1186583654d41514944647a4c6470657541514944"
    );
}

#[test]
fn allows_protected_redefinition_with_the_same_definition_only() {
    let protected_context = serde_json::json!({
        "@context": {
            "@protected": true,
            "foo": "ex:foo",
            "Foo": {
                "@id": "ex:Foo",
                "@context": {"foo": "ex:foo"}
            }
        }
    });
    let doc = serde_json::json!({"@context": CONTEXT_URL, "@type": "Foo"});
    assert_eq!(
        hex(&scoped_roundtrip(&doc, &protected_context, context_entry())),
        "d9cb1d8202a200198000021864"
    );

    let conflicting = serde_json::json!({
        "@context": [
            {"@protected": true, "foo": "ex:foo"},
            {"foo": "ex:bar"}
        ],
        "foo": "x"
    });
    assert_error_contains(
        encode_json_try(&conflicting, &url_options(&multibase_context())),
        "ERR_PROTECTED_TERM_REDEFINITION",
        "protected term",
    );
}

#[test]
fn compresses_multibase_values_through_a_type_dictionary() {
    let entry = default_model_entry(
        2,
        serde_json::json!({
            "context": {CONTEXT_URL: 0x8000},
            "https://w3id.org/security#multibase": {
                "MAQID": 0x8001,
                "zLdp": 0x8002,
                "uAQID": 0x8003
            }
        }),
    );
    let doc = serde_json::json!({"@context": CONTEXT_URL, "foo": ["MAQID", "zLdp", "uAQID"]});
    assert_eq!(
        hex(&scoped_roundtrip(&doc, &multibase_context(), entry)),
        "d9cb1d8202a200198000186583198001198002198003"
    );
}

#[test]
fn refuses_malformed_multibase_payloads_cleanly() {
    let options = url_options(&multibase_context());
    for value in ["z0OIl", "uA", "uAQID=", "u!"] {
        let doc = serde_json::json!({"@context": CONTEXT_URL, "foo": value});
        assert_error_contains(
            encode_json_try(&doc, &options),
            "ERR_INVALID_MULTIBASE",
            "multibase",
        );
    }
}

#[test]
fn handles_native_json_values_and_none_typed_dictionaries() {
    let doc = serde_json::json!({
        "@context": {"foo": "ex:foo"},
        "foo": [-1, 0, 1, true, false, 1.1, 1.0, -1.1, "text"]
    });
    let bytes = encode_json(&doc, &CborldOptions::default());
    assert_eq!(
        hex(&bytes),
        "d9cb1d8201a200a163666f6f6665783a666f6f186589200001f5f4\
         fb3ff199999999999a01fbbff199999999999a6474657874"
    );
    // 1.0 encodes as the integer 1 (safe integral numbers are CBOR
    // integers per the specification), so the decoded document carries
    // integer 1 where the input had float 1.0.
    let mut expected = doc.clone();
    expected["foo"][6] = serde_json::json!(1);
    assert_eq!(
        decode_json_value(&bytes, &CborldOptions::default()),
        expected
    );

    let none_entry = default_model_entry(2, serde_json::json!({"none": {"abcde": 0x8000}}));
    let options = CborldOptions::default().with_registry_entry(none_entry);
    let none_doc = serde_json::json!({
        "@context": {"foo": "example.com/bar#foo"},
        "foo": "abcde"
    });
    let none_bytes = encode_json(&none_doc, &options);
    assert!(hex(&none_bytes).contains("1864428000"));
    assert_eq!(decode_json_value(&none_bytes, &options), none_doc);
}

// ---------------------------------------------------------------------------
// Malformed inputs and structured errors
// ---------------------------------------------------------------------------

#[test]
fn refuses_malformed_cbor_ld_payloads_with_structured_errors() {
    let default = CborldOptions::default();
    assert_error_contains(
        cborld::decode(b"\x00", &default),
        "ERR_NON_CBOR_LD_TAG",
        "not tagged",
    );
    assert_error_code(
        cborld::decode(&[0xc0, 0xa0], &default),
        "ERR_NON_CBOR_LD_TAG",
        "non-51997 tag",
    );
    assert_error_contains(
        cborld::decode(&[0xd9, 0xcb, 0x1d, 0x81, 0x00], &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "two-element array",
    );
    assert_error_contains(
        cborld::decode(&[0xd9, 0xcb, 0x1d, 0x82, 0x20, 0xa0], &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "unsigned integer",
    );
    assert_error_contains(
        cborld::decode(b"\xd9\xcb\x1d\x82", &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "malformed CBOR-LD payload",
    );

    let scalar_document = wire(1, cbor::CborValue::Text("x".to_string()));
    assert_error_contains(
        cborld::decode(&scalar_document, &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "map or an array",
    );
    let nested_tag = wire(
        1,
        cbor::CborValue::Tag(1, Box::new(cbor::CborValue::Text("x".to_string()))),
    );
    assert_error_contains(
        cborld::decode(&nested_tag, &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "nested CBOR tag",
    );
    let undefined_item = wire(1, cbor::CborValue::Undefined);
    assert_error_contains(
        cborld::decode(&undefined_item, &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "undefined",
    );
    let simple_item = wire(1, cbor::CborValue::Simple(5));
    assert_error_contains(
        cborld::decode(&simple_item, &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "simple value",
    );
    let nan = wire(1, cbor::CborValue::Float(f64::NAN));
    assert_error_contains(
        cborld::decode(&nan, &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "non-finite",
    );

    let bytes = cborld::encode(r#"{"a":1}"#, &default).unwrap();
    let mut trailing = bytes.clone();
    trailing.push(0x00);
    assert_error_contains(
        cborld::decode(&trailing, &default),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "trailing bytes",
    );
}

#[test]
fn refuses_invalid_documents_at_encode_time() {
    let default = CborldOptions::default();
    assert_error_contains(
        cborld::encode(r#"{"a":1,"a":2}"#, &default),
        "ERR_INVALID_DOCUMENT",
        "duplicate key",
    );
    assert_error_code(
        cborld::encode("{bad", &default),
        "ERR_INVALID_DOCUMENT",
        "bad JSON",
    );
    assert_error_contains(
        cborld::encode("123", &default),
        "ERR_INVALID_DOCUMENT",
        "map or an array",
    );
    assert_error_code(
        cborld::encode("true", &default),
        "ERR_INVALID_DOCUMENT",
        "scalar bool",
    );
}

#[test]
fn refuses_invalid_term_definitions_and_payload_term_identifiers() {
    let default = CborldOptions::default();
    assert_error_contains(
        cborld::encode(r#"{"@context":{"foo":[]},"foo":"x"}"#, &default),
        "ERR_INVALID_TERM_DEFINITION",
        "must be a string or an object",
    );

    let unknown_term = wire(
        1,
        cbor::CborValue::Map(vec![(
            cbor::CborValue::Unsigned(100),
            cbor::CborValue::Text("x".to_string()),
        )]),
    );
    assert_error_contains(
        cborld::decode(&unknown_term, &default),
        "ERR_UNKNOWN_CBORLD_TERM_ID",
        "unknown CBOR-LD term identifier",
    );

    let entry = spec_entry(
        2,
        serde_json::json!({"none": {"x": 1}}),
        false,
        serde_json::json!({}),
    );
    let integer_key = wire(
        2,
        cbor::CborValue::Map(vec![(
            cbor::CborValue::Unsigned(1),
            cbor::CborValue::Text("x".to_string()),
        )]),
    );
    assert_error_contains(
        cborld::decode(
            &integer_key,
            &CborldOptions::default().with_registry_entry(entry),
        ),
        "ERR_UNKNOWN_CBORLD_TERM_ID",
        "must be a string",
    );
}

#[test]
fn refuses_unknown_compressed_values_and_contexts() {
    let entry = spec_entry(
        2,
        serde_json::json!({"url": {"x": 1}}),
        false,
        serde_json::json!({}),
    );
    let payload = wire(
        2,
        cbor::CborValue::Map(vec![
            (
                cbor::CborValue::Text("@context".to_string()),
                cbor::CborValue::Map(vec![(
                    cbor::CborValue::Text("id".to_string()),
                    cbor::CborValue::Text("@id".to_string()),
                )]),
            ),
            (
                cbor::CborValue::Text("id".to_string()),
                cbor::CborValue::Bytes(vec![0x05]),
            ),
        ]),
    );
    assert_error_contains(
        cborld::decode(
            &payload,
            &CborldOptions::default().with_registry_entry(entry),
        ),
        "ERR_UNKNOWN_COMPRESSED_VALUE",
        "unknown compressed value",
    );

    let context_entry = spec_entry(
        2,
        serde_json::json!({"none": {"x": 1}}),
        false,
        serde_json::json!({}),
    );
    let payload = wire(
        2,
        cbor::CborValue::Map(vec![(
            cbor::CborValue::Text("@context".to_string()),
            cbor::CborValue::Unsigned(1),
        )]),
    );
    assert_error_contains(
        cborld::decode(
            &payload,
            &CborldOptions::default().with_registry_entry(context_entry),
        ),
        "ERR_UNDEFINED_COMPRESSED_CONTEXT",
        "undefined compressed context",
    );

    let default = CborldOptions::default();
    let both_contexts = wire(
        1,
        cbor::CborValue::Map(vec![
            (
                cbor::CborValue::Unsigned(0),
                cbor::CborValue::Text("https://e.org/c".to_string()),
            ),
            (cbor::CborValue::Unsigned(1), cbor::CborValue::Array(vec![])),
        ]),
    );
    assert_error_contains(
        cborld::decode(&both_contexts, &default),
        "ERR_INVALID_ENCODED_CONTEXT",
        "both singular and plural",
    );

    let plural_context = wire(
        1,
        cbor::CborValue::Map(vec![(
            cbor::CborValue::Unsigned(1),
            cbor::CborValue::Text("not-an-array".to_string()),
        )]),
    );
    assert_error_contains(
        cborld::decode(&plural_context, &default),
        "ERR_INVALID_ENCODED_CONTEXT",
        "must be an array",
    );
}

#[test]
fn refuses_decoded_byte_sequences_and_non_string_map_keys() {
    let byte_payload = wire(
        0,
        cbor::CborValue::Map(vec![(
            cbor::CborValue::Text("a".to_string()),
            cbor::CborValue::Bytes(vec![0x01]),
        )]),
    );
    assert_error_contains(
        cborld::decode(&byte_payload, &CborldOptions::default()),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "byte sequence",
    );

    let int_key_payload = wire(
        0,
        cbor::CborValue::Map(vec![(
            cbor::CborValue::Unsigned(1),
            cbor::CborValue::Text("x".to_string()),
        )]),
    );
    assert_error_contains(
        cborld::decode(&int_key_payload, &CborldOptions::default()),
        "ERR_INVALID_PAYLOAD_STRUCTURE",
        "non-string map key",
    );
}

#[test]
fn enforces_the_cbor_and_conversion_hazard_limits() {
    let mut nested = String::from("\"leaf\"");
    for _ in 0..140 {
        nested = format!("[{nested}]");
    }
    let document = format!(r#"{{"a":{nested}}}"#);
    match cborld::encode(&document, &CborldOptions::default()) {
        Err(Error::SizeLimitExceeded { kind, .. }) => {
            assert!(
                kind == "cborld_depth" || kind == "cbor_depth",
                "unexpected limit kind {kind}"
            );
        }
        other => panic!("expected a depth limit error, got {other:?}"),
    }

    let mut payload = cborld::PREFIX.to_vec();
    payload.push(0x00);
    payload.extend(std::iter::repeat_n(0x81, 139));
    payload.push(0x80);
    match cborld::decode(&payload, &CborldOptions::default()) {
        Err(Error::SizeLimitExceeded { kind, .. }) => assert_eq!(kind, "cbor_depth"),
        other => panic!("expected a CBOR depth limit error, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Options JSON (the wasm and C ABI options shape) and round trips
// ---------------------------------------------------------------------------

#[test]
fn parses_options_json_with_contexts_registry_entries_and_type_tables() {
    let options_json = serde_json::json!({
        "registry_entry": {
            "id": 2,
            "typeTables": {"context": {"urn:foo": 32768}},
            "processingModel": {
                "semanticCompression": true,
                "codecs": default_codecs_json()
            }
        },
        "contexts": {
            "urn:foo": {"@context": {"foo": "ex:foo"}}
        }
    });
    let options = CborldOptions::from_json(&options_json.to_string()).unwrap();
    let doc = serde_json::json!({"@context": "urn:foo", "foo": "bar"});
    let bytes = encode_json(&doc, &options);
    assert_eq!(decode_json_value(&bytes, &options), doc);

    let options_json = serde_json::json!({
        "registry_entry_id": 100,
        "contexts": {
            "https://www.w3.org/ns/credentials/v2": r#"{"@context":{"@protected":true,"id":"@id","type":"@type"}}"#
        }
    });
    let options = CborldOptions::from_json(&options_json.to_string()).unwrap();
    assert_eq!(options.registry_entry_id, Some(100));
    assert!(options
        .contexts
        .contains_key("https://www.w3.org/ns/credentials/v2"));

    let table_options = CborldOptions::from_json(
        &serde_json::json!({
            "type_tables": {"context": {"urn:c": 5}}
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        table_options
            .type_tables
            .get("context")
            .unwrap()
            .get(&TableKey::text("urn:c")),
        Some(&5)
    );

    // Custom registry map plus a registry entry without its own id
    // (the options registry_entry_id supplies it).
    let registry_options = CborldOptions::from_json(
        &serde_json::json!({
            "registry_entry_id": 5,
            "registry": {
                "5": {"mode": "none"}
            }
        })
        .to_string(),
    )
    .unwrap();
    let payload = cborld::encode(r#"{"a":1}"#, &registry_options).unwrap();
    assert!(hex(&payload).starts_with("d9cb1d8205"));
    assert_eq!(
        cborld::decode_json(&payload, &registry_options).unwrap(),
        r#"{"a":1}"#
    );

    let entry_without_id = CborldOptions::from_json(
        &serde_json::json!({
            "registry_entry_id": 6,
            "registry_entry": {"mode": "none"}
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(entry_without_id.registry_entry.unwrap().id, 6);

    assert_error_code(
        CborldOptions::from_json("{bad"),
        "ERR_INVALID_OPTIONS",
        "malformed options JSON",
    );
    assert_error_code(
        CborldOptions::from_json("[]"),
        "ERR_INVALID_OPTIONS",
        "non-object options",
    );
}

#[test]
fn round_trips_nested_documents_and_arrays() {
    let context = serde_json::json!({
        "@context": {
            "id": "@id",
            "type": "@type",
            "name": "ex:name",
            "items": {"@id": "ex:items", "@container": "@set"},
            "link": {"@id": "ex:link", "@type": "@id"}
        }
    });
    let doc = serde_json::json!({
        "@context": "urn:roundtrip",
        "id": "https://example.org/root",
        "type": "Thing",
        "name": "Root",
        "items": [
            {"@id": "https://example.org/1", "name": "One", "link": "https://example.org/root"},
            {"name": "Two", "items": [null, true, 2, 2.5, "three"]},
            []
        ],
        "empty": {}
    });
    let options = CborldOptions::default().with_context("urn:roundtrip", context.to_string());
    let bytes = encode_json(&doc, &options);
    assert_eq!(decode_json_value(&bytes, &options), doc);
}
