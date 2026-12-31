//! Agent-payload canonicalization conformance vectors (moxml/canon#480).
//!
//! Drives the shared `fixtures/agent_payload/vectors.json`, kept
//! byte-identical to the Ruby canon gem's
//! `spec/fixtures/agent_payload/vectors.json`: RFC 8785 JCS vectors and
//! refusals, RFC 7638 JWK thumbprints, synthetic A2A/VERNOT/x402/SCITT
//! payload preimages, JWS signing inputs and deterministic CBOR claims.
//! Every expected value was computed by the shipped implementations and
//! cross-verified between Ruby `Canon::AgentPayload` and this crate; see
//! the fixture's `PROVENANCE.md`.

use canon_rs::agent_payload;
use canon_rs::{cbor, jcs_canonicalize, jcs_serialize, parse_json, Error, JsonNumber, JsonValue};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let raw = include_str!("fixtures/agent_payload/vectors.json");
    let parsed: Value = serde_json::from_str(raw).expect("vectors.json is valid JSON");
    assert_eq!(parsed["schema"], "canon-agent-payload-vectors/1");
    assert_eq!(parsed["provenance"], "PROVENANCE.md");
    parsed
}

fn items<'a>(vectors: &'a Value, key: &str) -> &'a Vec<Value> {
    vectors[key]
        .as_array()
        .unwrap_or_else(|| panic!("vectors.{key} must be an array"))
}

fn text<'a>(entry: &'a Value, key: &str) -> &'a str {
    entry[key]
        .as_str()
        .unwrap_or_else(|| panic!("field {key} must be a string in {entry}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(source: &str) -> Vec<u8> {
    let clean: String = source.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "hex length is even: {source}");
    (0..clean.len() / 2)
        .map(|index| {
            u8::from_str_radix(&clean[index * 2..index * 2 + 2], 16)
                .unwrap_or_else(|_| panic!("invalid hex in {source}"))
        })
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn float_value(name: &str) -> f64 {
    match name {
        "NaN" => f64::NAN,
        "Infinity" => f64::INFINITY,
        "-Infinity" => f64::NEG_INFINITY,
        other => panic!("unknown float literal {other}"),
    }
}

/// The vector's `reason` vocabulary mapped from canon-rs's typed errors.
fn ok<T>(result: Result<T, Error>, id: &str, operation: &str) -> T {
    result.unwrap_or_else(|error| panic!("{id}: {operation}: {error}"))
}

fn refusal_reason(error: &Error) -> String {
    match error {
        Error::JsonDuplicateKey(_) => "duplicate_key".to_string(),
        Error::JsonParse(message) => {
            if message.contains("surrogate") {
                "lone_surrogate".to_string()
            } else if message.contains("UTF-8") || message.contains("utf-8") {
                "invalid_utf8".to_string()
            } else {
                "malformed_json".to_string()
            }
        }
        Error::JcsNonFiniteNumber | Error::JsonNumberOutOfRange(_) => "non_finite".to_string(),
        Error::JcsIntegerOutOfRange(_) => "integer_out_of_range".to_string(),
        other => panic!("unexpected JCS refusal error variant: {other:?}"),
    }
}

fn cbor_refusal_reason(error: &Error) -> String {
    match error {
        Error::CborDuplicateKey(_) => "duplicate_key".to_string(),
        Error::CborParse(message) if message.contains("UTF-8") || message.contains("utf-8") => {
            "invalid_utf8".to_string()
        }
        Error::CborParse(_) => "malformed_cbor".to_string(),
        other => panic!("unexpected CBOR refusal error variant: {other:?}"),
    }
}

#[test]
fn jcs_vectors_match_ruby_canon() {
    for entry in items(&vectors(), "jcs_vectors") {
        let id = text(entry, "id");
        let input = text(entry, "input");
        let canonical = text(entry, "canonical");
        let expected_sha = text(entry, "sha256");
        assert_eq!(
            ok(agent_payload::jcs_preimage(input), id, "preimage"),
            canonical,
            "{id}: preimage"
        );
        assert_eq!(
            ok(
                agent_payload::jcs_preimage_bytes(input.as_bytes()),
                id,
                "preimage bytes"
            ),
            canonical,
            "{id}: preimage bytes"
        );
        assert_eq!(
            ok(jcs_canonicalize(input), id, "jcs_canonicalize"),
            canonical,
            "{id}: jcs_canonicalize"
        );
        let parsed = parse_json(input).unwrap_or_else(|error| panic!("{id}: {error}"));
        assert_eq!(
            ok(jcs_serialize(&parsed), id, "jcs_serialize(parse_json)"),
            canonical,
            "{id}: jcs_serialize(parse_json)"
        );
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            expected_sha,
            "{id}: sha256"
        );
        assert_eq!(
            ok(agent_payload::digest(input), id, "digest"),
            expected_sha,
            "{id}: digest"
        );
        assert_eq!(
            ok(jcs_canonicalize(canonical), id, "idempotence"),
            canonical,
            "{id}: idempotence"
        );
        if let Some(expected_hex) = entry.get("canonical_hex").and_then(Value::as_str) {
            assert_eq!(hex(canonical.as_bytes()), expected_hex, "{id}: bytes");
        }
    }
}

#[test]
fn jcs_number_vectors_match_ruby_canon() {
    for entry in items(&vectors(), "jcs_number_vectors") {
        let id = text(entry, "id");
        let bits_source = text(entry, "ieee754");
        let bits = u64::from_str_radix(bits_source, 16)
            .unwrap_or_else(|_| panic!("{id}: invalid bits {bits_source}"));
        let value = f64::from_bits(bits);
        let serialized = jcs_serialize(&JsonValue::Array(vec![JsonValue::Number(
            JsonNumber::Float(value),
        )]))
        .unwrap_or_else(|error| panic!("{id}: {error}"));
        assert_eq!(
            serialized,
            format!("[{}]", text(entry, "canonical")),
            "{id}: IEEE 754 bits {bits_source}"
        );
    }
}

#[test]
fn jcs_number_text_vectors_match_ruby_canon() {
    for entry in items(&vectors(), "jcs_number_text_vectors") {
        let id = text(entry, "id");
        let input = text(entry, "input");
        let canonical = text(entry, "canonical");
        assert_eq!(
            ok(jcs_canonicalize(input), id, "jcs_canonicalize"),
            canonical,
            "{id}"
        );
        assert_eq!(
            ok(agent_payload::jcs_preimage(input), id, "preimage"),
            canonical,
            "{id}"
        );
    }
}

#[test]
fn jcs_refusals_match_ruby_canon() {
    for entry in items(&vectors(), "jcs_refusals") {
        let id = text(entry, "id");
        let input_type = text(entry, "input_type");
        let expected_reason = text(entry, "reason");
        let error = match input_type {
            "json_text" => agent_payload::jcs_preimage(text(entry, "input"))
                .expect_err(&format!("{id}: must be refused")),
            "bytes" => agent_payload::jcs_preimage_bytes(&unhex(text(entry, "input_hex")))
                .expect_err(&format!("{id}: must be refused")),
            "float" => jcs_serialize(&JsonValue::Array(vec![JsonValue::Number(
                JsonNumber::Float(float_value(text(entry, "input"))),
            )]))
            .expect_err(&format!("{id}: must be refused")),
            other => panic!("{id}: unknown input_type {other}"),
        };
        assert_eq!(
            refusal_reason(&error),
            expected_reason,
            "{id}: refusal reason (error: {error:?})"
        );
    }
}

#[test]
fn jwk_thumbprints_match_ruby_canon() {
    for entry in items(&vectors(), "jwk_thumbprints") {
        let id = text(entry, "id");
        let jwk_json = entry["jwk"].to_string();
        let canonical = text(entry, "canonical");
        let thumbprint = text(entry, "thumbprint");
        let expected_sha = text(entry, "sha256");
        assert_eq!(
            ok(
                agent_payload::jwk_thumbprint_preimage(&jwk_json),
                id,
                "preimage"
            ),
            canonical,
            "{id}: preimage"
        );
        assert_eq!(
            ok(agent_payload::jwk_thumbprint(&jwk_json), id, "thumbprint"),
            thumbprint,
            "{id}: thumbprint"
        );
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            expected_sha,
            "{id}: canonical sha256"
        );
        assert_eq!(
            agent_payload::base64url(&Sha256::digest(canonical.as_bytes())),
            thumbprint,
            "{id}: base64url(SHA-256(preimage))"
        );
    }
}

#[test]
fn payload_preimages_match_ruby_canon() {
    for entry in items(&vectors(), "payloads") {
        let id = text(entry, "id");
        let input = text(entry, "input");
        let canonical = text(entry, "canonical");
        let expected_sha = text(entry, "sha256");
        assert_eq!(
            ok(agent_payload::jcs_preimage(input), id, "preimage"),
            canonical,
            "{id}: preimage"
        );
        let parsed = parse_json(input).unwrap_or_else(|error| panic!("{id}: {error}"));
        assert_eq!(
            ok(jcs_serialize(&parsed), id, "graph canonical form"),
            canonical,
            "{id}: graph canonical form"
        );
        assert_eq!(
            ok(agent_payload::digest(input), id, "digest"),
            expected_sha,
            "{id}: digest"
        );
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            expected_sha,
            "{id}: sha256"
        );
        assert_eq!(
            ok(jcs_canonicalize(canonical), id, "idempotence"),
            canonical,
            "{id}: idempotence"
        );
    }
}

#[test]
fn jws_signing_inputs_match_ruby_canon() {
    for entry in items(&vectors(), "jws_vectors") {
        let id = text(entry, "id");
        let header = text(entry, "header");
        let header_canonical = text(entry, "header_canonical");
        let signing_input = text(entry, "signing_input");
        assert_eq!(
            ok(jcs_canonicalize(header), id, "header canonical form"),
            header_canonical,
            "{id}: header canonical form"
        );
        if let Some(payload_canonical) = entry.get("payload_canonical").and_then(Value::as_str) {
            let payload = text(entry, "payload");
            assert_eq!(
                ok(jcs_canonicalize(payload), id, "payload canonical form"),
                payload_canonical,
                "{id}: payload canonical form"
            );
            assert_eq!(
                ok(
                    agent_payload::jws_signing_input(header, payload),
                    id,
                    "signing input"
                ),
                signing_input,
                "{id}: signing input"
            );
            assert_eq!(
                ok(
                    agent_payload::jws_signing_input_bytes(header, payload_canonical.as_bytes()),
                    id,
                    "signing input over canonical payload bytes"
                ),
                signing_input,
                "{id}: signing input over canonical payload bytes"
            );
        } else {
            let payload_bytes = unhex(text(entry, "payload_hex"));
            if let Some(payload_text) = entry.get("payload_text").and_then(Value::as_str) {
                assert_eq!(payload_text.as_bytes(), payload_bytes.as_slice(), "{id}");
            }
            assert_eq!(
                ok(
                    agent_payload::jws_signing_input_bytes(header, &payload_bytes),
                    id,
                    "raw payload signing input"
                ),
                signing_input,
                "{id}: raw payload signing input"
            );
        }
        assert_eq!(
            signing_input,
            format!(
                "{}.{}",
                agent_payload::base64url(header_canonical.as_bytes()),
                signing_input
                    .split_once('.')
                    .map(|(_, payload)| payload)
                    .expect("signing input has a dot")
            ),
            "{id}: base64url(header) prefix"
        );
    }
}

#[test]
fn cbor_vectors_match_ruby_canon() {
    for entry in items(&vectors(), "cbor_vectors") {
        let id = text(entry, "id");
        let input = unhex(text(entry, "input_hex"));
        let expected = unhex(text(entry, "canonical_hex"));
        let expected_sha = text(entry, "sha256");
        assert_eq!(
            ok(cbor::canonical_form(&input), id, "cbor canonical form"),
            expected,
            "{id}: cbor canonical form"
        );
        assert_eq!(
            ok(
                agent_payload::cbor_canonical_form(&input),
                id,
                "agent_payload CBOR canonical form"
            ),
            expected,
            "{id}: agent_payload CBOR canonical form"
        );
        assert_eq!(
            ok(cbor::canonical_digest(&input), id, "cbor digest"),
            expected_sha,
            "{id}: cbor digest"
        );
        assert_eq!(
            ok(
                agent_payload::cbor_digest(&input),
                id,
                "agent_payload CBOR digest"
            ),
            expected_sha,
            "{id}: agent_payload CBOR digest"
        );
        assert_eq!(
            sha256_hex(&expected),
            expected_sha,
            "{id}: sha256 of canonical bytes"
        );
        assert_eq!(
            ok(cbor::canonical_form(&expected), id, "fixed point"),
            expected,
            "{id}: fixed point"
        );
        assert!(
            cbor::parse_strict(&expected).is_ok(),
            "{id}: deterministic input accepted by parse_strict"
        );
    }
}

#[test]
fn cbor_refusals_match_ruby_canon() {
    for entry in items(&vectors(), "cbor_refusals") {
        let id = text(entry, "id");
        let input = unhex(text(entry, "input_hex"));
        let expected_reason = text(entry, "reason");
        let error = agent_payload::cbor_digest(&input)
            .expect_err(&format!("{id}: agent_payload digest must be refused"));
        assert_eq!(
            cbor_refusal_reason(&error),
            expected_reason,
            "{id}: agent_payload refusal reason ({error:?})"
        );
        let cbor_error =
            cbor::canonical_form(&input).expect_err(&format!("{id}: cbor must be refused"));
        assert_eq!(
            cbor_refusal_reason(&cbor_error),
            expected_reason,
            "{id}: cbor refusal reason ({cbor_error:?})"
        );
    }
}
