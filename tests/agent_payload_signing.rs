//! JWS, A2A Agent Card, A2A signed-receipt and PQ hybrid delegation
//! conformance tests (moxml/canon-rs#66).
//!
//! Drives the shared agent-payload JWS vectors, the Council of AI
//! `signed-receipts/v1` conformance and ML-DSA-65 interop vectors, and
//! the `draft-durga-pquip-pqc-agentic-delegation-02` vectors through a
//! pluggable backend.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use canon_rs::agent_payload::{agent_card, jws, pq_delegation, sha3, signed_receipt};
use canon_rs::data_integrity::multibase;
use canon_rs::signing::{Backend, SignatureAlgorithm, TestBackend};
use canon_rs::{jcs_serialize, Error, JsonValue, Result};
use serde_json::Value;

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn read(relative: &str) -> String {
    fs::read_to_string(fixture_root().join(relative))
        .unwrap_or_else(|error| panic!("cannot read fixture {relative}: {error}"))
}

fn json(relative: &str) -> Value {
    serde_json::from_str(&read(relative)).expect("fixture is valid JSON")
}

fn unhex(text: &str) -> Vec<u8> {
    multibase::decode_hex(text).unwrap_or_else(|error| panic!("invalid hex {text}: {error}"))
}

fn hex(bytes: &[u8]) -> String {
    multibase::encode_hex(bytes)
}

fn test_error(reason: &str, message: &str) -> Error {
    Error::AgentPayloadSigning {
        reason: reason.to_string(),
        message: message.to_string(),
    }
}

fn expect_agent_error<T>(result: Result<T>, reason: &str, label: &str) {
    match result {
        Ok(_) => panic!("{label}: expected error {reason}"),
        Err(error) => assert_eq!(error.reason(), Some(reason), "{label}: {error:?}"),
    }
}

fn jcs_eq(left: &str, right: &str) -> bool {
    canon_rs::agent_payload::jcs_preimage(left).expect("JCS left")
        == canon_rs::agent_payload::jcs_preimage(right).expect("JCS right")
}

// -- JWS -------------------------------------------------------------------

#[test]
fn jws_signing_inputs_match_the_shared_vectors() {
    let vectors = json("agent_payload/vectors.json");
    for entry in vectors["jws_vectors"].as_array().expect("jws_vectors") {
        let id = entry["id"].as_str().expect("id");
        let header = entry["header"].as_str().expect("header");
        let header_canonical = entry["header_canonical"]
            .as_str()
            .expect("header_canonical");
        let signing_input = entry["signing_input"].as_str().expect("signing_input");
        let encoded =
            jws::encode_protected_header(header).unwrap_or_else(|error| panic!("{id}: {error}"));
        assert_eq!(
            encoded,
            canon_rs::agent_payload::base64url(header_canonical.as_bytes()),
            "{id}: encoded protected header"
        );
        let decoded =
            jws::decode_protected_header(&encoded).unwrap_or_else(|error| panic!("{id}: {error}"));
        assert_eq!(
            jcs_serialize(&decoded).expect("serialize header"),
            *header_canonical,
            "{id}: decoded protected header"
        );
        if let Some(payload) = entry.get("payload").and_then(Value::as_str) {
            assert_eq!(
                jws::compact_signing_input(header, payload)
                    .unwrap_or_else(|error| panic!("{id}: {error}")),
                signing_input,
                "{id}: compact signing input"
            );
            assert_eq!(
                jws::detached_signing_input(header, payload)
                    .unwrap_or_else(|error| panic!("{id}: {error}")),
                signing_input,
                "{id}: detached signing input"
            );
            assert_eq!(
                jws::signing_input_encoded(&encoded, payload)
                    .unwrap_or_else(|error| panic!("{id}: {error}")),
                signing_input,
                "{id}: encoded-header signing input"
            );
            assert_eq!(
                canon_rs::agent_payload::jws_signing_input(header, payload).expect("legacy helper"),
                signing_input,
                "{id}: agent_payload helper"
            );
        } else {
            let payload_bytes = unhex(entry["payload_hex"].as_str().expect("payload_hex"));
            assert_eq!(
                jws::compact_signing_input_bytes(header, &payload_bytes)
                    .unwrap_or_else(|error| panic!("{id}: {error}")),
                signing_input,
                "{id}: raw compact signing input"
            );
            assert_eq!(
                jws::detached_signing_input_bytes(header, &payload_bytes)
                    .unwrap_or_else(|error| panic!("{id}: {error}")),
                signing_input,
                "{id}: raw detached signing input"
            );
            assert_eq!(
                jws::signing_input_encoded_bytes(&encoded, &payload_bytes)
                    .unwrap_or_else(|error| panic!("{id}: {error}")),
                signing_input,
                "{id}: raw encoded signing input"
            );
        }
    }
}

#[test]
fn jws_signs_and_verifies_every_algorithm_and_rejects_tampering() {
    let payload = r#"{"b":1,"a":[true,null]}"#;
    let private = b"jws private key";
    let backend = TestBackend;
    assert_eq!(
        jws::supported_algorithms(),
        vec![
            "EdDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384",
            "PS512"
        ]
    );
    for entry in jws::ALGORITHMS {
        let header = format!(r#"{{"alg":"{}","typ":"JOSE","kid":"key-1"}}"#, entry.name);
        let signed = jws::sign(&header, payload, private, &backend, None)
            .unwrap_or_else(|error| panic!("{}: sign: {error}", entry.name));
        assert!(
            !signed.signature.is_empty(),
            "{}: signature value",
            entry.name
        );
        let public_key = backend
            .public_key(entry.algorithm, private)
            .expect("public key");
        assert!(
            jws::verify(
                &signed.protected,
                payload,
                &signed.signature,
                Some(&public_key),
                None,
                &backend,
                None,
            )
            .unwrap_or_else(|error| panic!("{}: verify: {error}", entry.name)),
            "{}: verifies",
            entry.name
        );
        assert!(
            !jws::verify(
                &signed.protected,
                r#"{"a":[false],"b":1}"#,
                &signed.signature,
                Some(&public_key),
                None,
                &backend,
                None,
            )
            .expect("tampered payload"),
            "{}: tampered payload rejected",
            entry.name
        );
        let mut tampered_signature = signed.signature.clone();
        let first = tampered_signature.remove(0);
        let replacement = if first == 'A' { 'B' } else { 'A' };
        tampered_signature.insert(0, replacement);
        assert!(
            !jws::verify(
                &signed.protected,
                payload,
                &tampered_signature,
                Some(&public_key),
                None,
                &backend,
                None,
            )
            .expect("tampered signature"),
            "{}: tampered signature rejected",
            entry.name
        );
        let header_value: Value = serde_json::from_str(&header).expect("header");
        let mut tampered_header = header_value.clone();
        tampered_header["kid"] = Value::String("key-2".into());
        let tampered_protected =
            jws::encode_protected_header(&serde_json::to_string(&tampered_header).expect("header"))
                .expect("encode");
        assert!(
            !jws::verify(
                &tampered_protected,
                payload,
                &signed.signature,
                Some(&public_key),
                None,
                &backend,
                None,
            )
            .expect("tampered header"),
            "{}: tampered header rejected",
            entry.name
        );

        let to_json: Value =
            serde_json::from_str(&signed.to_json().expect("to_json")).expect("json");
        assert_eq!(to_json["protected"], signed.protected.as_str());
        assert_eq!(to_json["signature"], signed.signature.as_str());
    }

    // Raw octet payload.
    let header = r#"{"alg":"EdDSA","typ":"JOSE","kid":"key-1"}"#;
    let signed =
        jws::sign_bytes(header, b"raw payload", private, &backend, None).expect("sign bytes");
    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, private)
        .expect("public key");
    assert!(jws::verify_bytes(
        &signed.protected,
        b"raw payload",
        &signed.signature,
        Some(&public_key),
        None,
        &backend,
        None,
    )
    .expect("verify bytes"));
    assert!(!jws::verify_bytes(
        &signed.protected,
        b"raw tampered",
        &signed.signature,
        Some(&public_key),
        None,
        &backend,
        None,
    )
    .expect("tampered bytes"));

    // Key resolver.
    let resolver = |decoded: &JsonValue| {
        if decoded.get("kid").and_then(JsonValue::as_str) == Some("key-1") {
            Some(public_key.clone())
        } else {
            None
        }
    };
    let json_signed = jws::sign(header, payload, private, &backend, None).expect("sign json");
    assert!(jws::verify(
        &json_signed.protected,
        payload,
        &json_signed.signature,
        None,
        Some(&resolver),
        &backend,
        None,
    )
    .expect("verify resolver"));
    let missing = |_decoded: &JsonValue| None;
    let error = jws::verify(
        &json_signed.protected,
        payload,
        &json_signed.signature,
        None,
        Some(&missing),
        &backend,
        None,
    )
    .expect_err("missing key");
    assert_eq!(error.reason(), Some("missing_key"));
}

#[test]
fn jws_rejects_unsupported_and_malformed_headers() {
    let payload = r#"{"a":1}"#;
    let backend = TestBackend;
    expect_agent_error(
        jws::sign(r#"{"alg":"none"}"#, payload, b"key", &backend, None),
        "unsupported_jws_algorithm",
        "alg none sign",
    );
    let encoded_none = jws::encode_protected_header(r#"{"alg":"none"}"#).expect("encode");
    expect_agent_error(
        jws::verify(
            &encoded_none,
            payload,
            "AQ",
            Some(&[1u8; 32]),
            None,
            &backend,
            None,
        ),
        "unsupported_jws_algorithm",
        "alg none verify",
    );
    expect_agent_error(
        jws::sign(r#"{"typ":"JOSE"}"#, payload, b"key", &backend, None),
        "invalid_jws_header",
        "missing alg",
    );
    expect_agent_error(
        jws::sign(r#"{"alg":1}"#, payload, b"key", &backend, None),
        "invalid_jws_header",
        "non-string alg",
    );
    let header = r#"{"alg":"ES256"}"#;
    expect_agent_error(
        jws::sign(header, payload, b"key", &backend, Some("EdDSA")),
        "invalid_jws_header",
        "explicit alg mismatch",
    );
    expect_agent_error(
        jws::decode_protected_header("not-canonical"),
        "invalid_jws_header",
        "bad header encoding",
    );
    let non_object = canon_rs::agent_payload::base64url(b"[]");
    expect_agent_error(
        jws::decode_protected_header(&non_object),
        "invalid_jws_header",
        "non-object header",
    );
    let malformed = canon_rs::agent_payload::base64url(b"{");
    expect_agent_error(
        jws::decode_protected_header(&malformed),
        "invalid_jws_header",
        "malformed header JSON",
    );
    let signed = jws::sign(header, payload, b"key", &backend, None).expect("sign");
    let public_key = backend
        .public_key(SignatureAlgorithm::Es256, b"key")
        .expect("public key");
    expect_agent_error(
        jws::verify(
            &signed.protected,
            payload,
            "AQ==",
            Some(&public_key),
            None,
            &backend,
            None,
        ),
        "invalid_input",
        "padded signature",
    );
}

// -- Agent Card ------------------------------------------------------------

#[test]
fn agent_card_canonical_payload_matches_the_shared_vector() {
    let vectors = json("agent_payload/vectors.json");
    let vector = &vectors["jws_vectors"][0];
    let card = vector["payload"].as_str().expect("payload");
    let expected = vector["payload_canonical"].as_str().expect("canonical");
    assert_eq!(
        agent_card::canonical_payload(card).expect("canonical"),
        expected
    );
    assert_eq!(
        agent_card::canonical_payload(card).expect("canonical"),
        canon_rs::agent_payload::jcs_preimage(card).expect("jcs")
    );

    let mut with_signatures: Value = serde_json::from_str(card).expect("card");
    with_signatures["signatures"] = serde_json::json!([
        {"protected": "x", "signature": "y"}
    ]);
    assert_eq!(
        agent_card::canonical_payload(&serde_json::to_string(&with_signatures).expect("serialize"))
            .expect("canonical"),
        expected
    );
}

#[test]
fn agent_card_signs_and_verifies_and_rejects_tampering() {
    let card = r#"{"name":"Example Agent","description":"Route planner","version":"1.0.0","skills":[{"id":"route","name":"Route"}]}"#;
    let private = b"agent private";
    let backend = TestBackend;
    let header = r#"{"alg":"EdDSA","typ":"JOSE","kid":"did:web:issuer.example#key-1","jku":"https://issuer.example/agent/jwks.json"}"#;
    let signature = agent_card::sign(
        card,
        header,
        private,
        Some(r#"{"kid":"unprotected-kid"}"#),
        &backend,
        None,
    )
    .expect("sign card");
    assert_eq!(
        signature.protected,
        jws::encode_protected_header(header).expect("encoded header")
    );
    let signature_json = signature.to_json().expect("signature json");
    let parsed: Value = serde_json::from_str(&signature_json).expect("json");
    assert_eq!(parsed["header"]["kid"], "unprotected-kid");
    assert!(parsed["signature"].is_string());

    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, private)
        .expect("public key");
    assert!(
        agent_card::verify(card, &signature_json, Some(&public_key), None, &backend)
            .expect("verify")
    );
    let resolver = |decoded: &JsonValue| {
        assert_eq!(
            decoded.get("kid").and_then(JsonValue::as_str),
            Some("did:web:issuer.example#key-1")
        );
        Some(public_key.clone())
    };
    assert!(
        agent_card::verify(card, &signature_json, None, Some(&resolver), &backend)
            .expect("resolver")
    );

    let tampered_card = r#"{"name":"Example Agent","description":"Changed","version":"1.0.0","skills":[{"id":"route","name":"Route"}]}"#;
    assert!(!agent_card::verify(
        tampered_card,
        &signature_json,
        Some(&public_key),
        None,
        &backend
    )
    .expect("tampered card"));

    let mut decoded: Value = serde_json::from_str(
        &jcs_serialize(&jws::decode_protected_header(&signature.protected).expect("decode"))
            .expect("serialize"),
    )
    .expect("json");
    decoded["kid"] = Value::String("did:web:issuer.example#key-2".into());
    let tampered_protected =
        jws::encode_protected_header(&serde_json::to_string(&decoded).expect("serialize"))
            .expect("encode");
    let mut tampered_signature_value: Value = serde_json::from_str(&signature_json).expect("json");
    tampered_signature_value["protected"] = Value::String(tampered_protected);
    let tampered_signature_json =
        serde_json::to_string(&tampered_signature_value).expect("serialize");
    assert!(!agent_card::verify(
        card,
        &tampered_signature_json,
        Some(&public_key),
        None,
        &backend
    )
    .expect("tampered header"));

    // ES256 card.
    let es_signature = agent_card::sign(
        card,
        r#"{"alg":"ES256","typ":"JOSE","kid":"k"}"#,
        private,
        None,
        &backend,
        None,
    )
    .expect("es256 sign");
    let es_public = backend
        .public_key(SignatureAlgorithm::Es256, private)
        .expect("es public");
    let es_json = es_signature.to_json().expect("json");
    assert!(
        agent_card::verify(card, &es_json, Some(&es_public), None, &backend).expect("es verify")
    );
    let other_card = r#"{"name":"Other","description":"Route planner","version":"1.0.0","skills":[{"id":"route","name":"Route"}]}"#;
    assert!(
        !agent_card::verify(other_card, &es_json, Some(&es_public), None, &backend)
            .expect("es tamper")
    );

    // Missing alg / kid.
    expect_agent_error(
        agent_card::sign(card, r#"{"kid":"k"}"#, private, None, &backend, None),
        "invalid_jws_header",
        "card missing alg",
    );
    expect_agent_error(
        agent_card::sign(card, r#"{"alg":"EdDSA"}"#, private, None, &backend, None),
        "invalid_jws_header",
        "card missing kid",
    );
    expect_agent_error(
        agent_card::sign(
            card,
            r#"{"alg":"none","kid":"k"}"#,
            private,
            None,
            &backend,
            None,
        ),
        "unsupported_jws_algorithm",
        "card unsupported alg",
    );
}

// -- Signed receipts -------------------------------------------------------

type ReceiptEntry = (SignatureAlgorithm, Vec<u8>, Vec<u8>, Vec<u8>);

#[derive(Clone)]
struct ReceiptBackend {
    entries: Vec<ReceiptEntry>,
    public_key: Option<Vec<u8>>,
}

impl Backend for ReceiptBackend {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        _private_key: &[u8],
    ) -> Result<Vec<u8>> {
        self.entries
            .iter()
            .find(|(alg, expected_data, _, _)| *alg == algorithm && expected_data == data)
            .map(|(_, _, signature, _)| signature.clone())
            .ok_or_else(|| test_error("test", "unexpected signing input"))
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool> {
        Ok(self
            .entries
            .iter()
            .any(|(alg, expected_data, expected_sig, expected_key)| {
                *alg == algorithm
                    && expected_data == data
                    && expected_sig == signature
                    && expected_key == public_key
            }))
    }

    fn public_key(&self, _algorithm: SignatureAlgorithm, _private_key: &[u8]) -> Result<Vec<u8>> {
        self.public_key
            .clone()
            .ok_or_else(|| test_error("test", "no public key"))
    }
}

fn receipt_signer(receipt: &Value) -> (SignatureAlgorithm, Vec<u8>, Vec<u8>) {
    let signature = &receipt["signature"];
    let alg = signature["alg"].as_str().expect("alg");
    let public_key = signature["signer_public_key"].as_str().expect("public key");
    let sig = signature["sig"].as_str().expect("sig");
    match alg {
        "Ed25519" => (SignatureAlgorithm::Ed25519, unhex(public_key), unhex(sig)),
        "ML-DSA-65" => (
            SignatureAlgorithm::MlDsa65,
            multibase::base64_decode(public_key).expect("base64 public key"),
            multibase::base64_decode(sig).expect("base64 signature"),
        ),
        other => panic!("unexpected receipt alg {other}"),
    }
}

fn add_receipt_entry(entries: &mut Vec<ReceiptEntry>, receipt: &Value) {
    let text = serde_json::to_string(receipt).expect("serialize receipt");
    let preimage = signed_receipt::signature_preimage(&text)
        .expect("preimage")
        .into_bytes();
    let (algorithm, public_key, signature) = receipt_signer(receipt);
    entries.push((algorithm, preimage, signature, public_key));
}

fn did_documents(case: &Value) -> BTreeMap<String, String> {
    let mut documents = BTreeMap::new();
    if let Some(map) = case["did_documents"].as_object() {
        for (did, document) in map {
            documents.insert(
                did.clone(),
                serde_json::to_string(document).expect("document"),
            );
        }
    }
    documents
}

fn reason_for(code: &str) -> &'static str {
    match code {
        "KEY_RESOLVED" => "key_resolved",
        "CONTENT_ID_MISMATCH" => "content_id_mismatch",
        "BAD_SIGNATURE" => "bad_signature",
        "KEY_NOT_IN_DID_DOCUMENT" => "key_not_in_did_document",
        "KEY_REVOKED" => "key_revoked",
        "DID_UNRESOLVABLE" => "did_unresolvable",
        "MALFORMED" => "malformed",
        other => panic!("unknown reason code {other}"),
    }
}

#[test]
fn signed_receipt_vectors_match_every_case() {
    let vectors = json("agent_payload/a2a/signed_receipts_vectors.json");
    let cases = vectors["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 17);

    let mut entries = Vec::new();
    for case in cases {
        let reason = case["reason_code"].as_str().expect("reason_code");
        if matches!(
            reason,
            "BAD_SIGNATURE" | "MALFORMED" | "CONTENT_ID_MISMATCH"
        ) {
            continue;
        }
        add_receipt_entry(&mut entries, &case["receipt"]);
    }
    let interop_cases = vectors["interop"]["cases"]
        .as_array()
        .expect("interop cases");
    for case in interop_cases {
        if case["expected"].as_str() == Some("INVALID") {
            continue;
        }
        add_receipt_entry(&mut entries, &case["receipt"]);
    }
    let backend = ReceiptBackend {
        entries,
        public_key: None,
    };

    for case in cases {
        let id = case["id"].as_str().expect("id");
        let receipt_text = serde_json::to_string(&case["receipt"]).expect("receipt");
        let result =
            signed_receipt::verify(&receipt_text, &did_documents(case), None, None, &backend);
        assert_eq!(
            result.code(),
            case["expected"].as_str().expect("expected"),
            "{id}"
        );
        assert_eq!(
            result.reason(),
            Some(reason_for(
                case["reason_code"].as_str().expect("reason_code")
            )),
            "{id}: reason"
        );
    }

    for case in interop_cases {
        let id = case["id"].as_str().expect("id");
        let receipt_text = serde_json::to_string(&case["receipt"]).expect("receipt");
        let trusted: Vec<String> = case["trusted_public_keys"]
            .as_array()
            .map(|keys| {
                keys.iter()
                    .map(|key| key.as_str().expect("key").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let result = signed_receipt::verify(
            &receipt_text,
            &BTreeMap::new(),
            Some(&trusted),
            None,
            &backend,
        );
        assert_eq!(
            result.code(),
            case["expected"].as_str().expect("expected"),
            "{id}"
        );
    }

    // content_id and signature preimage of the first vector.
    let first = &cases[0]["receipt"];
    let first_text = serde_json::to_string(first).expect("receipt");
    assert_eq!(
        signed_receipt::content_id(&first_text).expect("content_id"),
        first["content_id"].as_str().expect("content_id")
    );
    assert!(signed_receipt::signature_preimage(&first_text)
        .expect("preimage")
        .starts_with('{'));
}

#[test]
fn signed_receipt_seals_published_vector_and_resolves_dids() {
    let vectors = json("agent_payload/a2a/signed_receipts_vectors.json");
    let case = &vectors["cases"][0];
    let receipt = &case["receipt"];
    let receipt_text = serde_json::to_string(receipt).expect("receipt");
    let preimage = signed_receipt::signature_preimage(&receipt_text)
        .expect("preimage")
        .into_bytes();
    let (algorithm, public_key, signature) = receipt_signer(receipt);
    let seed = unhex(
        vectors["test_keys"]["issuer"]["ed25519_seed_hex"]
            .as_str()
            .expect("seed"),
    );
    let backend = ReceiptBackend {
        entries: vec![(algorithm, preimage, signature, public_key.clone())],
        public_key: Some(public_key),
    };

    let mut body = receipt.clone();
    body.as_object_mut().expect("object").remove("content_id");
    body.as_object_mut().expect("object").remove("signature");
    let sealed = signed_receipt::sign(
        &serde_json::to_string(&body).expect("body"),
        &seed,
        vectors["test_keys"]["issuer"]["kid"].as_str().expect("kid"),
        None,
        "Ed25519",
        &backend,
    )
    .expect("seal");
    assert!(
        jcs_eq(&sealed, &receipt_text),
        "sealed receipt matches the published vector"
    );
    let sealed_result = signed_receipt::verify(&sealed, &did_documents(case), None, None, &backend);
    assert!(sealed_result.valid());
    assert_eq!(sealed_result.reason(), Some("key_resolved"));

    // Explicit resolver.
    let resolver = |did: &str| {
        case["did_documents"]
            .get(did)
            .map(|document| serde_json::to_string(document).expect("document"))
    };
    assert!(signed_receipt::verify(
        &receipt_text,
        &BTreeMap::new(),
        None,
        Some(&resolver),
        &backend
    )
    .valid());
    let missing = |_did: &str| None;
    let result = signed_receipt::verify(
        &receipt_text,
        &BTreeMap::new(),
        None,
        Some(&missing),
        &backend,
    );
    assert!(result.unverifiable_key());
    assert_eq!(result.reason(), Some("did_unresolvable"));

    // Malformed JSON and tampered receipt.
    let malformed = signed_receipt::verify("{not json", &BTreeMap::new(), None, None, &backend);
    assert_eq!(malformed.code(), "INVALID");
    assert_eq!(malformed.reason(), Some("malformed"));
    let mut tampered = receipt.clone();
    tampered["task_id"] = Value::String("task-tampered".into());
    let result = signed_receipt::verify(
        &serde_json::to_string(&tampered).expect("tampered"),
        &did_documents(case),
        None,
        None,
        &backend,
    );
    assert_eq!(result.reason(), Some("content_id_mismatch"));
}

#[test]
fn signed_receipt_round_trips_with_the_test_backend() {
    let backend = TestBackend;
    let private = b"receipt private";
    let body = r#"{
        "schema": "a2a.signed-receipt/0.1",
        "issuer": "did:web:issuer.example",
        "subject_card": "https://issuer.example/.well-known/agent-card.json",
        "task_id": "task-001",
        "claims": [],
        "issued_at": "2026-09-28T00:00:00Z"
    }"#;
    let sealed = signed_receipt::sign(
        body,
        private,
        "did:web:issuer.example#key-1",
        None,
        "Ed25519",
        &backend,
    )
    .expect("sign receipt");
    let sealed_value: Value = serde_json::from_str(&sealed).expect("sealed json");
    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, private)
        .expect("public key");
    let did_document = serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:web:issuer.example",
        "verificationMethod": [{
            "id": "did:web:issuer.example#key-1",
            "type": "JsonWebKey2020",
            "controller": "did:web:issuer.example",
            "publicKeyHex": hex(&public_key),
        }]
    });
    let mut did_documents = BTreeMap::new();
    did_documents.insert(
        "did:web:issuer.example".to_string(),
        serde_json::to_string(&did_document).expect("document"),
    );
    let result = signed_receipt::verify(&sealed, &did_documents, None, None, &backend);
    assert!(result.valid());
    assert_eq!(result.code(), "VALID");
    assert_eq!(result.reason(), Some("key_resolved"));

    // Tampered signature (still valid hex) fails signature verification.
    let mut tampered = sealed_value.clone();
    let sig = tampered["signature"]["sig"]
        .as_str()
        .expect("sig")
        .to_string();
    let replacement = if sig.starts_with('0') { '1' } else { '0' };
    tampered["signature"]["sig"] = Value::String(format!("{replacement}{}", &sig[1..]));
    let result = signed_receipt::verify(
        &serde_json::to_string(&tampered).expect("tampered"),
        &did_documents,
        None,
        None,
        &backend,
    );
    assert_eq!(result.reason(), Some("bad_signature"));

    // ML-DSA-65 receipt with trusted public keys.
    let ml_body = r#"{
        "schema": "a2a.signed-receipt/0.1",
        "issuer": "did:web:fractalai.example",
        "subject_card": "https://fractalai.example/.well-known/agent-card.json",
        "task_id": "task-ml",
        "claims": [],
        "issued_at": "2026-09-28T00:00:00Z"
    }"#;
    let ml_sealed = signed_receipt::sign(
        ml_body,
        private,
        "did:web:fractalai.example#receipt-1",
        None,
        "ML-DSA-65",
        &backend,
    )
    .expect("ml sign");
    let ml_value: Value = serde_json::from_str(&ml_sealed).expect("json");
    let encoded_public = ml_value["signature"]["signer_public_key"]
        .as_str()
        .expect("public key")
        .to_string();
    let trusted = vec![encoded_public];
    let result =
        signed_receipt::verify(&ml_sealed, &BTreeMap::new(), Some(&trusted), None, &backend);
    assert!(result.valid());
    assert_eq!(result.reason(), Some("key_resolved"));
    let result = signed_receipt::verify(&ml_sealed, &BTreeMap::new(), Some(&[]), None, &backend);
    assert!(result.unverifiable_key());
    assert_eq!(result.code(), "UNVERIFIABLE_KEY");

    expect_agent_error(
        signed_receipt::sign(body, private, "kid", None, "unsupported", &backend),
        "invalid_input",
        "unsupported alg",
    );
}

// -- PQ hybrid delegation --------------------------------------------------

#[derive(Clone)]
struct PqBackend {
    data: Vec<u8>,
    ed_signature: Vec<u8>,
    ml_signature: Vec<u8>,
    ed_public: Vec<u8>,
    ml_public: Vec<u8>,
}

impl Backend for PqBackend {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        _private_key: &[u8],
    ) -> Result<Vec<u8>> {
        if data != self.data.as_slice() {
            return Err(test_error("test", "unexpected signing input"));
        }
        match algorithm {
            SignatureAlgorithm::Ed25519 => Ok(self.ed_signature.clone()),
            SignatureAlgorithm::MlDsa65 => Ok(self.ml_signature.clone()),
            _ => Err(test_error("test", "unexpected algorithm")),
        }
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool> {
        if data != self.data.as_slice() {
            return Ok(false);
        }
        Ok(match algorithm {
            SignatureAlgorithm::Ed25519 => {
                signature == self.ed_signature.as_slice() && public_key == self.ed_public.as_slice()
            }
            SignatureAlgorithm::MlDsa65 => {
                signature == self.ml_signature.as_slice() && public_key == self.ml_public.as_slice()
            }
            _ => false,
        })
    }

    fn public_key(&self, _algorithm: SignatureAlgorithm, _private_key: &[u8]) -> Result<Vec<u8>> {
        Err(test_error("test", "no public key"))
    }
}

fn pq_expected(name: &str) -> pq_delegation::PqVerification {
    match name {
        "VALID" => pq_delegation::PqVerification::Valid,
        "MALFORMED" => pq_delegation::PqVerification::Malformed,
        "KID_MISMATCH" => pq_delegation::PqVerification::KidMismatch,
        "SIGNATURE_INVALID" => pq_delegation::PqVerification::SignatureInvalid,
        "EXPIRED" => pq_delegation::PqVerification::Expired,
        other => panic!("unknown expectation {other}"),
    }
}

#[test]
fn pq_delegation_matches_every_draft_vector() {
    let vectors = json("agent_payload/durga/delegation_vectors.json");
    assert_eq!(pq_delegation::SUITE_ID, "HYBRID-ED25519-MLDSA65-SHAKE256");
    assert_eq!(
        pq_delegation::DRAFT,
        "draft-durga-pquip-pqc-agentic-delegation-02"
    );
    assert_eq!(pq_delegation::DRAFT_REVISION, "-02");
    assert_eq!(
        hex(&sha3::shake256(b"abc", 32)),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
    );

    let cases = vectors["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 12);
    let positive = cases
        .iter()
        .find(|case| case["id"].as_str() == Some("pos-01"))
        .expect("pos-01");
    let positive_keys = &vectors["keys"][positive["keys"].as_str().expect("keys")];
    let ed_public = unhex(
        positive_keys["ed25519_public_key_hex"]
            .as_str()
            .expect("ed pk"),
    );
    let ml_public = unhex(
        positive_keys["ml_dsa_65_public_key_hex"]
            .as_str()
            .expect("ml pk"),
    );
    let positive_envelope = serde_json::to_string(&positive["envelope"]).expect("envelope");
    let positive_preimage = pq_delegation::preimage(&positive_envelope).expect("preimage");
    let positive_signatures = &positive["envelope"]["signatures"];
    let ed_signature = multibase::decode_base64url_strict(
        positive_signatures["ed25519"].as_str().expect("ed sig"),
    )
    .expect("ed sig base64url");
    let ml_signature = multibase::decode_base64url_strict(
        positive_signatures["ml_dsa_65"].as_str().expect("ml sig"),
    )
    .expect("ml sig base64url");
    let backend = PqBackend {
        data: positive_preimage,
        ed_signature,
        ml_signature,
        ed_public: ed_public.clone(),
        ml_public: ml_public.clone(),
    };

    for case in cases {
        let id = case["id"].as_str().expect("id");
        let envelope = serde_json::to_string(&case["envelope"]).expect("envelope");
        let intermediate = &case["intermediate"];
        assert_eq!(
            pq_delegation::canonical_bytes(&envelope).expect("canonical"),
            intermediate["jcs_without_signatures"]
                .as_str()
                .expect("jcs"),
            "{id}: JCS"
        );
        assert_eq!(
            pq_delegation::preimage_hex(&envelope).expect("preimage hex"),
            intermediate["preimage_hex"].as_str().expect("preimage_hex"),
            "{id}: preimage"
        );
        let keys = &vectors["keys"][case["keys"].as_str().expect("keys")];
        let composite = pq_delegation::composite_kid_hex(
            keys["ed25519_public_key_hex"].as_str().expect("ed pk"),
            keys["ml_dsa_65_public_key_hex"].as_str().expect("ml pk"),
        )
        .expect("composite kid");
        assert_eq!(
            composite,
            keys["composite_kid"].as_str().expect("composite_kid"),
            "{id}: composite kid"
        );
        let ed_key = unhex(keys["ed25519_public_key_hex"].as_str().expect("ed pk"));
        let ml_key = unhex(keys["ml_dsa_65_public_key_hex"].as_str().expect("ml pk"));
        let result = pq_delegation::verify(
            &envelope,
            &ed_key,
            &ml_key,
            case["verification_time_unix"].as_i64().expect("time"),
            &backend,
        );
        assert_eq!(
            result,
            pq_expected(case["expected"].as_str().expect("expected")),
            "{id}: result"
        );
        assert_eq!(
            result.as_str(),
            case["expected"].as_str().expect("expected"),
            "{id}: wire name"
        );
    }

    // Raw composite kid matches the hex helper.
    assert_eq!(
        pq_delegation::composite_kid(&ed_public, &ml_public).expect("raw kid"),
        pq_delegation::composite_kid_hex(
            positive_keys["ed25519_public_key_hex"]
                .as_str()
                .expect("ed pk"),
            positive_keys["ml_dsa_65_public_key_hex"]
                .as_str()
                .expect("ml pk"),
        )
        .expect("hex kid")
    );
}

#[test]
fn pq_delegation_signs_and_rejects_malformed_and_skewed_envelopes() {
    let vectors = json("agent_payload/durga/delegation_vectors.json");
    let cases = vectors["cases"].as_array().expect("cases");
    let positive = cases
        .iter()
        .find(|case| case["id"].as_str() == Some("pos-01"))
        .expect("pos-01");
    let keys = &vectors["keys"]["invoker"];
    let ed_public = unhex(keys["ed25519_public_key_hex"].as_str().expect("ed pk"));
    let ml_public = unhex(keys["ml_dsa_65_public_key_hex"].as_str().expect("ml pk"));
    let envelope = &positive["envelope"];
    let envelope_text = serde_json::to_string(envelope).expect("envelope");
    let preimage = pq_delegation::preimage(&envelope_text).expect("preimage");
    let signatures = &envelope["signatures"];
    let backend = PqBackend {
        data: preimage,
        ed_signature: multibase::decode_base64url_strict(
            signatures["ed25519"].as_str().expect("ed sig"),
        )
        .expect("ed sig"),
        ml_signature: multibase::decode_base64url_strict(
            signatures["ml_dsa_65"].as_str().expect("ml sig"),
        )
        .expect("ml sig"),
        ed_public: ed_public.clone(),
        ml_public: ml_public.clone(),
    };
    let time = positive["verification_time_unix"].as_i64().expect("time");
    assert_eq!(
        pq_delegation::verify(&envelope_text, &ed_public, &ml_public, time, &backend),
        pq_delegation::PqVerification::Valid
    );

    // Signing the body reproduces the published signatures.
    let mut body = envelope.clone();
    body.as_object_mut().expect("object").remove("signatures");
    let signed = pq_delegation::sign(
        &serde_json::to_string(&body).expect("body"),
        &unhex(keys["ed25519_seed_hex"].as_str().expect("ed seed")),
        &unhex(keys["ml_dsa_65_keygen_seed_hex"].as_str().expect("ml seed")),
        &backend,
    )
    .expect("sign envelope");
    let signed_value: Value = serde_json::from_str(&signed).expect("json");
    assert_eq!(signed_value["signatures"]["ed25519"], signatures["ed25519"]);
    assert_eq!(
        signed_value["signatures"]["ml_dsa_65"],
        signatures["ml_dsa_65"]
    );
    assert_eq!(
        pq_delegation::verify(&signed, &ed_public, &ml_public, time, &backend),
        pq_delegation::PqVerification::Valid
    );

    // Duplicate JSON keys are malformed.
    let duplicate = envelope_text.replace(
        "\"pq_profile\":\"durga-pquip-agentic-v1\"",
        "\"pq_profile\":\"durga-pquip-agentic-v1\",\"pq_profile\":\"x\"",
    );
    assert_eq!(
        pq_delegation::verify(&duplicate, &ed_public, &ml_public, time, &backend),
        pq_delegation::PqVerification::Malformed
    );

    // Legacy signature members are malformed.
    let mut legacy = envelope.clone();
    legacy["sig"] = Value::String("x".into());
    assert_eq!(
        pq_delegation::verify(
            &serde_json::to_string(&legacy).expect("legacy"),
            &ed_public,
            &ml_public,
            time,
            &backend,
        ),
        pq_delegation::PqVerification::Malformed
    );
    let mut legacy_signature = envelope.clone();
    legacy_signature["signature"] = Value::String("x".into());
    assert_eq!(
        pq_delegation::verify(
            &serde_json::to_string(&legacy_signature).expect("legacy"),
            &ed_public,
            &ml_public,
            time,
            &backend,
        ),
        pq_delegation::PqVerification::Malformed
    );

    // Timestamp skew boundaries: [iat - 60, exp + 60].
    let iat = envelope["iat"].as_i64().expect("iat");
    let exp = envelope["exp"].as_i64().expect("exp");
    assert_eq!(
        pq_delegation::verify(&envelope_text, &ed_public, &ml_public, iat - 61, &backend),
        pq_delegation::PqVerification::Expired
    );
    assert_eq!(
        pq_delegation::verify(&envelope_text, &ed_public, &ml_public, exp + 61, &backend),
        pq_delegation::PqVerification::Expired
    );
    assert_eq!(
        pq_delegation::verify(&envelope_text, &ed_public, &ml_public, iat - 60, &backend),
        pq_delegation::PqVerification::Valid
    );
    assert_eq!(
        pq_delegation::verify(&envelope_text, &ed_public, &ml_public, exp + 60, &backend),
        pq_delegation::PqVerification::Valid
    );

    // Wrong keys: kid mismatch and malformed key sizes.
    let unrelated = &vectors["keys"]["unrelated"];
    let wrong_ed = unhex(unrelated["ed25519_public_key_hex"].as_str().expect("ed pk"));
    let wrong_ml = unhex(
        unrelated["ml_dsa_65_public_key_hex"]
            .as_str()
            .expect("ml pk"),
    );
    assert_eq!(
        pq_delegation::verify(&envelope_text, &wrong_ed, &wrong_ml, time, &backend),
        pq_delegation::PqVerification::KidMismatch
    );
    assert_eq!(
        pq_delegation::verify(&envelope_text, &[0u8; 32], &ml_public, time, &backend),
        pq_delegation::PqVerification::KidMismatch
    );
    assert_eq!(
        pq_delegation::verify(&envelope_text, &[], &ml_public, time, &backend),
        pq_delegation::PqVerification::Malformed
    );
    assert_eq!(
        pq_delegation::verify(&envelope_text, &ed_public, &[0u8; 10], time, &backend),
        pq_delegation::PqVerification::Malformed
    );

    // Tampering with a signed member under the kid check still fails the
    // signature.
    let mut tampered = envelope.clone();
    tampered["nonce"] = Value::String("tampered".into());
    assert_eq!(
        pq_delegation::verify(
            &serde_json::to_string(&tampered).expect("tampered"),
            &ed_public,
            &ml_public,
            time,
            &backend,
        ),
        pq_delegation::PqVerification::SignatureInvalid
    );
}
