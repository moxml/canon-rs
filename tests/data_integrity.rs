//! W3C Data Integrity proof preimages and verification conformance tests
//! (moxml/canon-rs#65).
//!
//! Drives the shared fixtures vendored from the Ruby canon gem
//! (`tests/fixtures/data_integrity/`): the eddsa-jcs-2022 and
//! eddsa-rdfc-2022 published proof vectors, the post-quantum
//! ML-DSA/SLH-DSA vectors (including SHA-384/SHA-512 RDFC), and tamper
//! rejections through a fixture-aware pluggable backend.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use canon_rs::data_integrity::{self, multibase, DataIntegrityOptions, VerificationResult};
use canon_rs::signing::{Backend, SignatureAlgorithm, TestBackend};
use canon_rs::{jcs_serialize, Error, JsonValue, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("data_integrity")
}

fn read(relative: &str) -> String {
    fs::read_to_string(root().join(relative))
        .unwrap_or_else(|error| panic!("cannot read fixture {relative}: {error}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn json(relative: &str) -> Value {
    serde_json::from_str(&read(relative)).expect("fixture is valid JSON")
}

fn unhex(text: &str) -> Vec<u8> {
    let clean = text.trim();
    assert!(clean.len() % 2 == 0, "even hex length: {clean}");
    (0..clean.len() / 2)
        .map(|index| {
            u8::from_str_radix(&clean[index * 2..index * 2 + 2], 16)
                .unwrap_or_else(|_| panic!("invalid hex in {clean}"))
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn contexts(names: &[&str]) -> BTreeMap<String, String> {
    let mut contexts = BTreeMap::new();
    for (url, file) in [
        (
            "https://www.w3.org/ns/credentials/v2",
            "contexts/credentials-v2.jsonld",
        ),
        (
            "https://www.w3.org/ns/credentials/examples/v2",
            "contexts/examples-v2.jsonld",
        ),
        (
            "https://w3id.org/citizenship/v4rc1",
            "contexts/citizenship-v4rc1.jsonld",
        ),
    ] {
        if names.iter().any(|name| file.contains(name)) {
            contexts.insert(url.to_string(), read(file));
        }
    }
    contexts
}

fn eddsa_options() -> DataIntegrityOptions {
    DataIntegrityOptions::with_contexts(contexts(&["credentials-v2", "examples-v2"]))
}

fn quantum_options() -> DataIntegrityOptions {
    DataIntegrityOptions::with_contexts(contexts(&["credentials-v2", "citizenship-v4rc1"]))
}

fn options_without_proof_value(signed: &Value) -> String {
    let mut proof = signed["proof"].clone();
    proof
        .as_object_mut()
        .expect("proof object")
        .remove("proofValue");
    serde_json::to_string(&proof).expect("options serialize")
}

fn proof_value_signature(proof: &Value) -> Vec<u8> {
    let value = proof["proofValue"].as_str().expect("proofValue string");
    multibase::decode(value).expect("proofValue decodes")
}

fn public_key_of(proof: &Value) -> (SignatureAlgorithm, Vec<u8>) {
    let method = proof["verificationMethod"]
        .as_str()
        .expect("verificationMethod");
    data_integrity::public_key_from_multikey(method).expect("verificationMethod multikey")
}

fn jcs_value(value: &Value) -> String {
    canon_rs::agent_payload::jcs_preimage(&serde_json::to_string(value).expect("serialize"))
        .expect("JCS")
}

fn json_value_to_serde(value: &JsonValue) -> Value {
    serde_json::from_str(&jcs_serialize(value).expect("serialize JsonValue"))
        .expect("JsonValue is JSON")
}

fn test_error(reason: &str, message: &str) -> Error {
    Error::DataIntegrity {
        reason: reason.to_string(),
        message: message.to_string(),
    }
}

/// A fixture-aware backend: signs and verifies exactly one published
/// (algorithm, preimage, signature, public key) tuple.
struct FixedBackend {
    algorithm: SignatureAlgorithm,
    data: Vec<u8>,
    signature: Vec<u8>,
    public_key: Option<Vec<u8>>,
}

impl FixedBackend {
    fn from_fixture(signed: &Value, combined_hex: &str) -> Self {
        let proof = &signed["proof"];
        let (algorithm, key) = public_key_of(proof);
        FixedBackend {
            algorithm,
            data: unhex(combined_hex),
            signature: proof_value_signature(proof),
            public_key: Some(key),
        }
    }
}

impl Backend for FixedBackend {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        _private_key: &[u8],
    ) -> Result<Vec<u8>> {
        if algorithm == self.algorithm && data == self.data.as_slice() {
            Ok(self.signature.clone())
        } else {
            Err(test_error("test", "unexpected signing input"))
        }
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool> {
        let key_matches = self
            .public_key
            .as_deref()
            .is_none_or(|key| key == public_key);
        Ok(algorithm == self.algorithm
            && data == self.data.as_slice()
            && signature == self.signature.as_slice()
            && key_matches)
    }

    fn public_key(&self, _algorithm: SignatureAlgorithm, _private_key: &[u8]) -> Result<Vec<u8>> {
        self.public_key
            .clone()
            .ok_or_else(|| test_error("test", "no public key"))
    }
}

fn expect_data_error<T>(result: Result<T>, expected_reason: &str, label: &str) {
    match result {
        Ok(_) => panic!("{label}: expected error {expected_reason}"),
        Err(error) => assert_eq!(
            error.reason(),
            Some(expected_reason),
            "{label}: unexpected error {error:?}"
        ),
    }
}

#[test]
fn suite_registry_matches_the_ruby_order_and_metadata() {
    assert_eq!(
        data_integrity::supported_cryptosuites(),
        vec![
            "eddsa-jcs-2022",
            "eddsa-rdfc-2022",
            "mldsa44-jcs-2024",
            "mldsa44-rdfc-2024",
            "mldsa65-jcs-2024",
            "mldsa65-rdfc-2024",
            "mldsa87-jcs-2024",
            "mldsa87-rdfc-2024",
            "slhdsa128-jcs-2024",
            "slhdsa128-rdfc-2024",
            "slhdsa192-jcs-2024",
            "slhdsa192-rdfc-2024",
            "slhdsa256-jcs-2024",
            "slhdsa256-rdfc-2024",
        ]
    );
    assert!(data_integrity::supported_cryptosuite("eddsa-jcs-2022"));
    assert!(data_integrity::supported_cryptosuite("mldsa87-rdfc-2024"));
    assert!(!data_integrity::supported_cryptosuite("bogus"));
    for suite in data_integrity::SUITES {
        assert_eq!(suite.hash_size * 2, suite.digest.size() * 2);
        assert!(suite.signature_size > 0);
    }
}

#[test]
fn eddsa_jcs_2022_matches_the_published_vectors() {
    let unsigned = read("eddsa-jcs-2022/unsigned.json");
    let signed_text = read("eddsa-jcs-2022/signed.json");
    let signed = json("eddsa-jcs-2022/signed.json");
    let options = options_without_proof_value(&signed);
    let opts = eddsa_options();

    let proof_config =
        data_integrity::proof_configuration(&unsigned, &options, &opts).expect("proof config");
    assert_eq!(
        proof_config.trim(),
        read("eddsa-jcs-2022/proof_canon.txt").trim()
    );
    let transformed = data_integrity::transformed_document(&unsigned, "eddsa-jcs-2022", &opts)
        .expect("transformed");
    assert_eq!(
        transformed.trim(),
        read("eddsa-jcs-2022/doc_canon.txt").trim()
    );
    assert_eq!(
        sha256_hex(proof_config.as_bytes()),
        read("eddsa-jcs-2022/proof_hash.txt").trim()
    );
    assert_eq!(
        sha256_hex(transformed.as_bytes()),
        read("eddsa-jcs-2022/doc_hash.txt").trim()
    );

    let data = data_integrity::hash_data(&unsigned, &options, &opts).expect("hash data");
    let combined = read("eddsa-jcs-2022/combined_hash.txt");
    assert_eq!(hex(&data), combined.trim());
    assert_eq!(
        data_integrity::hash_data_hex(&unsigned, &options, &opts).expect("hex"),
        combined.trim()
    );
    assert_eq!(
        data_integrity::preimage(&unsigned, &options, &opts).expect("preimage"),
        data
    );

    let backend = FixedBackend::from_fixture(&signed, &combined);
    let proof = data_integrity::create_proof(&unsigned, &options, b"key", &backend, &opts)
        .expect("create proof");
    assert_eq!(
        jcs_value(&json_value_to_serde(&proof)),
        jcs_value(&signed["proof"]),
        "created proof matches the published proof"
    );

    let result = data_integrity::verify_proof(&signed_text, None, None, &backend, &opts)
        .expect("verify proof");
    assert!(result.verified);
    assert_eq!(result.reason, None);
    assert_eq!(result.cryptosuite, "eddsa-jcs-2022");
    assert_eq!(
        result.proof_bytes.as_deref().map(hex).as_deref(),
        Some(read("eddsa-jcs-2022/sig_hex.txt").trim())
    );
    assert_eq!(
        result.hash_data.as_deref().map(hex).as_deref(),
        Some(combined.trim())
    );
    assert_eq!(
        result.proof_configuration.as_deref().map(str::trim),
        Some(read("eddsa-jcs-2022/proof_canon.txt").trim())
    );
    let verified_document = result.verified_document.expect("verified document");
    assert_eq!(
        jcs_value(&json_value_to_serde(&verified_document)),
        jcs_value(&json("eddsa-jcs-2022/unsigned.json"))
    );

    // Public key from the did:key Multikey and from key_resolver.
    let (algorithm, key_bytes) = public_key_of(&signed["proof"]);
    assert_eq!(algorithm, SignatureAlgorithm::Ed25519);
    let explicit =
        data_integrity::verify_proof(&signed_text, Some(&key_bytes), None, &backend, &opts)
            .expect("explicit key");
    assert!(explicit.verified);
    let resolver = |uri: &str| {
        if uri == signed["proof"]["verificationMethod"].as_str().expect("uri") {
            Some(key_bytes.clone())
        } else {
            None
        }
    };
    let resolved =
        data_integrity::verify_proof(&signed_text, None, Some(&resolver), &backend, &opts)
            .expect("resolver");
    assert!(resolved.verified);
    let multibase_key = json("keypair.json")["publicKeyMultibase"]
        .as_str()
        .expect("multibase")
        .to_string();
    let (multibase_algorithm, multibase_bytes) =
        data_integrity::public_key_from_multikey(&multibase_key).expect("multibase key");
    assert_eq!(multibase_algorithm, SignatureAlgorithm::Ed25519);
    assert_eq!(multibase_bytes, key_bytes);
}

#[test]
fn eddsa_jcs_2022_rejects_tampered_documents_options_and_contexts() {
    let signed_text = read("eddsa-jcs-2022/signed.json");
    let signed = json("eddsa-jcs-2022/signed.json");
    let combined = read("eddsa-jcs-2022/combined_hash.txt");
    let backend = FixedBackend::from_fixture(&signed, &combined);
    let opts = eddsa_options();

    let mut tampered_doc = signed.clone();
    tampered_doc["credentialSubject"]["alumniOf"] = Value::String("Example University".into());
    let result = data_integrity::verify_proof(
        &serde_json::to_string(&tampered_doc).expect("serialize"),
        None,
        None,
        &backend,
        &opts,
    )
    .expect("verify");
    assert!(!result.verified);
    assert_eq!(result.reason(), Some("verification_failed"));
    assert!(result.verified_document.is_none());

    let mut tampered_options = signed.clone();
    tampered_options["proof"]["created"] = Value::String("2024-01-01T00:00:00Z".into());
    let result = data_integrity::verify_proof(
        &serde_json::to_string(&tampered_options).expect("serialize"),
        None,
        None,
        &backend,
        &opts,
    )
    .expect("verify");
    assert!(!result.verified);

    let mut tampered_signature = signed.clone();
    let value = tampered_signature["proof"]["proofValue"]
        .as_str()
        .expect("proofValue")
        .to_string();
    let replacement = if value.ends_with('2') { '3' } else { '2' };
    let tampered_value = format!("{}{}", &value[..value.len() - 1], replacement);
    tampered_signature["proof"]["proofValue"] = Value::String(tampered_value);
    let result = data_integrity::verify_proof(
        &serde_json::to_string(&tampered_signature).expect("serialize"),
        None,
        None,
        &backend,
        &opts,
    )
    .expect("verify");
    assert!(!result.verified);

    // EdDSA JCS context prefix rule.
    let mut context_mismatch = signed.clone();
    context_mismatch["@context"] =
        serde_json::json!(["https://www.w3.org/ns/credentials/examples/v2"]);
    let result = data_integrity::verify_proof(
        &serde_json::to_string(&context_mismatch).expect("serialize"),
        None,
        None,
        &backend,
        &opts,
    )
    .expect("verify");
    assert!(!result.verified);
    assert_eq!(result.reason(), Some("context_prefix_mismatch"));

    assert_eq!(signed_text, read("eddsa-jcs-2022/signed.json"));
}

#[test]
fn data_integrity_refuses_malformed_and_unsupported_proof_input() {
    let unsigned = read("eddsa-jcs-2022/unsigned.json");
    let signed = json("eddsa-jcs-2022/signed.json");
    let options = options_without_proof_value(&signed);
    let opts = eddsa_options();
    let backend = TestBackend;

    let mut no_proof = signed.clone();
    no_proof["proof"] = Value::Null;
    expect_data_error(
        data_integrity::verify_proof(
            &serde_json::to_string(&no_proof).expect("serialize"),
            None,
            None,
            &backend,
            &opts,
        ),
        "invalid_proof",
        "proof nil",
    );

    let mut bad_suite = signed.clone();
    bad_suite["proof"]["cryptosuite"] = Value::String("unknown-suite".into());
    expect_data_error(
        data_integrity::verify_proof(
            &serde_json::to_string(&bad_suite).expect("serialize"),
            None,
            None,
            &backend,
            &opts,
        ),
        "unsupported_cryptosuite",
        "unknown suite",
    );

    let mut bad_created_options: Value = json("eddsa-jcs-2022/proof_config.json");
    bad_created_options["created"] = Value::String("not-a-date".into());
    expect_data_error(
        data_integrity::create_proof(
            &unsigned,
            &serde_json::to_string(&bad_created_options).expect("serialize"),
            b"key",
            &backend,
            &opts,
        ),
        "invalid_datetime",
        "bad created",
    );

    let mut bad_type: Value = json("eddsa-jcs-2022/proof_config.json");
    bad_type["type"] = Value::String("SomethingElse".into());
    expect_data_error(
        data_integrity::create_proof(
            &unsigned,
            &serde_json::to_string(&bad_type).expect("serialize"),
            b"key",
            &backend,
            &opts,
        ),
        "invalid_proof_configuration",
        "bad type",
    );

    // Option/cryptosuite mismatch and missing cryptosuite.
    let options_value: Value = serde_json::from_str(&options).expect("options");
    let mismatch = DataIntegrityOptions {
        cryptosuite: Some("eddsa-rdfc-2022".into()),
        ..opts.clone()
    };
    expect_data_error(
        data_integrity::proof_configuration(&unsigned, &options, &mismatch),
        "invalid_proof_configuration",
        "cryptosuite mismatch",
    );
    let mut no_suite = options_value;
    no_suite
        .as_object_mut()
        .expect("object")
        .remove("cryptosuite");
    expect_data_error(
        data_integrity::proof_configuration(
            &unsigned,
            &serde_json::to_string(&no_suite).expect("serialize"),
            &DataIntegrityOptions::default(),
        ),
        "invalid_proof_configuration",
        "missing cryptosuite",
    );
}

#[test]
fn eddsa_rdfc_2022_matches_the_published_vectors() {
    let unsigned = read("eddsa-rdfc-2022/unsigned.json");
    let signed_text = read("eddsa-rdfc-2022/signed.json");
    let signed = json("eddsa-rdfc-2022/signed.json");
    let options = options_without_proof_value(&signed);
    let opts = eddsa_options();

    let proof_config =
        data_integrity::proof_configuration(&unsigned, &options, &opts).expect("proof config");
    assert_eq!(proof_config, read("eddsa-rdfc-2022/proof_canon.txt"));
    let transformed = data_integrity::transformed_document(&unsigned, "eddsa-rdfc-2022", &opts)
        .expect("transformed");
    assert_eq!(transformed, read("eddsa-rdfc-2022/doc_canon.txt"));
    let data = data_integrity::hash_data(&unsigned, &options, &opts).expect("hash data");
    let combined = read("eddsa-rdfc-2022/combined_hash.txt");
    assert_eq!(hex(&data), combined.trim());

    let backend = FixedBackend::from_fixture(&signed, &combined);
    let proof = data_integrity::create_proof(&unsigned, &options, b"key", &backend, &opts)
        .expect("create proof");
    assert_eq!(
        jcs_value(&json_value_to_serde(&proof)),
        jcs_value(&signed["proof"])
    );
    let result =
        data_integrity::verify_proof(&signed_text, None, None, &backend, &opts).expect("verify");
    assert!(result.verified);
    assert_eq!(result.cryptosuite, "eddsa-rdfc-2022");
    assert_eq!(
        result.proof_bytes.as_deref().map(hex).as_deref(),
        Some(read("eddsa-rdfc-2022/sig_hex.txt").trim())
    );
    assert_eq!(
        result.proof_configuration.as_deref(),
        Some(read("eddsa-rdfc-2022/proof_canon.txt").as_str())
    );

    let mut tampered = signed.clone();
    tampered["credentialSubject"]["alumniOf"] = Value::String("Example University".into());
    let result = data_integrity::verify_proof(
        &serde_json::to_string(&tampered).expect("serialize"),
        None,
        None,
        &backend,
        &opts,
    )
    .expect("verify");
    assert!(!result.verified);

    let mut tampered_options = signed.clone();
    tampered_options["proof"]["created"] = Value::String("2024-01-01T00:00:00Z".into());
    let result = data_integrity::verify_proof(
        &serde_json::to_string(&tampered_options).expect("serialize"),
        None,
        None,
        &backend,
        &opts,
    )
    .expect("verify");
    assert!(!result.verified);

    // RDFC requires the offline context documents.
    let error = data_integrity::verify_proof(
        &signed_text,
        None,
        None,
        &backend,
        &DataIntegrityOptions::default(),
    )
    .expect_err("missing contexts");
    assert_eq!(error.reason(), Some("canonicalization_error"));
}

#[test]
fn post_quantum_vectors_match_preimages_and_verify() {
    let combined: Value =
        serde_json::from_str(&read("quantum/common/hashing-combined.json")).expect("combined");
    let opts = quantum_options();
    let cases = [
        (
            "mldsa44-jcs",
            "mldsa44-jcs-2024",
            "transform-jcs-sha256.txt",
        ),
        (
            "mldsa44-rdfc",
            "mldsa44-rdfc-2024",
            "transform-rdfc-sha256.txt",
        ),
        (
            "mldsa65-jcs",
            "mldsa65-jcs-2024",
            "transform-jcs-sha256.txt",
        ),
        (
            "mldsa65-rdfc",
            "mldsa65-rdfc-2024",
            "transform-rdfc-sha384.txt",
        ),
        (
            "slhdsa128-jcs",
            "slhdsa128-jcs-2024",
            "transform-jcs-sha256.txt",
        ),
        (
            "slhdsa128-rdfc",
            "slhdsa128-rdfc-2024",
            "transform-rdfc-sha256.txt",
        ),
    ];
    for (fixture, suite_name, transform_file) in cases {
        let fixture_path = format!("quantum/{fixture}.json");
        let signed_text = read(&fixture_path);
        let signed = json(&fixture_path);
        let mut unsigned_value = signed.clone();
        unsigned_value
            .as_object_mut()
            .expect("object")
            .remove("proof");
        let unsigned = serde_json::to_string(&unsigned_value).expect("serialize unsigned");
        let options = options_without_proof_value(&signed);
        let expected_combined = combined[suite_name]
            .as_str()
            .unwrap_or_else(|| panic!("combined hash for {suite_name}"));

        let data = data_integrity::hash_data(&unsigned, &options, &opts).expect("hash data");
        assert_eq!(hex(&data), expected_combined, "{suite_name}: hash_data");
        assert_eq!(
            data_integrity::hash_data_hex(&unsigned, &options, &opts).expect("hex"),
            expected_combined,
            "{suite_name}: hash_data_hex"
        );

        let backend = FixedBackend::from_fixture(&signed, expected_combined);
        let result = data_integrity::verify_proof(&signed_text, None, None, &backend, &opts)
            .unwrap_or_else(|error| panic!("{suite_name}: {error}"));
        assert!(result.verified, "{suite_name}: verified");
        assert_eq!(result.cryptosuite, suite_name);
        assert_eq!(
            result.hash_data.as_deref().map(hex).as_deref(),
            Some(expected_combined),
            "{suite_name}: result hash_data"
        );
        assert_eq!(
            result.proof_configuration.as_deref(),
            Some(read(&format!("quantum/common/proofConfig-{suite_name}.txt")).as_str()),
            "{suite_name}: proof configuration"
        );
        assert_eq!(
            result.transformed_document.as_deref(),
            Some(read(&format!("quantum/common/{transform_file}")).as_str()),
            "{suite_name}: transformed document"
        );
        let suite = data_integrity::suite_for(suite_name).expect("suite");
        assert_eq!(
            result.proof_bytes.as_ref().map(Vec::len),
            Some(suite.signature_size),
            "{suite_name}: signature size"
        );

        let proof = data_integrity::create_proof(&unsigned, &options, b"key", &backend, &opts)
            .unwrap_or_else(|error| panic!("{suite_name}: create: {error}"));
        assert_eq!(
            jcs_value(&json_value_to_serde(&proof)),
            jcs_value(&signed["proof"]),
            "{suite_name}: created proof"
        );

        let mut tampered = signed.clone();
        tampered["credentialSubject"]["familyName"] = Value::String("JONES".into());
        let result = data_integrity::verify_proof(
            &serde_json::to_string(&tampered).expect("serialize"),
            None,
            None,
            &backend,
            &opts,
        )
        .unwrap_or_else(|error| panic!("{suite_name}: tampered: {error}"));
        assert!(!result.verified, "{suite_name}: tampered document rejected");

        let mut tampered_options = signed.clone();
        tampered_options["proof"]["created"] = Value::String("2024-01-01T00:00:00Z".into());
        let result = data_integrity::verify_proof(
            &serde_json::to_string(&tampered_options).expect("serialize"),
            None,
            None,
            &backend,
            &opts,
        )
        .unwrap_or_else(|error| panic!("{suite_name}: tampered options: {error}"));
        assert!(!result.verified, "{suite_name}: tampered options rejected");
    }
}

#[test]
fn every_suite_produces_preimages_of_the_right_size_and_round_trips() {
    let document = r#"{"@context":{"@vocab":"https://example.org/"},"id":"urn:example:doc","description":"hello"}"#;
    let backend = TestBackend;
    let private_key = b"test private key";
    for suite in data_integrity::SUITES {
        let options = serde_json::json!({
            "type": "DataIntegrityProof",
            "cryptosuite": suite.name,
            "created": "2023-02-24T23:38:38Z",
            "verificationMethod": "did:example:1#key-1",
            "proofPurpose": "assertionMethod",
        });
        let options_text = serde_json::to_string(&options).expect("options");
        let opts = DataIntegrityOptions::default();
        let data = data_integrity::hash_data(document, &options_text, &opts)
            .unwrap_or_else(|error| panic!("{}: hash_data: {error}", suite.name));
        assert_eq!(
            data.len(),
            suite.hash_size * 2,
            "{}: preimage size",
            suite.name
        );

        let proof =
            data_integrity::create_proof(document, &options_text, private_key, &backend, &opts)
                .unwrap_or_else(|error| panic!("{}: create_proof: {error}", suite.name));
        let proof_value = proof
            .get("proofValue")
            .and_then(JsonValue::as_str)
            .expect("proofValue");
        assert!(
            proof_value.starts_with(
                if matches!(
                    suite.proof_encoding,
                    data_integrity::ProofEncoding::Base58Btc
                ) {
                    'z'
                } else {
                    'u'
                }
            ),
            "{}: proofValue prefix",
            suite.name
        );

        let public_key = backend
            .public_key(suite.algorithm, private_key)
            .expect("public key");
        let mut signed = serde_json::json!({
            "@context": {"@vocab": "https://example.org/"},
            "id": "urn:example:doc",
            "description": "hello",
        });
        signed
            .as_object_mut()
            .expect("object")
            .insert("proof".to_string(), json_value_to_serde(&proof));
        let result = data_integrity::verify_proof(
            &serde_json::to_string(&signed).expect("serialize"),
            Some(&public_key),
            None,
            &backend,
            &opts,
        )
        .unwrap_or_else(|error| panic!("{}: verify_proof: {error}", suite.name));
        assert!(result.verified, "{}: round-trip verified", suite.name);
        let mut proof_options = json_value_to_serde(&proof);
        proof_options
            .as_object_mut()
            .expect("proof object")
            .remove("proofValue");
        let expected_config = data_integrity::proof_configuration(
            document,
            &serde_json::to_string(&proof_options).expect("options"),
            &opts,
        )
        .expect("config");
        assert_eq!(
            result.proof_configuration.as_deref(),
            Some(expected_config.as_str()),
            "{}: proof configuration",
            suite.name
        );

        signed["description"] = Value::String("goodbye".into());
        let result = data_integrity::verify_proof(
            &serde_json::to_string(&signed).expect("serialize"),
            Some(&public_key),
            None,
            &backend,
            &opts,
        )
        .unwrap_or_else(|error| panic!("{}: tampered verify: {error}", suite.name));
        assert!(!result.verified, "{}: tamper rejected", suite.name);
    }
}

#[test]
fn post_quantum_multikey_keys_decode() {
    for fixture in [
        "quantum/mldsa44-jcs.json",
        "quantum/mldsa44-rdfc.json",
        "quantum/mldsa65-jcs.json",
        "quantum/slhdsa128-jcs.json",
    ] {
        let signed = json(fixture);
        let method = signed["proof"]["verificationMethod"]
            .as_str()
            .expect("verificationMethod");
        let (algorithm, raw) = data_integrity::public_key_from_multikey(method).expect("multikey");
        let suite = data_integrity::suite_for(
            signed["proof"]["cryptosuite"]
                .as_str()
                .expect("cryptosuite"),
        )
        .expect("suite");
        assert_eq!(algorithm, suite.algorithm, "{fixture}");
        assert_eq!(
            raw.len(),
            algorithm.public_key_size().expect("size"),
            "{fixture}"
        );
    }
}

#[test]
fn verification_result_helpers_expose_the_failure_reason() {
    let result = VerificationResult {
        verified: false,
        cryptosuite: "eddsa-jcs-2022".into(),
        verified_document: None,
        proof_configuration: None,
        transformed_document: None,
        hash_data: None,
        proof_bytes: None,
        reason: Some("verification_failed".into()),
    };
    assert!(!result.verified());
    assert_eq!(result.reason(), Some("verification_failed"));
}
