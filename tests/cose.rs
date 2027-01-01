//! COSE_Sign1, SCITT and C2PA claim preimage tests
//! (moxml/canon-rs#64).
//!
//! Drives the COSE Working Group examples, the independent
//! deterministic-CBOR SCITT/C2PA vectors and structural/tamper suites
//! through a pluggable backend.

use std::fs;
use std::path::PathBuf;

use canon_rs::cbor::CborValue;
use canon_rs::cose::{self, c2pa, scitt, sign1};
use canon_rs::signing::{Backend, SignatureAlgorithm, TestBackend};
use canon_rs::{Error, Result};
use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("cose")
}

fn fixture(name: &str) -> Value {
    let text = fs::read_to_string(root().join(name))
        .unwrap_or_else(|error| panic!("cannot read fixture {name}: {error}"));
    serde_json::from_str(&text).expect("fixture is valid JSON")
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

fn header(entries: &[(i64, CborValue)]) -> CborValue {
    CborValue::map(
        entries
            .iter()
            .map(|(label, value)| (CborValue::int(*label), value.clone()))
            .collect(),
    )
}

fn test_error(reason: &str, message: &str) -> Error {
    Error::Cose {
        reason: reason.to_string(),
        message: message.to_string(),
    }
}

/// Signs/verifies exactly one fixture (algorithm, data, signature)
/// tuple.
struct FixedBackend {
    algorithm: SignatureAlgorithm,
    data: Vec<u8>,
    signature: Vec<u8>,
}

impl FixedBackend {
    fn new(algorithm: SignatureAlgorithm, data: Vec<u8>, signature: Vec<u8>) -> Self {
        FixedBackend {
            algorithm,
            data,
            signature,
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
        _public_key: &[u8],
    ) -> Result<bool> {
        Ok(algorithm == self.algorithm
            && data == self.data.as_slice()
            && signature == self.signature.as_slice())
    }

    fn public_key(&self, _algorithm: SignatureAlgorithm, _private_key: &[u8]) -> Result<Vec<u8>> {
        Err(test_error("test", "no public key"))
    }
}

fn expect_cose_error<T>(result: Result<T>, reason: &str, label: &str) {
    match result {
        Ok(_) => panic!("{label}: expected error {reason}"),
        Err(error) => assert_eq!(error.reason(), Some(reason), "{label}: {error:?}"),
    }
}

fn signed_array(
    protected_header: &CborValue,
    unprotected: &CborValue,
    payload: Option<&[u8]>,
) -> Vec<u8> {
    let protected_bytes = sign1::encode_protected_header(protected_header).expect("header");
    let array = CborValue::array(vec![
        CborValue::bytes(protected_bytes),
        unprotected.clone(),
        payload.map_or(CborValue::Null, |bytes| CborValue::bytes(bytes.to_vec())),
        CborValue::bytes(vec![b'x'; 64]),
    ]);
    canon_rs::cbor::encode_deterministic(&CborValue::Tag(cose::TAG_COSE_SIGN1, Box::new(array)))
        .expect("encode")
}

#[test]
fn algorithm_registry_matches_ruby() {
    let algorithms = cose::supported_algorithms();
    assert_eq!(
        algorithms,
        vec![-7, -8, -35, -36, -37, -38, -39, -257, -258, -259]
    );
    assert_eq!(cose::algorithm_name(-8).expect("name"), "EdDSA");
    let info = cose::algorithm_info(-7).expect("info");
    assert_eq!(info.name, "ES256");
    assert_eq!(info.jws, "ES256");
    assert_eq!(info.algorithm, SignatureAlgorithm::Es256);
    expect_cose_error(
        cose::algorithm_info(-999),
        "unsupported_algorithm",
        "bogus algorithm",
    );
}

#[test]
fn cose_wg_eddsa_vector_matches_preimage_and_output_bytes() {
    let vector = fixture("eddsa-sig-01.json");
    let key = &vector["input"]["sign0"]["key"];
    let public_key = unhex(key["x_hex"].as_str().expect("x_hex"));
    let plaintext = vector["input"]["plaintext"]
        .as_str()
        .expect("plaintext")
        .as_bytes();
    let expected_preimage = unhex(
        vector["intermediates"]["ToBeSign_hex"]
            .as_str()
            .expect("preimage"),
    );
    let expected_output = unhex(vector["output"]["cbor"].as_str().expect("output"));
    let decoded = sign1::decode(&expected_output).expect("fixture output decodes");
    let signature = decoded.signature.clone();
    let backend = FixedBackend::new(
        SignatureAlgorithm::Ed25519,
        expected_preimage.clone(),
        signature,
    );

    let protected = header(&[(1, CborValue::int(-8)), (3, CborValue::int(0))]);
    let unprotected = header(&[(4, CborValue::bytes(b"11".to_vec()))]);
    let params =
        sign1::Sign1Params::new(plaintext, &protected, b"seed").unprotected_header(&unprotected);
    let message = sign1::build(&params, &backend).expect("build");
    assert_eq!(
        hex(&message.sig_structure(None).expect("sig_structure")),
        hex(&expected_preimage)
    );
    assert_eq!(
        hex(&message.to_cbor(Some(true)).expect("cbor")),
        hex(&expected_output)
    );
    assert_eq!(message.protected_header, protected);
    assert_eq!(message.unprotected_header, unprotected);
    assert!(message.tagged());

    let result = sign1::verify(
        &expected_output,
        &sign1::VerifyParams::with_public_key(&public_key),
        &backend,
    );
    assert!(result.valid());
    assert_eq!(result.reason(), None);
    assert!(result.message.as_ref().expect("message").tagged());

    // Tampered payload is rejected.
    let mut tampered = decoded.clone();
    tampered.payload = Some(b"This is the tampered content.".to_vec());
    let result = sign1::verify_message(
        &tampered,
        &sign1::VerifyParams::with_public_key(&public_key),
        &backend,
    );
    assert!(!result.valid());
    assert_eq!(result.reason(), Some("invalid_signature"));
}

#[test]
fn cose_wg_es256_and_rfc8152_appendix_vectors_verify() {
    for name in ["ecdsa-sig-01.json", "rfc8152-appendix-c-2-1.json"] {
        let vector = fixture(name);
        let bytes = unhex(vector["output"]["cbor"].as_str().expect("cbor"));
        let message = sign1::decode(&bytes).expect("decode");
        assert_eq!(
            hex(&message.sig_structure(None).expect("sig_structure")),
            vector["intermediates"]["ToBeSign_hex"]
                .as_str()
                .expect("preimage")
                .to_ascii_lowercase(),
            "{name}: Sig_structure"
        );
        assert_eq!(message.alg(), Some(-7));
        assert_eq!(
            cose::header_get(&message.unprotected_header, 4),
            Some(&CborValue::bytes(b"11".to_vec())),
            "{name}: kid"
        );
        let expected_preimage = unhex(
            vector["intermediates"]["ToBeSign_hex"]
                .as_str()
                .expect("preimage"),
        );
        let backend = FixedBackend::new(
            SignatureAlgorithm::Es256,
            expected_preimage,
            message.signature.clone(),
        );
        let result = sign1::verify(&bytes, &sign1::VerifyParams::default(), &backend);
        // No public key supplied: verify reports missing_key before the backend.
        assert_eq!(result.reason(), Some("missing_key"));
        let result = sign1::verify(
            &bytes,
            &sign1::VerifyParams::with_public_key(&[1u8; 64]),
            &backend,
        );
        assert!(result.valid(), "{name}: verifies");

        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let result = sign1::verify(
            &tampered,
            &sign1::VerifyParams::with_public_key(&[1u8; 64]),
            &backend,
        );
        assert!(!result.valid(), "{name}: tampered signature rejected");
        assert_eq!(result.reason(), Some("invalid_signature"));
    }
}

#[test]
fn cose_sign1_round_trips_and_handles_detached_and_aad() {
    let backend = TestBackend;
    let protected = header(&[(1, CborValue::int(-8))]);

    // Untagged create/verify and re-wrapping.
    let params = sign1::Sign1Params::new(b"untagged payload", &protected, b"private").tagged(false);
    let bytes = sign1::create(&params, &backend).expect("create");
    assert!(matches!(
        canon_rs::cbor::parse(&bytes).expect("parse"),
        CborValue::Array(_)
    ));
    let message = sign1::decode(&bytes).expect("decode");
    assert!(!message.tagged());
    assert!(!message.detached());
    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, b"private")
        .expect("pub");
    let verify_params = sign1::VerifyParams::with_public_key(&public_key);
    assert!(sign1::verify(&bytes, &verify_params, &backend).valid());
    let tagged = message.to_cbor(Some(true)).expect("tagged");
    assert!(matches!(
        canon_rs::cbor::parse(&tagged).expect("parse"),
        CborValue::Tag(18, _)
    ));
    assert!(sign1::verify(&tagged, &verify_params, &backend).valid());

    // Detached payload requirements.
    let detached_params =
        sign1::Sign1Params::new(b"detached payload", &protected, b"private").detached(true);
    let detached = sign1::create(&detached_params, &backend).expect("create detached");
    let message = sign1::decode(&detached).expect("decode");
    assert!(message.detached());
    assert_eq!(message.payload, None);
    assert_eq!(
        sign1::verify(&detached, &verify_params, &backend).reason(),
        Some("missing_payload")
    );
    let with_payload = verify_params.clone().payload(b"detached payload");
    assert!(sign1::verify(&detached, &with_payload, &backend).valid());
    let wrong_payload = verify_params.clone().payload(b"different");
    assert_eq!(
        sign1::verify(&detached, &wrong_payload, &backend).reason(),
        Some("invalid_signature")
    );

    // Supplied payload conflict.
    let attached_params = sign1::Sign1Params::new(b"attached payload", &protected, b"private");
    let attached = sign1::create(&attached_params, &backend).expect("attached");
    let conflict = verify_params.clone().payload(b"other payload");
    let result = sign1::verify(&attached, &conflict, &backend);
    assert!(!result.valid());
    assert_eq!(result.reason(), Some("payload_mismatch"));

    // External AAD binding.
    let aad_params =
        sign1::Sign1Params::new(b"aad payload", &protected, b"private").external_aad(b"external");
    let aad_bytes = sign1::create(&aad_params, &backend).expect("aad");
    assert!(sign1::verify(
        &aad_bytes,
        &verify_params.clone().external_aad(b"external"),
        &backend
    )
    .valid());
    assert_eq!(
        sign1::verify(&aad_bytes, &verify_params, &backend).reason(),
        Some("invalid_signature")
    );
    assert_eq!(
        sign1::verify(
            &aad_bytes,
            &verify_params.clone().external_aad(b"other"),
            &backend
        )
        .reason(),
        Some("invalid_signature")
    );

    // Key resolver.
    let kid = CborValue::bytes(b"k1".to_vec());
    let resolver_header = header(&[(1, CborValue::int(-8)), (4, kid.clone())]);
    let resolved_params =
        sign1::Sign1Params::new(b"resolver payload", &resolver_header, b"private");
    let resolved = sign1::create(&resolved_params, &backend).expect("resolver");
    let resolver = |message: &sign1::Message| {
        if cose::header_get(&message.protected_header, 4) == Some(&kid) {
            Some(public_key.clone())
        } else {
            None
        }
    };
    let resolver_params = sign1::VerifyParams::with_key_resolver(&resolver);
    assert!(sign1::verify(&resolved, &resolver_params, &backend).valid());
    let missing = |_message: &sign1::Message| None;
    let missing_result = sign1::verify(
        &resolved,
        &sign1::VerifyParams::with_key_resolver(&missing),
        &backend,
    );
    assert!(!missing_result.valid());
    assert_eq!(missing_result.reason(), Some("missing_key"));
}

#[test]
fn cose_protected_header_round_trips_and_rejects_bad_headers() {
    let header_value = CborValue::map(vec![
        (CborValue::int(1), CborValue::int(-8)),
        (CborValue::int(4), CborValue::bytes(b"k1".to_vec())),
        (
            CborValue::text("custom"),
            CborValue::array(vec![
                CborValue::int(1),
                CborValue::Bool(true),
                CborValue::text("x"),
            ]),
        ),
    ]);
    let bytes = sign1::encode_protected_header(&header_value).expect("encode");
    assert_eq!(
        sign1::decode_protected_header(&bytes).expect("decode"),
        header_value
    );
    assert_eq!(
        sign1::encode_protected_header(&CborValue::map(vec![])).expect("empty"),
        Vec::<u8>::new()
    );
    assert_eq!(
        sign1::decode_protected_header(&[]).expect("empty decode"),
        CborValue::map(vec![])
    );

    let backend = TestBackend;
    let missing = header(&[(3, CborValue::int(0))]);
    expect_cose_error(
        sign1::build(&sign1::Sign1Params::new(b"x", &missing, b"k"), &backend),
        "missing_algorithm",
        "missing alg",
    );
    let unsupported = header(&[(1, CborValue::int(-999))]);
    expect_cose_error(
        sign1::build(&sign1::Sign1Params::new(b"x", &unsupported, b"k"), &backend),
        "unsupported_algorithm",
        "unsupported alg",
    );
    let string_alg = header(&[(1, CborValue::text("EdDSA"))]);
    expect_cose_error(
        sign1::build(&sign1::Sign1Params::new(b"x", &string_alg, b"k"), &backend),
        "invalid_algorithm",
        "string alg",
    );
    let valid = header(&[(1, CborValue::int(-8))]);
    let bytes = sign1::create(
        &sign1::Sign1Params::new(b"alg", &valid, b"private"),
        &backend,
    )
    .expect("create");
    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, b"private")
        .expect("pub");
    let mismatch = sign1::verify(
        &bytes,
        &sign1::VerifyParams::with_public_key(&public_key).expected_alg(-7),
        &backend,
    );
    assert!(!mismatch.valid());
    assert_eq!(mismatch.reason(), Some("alg_mismatch"));

    // Malformed inputs.
    expect_cose_error(sign1::decode(&[0xff]), "malformed_cbor", "0xff");
    let short = canon_rs::cbor::encode_deterministic(&CborValue::array(vec![])).expect("encode");
    expect_cose_error(sign1::decode(&short), "malformed_structure", "short array");
    let protected_bytes = sign1::encode_protected_header(&valid).expect("header");
    let wrong_tag = canon_rs::cbor::encode_deterministic(&CborValue::Tag(
        999,
        Box::new(CborValue::array(vec![
            CborValue::bytes(protected_bytes.clone()),
            CborValue::map(vec![]),
            CborValue::Null,
            CborValue::bytes(vec![b'x'; 64]),
        ])),
    ))
    .expect("encode");
    expect_cose_error(sign1::decode(&wrong_tag), "invalid_tag", "wrong tag");

    // Duplicate labels across buckets.
    let duplicate_buckets = sign1::Sign1Params::new(b"x", &valid, b"k").unprotected_header(&valid);
    expect_cose_error(
        sign1::build(&duplicate_buckets, &backend),
        "duplicate_header_label",
        "duplicate buckets",
    );

    // Non-integer/text label.
    let bad_label = CborValue::map(vec![(CborValue::bytes(vec![1]), CborValue::int(-8))]);
    expect_cose_error(
        sign1::build(&sign1::Sign1Params::new(b"x", &bad_label, b"k"), &backend),
        "invalid_header_label",
        "bytes label",
    );
    let bad_label_cbor = canon_rs::cbor::encode_deterministic(&CborValue::Tag(
        18,
        Box::new(CborValue::array(vec![
            CborValue::bytes(
                canon_rs::cbor::encode_deterministic(&CborValue::map(vec![(
                    CborValue::bytes(vec![1]),
                    CborValue::int(0),
                )]))
                .expect("encode"),
            ),
            CborValue::map(vec![]),
            CborValue::Null,
            CborValue::bytes(vec![b'x'; 64]),
        ])),
    ))
    .expect("encode");
    expect_cose_error(
        sign1::decode(&bad_label_cbor),
        "invalid_header_label",
        "bad label decode",
    );

    // Unsupported algorithm in a message reports invalid result.
    let unsupported_message = signed_array(
        &header(&[(1, CborValue::int(-999))]),
        &CborValue::map(vec![]),
        None,
    );
    let result = sign1::verify(
        &unsupported_message,
        &sign1::VerifyParams::with_public_key(&[1u8; 32]),
        &backend,
    );
    assert!(!result.valid());
    assert_eq!(result.reason(), Some("unsupported_algorithm"));
}

// -- SCITT -----------------------------------------------------------------

#[test]
fn scitt_independent_vectors_match_hex_outputs() {
    let vectors = fixture("scitt-c2pa-vectors.json");
    let public_key = unhex(vectors["key"]["x_hex"].as_str().expect("x_hex"));

    // Signed Statement.
    let vector = &vectors["scitt_signed_statement"];
    let kid = unhex(vector["kid_hex"].as_str().expect("kid_hex"));
    let protected = header(&[
        (1, CborValue::int(vector["alg"].as_i64().expect("alg"))),
        (4, CborValue::bytes(kid.clone())),
    ]);
    let params = scitt::StatementParams::new(
        vector["payload"].as_str().expect("payload").as_bytes(),
        vector["issuer"].as_str().expect("issuer"),
        vector["subject"].as_str().expect("subject"),
        &protected,
    )
    .detached(vector["detached"].as_bool().expect("detached"));
    let preimage = scitt::signed_statement_sig_structure(&params).expect("preimage");
    assert_eq!(
        hex(&preimage),
        vector["sig_structure_hex"]
            .as_str()
            .expect("sig_structure_hex")
    );
    let expected_cbor = unhex(vector["cbor_hex"].as_str().expect("cbor_hex"));
    let signature = sign1::decode(&expected_cbor).expect("decode").signature;
    let backend = FixedBackend::new(SignatureAlgorithm::Ed25519, preimage, signature);
    let bytes = scitt::signed_statement(&params, b"key", &backend).expect("create");
    assert_eq!(hex(&bytes), vector["cbor_hex"].as_str().expect("cbor_hex"));
    let result = scitt::verify_signed_statement_bytes(
        &bytes,
        &sign1::VerifyParams::with_public_key(&public_key),
        &backend,
    );
    assert!(result.valid());

    // Inclusion receipt.
    let vector = &vectors["scitt_inclusion_receipt"];
    let kid = unhex(vector["kid_hex"].as_str().expect("kid_hex"));
    let root = unhex(vector["root_hex"].as_str().expect("root_hex"));
    let path: Vec<Vec<u8>> = vector["inclusion_path_hex"]
        .as_array()
        .expect("inclusion_path_hex")
        .iter()
        .map(|entry| unhex(entry.as_str().expect("hex")))
        .collect();
    let protected = header(&[
        (1, CborValue::int(vector["alg"].as_i64().expect("alg"))),
        (4, CborValue::bytes(kid)),
    ]);
    let params = scitt::InclusionReceiptParams::new(
        &root,
        vector["issuer"].as_str().expect("issuer"),
        vector["subject"].as_str().expect("subject"),
        &protected,
        vector["tree_size"].as_u64().expect("tree_size"),
        vector["leaf_index"].as_u64().expect("leaf_index"),
        &path,
    )
    .detached(vector["detached"].as_bool().expect("detached"));
    let preimage = scitt::inclusion_receipt_sig_structure(&params).expect("preimage");
    assert_eq!(
        hex(&preimage),
        vector["sig_structure_hex"]
            .as_str()
            .expect("sig_structure_hex")
    );
    let expected_cbor = unhex(vector["cbor_hex"].as_str().expect("cbor_hex"));
    let signature = sign1::decode(&expected_cbor).expect("decode").signature;
    let backend = FixedBackend::new(SignatureAlgorithm::Ed25519, preimage, signature);
    let bytes = scitt::inclusion_receipt(&params, b"key", &backend).expect("create");
    assert_eq!(hex(&bytes), vector["cbor_hex"].as_str().expect("cbor_hex"));
    let result = scitt::verify_receipt(
        &bytes,
        &sign1::VerifyParams::with_public_key(&public_key).payload(&root),
        &backend,
    );
    assert!(result.valid());
}

#[test]
fn scitt_signed_statement_flow() {
    let backend = TestBackend;
    let private = b"private";
    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, private)
        .expect("pub");
    let kid = CborValue::bytes(b"key-1".to_vec());
    let protected = header(&[(1, CborValue::int(-8)), (4, kid.clone())]);
    let issuer = "https://issuer.example";
    let subject = "https://subject.example";

    let params = scitt::StatementParams::new(b"statement payload", issuer, subject, &protected);
    let bytes = scitt::signed_statement(&params, private, &backend).expect("create");
    let message = sign1::decode(&bytes).expect("decode");
    assert!(message.tagged());
    assert_eq!(
        message.protected_header,
        header(&[
            (1, CborValue::int(-8)),
            (4, kid.clone()),
            (
                15,
                CborValue::map(vec![
                    (CborValue::int(1), CborValue::text(issuer)),
                    (CborValue::int(2), CborValue::text(subject)),
                ])
            ),
        ])
    );
    let verify_params = sign1::VerifyParams::with_public_key(&public_key);
    assert!(scitt::verify_signed_statement_bytes(&bytes, &verify_params, &backend).valid());
    let preimage = scitt::signed_statement_sig_structure(&params).expect("preimage");
    assert_eq!(
        sign1::decode(&bytes)
            .expect("decode")
            .sig_structure(None)
            .expect("sig"),
        preimage
    );

    // CWT claim merging and detached payload.
    let extra = CborValue::map(vec![(CborValue::int(6), CborValue::int(1_700_000_000))]);
    let detached_params =
        scitt::StatementParams::new(b"detached statement", issuer, subject, &protected)
            .cwt_claims(&extra)
            .detached(true);
    let detached = scitt::signed_statement(&detached_params, private, &backend).expect("create");
    let message = sign1::decode(&detached).expect("decode");
    assert!(message.detached());
    assert_eq!(
        cose::header_get(
            cose::header_get(&message.protected_header, 15).expect("claims"),
            6
        ),
        Some(&CborValue::int(1_700_000_000))
    );
    assert_eq!(
        scitt::verify_signed_statement_bytes(&detached, &verify_params, &backend).reason(),
        Some("missing_payload")
    );
    let with_payload = verify_params.clone().payload(b"detached statement");
    assert!(scitt::verify_signed_statement_bytes(&detached, &with_payload, &backend).valid());

    // Header and claim refusals.
    let long_issuer = "a".repeat(8193);
    let long_params = scitt::StatementParams::new(b"x", &long_issuer, subject, &protected);
    expect_cose_error(
        scitt::signed_statement(&long_params, private, &backend),
        "invalid_issuer_length",
        "long issuer",
    );
    let missing_kid = header(&[(1, CborValue::int(-8))]);
    expect_cose_error(
        scitt::signed_statement(
            &scitt::StatementParams::new(b"x", issuer, subject, &missing_kid),
            private,
            &backend,
        ),
        "missing_key_identifier",
        "missing kid",
    );
    let duplicate_claims = header(&[
        (1, CborValue::int(-8)),
        (4, kid.clone()),
        (
            15,
            CborValue::map(vec![
                (CborValue::int(1), CborValue::text("x")),
                (CborValue::int(2), CborValue::text("y")),
            ]),
        ),
    ]);
    expect_cose_error(
        scitt::signed_statement(
            &scitt::StatementParams::new(b"x", issuer, subject, &duplicate_claims),
            private,
            &backend,
        ),
        "duplicate_header_label",
        "duplicate claims",
    );
    let conflicting = CborValue::map(vec![(CborValue::int(1), CborValue::text("different"))]);
    let conflicting_params =
        scitt::StatementParams::new(b"x", issuer, subject, &protected).cwt_claims(&conflicting);
    expect_cose_error(
        scitt::signed_statement(&conflicting_params, private, &backend),
        "invalid_cwt_claims",
        "conflicting issuer",
    );
    let empty_issuer_params = scitt::StatementParams::new(b"x", "", subject, &protected);
    expect_cose_error(
        scitt::signed_statement(&empty_issuer_params, private, &backend),
        "invalid_cwt_claims",
        "empty issuer",
    );

    // x5chain in place of kid.
    let x5chain_header = header(&[
        (1, CborValue::int(-8)),
        (33, CborValue::bytes(b"certificate".to_vec())),
    ]);
    let x5chain_bytes = scitt::signed_statement(
        &scitt::StatementParams::new(b"cert statement", issuer, subject, &x5chain_header),
        private,
        &backend,
    )
    .expect("x5chain");
    assert!(scitt::verify_signed_statement_bytes(&x5chain_bytes, &verify_params, &backend).valid());

    // Statements without valid SCITT headers.
    let no_claims = sign1::create(
        &sign1::Sign1Params::new(
            b"x",
            &header(&[(1, CborValue::int(-8)), (4, kid.clone())]),
            private,
        ),
        &backend,
    )
    .expect("no claims");
    let result = scitt::verify_signed_statement_bytes(&no_claims, &verify_params, &backend);
    assert_eq!(result.reason(), Some("missing_cwt_claims"));
    let binary_issuer = sign1::create(
        &sign1::Sign1Params::new(
            b"x",
            &header(&[
                (1, CborValue::int(-8)),
                (4, kid.clone()),
                (
                    15,
                    CborValue::map(vec![
                        (
                            CborValue::int(1),
                            CborValue::bytes(issuer.as_bytes().to_vec()),
                        ),
                        (CborValue::int(2), CborValue::text(subject)),
                    ]),
                ),
            ]),
            private,
        ),
        &backend,
    )
    .expect("binary issuer");
    let result = scitt::verify_signed_statement_bytes(&binary_issuer, &verify_params, &backend);
    assert_eq!(result.reason(), Some("invalid_cwt_claims"));

    // Tampered payload.
    let mut tampered = sign1::decode(&bytes).expect("decode");
    tampered.payload = Some(b"tampered".to_vec());
    let result = scitt::verify_signed_statement(&tampered, &verify_params, &backend);
    assert!(!result.valid());
    assert_eq!(result.reason(), Some("invalid_signature"));
}

#[test]
fn scitt_receipts_encode_verify_and_attach() {
    let backend = TestBackend;
    let private = b"private";
    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, private)
        .expect("pub");
    let root = vec![1u8; 32];
    let kid = CborValue::bytes(b"key-1".to_vec());
    let protected = header(&[(1, CborValue::int(-8)), (4, kid.clone())]);
    let issuer = "https://issuer.example";
    let subject = "https://subject.example";
    let verify_params = sign1::VerifyParams::with_public_key(&public_key);

    let path = vec![vec![2u8; 32], vec![3u8; 32]];
    let inclusion = scitt::inclusion_proof_content(8, 7, &path).expect("inclusion content");
    assert!(hex(&inclusion).starts_with("83080782"));
    assert!(matches!(
        canon_rs::cbor::parse(&inclusion).expect("parse"),
        CborValue::Array(_)
    ));
    let consistency = scitt::consistency_proof_content(4, 8, &path[..1]).expect("consistency");
    let CborValue::Array(parsed) = canon_rs::cbor::parse(&consistency).expect("parse") else {
        panic!("consistency proof is an array");
    };
    assert_eq!(parsed[0], CborValue::Unsigned(4));
    assert_eq!(parsed[1], CborValue::Unsigned(8));
    expect_cose_error(
        scitt::inclusion_proof_content(0, 0, &[] as &[Vec<u8>]),
        "invalid_proof",
        "zero tree size",
    );
    expect_cose_error(
        scitt::inclusion_proof_content(4, 4, &[] as &[Vec<u8>]),
        "invalid_proof",
        "leaf out of range",
    );
    expect_cose_error(
        scitt::inclusion_proof_content(4, 1, &[vec![0u8; 3]]),
        "invalid_proof",
        "short hash",
    );
    expect_cose_error(
        scitt::consistency_proof_content(8, 4, &[] as &[Vec<u8>]),
        "invalid_proof",
        "size order",
    );

    // Inclusion receipt.
    let inclusion_params =
        scitt::InclusionReceiptParams::new(&root, issuer, subject, &protected, 8, 7, &path);
    let bytes = scitt::inclusion_receipt(&inclusion_params, private, &backend).expect("receipt");
    let message = sign1::decode(&bytes).expect("decode");
    assert!(message.tagged());
    assert!(message.detached());
    assert_eq!(
        cose::header_get(&message.protected_header, 1),
        Some(&CborValue::int(-8))
    );
    assert_eq!(
        cose::header_get(&message.protected_header, 395),
        Some(&CborValue::int(1))
    );
    let vdp = cose::header_get(&message.unprotected_header, 396).expect("vdp");
    let proof_entry = cose::header_get(vdp, -1).expect("inclusion proof");
    assert_eq!(
        proof_entry,
        &CborValue::array(vec![CborValue::bytes(inclusion.clone())])
    );
    assert!(scitt::verify_receipt(&bytes, &verify_params.clone().payload(&root), &backend).valid());
    let wrong_root =
        scitt::verify_receipt(&bytes, &verify_params.clone().payload(&[9u8; 32]), &backend);
    assert!(!wrong_root.valid());
    assert_eq!(wrong_root.reason(), Some("invalid_signature"));
    assert_eq!(
        scitt::verify_receipt(&bytes, &verify_params, &backend).reason(),
        Some("missing_payload")
    );
    let preimage = scitt::inclusion_receipt_sig_structure(&inclusion_params).expect("preimage");
    assert_eq!(message.sig_structure(Some(&root)).expect("sig"), preimage);

    // Attached inclusion receipt.
    let single_path = vec![vec![2u8; 32]];
    let attached_params =
        scitt::InclusionReceiptParams::new(&root, issuer, subject, &protected, 2, 1, &single_path)
            .detached(false);
    let attached = scitt::inclusion_receipt(&attached_params, private, &backend).expect("attached");
    let attached_message = sign1::decode(&attached).expect("decode");
    assert!(!attached_message.detached());
    assert_eq!(attached_message.payload.as_deref(), Some(root.as_slice()));
    assert!(scitt::verify_receipt(&attached, &verify_params, &backend).valid());
    assert!(
        scitt::verify_receipt(&attached, &verify_params.clone().payload(&root), &backend).valid()
    );
    assert_eq!(
        scitt::verify_receipt(
            &attached,
            &verify_params.clone().payload(&[9u8; 32]),
            &backend
        )
        .reason(),
        Some("payload_mismatch")
    );

    // Consistency receipt.
    let consistency_params =
        scitt::ConsistencyReceiptParams::new(&root, issuer, subject, &protected, 4, 8, &path);
    let bytes =
        scitt::consistency_receipt(&consistency_params, private, &backend).expect("receipt");
    let message = sign1::decode(&bytes).expect("decode");
    let vdp = cose::header_get(&message.unprotected_header, 396).expect("vdp");
    assert_eq!(
        cose::header_get(vdp, -2),
        Some(&CborValue::array(vec![CborValue::bytes(
            scitt::consistency_proof_content(4, 8, &path).expect("content")
        )]))
    );
    assert!(scitt::verify_receipt(&bytes, &verify_params.clone().payload(&root), &backend).valid());
    assert_eq!(
        scitt::verify_receipt(&bytes, &verify_params.clone().payload(&[9u8; 32]), &backend)
            .reason(),
        Some("invalid_signature")
    );
    let preimage = scitt::consistency_receipt_sig_structure(&consistency_params).expect("preimage");
    assert_eq!(message.sig_structure(Some(&root)).expect("sig"), preimage);

    // Invalid vds and proof structures.
    let inclusion_message = sign1::decode(
        &scitt::inclusion_receipt(
            &scitt::InclusionReceiptParams::new(
                &root,
                issuer,
                subject,
                &protected,
                2,
                1,
                &[vec![2u8; 32]],
            ),
            private,
            &backend,
        )
        .expect("receipt"),
    )
    .expect("decode");
    let with_unprotected = |header_value: CborValue| {
        let mut message = inclusion_message.clone();
        message.unprotected_header = header_value;
        message
    };
    assert_eq!(
        scitt::verify_receipt(
            &with_unprotected(CborValue::map(vec![]))
                .to_cbor(None)
                .expect("cbor"),
            &verify_params.clone().payload(&root),
            &backend,
        )
        .reason(),
        Some("missing_vdp")
    );
    let bad_proof = header(&[(
        396,
        CborValue::map(vec![(
            CborValue::int(-1),
            CborValue::array(vec![CborValue::bytes(b"bad".to_vec())]),
        )]),
    )]);
    assert_eq!(
        scitt::verify_receipt(
            &with_unprotected(bad_proof).to_cbor(None).expect("cbor"),
            &verify_params.clone().payload(&root),
            &backend,
        )
        .reason(),
        Some("invalid_proof")
    );
    let empty_proofs = header(&[(
        396,
        CborValue::map(vec![(CborValue::int(-1), CborValue::array(vec![]))]),
    )]);
    assert_eq!(
        scitt::verify_receipt(
            &with_unprotected(empty_proofs).to_cbor(None).expect("cbor"),
            &verify_params.clone().payload(&root),
            &backend,
        )
        .reason(),
        Some("invalid_vdp")
    );
    let both = header(&[(
        396,
        CborValue::map(vec![
            (
                CborValue::int(-1),
                cose::header_get(&inclusion_message.unprotected_header, 396)
                    .and_then(|vdp| cose::header_get(vdp, -1))
                    .expect("inclusion proof")
                    .clone(),
            ),
            (
                CborValue::int(-2),
                CborValue::array(vec![CborValue::bytes(
                    scitt::consistency_proof_content(1, 2, &[] as &[Vec<u8>]).expect("content"),
                )]),
            ),
        ]),
    )]);
    assert_eq!(
        scitt::verify_receipt(
            &with_unprotected(both).to_cbor(None).expect("cbor"),
            &verify_params.clone().payload(&root),
            &backend,
        )
        .reason(),
        Some("invalid_vdp")
    );
    let bad_vds = sign1::create(
        &sign1::Sign1Params::new(
            &root,
            &header(&[
                (1, CborValue::int(-8)),
                (4, kid.clone()),
                (395, CborValue::int(2)),
                (
                    15,
                    CborValue::map(vec![
                        (CborValue::int(1), CborValue::text(issuer)),
                        (CborValue::int(2), CborValue::text(subject)),
                    ]),
                ),
            ]),
            private,
        )
        .unprotected_header(&inclusion_message.unprotected_header)
        .detached(true),
        &backend,
    )
    .expect("bad vds");
    assert_eq!(
        scitt::verify_receipt(&bad_vds, &verify_params.clone().payload(&root), &backend).reason(),
        Some("unsupported_vds")
    );

    // Attach receipts into a Transparent Statement.
    let statement = scitt::signed_statement(
        &scitt::StatementParams::new(b"statement payload", issuer, subject, &protected),
        private,
        &backend,
    )
    .expect("statement");
    let receipt = scitt::inclusion_receipt(
        &scitt::InclusionReceiptParams::new(
            &root,
            issuer,
            subject,
            &protected,
            2,
            1,
            &[vec![2u8; 32]],
        ),
        private,
        &backend,
    )
    .expect("receipt");
    let transparent =
        scitt::attach_receipts_bytes(&statement, std::slice::from_ref(&receipt)).expect("attach");
    assert_eq!(
        scitt::receipts_bytes(&transparent).expect("receipts"),
        vec![receipt.clone()]
    );
    assert!(scitt::receipts_bytes(&statement)
        .expect("receipts")
        .is_empty());
    assert!(scitt::verify_signed_statement_bytes(&transparent, &verify_params, &backend).valid());
    assert!(scitt::verify_signed_statement_bytes(&statement, &verify_params, &backend).valid());
    let original = sign1::decode(&statement).expect("decode");
    let updated = sign1::decode(&transparent).expect("decode");
    assert_eq!(updated.protected_bytes, original.protected_bytes);
    assert_eq!(updated.signature, original.signature);

    let second = scitt::consistency_receipt(
        &scitt::ConsistencyReceiptParams::new(
            &root,
            issuer,
            subject,
            &protected,
            2,
            4,
            &[vec![2u8; 32]],
        ),
        private,
        &backend,
    )
    .expect("second");
    let two = scitt::attach_receipts_bytes(&transparent, std::slice::from_ref(&second))
        .expect("attach two");
    assert_eq!(
        scitt::receipts_bytes(&two).expect("receipts"),
        vec![receipt.clone(), second]
    );
    assert!(scitt::verify_signed_statement_bytes(&two, &verify_params, &backend).valid());

    // Malformed attached receipts.
    expect_cose_error(
        scitt::attach_receipts_bytes(&statement, &[b"not cbor".to_vec()]),
        "invalid_receipt",
        "not cbor",
    );
    let untagged_receipt = sign1::create(
        &sign1::Sign1Params::new(b"r", &header(&[(1, CborValue::int(-8)), (4, kid)]), private)
            .tagged(false),
        &backend,
    )
    .expect("untagged");
    expect_cose_error(
        scitt::attach_receipts_bytes(&statement, &[untagged_receipt]),
        "invalid_receipt",
        "untagged receipt",
    );
}

// -- C2PA ------------------------------------------------------------------

fn claim_value() -> CborValue {
    CborValue::map(vec![
        (
            CborValue::text("claim_generator"),
            CborValue::text("canon-test/1.0"),
        ),
        (CborValue::text("dc:title"), CborValue::text("Test")),
        (
            CborValue::text("created_assertions"),
            CborValue::array(vec![CborValue::text("c2pa.hash.data")]),
        ),
    ])
}

#[test]
fn c2pa_claim_cbor_and_sig_structure() {
    assert_eq!(
        hex(&c2pa::claim_cbor(&CborValue::map(vec![(
            CborValue::text("a"),
            CborValue::int(1)
        )]))
        .expect("cbor")),
        "a1616101"
    );
    let first = c2pa::claim_cbor(&CborValue::map(vec![
        (CborValue::text("b"), CborValue::int(2)),
        (CborValue::text("a"), CborValue::int(1)),
    ]))
    .expect("cbor");
    let second = c2pa::claim_cbor(&CborValue::map(vec![
        (CborValue::text("a"), CborValue::int(1)),
        (CborValue::text("b"), CborValue::int(2)),
    ]))
    .expect("cbor");
    assert_eq!(first, second);
    assert_eq!(hex(&first), "a2616101616202");
    assert_eq!(c2pa::claim_cbor_bytes(&first).expect("strict"), first);
    assert_eq!(
        c2pa::claim_digest(&CborValue::map(vec![(
            CborValue::text("a"),
            CborValue::int(1)
        )]))
        .expect("digest"),
        "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926"
    );

    // Non-deterministic, non-map and malformed claim bytes.
    expect_cose_error(
        c2pa::claim_cbor_bytes(&[0xa2, 0x61, b'b', 0x02, 0x61, b'a', 0x01]),
        "invalid_claim",
        "non-deterministic",
    );
    expect_cose_error(
        c2pa::claim_cbor(&CborValue::array(vec![
            CborValue::int(1),
            CborValue::int(2),
        ])),
        "invalid_claim",
        "array claim",
    );
    expect_cose_error(
        c2pa::claim_cbor_bytes(&[0xff]),
        "invalid_claim",
        "malformed",
    );

    let small = CborValue::map(vec![(CborValue::text("a"), CborValue::int(1))]);
    let preimage = c2pa::sig_structure(&small, &header(&[(1, CborValue::int(-8))])).expect("sig");
    assert_eq!(
        hex(&preimage),
        "846a5369676e61747572653143a101274044a1616101"
    );
    let claim = claim_value();
    let claim_bytes = c2pa::claim_cbor(&claim).expect("claim");
    let protected = header(&[(1, CborValue::int(-8))]);
    let preimage = c2pa::sig_structure(&claim, &protected).expect("sig");
    let equivalent = sign1::sig_structure(
        &claim_bytes,
        &sign1::encode_protected_header(&protected).expect("header"),
        &[],
    )
    .expect("sig");
    assert_eq!(preimage, equivalent);
}

#[test]
fn c2pa_independent_vectors_match_hex_outputs() {
    let vectors = fixture("scitt-c2pa-vectors.json");
    let public_key = unhex(vectors["key"]["x_hex"].as_str().expect("x_hex"));
    let vector = &vectors["c2pa_claim"];
    let claim_json = vector["claim"].as_object().expect("claim object");
    let claim = CborValue::map(
        claim_json
            .iter()
            .map(|(key, value)| {
                let cbor_value = match value {
                    Value::String(text) => CborValue::text(text.clone()),
                    Value::Array(items) => CborValue::array(
                        items
                            .iter()
                            .map(|item| CborValue::text(item.as_str().expect("string").to_string()))
                            .collect(),
                    ),
                    other => panic!("unexpected claim value {other}"),
                };
                (CborValue::text(key.clone()), cbor_value)
            })
            .collect(),
    );
    let claim_bytes = c2pa::claim_cbor(&claim).expect("claim cbor");
    assert_eq!(
        hex(&claim_bytes),
        vector["claim_cbor_hex"].as_str().expect("claim_cbor_hex")
    );
    let header_value = header(&[
        (1, CborValue::int(vector["alg"].as_i64().expect("alg"))),
        (
            33,
            CborValue::bytes(unhex(vector["x5chain_hex"].as_str().expect("x5chain_hex"))),
        ),
    ]);
    let preimage = c2pa::sig_structure(&claim, &header_value).expect("sig_structure");
    assert_eq!(
        hex(&preimage),
        vector["sig_structure_hex"]
            .as_str()
            .expect("sig_structure_hex")
    );
    let expected_cbor = unhex(vector["cbor_hex"].as_str().expect("cbor_hex"));
    let signature = sign1::decode(&expected_cbor).expect("decode").signature;
    let backend = FixedBackend::new(SignatureAlgorithm::Ed25519, preimage, signature);
    let bytes = c2pa::sign_claim(&claim, &header_value, b"key", None, &backend).expect("sign");
    assert_eq!(hex(&bytes), vector["cbor_hex"].as_str().expect("cbor_hex"));
    let result = c2pa::verify_claim(
        &claim,
        &bytes,
        &sign1::VerifyParams::with_public_key(&public_key),
        &backend,
    );
    assert!(result.valid());
    assert_eq!(result.claim_bytes.as_deref(), Some(claim_bytes.as_slice()));
    assert_eq!(result.claim.as_ref(), Some(&claim));
}

#[test]
fn c2pa_sign_verify_and_rejections() {
    let backend = TestBackend;
    let private = b"private";
    let public_key = backend
        .public_key(SignatureAlgorithm::Ed25519, private)
        .expect("pub");
    let claim = claim_value();
    let protected = header(&[
        (1, CborValue::int(-8)),
        (33, CborValue::bytes(b"certificate".to_vec())),
    ]);
    let bytes = c2pa::sign_claim(&claim, &protected, private, None, &backend).expect("sign");
    let message = sign1::decode(&bytes).expect("decode");
    assert!(message.tagged());
    assert!(message.detached());
    assert_eq!(message.payload, None);
    assert_eq!(message.alg(), Some(-8));
    let verify_params = sign1::VerifyParams::with_public_key(&public_key);
    let result = c2pa::verify_claim(&claim, &bytes, &verify_params, &backend);
    assert!(result.valid());
    assert_eq!(result.reason(), None);
    assert_eq!(result.alg(), Some(-8));
    let claim_bytes = c2pa::claim_cbor(&claim).expect("claim");
    assert_eq!(result.claim_bytes.as_deref(), Some(claim_bytes.as_slice()));
    assert_eq!(result.message, Some(message.clone()));
    assert_eq!(result.signature(), Some(message.signature.as_slice()));
    let bytes_result = c2pa::verify_claim_bytes(&claim_bytes, &bytes, &verify_params, &backend);
    assert!(bytes_result.valid());

    // Tampered claim and signature.
    let mut altered_claim = claim.clone();
    if let CborValue::Map(entries) = &mut altered_claim {
        for (key, value) in entries.iter_mut() {
            if *key == CborValue::text("dc:title") {
                *value = CborValue::text("Altered");
            }
        }
    }
    let result = c2pa::verify_claim(&altered_claim, &bytes, &verify_params, &backend);
    assert!(!result.valid());
    assert_eq!(result.reason(), Some("invalid_signature"));
    let altered_bytes = c2pa::claim_cbor(&altered_claim).expect("altered");
    assert_eq!(
        c2pa::verify_claim_bytes(&altered_bytes, &bytes, &verify_params, &backend).reason(),
        Some("invalid_signature")
    );
    let mut bad_signature = bytes.clone();
    let last = bad_signature.len() - 1;
    bad_signature[last] ^= 0x01;
    let result = c2pa::verify_claim(&claim, &bad_signature, &verify_params, &backend);
    assert!(!result.valid());
    let bytes_result = c2pa::verify_claim_bytes(&claim_bytes, &bytes, &verify_params, &backend);
    assert_eq!(bytes_result.claim.as_ref(), Some(&claim));

    // Key resolver and missing key.
    let resolver = |message: &sign1::Message| {
        if message.alg() == Some(-8) {
            Some(public_key.clone())
        } else {
            None
        }
    };
    assert!(c2pa::verify_claim(
        &claim,
        &bytes,
        &sign1::VerifyParams::with_key_resolver(&resolver),
        &backend,
    )
    .valid());
    let missing = |_message: &sign1::Message| None;
    assert_eq!(
        c2pa::verify_claim(
            &claim,
            &bytes,
            &sign1::VerifyParams::with_key_resolver(&missing),
            &backend
        )
        .reason(),
        Some("missing_key")
    );
    assert_eq!(
        c2pa::verify_claim(&claim, &bytes, &sign1::VerifyParams::default(), &backend).reason(),
        Some("missing_key")
    );

    // C2PA structure and algorithm restrictions on signing.
    expect_cose_error(
        c2pa::sign_claim(
            &claim,
            &header(&[(1, CborValue::int(-257))]),
            private,
            None,
            &backend,
        ),
        "unsupported_algorithm",
        "RS256 not allowed",
    );
    expect_cose_error(
        c2pa::sign_claim(
            &claim,
            &header(&[(33, CborValue::bytes(b"cert".to_vec()))]),
            private,
            None,
            &backend,
        ),
        "missing_algorithm",
        "missing alg",
    );
    let mixed_label_header = CborValue::map(vec![
        (CborValue::int(1), CborValue::int(-8)),
        (CborValue::text("alg"), CborValue::text("EdDSA")),
    ]);
    expect_cose_error(
        c2pa::sign_claim(&claim, &mixed_label_header, private, None, &backend),
        "invalid_header_label",
        "text alg label",
    );
    expect_cose_error(
        c2pa::sign_claim(
            &claim,
            &header(&[(1, CborValue::text("EdDSA"))]),
            private,
            None,
            &backend,
        ),
        "invalid_algorithm",
        "string alg",
    );

    // Non-C2PA envelopes and malformed claims on verification.
    let attached = sign1::create(
        &sign1::Sign1Params::new(&claim_bytes, &header(&[(1, CborValue::int(-8))]), private),
        &backend,
    )
    .expect("attached");
    assert_eq!(
        c2pa::verify_claim(&claim, &attached, &verify_params, &backend).reason(),
        Some("attached_payload")
    );
    let untagged = sign1::create(
        &sign1::Sign1Params::new(&claim_bytes, &header(&[(1, CborValue::int(-8))]), private)
            .detached(true)
            .tagged(false),
        &backend,
    )
    .expect("untagged");
    assert_eq!(
        c2pa::verify_claim(&claim, &untagged, &verify_params, &backend).reason(),
        Some("untagged")
    );
    let disallowed = signed_array(
        &header(&[(1, CborValue::int(-257))]),
        &CborValue::map(vec![]),
        None,
    );
    assert_eq!(
        c2pa::verify_claim(&claim, &disallowed, &verify_params, &backend).reason(),
        Some("unsupported_algorithm")
    );
    assert_eq!(
        c2pa::verify_claim_bytes(&[0xff], &disallowed, &verify_params, &backend).reason(),
        Some("malformed_cbor")
    );
    assert_eq!(
        c2pa::verify_claim_bytes(&[0x80], &disallowed, &verify_params, &backend).reason(),
        Some("invalid_claim")
    );
    assert_eq!(
        c2pa::verify_claim(&claim, &[0xff], &verify_params, &backend).reason(),
        Some("malformed_cbor")
    );
}
