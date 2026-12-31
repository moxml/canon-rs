//! Deterministic CBOR (RFC 8949 Section 4.2.1) tests.
//!
//! Vector provenance: every vector in `appendix_a_*` is taken verbatim
//! from RFC 8949 Appendix A, "Examples of Encoded CBOR Data Items"
//! (Table 6). The non-preferred float and indefinite-length
//! normalization expectations follow RFC 8949 Section 4.2.1. The map-key
//! ordering vector follows the example list in RFC 8949 Section 4.2.1.

use canon_rs::cbor::{self, parse, parse_strict, CborDifferenceKind, CborValue};
use canon_rs::{cbor_canonical_digest, cbor_canonical_form, cbor_diff, cbor_equivalent, Error};
use sha2::{Digest, Sha256};

fn hex(text: &str) -> Vec<u8> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "hex length is even: {text}");
    (0..clean.len() / 2)
        .map(|index| {
            u8::from_str_radix(&clean[index * 2..index * 2 + 2], 16)
                .unwrap_or_else(|_| panic!("invalid hex in {text}"))
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn canonical_hex(input: &str) -> String {
    to_hex(&cbor_canonical_form(&hex(input)).expect("valid CBOR input"))
}

/// RFC 8949 Appendix A vectors that are already deterministically
/// encoded: the canonical form is the vector itself, `parse_strict`
/// accepts it, and re-encoding reproduces the exact bytes.
#[test]
fn appendix_a_deterministic_vectors_are_fixed_points() {
    let vectors = [
        "00",
        "01",
        "0a",
        "17",
        "1818",
        "1819",
        "1864",
        "1903e8",
        "1a000f4240",
        "1b000000e8d4a51000",
        "1bffffffffffffffff",
        "c249010000000000000000",
        "3bffffffffffffffff",
        "c349010000000000000000",
        "20",
        "29",
        "3863",
        "3903e7",
        "f90000",
        "f98000",
        "f93c00",
        "fb3ff199999999999a",
        "f93e00",
        "f97bff",
        "fa47c35000",
        "fa7f7fffff",
        "fb7e37e43c8800759c",
        "f90001",
        "f90400",
        "f9c400",
        "fbc010666666666666",
        "f97c00",
        "f97e00",
        "f9fc00",
        "f4",
        "f5",
        "f6",
        "f7",
        "f0",
        "f8ff",
        "c074323031332d30332d32315432303a30343a30305a",
        "c11a514b67b0",
        "c1fb41d452d9ec200000",
        "d74401020304",
        "d818456449455446",
        "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
        "40",
        "4401020304",
        "60",
        "6161",
        "6449455446",
        "62225c",
        "62c3bc",
        "63e6b0b4",
        "64f0908591",
        "80",
        "83010203",
        "8301820203820405",
        "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
        "a0",
        "a201020304",
        "a26161016162820203",
        "826161a161626163",
        "a56161614161626142616361436164614461656145",
    ];
    for vector in vectors {
        let bytes = hex(vector);
        assert_eq!(
            to_hex(&cbor_canonical_form(&bytes).expect(vector)),
            vector,
            "canonical form of Appendix A vector {vector}"
        );
        let parsed = parse_strict(&bytes).unwrap_or_else(|error| panic!("{vector}: {error}"));
        assert_eq!(
            to_hex(&cbor::encode_deterministic(&parsed).expect(vector)),
            vector,
            "re-encoded Appendix A vector {vector}"
        );
        let value = parse(&bytes).expect(vector);
        assert_eq!(value, parsed, "parse and parse_strict agree on {vector}");
    }
}

/// RFC 8949 Appendix A non-preferred floating-point encodings normalize
/// to the shortest form (and the canonical half-precision NaN).
#[test]
fn appendix_a_nonpreferred_floats_normalize() {
    let cases = [
        ("fa7f800000", "f97c00"),
        ("fa7fc00000", "f97e00"),
        ("faff800000", "f9fc00"),
        ("fb7ff0000000000000", "f97c00"),
        ("fb7ff8000000000000", "f97e00"),
        ("fbfff0000000000000", "f9fc00"),
        ("fbfff8000000000000", "f97e00"),
    ];
    for (input, expected) in cases {
        assert_eq!(canonical_hex(input), expected, "normalizing {input}");
    }
}

/// RFC 8949 Appendix A indefinite-length vectors normalize to the
/// equivalent definite-length canonical form.
#[test]
fn appendix_a_indefinite_vectors_normalize() {
    let cases = [
        ("5f42010243030405ff", "450102030405"),
        ("7f657374726561646d696e67ff", "6973747265616d696e67"),
        ("9fff", "80"),
        ("9f018202039f0405ffff", "8301820203820405"),
        ("9f01820203820405ff", "8301820203820405"),
        ("83018202039f0405ff", "8301820203820405"),
        ("83019f0203ff820405", "8301820203820405"),
        (
            "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff",
            "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
        ),
        ("bf61610161629f0203ffff", "a26161016162820203"),
        ("826161bf61626163ff", "826161a161626163"),
        ("bf6346756ef563416d7421ff", "a263416d74216346756ef5"),
    ];
    for (input, expected) in cases {
        assert_eq!(canonical_hex(input), expected, "normalizing {input}");
        // Every normalized output is deterministic.
        let canonical = hex(expected);
        assert!(parse_strict(&canonical).is_ok(), "{expected}");
        assert_eq!(
            cbor_canonical_form(&canonical).expect(expected),
            canonical,
            "idempotent on {expected}"
        );
    }
}

/// RFC 8949 Section 4.2.1 map-key ordering example: keys are sorted in
/// the bytewise lexicographic order of their deterministic encodings.
#[test]
fn rfc_4_2_1_map_key_order() {
    let keys: Vec<CborValue> = vec![
        CborValue::Unsigned(10),                          // 0x0a
        CborValue::Unsigned(100),                         // 0x1864
        CborValue::Negative(0),                           // -1 = 0x20
        CborValue::Text("z".into()),                      // 0x617a
        CborValue::Text("aa".into()),                     // 0x626161
        CborValue::Array(vec![CborValue::Unsigned(100)]), // 0x811864
        CborValue::Array(vec![CborValue::Negative(0)]),   // 0x8120
        CborValue::Bool(false),                           // 0xf4
        CborValue::Text("☃".into()),                      // 0x63e29883
        CborValue::Bool(true),                            // 0xf5
        CborValue::Null,                                  // 0xf6
    ];
    let sorted_hex = [
        "0a", "1864", "20", "617a", "626161", "63e29883", "811864", "8120", "f4", "f5", "f6",
    ];
    // Build the map with reversed entries and an all-zero value for every key.
    let entries: Vec<(CborValue, CborValue)> = keys
        .iter()
        .rev()
        .map(|key| (key.clone(), CborValue::Unsigned(0)))
        .collect();
    let encoded = cbor::encode_deterministic(&CborValue::Map(entries)).expect("encodable map");
    let mut expected = format!("{:02x}", 0xa0 | keys.len());
    for key in sorted_hex {
        expected.push_str(key);
        expected.push_str("00");
    }
    assert_eq!(to_hex(&encoded), expected);
    assert!(parse_strict(&encoded).is_ok());

    // The canonical form of the reversed-entry input matches.
    let mut input = vec![0xa0 | (keys.len() as u8)];
    for key in &keys {
        input.extend_from_slice(&cbor::encode_deterministic(key).expect("key"));
        input.push(0x00);
    }
    assert_eq!(cbor_canonical_form(&input).expect("canonical"), encoded);
}

/// RFC 8949 Section 4.2.1 orders map keys bytewise-lexicographically, not
/// length-first: `100` (0x1864) sorts before `-1` (0x20) although `-1`
/// encodes shorter.
#[test]
fn map_key_order_is_bytewise_not_length_first() {
    // { -1: 1, 100: 2 } -> keys sorted: 100 (0x1864), -1 (0x20)
    assert_eq!(canonical_hex("a22001186402"), "a21864022001");
}

#[test]
fn float_shortest_form() {
    let cases: &[(f64, &str)] = &[
        (0.0, "f90000"),
        (-0.0, "f98000"),
        (1.0, "f93c00"),
        (1.5, "f93e00"),
        (-4.0, "f9c400"),
        (65504.0, "f97bff"),
        (5.960464477539063e-8, "f90001"),
        (0.00006103515625, "f90400"),
        (f64::INFINITY, "f97c00"),
        (f64::NEG_INFINITY, "f9fc00"),
        (100_000.0, "fa47c35000"),
        (3.4028234663852886e+38, "fa7f7fffff"),
        (1_000_000.5, "fa49742408"),
        // 65505 is not representable in half precision, but is exact in single.
        (65505.0, "fa477fe100"),
        // 2^-25 rounds to zero in half precision, but is exact in single.
        (2.9802322387695312e-8, "fa33000000"),
        // Smallest positive single-precision subnormal: 2^-149.
        (f64::from(f32::from_bits(1)), "fa00000001"),
        (1.1, "fb3ff199999999999a"),
        (-4.1, "fbc010666666666666"),
        (1.0e300, "fb7e37e43c8800759c"),
    ];
    for (value, expected) in cases {
        let encoded = cbor::encode_deterministic(&CborValue::Float(*value)).expect("float");
        assert_eq!(to_hex(&encoded), *expected, "encoding {value:?}");
        // The decoded value round-trips to the same shortest encoding.
        assert_eq!(canonical_hex(expected), *expected, "fixed point {expected}");
    }
    // Every NaN payload canonicalizes to the half-precision quiet NaN.
    for nan in [
        f64::NAN,
        -f64::NAN,
        f64::from_bits(0x7ff8_0000_0000_0001),
        f64::from_bits(0x7ff0_0000_0000_0001),
        f64::from_bits(0xfff8_0000_0000_0000),
    ] {
        let encoded = cbor::encode_deterministic(&CborValue::Float(nan)).expect("nan");
        assert_eq!(to_hex(&encoded), "f97e00", "NaN payload {nan:?}");
    }
}

/// Exhaustive over all 65,536 half-precision bit patterns: a half
/// encoding canonicalizes to itself (except NaNs, which become 0xf97e00),
/// and no valid half value is encoded in a wider form.
#[test]
fn all_half_precision_values_roundtrip() {
    for bits in 0u32..=0xffff {
        let input = [0xf9, (bits >> 8) as u8, bits as u8];
        let canonical = cbor_canonical_form(&input).expect("valid half precision");
        let expected = if (bits & 0x7c00) == 0x7c00 && (bits & 0x03ff) != 0 {
            vec![0xf9, 0x7e, 0x00]
        } else {
            input.to_vec()
        };
        assert_eq!(canonical, expected, "half bits {bits:04x}");
    }
}

#[test]
fn negative_zero_and_positive_zero_are_distinct() {
    assert_ne!(canonical_hex("f90000"), canonical_hex("f98000"));
    assert!(!cbor_equivalent(&hex("f90000"), &hex("f98000")).expect("valid"));
    let diff = cbor_diff(&hex("f90000"), &hex("f98000")).expect("valid");
    assert!(!diff.equivalent);
    assert_eq!(diff.differences.len(), 1);
    assert_eq!(diff.differences[0].kind, CborDifferenceKind::ValueMismatch);
    // Both zeros are distinct map keys and sort 0.0 (f90000) before -0.0 (f98000).
    // { -0.0: 2, 0.0: 1 }
    assert_eq!(canonical_hex("a2f9800002f9000001"), "a2f9000001f9800002");
}

#[test]
fn nan_values_are_all_equivalent() {
    let variants = [
        "f97e00",             // half quiet NaN
        "f97e01",             // half NaN with payload
        "f9fe00",             // half negative NaN
        "fa7fc00000",         // single quiet NaN
        "faffc00001",         // single negative NaN with payload
        "fb7ff8000000000000", // double quiet NaN
        "fbfff8000000000000", // double negative NaN
    ];
    for variant in variants {
        assert_eq!(canonical_hex(variant), "f97e00", "{variant}");
    }
    for left in variants {
        for right in variants {
            assert!(
                cbor_equivalent(&hex(left), &hex(right)).expect("valid"),
                "{left} vs {right}"
            );
        }
    }
    // Two NaN keys with different original encodings are one key.
    let duplicate = [
        0xa2, 0xf9, 0x7e, 0x00, 0x01, 0xfa, 0x7f, 0xc0, 0x00, 0x00, 0x02,
    ];
    assert!(matches!(parse(&duplicate), Err(Error::CborDuplicateKey(_))));
}

#[test]
fn integer_extremes() {
    // -2^64 = -18446744073709551616, argument u64::MAX.
    assert_eq!(canonical_hex("3bffffffffffffffff"), "3bffffffffffffffff");
    let value = parse(&hex("3bffffffffffffffff")).expect("valid");
    assert_eq!(value, CborValue::Negative(u64::MAX));
    assert_eq!(value.to_string(), "-18446744073709551616");
    // u64::MAX
    let value = parse(&hex("1bffffffffffffffff")).expect("valid");
    assert_eq!(value, CborValue::Unsigned(u64::MAX));
    // Non-preferred length encodings collapse.
    assert_eq!(canonical_hex("1a00000017"), "17");
    assert_eq!(canonical_hex("1b00000000000000ff"), "18ff");
    assert_eq!(canonical_hex("1900ff"), "18ff");
    assert_eq!(canonical_hex("3a00000017"), "37");
}

#[test]
fn tags_are_preserved_with_shortest_tag_number() {
    // Tag 24 with a 16-bit tag argument is not preferred: 0xd8 0x18.
    assert_eq!(canonical_hex("d90018456449455446"), "d818456449455446");
    // Tag 32 (text URL), as in Appendix A.
    let text = "d82076687474703a2f2f7777772e6578616d706c652e636f6d";
    assert_eq!(canonical_hex(text), text);
    // A tag chain: tag 1 wrapping tag 0 wrapping an integer.
    assert_eq!(canonical_hex("c1c000"), "c1c000");
    // Nested tags round-trip through the model.
    let value = parse(&hex("c1c000")).expect("valid");
    assert_eq!(
        value,
        CborValue::Tag(
            1,
            Box::new(CborValue::Tag(0, Box::new(CborValue::Unsigned(0))))
        )
    );
    assert_eq!(value.to_string(), "1(0(0))");
    // Tag numbers inside maps are compared as keys.
    assert!(!cbor_equivalent(&hex("c100"), &hex("c200")).expect("valid"));
}

#[test]
fn simple_values() {
    assert_eq!(parse(&hex("f0")).expect("valid"), CborValue::Simple(16));
    assert_eq!(parse(&hex("f4")).expect("valid"), CborValue::Bool(false));
    assert_eq!(parse(&hex("f5")).expect("valid"), CborValue::Bool(true));
    assert_eq!(parse(&hex("f6")).expect("valid"), CborValue::Null);
    assert_eq!(parse(&hex("f7")).expect("valid"), CborValue::Undefined);
    assert_eq!(parse(&hex("f8ff")).expect("valid"), CborValue::Simple(255));
    assert_eq!(parse(&hex("f820")).expect("valid"), CborValue::Simple(32));
    for value in 0u8..=19 {
        let bytes = [0xe0 | value];
        assert_eq!(parse(&bytes).expect("valid"), CborValue::Simple(value));
        assert_eq!(cbor_canonical_form(&bytes).expect("valid"), bytes);
    }
    for value in 32u8..=255 {
        let bytes = [0xf8, value];
        assert_eq!(parse(&bytes).expect("valid"), CborValue::Simple(value));
        assert_eq!(cbor_canonical_form(&bytes).expect("valid"), bytes);
    }
    // Reserved simple values 24..=31 are refused, directly or via 0xf8.
    for value in 24u8..=31 {
        assert!(
            matches!(parse(&[0xf8, value]), Err(Error::CborParse(_))),
            "0xf8 {value:#04x} must be refused"
        );
    }
    // A hand-built reserved simple value cannot be encoded.
    assert!(matches!(
        cbor::encode_deterministic(&CborValue::Simple(24)),
        Err(Error::CborEncode(_))
    ));
    assert!(matches!(
        cbor::encode_deterministic(&CborValue::Simple(31)),
        Err(Error::CborEncode(_))
    ));
}

#[test]
fn text_strings_must_be_valid_utf8() {
    // Valid multi-byte UTF-8 ("ü").
    assert_eq!(canonical_hex("62c3bc"), "62c3bc");
    // Invalid UTF-8: lone continuation byte, overlong, truncated sequence,
    // surrogate encoded as UTF-8.
    for input in [
        "6180",     // lone continuation byte 0x80
        "61ff",     // 0xff is never valid UTF-8
        "62c080",   // overlong NUL
        "62c3",     // truncated 2-byte sequence
        "63eda080", // UTF-8 encoded surrogate U+D800
    ] {
        assert!(
            matches!(parse(&hex(input)), Err(Error::CborParse(_))),
            "{input} must be refused"
        );
    }
}

#[test]
fn indefinite_length_validation() {
    // Valid forms normalize.
    assert_eq!(canonical_hex("5fff"), "40");
    assert_eq!(canonical_hex("7fff"), "60");
    assert_eq!(canonical_hex("5f40ff"), "40");
    assert_eq!(canonical_hex("7f60ff"), "60");
    assert_eq!(canonical_hex("9f80ff"), "8180");
    assert_eq!(canonical_hex("bf616101ff"), "a1616101");

    // Malformed indefinite forms.
    for input in [
        "5f",       // unterminated byte string
        "7f",       // unterminated text string
        "9f",       // unterminated array
        "bf",       // unterminated map
        "bf6161",   // unterminated map after a key
        "bf6161ff", // map terminated after a key without its value
        "5f6161ff", // byte string chunk of the wrong major type
        "7f4101ff", // text string chunk of the wrong major type
        "5f5fffff", // nested indefinite chunk
        "7f7fffff", // nested indefinite text chunk
        "5f4101",   // unterminated chunked byte string
        "ff",       // break outside any indefinite item
        "81ff",     // break as an array element
        "a1ff",     // break where a map key is expected
        "a16161ff", // break where a map value is expected
    ] {
        assert!(
            matches!(parse(&hex(input)), Err(Error::CborParse(_))),
            "{input} must be refused"
        );
    }
    // Text chunks are each validated as UTF-8: a character split across
    // chunks is refused even though the concatenation would be valid.
    assert!(matches!(
        parse(&hex("7f61c361bcff")),
        Err(Error::CborParse(_))
    ));
}

#[test]
fn malformed_inputs_are_rejected() {
    for input in [
        "",                 // empty input
        "18",               // uint8 argument missing
        "1901",             // uint16 argument truncated
        "1a0001",           // uint32 argument truncated
        "1b00000000000001", // uint64 argument truncated
        "1c",               // reserved additional information
        "1d",
        "1e",
        "3c",                 // reserved AI for negative integer
        "5c",                 // reserved AI for byte string
        "7c",                 // reserved AI for text string
        "9c",                 // reserved AI for array
        "bc",                 // reserved AI for map
        "dc",                 // reserved AI for tag
        "fc",                 // reserved AI for major type 7
        "1f",                 // indefinite length for an integer
        "3f",                 // indefinite length for a negative integer
        "df",                 // indefinite length for a tag
        "436162",             // byte string longer than the input
        "63e6b0",             // text string longer than the input
        "6261",               // text string longer than the input
        "8301",               // array shorter than declared
        "a101",               // map missing a value
        "c0",                 // tag missing its content
        "fb3ff000",           // truncated double
        "f93c",               // truncated half
        "0000",               // trailing bytes
        "00ff",               // trailing break byte
        "5bffffffffffffffff", // absurd byte string length
        "9a00010000",         // array length beyond the input
    ] {
        assert!(
            matches!(parse(&hex(input)), Err(Error::CborParse(_))),
            "{input} must be refused as malformed"
        );
    }
}

#[test]
fn duplicate_map_keys_are_rejected() {
    // Literal duplicate.
    assert!(matches!(
        parse(&hex("a201010102")),
        Err(Error::CborDuplicateKey(_))
    ));
    // Same key value with a non-preferred argument encoding.
    assert!(matches!(
        parse(&hex("a20101180102")),
        Err(Error::CborDuplicateKey(_))
    ));
    // Indefinite-length map with duplicate keys.
    assert!(matches!(
        parse(&hex("bf616101616102ff")),
        Err(Error::CborDuplicateKey(_))
    ));
    // Composite key duplicate: [1] and [1] again.
    assert!(matches!(
        parse(&hex("a2810101810102")),
        Err(Error::CborDuplicateKey(_))
    ));
    // Map keys and values are both allowed to repeat across different keys.
    assert!(parse(&hex("a201010201")).is_ok());
    // A hand-built map with duplicate keys cannot be encoded.
    let model = CborValue::Map(vec![
        (CborValue::Unsigned(1), CborValue::Unsigned(1)),
        (CborValue::Unsigned(1), CborValue::Unsigned(2)),
    ]);
    assert!(matches!(
        cbor::encode_deterministic(&model),
        Err(Error::CborDuplicateKey(_))
    ));
}

#[test]
fn parse_strict_accepts_only_deterministic_encodings() {
    for input in [
        "00",
        "f93e00",
        "fa47c35000",
        "fb3ff199999999999a",
        "f97e00",
        "a21864022001",
        "d818456449455446",
        "826161a161626163",
    ] {
        let bytes = hex(input);
        let value = parse_strict(&bytes).unwrap_or_else(|error| panic!("{input}: {error}"));
        assert_eq!(
            to_hex(&cbor::encode_deterministic(&value).expect(input)),
            input
        );
        assert_eq!(cbor_canonical_form(&bytes).expect(input), bytes);
    }
    for input in [
        "1800",               // non-preferred uint8 for 0
        "190018",             // non-preferred uint16 for 24
        "1a00000017",         // non-preferred uint32 for 23
        "1b0000000000000001", // non-preferred uint64 for 1
        "3800",               // non-preferred negative -1
        "5800",               // non-preferred empty byte string length
        "7800",               // non-preferred empty text string length
        "9800",               // non-preferred empty array length
        "b800",               // non-preferred empty map length
        "d90018",             // non-preferred tag number (content missing; caught first)
        "d9001845",           // non-preferred tag 24
        "5fff",               // indefinite-length byte string
        "7fff",               // indefinite-length text string
        "9fff",               // indefinite-length array
        "bfff",               // indefinite-length map
        "fa3f800000",         // 1.0 as single precision
        "fb3ff0000000000000", // 1.0 as double precision
        "fa7fc00000",         // NaN as single precision
        "fb7ff8000000000000", // NaN as double precision
        "f97e01",             // half NaN with payload
        "f9fe00",             // negative half NaN
        "a201000000",         // map keys out of order: 1 then 0
        "a1616101a2616102",   // (trailing bytes; malformed in both modes)
        "a1180100",           // non-preferred key encoding
    ] {
        let result = parse_strict(&hex(input));
        assert!(
            matches!(
                result,
                Err(Error::CborNotDeterministic(_)) | Err(Error::CborParse(_))
            ),
            "{input} must be refused by parse_strict, got {result:?}"
        );
    }
    // A trailing-bytes input is malformed, not merely non-deterministic.
    assert!(matches!(
        parse_strict(&hex("0000")),
        Err(Error::CborParse(_))
    ));
}

#[test]
fn nesting_depth_limit() {
    // 128 nested arrays are accepted; the innermost item is an unsigned 0.
    let mut ok = vec![0x81u8; cbor::MAX_DEPTH];
    ok.push(0x00);
    let value = parse(&ok).expect("depth at the limit");
    assert_eq!(cbor::encode_deterministic(&value).expect("encode"), ok);

    let mut too_deep = vec![0x81u8; cbor::MAX_DEPTH + 1];
    too_deep.push(0x00);
    let parse_result = parse(&too_deep);
    assert!(matches!(
        parse_result,
        Err(Error::SizeLimitExceeded { ref kind, .. }) if kind == "cbor_depth"
    ));

    // The encoder enforces the same limit on hand-built models.
    let mut model = CborValue::Unsigned(0);
    for _ in 0..=cbor::MAX_DEPTH {
        model = CborValue::Array(vec![model]);
    }
    assert!(matches!(
        cbor::encode_deterministic(&model),
        Err(Error::SizeLimitExceeded { ref kind, .. }) if kind == "cbor_depth"
    ));

    // Tags count toward the nesting limit too.
    let mut nested_tags = vec![0xc0u8; cbor::MAX_DEPTH + 1];
    nested_tags.push(0x00);
    assert!(matches!(
        parse(&nested_tags),
        Err(Error::SizeLimitExceeded { ref kind, .. }) if kind == "cbor_depth"
    ));
}

#[test]
fn node_count_limit() {
    let count = (cbor::MAX_NODES + 1) as u32;
    let mut input = vec![0x9a]; // array, 4-byte length
    input.extend_from_slice(&count.to_be_bytes());
    input.resize(input.len() + count as usize, 0x00);
    let result = parse(&input);
    assert!(matches!(
        result,
        Err(Error::SizeLimitExceeded { ref kind, .. }) if kind == "cbor_nodes"
    ));
}

#[test]
fn canonical_form_is_idempotent_on_a_mixed_corpus() {
    let inputs: &[&[u8]] = &[
        &[0x00],
        &hex("a26161016162820203"),
        &hex("bf6346756ef563416d7421ff"),
        &hex("5f42010243030405ff"),
        &hex("fb3ff199999999999a"),
        &hex("fa7fc00000"),
        &hex("c1fb41d452d9ec200000"),
        &hex("a2f9800002f9000001"),
    ];
    for input in inputs {
        let canonical = cbor_canonical_form(input).expect("canonical");
        assert_eq!(
            cbor_canonical_form(&canonical).expect("idempotent"),
            canonical
        );
        assert!(parse_strict(&canonical).is_ok());
        assert_eq!(
            to_hex(
                &cbor::encode_deterministic(&parse(&canonical).expect("parse")).expect("encode")
            ),
            to_hex(&canonical)
        );
    }
}

#[test]
fn canonical_digest_is_sha256_of_canonical_bytes() {
    let input = hex("bf6346756ef563416d7421ff");
    let canonical = cbor_canonical_form(&input).expect("canonical");
    let expected = to_hex(&Sha256::digest(&canonical));
    assert_eq!(cbor_canonical_digest(&input).expect("digest"), expected);
    // Reordered and indefinite inputs share one digest.
    let reordered = hex("a263416d74216346756ef5");
    assert_eq!(cbor_canonical_digest(&reordered).expect("digest"), expected);
    assert_eq!(expected.len(), 64);
    assert!(expected
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
}

#[test]
fn equivalence_is_data_model_equality() {
    // Map key order does not matter.
    assert!(cbor_equivalent(&hex("a2616101616202"), &hex("a2616202616101")).expect("valid"));
    assert!(cbor_equivalent(&hex("a2616101616202"), &hex("bf616101616202ff")).expect("valid"));
    // Non-preferred integer / float encodings are equivalent to canonical.
    assert!(cbor_equivalent(&hex("1864"), &hex("190064")).expect("valid"));
    assert!(cbor_equivalent(&hex("fa3f800000"), &hex("f93c00")).expect("valid"));
    assert!(cbor_equivalent(&hex("5f42010243030405ff"), &hex("450102030405")).expect("valid"));
    assert!(cbor_equivalent(
        &hex("7f657374726561646d696e67ff"),
        &hex("6973747265616d696e67")
    )
    .expect("valid"));

    // Different types are not equivalent.
    assert!(!cbor_equivalent(&hex("01"), &hex("f93c00")).expect("valid")); // 1 vs 1.0
    assert!(!cbor_equivalent(&hex("01"), &hex("f6")).expect("valid"));
    // Array order matters.
    assert!(!cbor_equivalent(&hex("820102"), &hex("820201")).expect("valid"));
    // Different tags are not equivalent.
    assert!(!cbor_equivalent(&hex("c100"), &hex("c200")).expect("valid"));
    // Malformed input is an error, not `false`.
    assert!(matches!(
        cbor_equivalent(&hex("ff"), &hex("00")),
        Err(Error::CborParse(_))
    ));
}

#[test]
fn diff_reports_structured_differences() {
    // First:  {"a": [1, 2], "b": 3}
    let first = hex("a26161820102616203");
    // Second: {"a": [1, 4, 5], "c": true}
    let second = hex("a26161830104056163f5");
    let result = cbor_diff(&first, &second).expect("diff");
    assert!(!result.equivalent);
    assert!(!result.is_equivalent());
    let summary: Vec<(&str, CborDifferenceKind)> = result
        .differences
        .iter()
        .map(|difference| (difference.path.as_str(), difference.kind))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("/a/1", CborDifferenceKind::ValueMismatch),
            ("/a/2", CborDifferenceKind::ExtraNode),
            ("/b", CborDifferenceKind::MissingNode),
            ("/c", CborDifferenceKind::ExtraNode),
        ]
    );
    assert_eq!(result.differences[0].value_a.as_deref(), Some("2"));
    assert_eq!(result.differences[0].value_b.as_deref(), Some("4"));
    assert_eq!(result.differences[1].value_b.as_deref(), Some("5"));
    assert_eq!(result.differences[2].value_a.as_deref(), Some("3"));
    assert_eq!(result.differences[3].value_b.as_deref(), Some("true"));

    // Equivalent documents under different encodings report no differences.
    let reordered = hex("bf616101616202ff");
    let equivalent = cbor_diff(&hex("a2616101616202"), &reordered).expect("diff");
    assert!(equivalent.equivalent);
    assert!(equivalent.differences.is_empty());

    // Type mismatch.
    let mismatch = cbor_diff(&hex("01"), &hex("f93c00")).expect("diff");
    assert_eq!(mismatch.differences.len(), 1);
    assert_eq!(
        mismatch.differences[0].kind,
        CborDifferenceKind::TypeMismatch
    );
    assert!(mismatch.differences[0].message.contains("unsigned integer"));
    assert!(mismatch.differences[0]
        .message
        .contains("floating-point number"));

    // Non-text map key path uses diagnostic notation; text keys are
    // RFC 6901 escaped.
    let key_diff = cbor_diff(&hex("a1016161"), &hex("a1016162")).expect("diff");
    assert_eq!(key_diff.differences[0].path, "/1");
    let escaped = cbor_diff(&hex("a163612f6201"), &hex("a163612f6202")).expect("diff");
    assert_eq!(escaped.differences[0].path, "/a~1b");

    // Tags with different numbers mismatch; identical tags recurse.
    let tag_diff = cbor_diff(&hex("c101"), &hex("c201")).expect("diff");
    assert_eq!(
        tag_diff.differences[0].kind,
        CborDifferenceKind::ValueMismatch
    );
    assert!(tag_diff.differences[0].message.contains("tag"));
    let tag_inner = cbor_diff(&hex("c101"), &hex("c102")).expect("diff");
    assert_eq!(tag_inner.differences.len(), 1);
    assert_eq!(
        tag_inner.differences[0].kind,
        CborDifferenceKind::ValueMismatch
    );
    let same_tag = cbor_diff(&hex("c101"), &hex("c101")).expect("diff");
    assert!(same_tag.equivalent);
}

#[test]
fn model_roundtrips_every_variant() {
    let value = CborValue::Map(vec![
        (CborValue::Text("u".into()), CborValue::Unsigned(u64::MAX)),
        (CborValue::Text("n".into()), CborValue::Negative(u64::MAX)),
        (
            CborValue::Text("b".into()),
            CborValue::Bytes(vec![0, 1, 2, 0xff]),
        ),
        (
            CborValue::Text("a".into()),
            CborValue::Array(vec![
                CborValue::Bool(true),
                CborValue::Bool(false),
                CborValue::Null,
                CborValue::Undefined,
                CborValue::Simple(16),
                CborValue::Simple(255),
                CborValue::Float(-0.0),
                CborValue::Float(f64::NAN),
                CborValue::Tag(1, Box::new(CborValue::Float(1363896240.5))),
            ]),
        ),
        (
            CborValue::Negative(9),
            CborValue::Map(vec![(CborValue::Unsigned(2), CborValue::Text("x".into()))]),
        ),
    ]);
    let encoded = cbor::encode_deterministic(&value).expect("encode");
    let decoded = parse(&encoded).expect("parse");
    assert_eq!(decoded, value);
    assert_eq!(parse_strict(&encoded).expect("strict"), value);
    assert_eq!(
        cbor::encode_deterministic(&decoded).expect("re-encode"),
        encoded
    );
    // PartialEq is semantic: a map built in a different key order is equal.
    let reordered = CborValue::Map(value_entries_reversed(&value));
    assert_eq!(decoded, reordered);
}

fn value_entries_reversed(value: &CborValue) -> Vec<(CborValue, CborValue)> {
    match value {
        CborValue::Map(entries) => entries.iter().rev().cloned().collect(),
        _ => unreachable!("test value is a map"),
    }
}

#[test]
fn error_display_messages_are_informative() {
    let error = parse(&hex("1c")).expect_err("malformed");
    assert!(matches!(error, Error::CborParse(_)));
    let strict = parse_strict(&hex("1800")).expect_err("non-preferred");
    let text = strict.to_string();
    assert!(text.contains("not deterministically encoded"), "{text}");
    assert!(text.contains("non-preferred argument"), "{text}");
    let duplicate = parse(&hex("a201010102")).expect_err("duplicate");
    assert!(matches!(duplicate, Error::CborDuplicateKey(_)));
    assert!(duplicate.to_string().contains("duplicate"), "{duplicate}");
}
