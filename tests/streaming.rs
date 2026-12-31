//! The streaming canonical digest and canonical writer suite
//! (moxml/canon-rs#18): parity with the in-memory lanes over the shared
//! corpus, chunk-boundary independence, the writers' behaviour contract,
//! and the refusal surface.
//!
//! The ledger constants at the top name every corpus document where
//! the streaming lane and the in-memory lane disagree. The parity tests
//! fail on a divergence beyond the ledger and on a stale ledger entry,
//! so the ledger cannot quietly drift.
//!
//! Ledgered engine-level divergences:
//!
//! * **XML `tab-in-attribute`** — the SAX transport hands character
//!   references expanded as characters: `y="&#9;"` arrives as a literal
//!   tab, indistinguishable from one a document contained literally, so
//!   it normalizes to a space where the in-memory parse keeps the
//!   reference and C14N re-escapes it as `&#x9;`. (The same family
//!   Ruby canon's streaming parity spec ledgers as
//!   `c14n/example-4.xml`.)
//!
//! No other corpus document diverges: the JSON and YAML corpus rows
//! agree byte for byte and raise the same error variants.
//!
//! One further boundary is documented (not a corpus row): the
//! streaming JSON tokenizer enforces the engine's nesting guard
//! (`MAX_DEPTH = 1000`, Ruby `Canon::Digest::JsonStream::MAX_DEPTH`)
//! while canon-rs's in-memory recursive parser has no explicit guard.
//! See `json_nesting_guard_matches_the_engine_bound`.

use std::io::{self, Cursor, Read, Write};

use canon_rs::{
    canonical_digest, canonical_form, canonical_form_with, canonicalize_io, digest_io,
    CanonicalStream, CanonicalizeOptions, DigestStream, Error, Format,
};
use serde_json::Value;

/// XML corpus rows where the streaming writer and the in-memory C14N
/// lane disagree (the SAX attribute-whitespace seam; see module docs).
const XML_STREAM_DIVERGENCES: &[&str] = &["tab-in-attribute:false"];

fn fixture(relative: &str) -> String {
    std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(relative),
    )
    .unwrap_or_else(|error| panic!("cannot read fixture {relative}: {error}"))
}

fn goldens() -> Value {
    serde_json::from_str(&fixture("conformance.json")).expect("conformance.json is valid JSON")
}

fn format_from(name: &str) -> Format {
    match name {
        "xml" => Format::Xml,
        "json" => Format::Json,
        "yaml" => Format::Yaml,
        "html" => Format::Html,
        "html4" => Format::Html4,
        "html5" => Format::Html5,
        other => panic!("unexpected format {other}"),
    }
}

/// Feeds `input` through a [`DigestStream`] in `chunk`-byte pieces.
fn digest_chunks(input: &[u8], format: Format, chunk: usize) -> Result<String, Error> {
    let mut stream = DigestStream::new(format)?;
    for piece in input.chunks(chunk.max(1)) {
        stream.update(piece)?;
    }
    stream.finish()
}

/// Feeds `input` through a [`CanonicalStream`] in `chunk`-byte pieces.
fn canonical_chunks(
    input: &[u8],
    format: Format,
    chunk: usize,
    options: &CanonicalizeOptions,
) -> Result<Vec<u8>, Error> {
    let mut stream = CanonicalStream::new_with(format, options)?;
    let mut out = Vec::new();
    for piece in input.chunks(chunk.max(1)) {
        out.extend(stream.update(piece)?);
    }
    out.extend(stream.finish()?);
    Ok(out)
}

/// A `Read` that serves `input` one byte per call, to exercise the
/// `digest_io` / `canonicalize_io` read loop at its smallest granularity.
struct OneByteReader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl Read for OneByteReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.input.len() || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = self.input[self.offset];
        self.offset += 1;
        Ok(1)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Same,
    BothError,
    Diff,
    StreamRaised,
    MemoryRaised,
}

fn classify(format: Format, input: &str, options: &CanonicalizeOptions) -> Outcome {
    let memory = canonical_form_with(format, input, options);
    let streamed = canonical_chunks(input.as_bytes(), format, 64, options);
    match (memory, streamed) {
        (Ok(expected), Ok(actual)) => {
            if expected.as_bytes() == actual.as_slice() {
                Outcome::Same
            } else {
                Outcome::Diff
            }
        }
        (Err(_), Err(_)) => Outcome::BothError,
        (Ok(_), Err(_)) => Outcome::StreamRaised,
        (Err(_), Ok(_)) => Outcome::MemoryRaised,
    }
}

fn expect_ledger(found: &[String], ledger: &[&str], label: &str) {
    let ledger: Vec<String> = ledger.iter().map(|entry| (*entry).to_string()).collect();
    let extra: Vec<&String> = found.iter().filter(|id| !ledger.contains(id)).collect();
    let missing: Vec<&String> = ledger.iter().filter(|id| !found.contains(id)).collect();
    assert!(
        extra.is_empty(),
        "{label}: unexpected streaming divergence(s) {extra:?}"
    );
    assert!(
        missing.is_empty(),
        "{label}: stale ledger entry(ies) {missing:?}"
    );
}

#[test]
fn xml_corpus_parity_with_in_memory() {
    let gold = goldens();
    let options = CanonicalizeOptions::default();
    let mut divergences = Vec::new();
    let mut same = 0usize;
    let mut errors = 0usize;
    for (name, case) in gold["xml_c14n"].as_object().unwrap() {
        if case["with_comments"].as_bool().unwrap_or(false) {
            continue;
        }
        let input = case["input"].as_str().unwrap();
        let label = name.clone();
        match classify(Format::Xml, input, &options) {
            Outcome::Same => same += 1,
            Outcome::BothError => {
                // The relative-URI row: both lanes refuse with the same
                // typed error.
                let memory = canonical_form(Format::Xml, input).unwrap_err();
                let streamed =
                    canonical_chunks(input.as_bytes(), Format::Xml, 64, &options).unwrap_err();
                assert_eq!(
                    std::mem::discriminant(&memory),
                    std::mem::discriminant(&streamed),
                    "{label}: error variant"
                );
                assert!(matches!(memory, Error::XmlRelativeNamespaceUri(_)));
                errors += 1;
            }
            Outcome::Diff => divergences.push(label.clone()),
            Outcome::StreamRaised | Outcome::MemoryRaised => {
                panic!("{label}: one lane raised and the other did not")
            }
        }
        if !case["canonical"].is_object() && !case.get("error").is_some() {
            let expected = case["digest"].as_str().unwrap();
            let streamed = digest_chunks(input.as_bytes(), Format::Xml, 7)
                .unwrap_or_else(|error| panic!("{label}: streaming digest failed: {error}"));
            if XML_STREAM_DIVERGENCES.contains(&label.as_str()) {
                assert_ne!(streamed, expected, "{label}: ledgered divergence");
            } else {
                assert_eq!(streamed, expected, "{label}: streaming digest");
            }
        }
    }
    expect_ledger(&divergences, XML_STREAM_DIVERGENCES, "xml");
    assert!(same >= 50, "xml: only {same} agreeing rows");
    assert_eq!(errors, 1, "xml: expected the relative-URI refusal row");
}

#[test]
fn xml_with_comments_stream_parity() {
    let gold = goldens();
    let options = CanonicalizeOptions::with_comments();
    for (name, case) in gold["xml_c14n"].as_object().unwrap() {
        if !case["with_comments"].as_bool().unwrap_or(false) {
            continue;
        }
        let input = case["input"].as_str().unwrap();
        let expected = case["canonical"].as_str().unwrap();
        let actual = canonical_chunks(input.as_bytes(), Format::Xml, 5, &options)
            .unwrap_or_else(|error| panic!("{name}: streaming with_comments failed: {error}"));
        assert_eq!(
            String::from_utf8(actual).unwrap(),
            expected,
            "{name}: streaming with_comments form"
        );
    }

    // Document-level comments ride the same newline-separated document
    // order as document-level PIs.
    for doc in [
        "<!--a--><root><!--b--><x/></root><!--c-->",
        "<root><!-- only --></root>",
        "<root><a/><!-- tail --></root>",
    ] {
        let memory = canonical_form_with(Format::Xml, doc, &options).unwrap();
        let streamed = canonical_chunks(doc.as_bytes(), Format::Xml, 1, &options).unwrap();
        assert_eq!(
            String::from_utf8(streamed).unwrap(),
            memory,
            "document-level comment parity: {doc}"
        );
    }
}

#[test]
fn json_corpus_parity_with_in_memory() {
    let gold = goldens();
    let options = CanonicalizeOptions::default();
    let mut divergences = Vec::new();
    let mut same = 0usize;
    let mut errors = 0usize;
    let mut check = |label: &str, input: &str| match classify(Format::Json, input, &options) {
        Outcome::Same => same += 1,
        Outcome::BothError => {
            let memory = canonical_form(Format::Json, input).unwrap_err();
            let streamed =
                canonical_chunks(input.as_bytes(), Format::Json, 3, &options).unwrap_err();
            assert_eq!(
                std::mem::discriminant(&memory),
                std::mem::discriminant(&streamed),
                "{label}: error variant"
            );
            errors += 1;
        }
        Outcome::Diff => divergences.push(label.to_string()),
        Outcome::StreamRaised | Outcome::MemoryRaised => {
            panic!("{label}: one lane raised and the other did not")
        }
    };
    for (name, case) in gold["jcs"].as_object().unwrap() {
        check(&format!("jcs/{name}"), case["input"].as_str().unwrap());
    }
    for (name, case) in gold["json_formatter"].as_object().unwrap() {
        check(
            &format!("json_formatter/{name}"),
            case["input"].as_str().unwrap(),
        );
    }
    expect_ledger(&divergences, &[], "json");
    assert!(same >= 20, "json: only {same} agreeing rows");
    assert_eq!(errors, 5, "json: expected the five refusal rows");
}

#[test]
fn yaml_corpus_parity_with_in_memory() {
    let gold = goldens();
    let options = CanonicalizeOptions::default();
    let mut divergences = Vec::new();
    let mut same = 0usize;
    let mut errors = 0usize;
    for (name, case) in gold["yaml_canon"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        match classify(Format::Yaml, input, &options) {
            Outcome::Same => {
                same += 1;
                let expected = case["digest"].as_str().unwrap();
                assert_eq!(
                    digest_chunks(input.as_bytes(), Format::Yaml, 5).unwrap(),
                    expected,
                    "yaml_canon/{name}: streaming digest"
                );
            }
            Outcome::BothError => {
                let memory = canonical_form(Format::Yaml, input).unwrap_err();
                let streamed =
                    canonical_chunks(input.as_bytes(), Format::Yaml, 5, &options).unwrap_err();
                assert_eq!(
                    std::mem::discriminant(&memory),
                    std::mem::discriminant(&streamed),
                    "yaml_canon/{name}: error variant"
                );
                errors += 1;
            }
            Outcome::Diff => divergences.push(format!("yaml_canon/{name}")),
            Outcome::StreamRaised | Outcome::MemoryRaised => {
                panic!("yaml_canon/{name}: one lane raised and the other did not")
            }
        }
    }
    let stability = &gold["digest_stability"]["yaml"];
    let input = stability["doc"].as_str().unwrap();
    assert_eq!(classify(Format::Yaml, input, &options), Outcome::Same);
    assert_eq!(
        digest_chunks(input.as_bytes(), Format::Yaml, 1).unwrap(),
        stability["digest"].as_str().unwrap()
    );
    expect_ledger(&divergences, &[], "yaml");
    assert!(same >= 17, "yaml: only {same} agreeing rows");
    assert_eq!(errors, 1, "yaml: expected the bad-yaml refusal row");
}

#[test]
fn digest_stability_rows_stream() {
    let gold = goldens();
    for (format_name, case) in gold["digest_stability"].as_object().unwrap() {
        let doc = case["doc"].as_str().unwrap();
        let expected = case["digest"].as_str().unwrap();
        let format = format_from(format_name);
        let streamed = digest_chunks(doc.as_bytes(), format, 3)
            .unwrap_or_else(|error| panic!("digest_stability/{format_name}: {error}"));
        // XML and YAML: the streaming digest equals the pinned digest.
        // JSON: the pinned digest rides Ruby's pretty formatter while
        // the streaming JSON writer emits canon-rs's JCS form, so the
        // streaming digest equals `canonical_digest(Format::Json)`.
        if format == Format::Json {
            assert_eq!(
                streamed,
                canonical_digest(Format::Json, doc).unwrap(),
                "digest_stability/json: streaming digest equals the JCS digest"
            );
            assert_ne!(streamed, expected);
        } else {
            assert_eq!(streamed, expected, "digest_stability/{format_name}");
        }
    }
}

#[test]
fn digests_rows_stream() {
    let gold = goldens();
    for (name, case) in gold["digests"].as_object().unwrap() {
        let input = case["input"].as_str().unwrap();
        let format = format_from(case["format"].as_str().unwrap());
        let expected = case["digest"].as_str().unwrap();
        let streamed = digest_io(Cursor::new(input.as_bytes()), format).unwrap();
        if case["lane"].as_str() == Some("jcs") {
            assert_eq!(streamed, expected, "digests/{name}: jcs digest");
        } else if format == Format::Json {
            // The ruby lane pins Ruby's pretty formatter digest; the
            // streaming JSON writer emits canon-rs's JCS form.
            assert_eq!(
                streamed,
                canonical_digest(Format::Json, input).unwrap(),
                "digests/{name}: JCS digest"
            );
        } else {
            assert_eq!(streamed, expected, "digests/{name}: digest");
        }
    }
}

#[test]
fn chunk_boundaries_do_not_change_the_bytes() {
    let gold = goldens();
    let options = CanonicalizeOptions::default();
    let mut docs: Vec<(String, Format, String)> = Vec::new();
    for (name, case) in gold["streaming_digests"].as_object().unwrap() {
        docs.push((
            format!("streaming_digests/{name}"),
            format_from(case["format"].as_str().unwrap()),
            case["input"].as_str().unwrap().to_string(),
        ));
    }
    // Multi-byte UTF-8 text and markup split across chunk boundaries.
    docs.push((
        "utf8-text".to_string(),
        Format::Xml,
        "<r>café — naïve 😀</r>".to_string(),
    ));
    docs.push((
        "utf8-json".to_string(),
        Format::Json,
        "{\"é\":\"日本語 ✓ 😀\",\"b\":[1,2,3]}".to_string(),
    ));
    docs.push((
        "utf8-yaml".to_string(),
        Format::Yaml,
        "é: \"日本語 ✓ 😀\"\n".to_string(),
    ));

    for (label, format, input) in docs {
        let expected_bytes = canonical_chunks(input.as_bytes(), format, 65_536, &options)
            .unwrap_or_else(|error| panic!("{label}: full-chunk stream failed: {error}"));
        let expected_digest = digest_chunks(input.as_bytes(), format, 65_536)
            .unwrap_or_else(|error| panic!("{label}: full-chunk digest failed: {error}"));
        for chunk in [1usize, 2, 3, 5, 7, 16, 64, 1024] {
            let bytes = canonical_chunks(input.as_bytes(), format, chunk, &options)
                .unwrap_or_else(|error| panic!("{label} chunk={chunk}: {error}"));
            assert_eq!(
                bytes, expected_bytes,
                "{label}: chunk={chunk} canonical bytes"
            );
            let digest = digest_chunks(input.as_bytes(), format, chunk)
                .unwrap_or_else(|error| panic!("{label} chunk={chunk}: digest: {error}"));
            assert_eq!(digest, expected_digest, "{label}: chunk={chunk} digest");
        }
        // The I/O helpers deliver the same bytes and digest through a
        // one-byte-at-a-time reader.
        let mut out = Vec::new();
        canonicalize_io(
            OneByteReader {
                input: input.as_bytes(),
                offset: 0,
            },
            &mut out,
            format,
        )
        .unwrap_or_else(|error| panic!("{label}: one-byte canonicalize_io: {error}"));
        assert_eq!(out, expected_bytes, "{label}: one-byte canonicalize_io");
        assert_eq!(
            digest_io(
                OneByteReader {
                    input: input.as_bytes(),
                    offset: 0,
                },
                format
            )
            .unwrap(),
            expected_digest,
            "{label}: one-byte digest_io"
        );
        assert_eq!(
            digest_io(Cursor::new(input.as_bytes()), format).unwrap(),
            expected_digest,
            "{label}: digest_io"
        );
    }
}

#[test]
fn xml_writer_behaviour_contract() {
    let options = CanonicalizeOptions::default();
    let c14n = |xml: &str| -> String {
        let bytes = canonical_chunks(xml.as_bytes(), Format::Xml, 3, &options)
            .unwrap_or_else(|error| panic!("{xml:?}: {error}"));
        String::from_utf8(bytes).unwrap()
    };
    let c14n_err = |xml: &str| -> Error {
        canonical_chunks(xml.as_bytes(), Format::Xml, 3, &options).unwrap_err()
    };

    // Namespace bindings: rendered where they come into scope, omitted
    // where they repeat the nearest rendered ancestor's value.
    assert_eq!(
        c14n(r#"<r z="1" a="2" xmlns:p="urn:x" p:k="3"/>"#),
        r#"<r xmlns:p="urn:x" a="2" z="1" p:k="3"></r>"#
    );
    assert_eq!(
        c14n(r#"<a xmlns="urn:d"><b xmlns=""/><c xmlns="urn:d"/></a>"#),
        r#"<a xmlns="urn:d"><b xmlns=""></b><c></c></a>"#
    );
    // A superfluous xmlns="" with no ancestor default is not rendered.
    assert_eq!(
        c14n(r#"<r xmlns=""><a/><inner xmlns="urn:i"/></r>"#),
        r#"<r><a></a><inner xmlns="urn:i"></inner></r>"#
    );
    // The xml namespace is never declared.
    assert_eq!(
        c14n(r#"<r xml:lang="en" xml:space="preserve"/>"#),
        r#"<r xml:lang="en" xml:space="preserve"></r>"#
    );
    let error = c14n_err(r#"<r xmlns:p="relative"/>"#);
    assert!(matches!(error, Error::XmlRelativeNamespaceUri(ref uri) if uri == "relative"));

    // Line-end normalization (XML 1.0 §2.11) and character-reference CR.
    assert_eq!(c14n("<r>a\r\nb\rc</r>"), "<r>a\nb\nc</r>");
    assert_eq!(c14n("<r>a&#13;b</r>"), "<r>a&#xD;b</r>");
    assert_eq!(c14n("<r a=\"x\ny\tz\r\nw\"/>"), r#"<r a="x y z w"></r>"#);
    // The ledgered SAX-seam approximation: attribute whitespace
    // normalizes whether literal or from a character reference.
    assert_eq!(
        c14n(r#"<r a="x&#10;y&#9;z&#13;w"/>"#),
        r#"<r a="x y z w"></r>"#
    );

    // Per-element whitespace-only run classification.
    assert_eq!(c14n("<r>  <x> </x>  </r>"), "<r><x> </x></r>");
    assert_eq!(c14n("<r>  x  </r>"), "<r>  x  </r>");
    assert_eq!(c14n("<r> <![CDATA[ ]]> </r>"), "<r> </r>");
    assert_eq!(c14n("<r><![CDATA[a<b]]>t</r>"), "<r>a&lt;bt</r>");
    // libxml2 areBlanks mixed-content checks (leptris/leptris#2605).
    assert_eq!(c14n("<a><b/>x<c/>\n</a>"), "<a><b></b>x<c></c></a>");
    assert_eq!(c14n("<a>x<b/>\n<c/>\n</a>"), "<a>x<b></b>\n<c></c>\n</a>");
    assert_eq!(c14n("<a><b/>x\n</a>"), "<a><b></b>x\n</a>");
    assert_eq!(c14n("<a><b/>x<!--c-->\n</a>"), "<a><b></b>x</a>");
    assert_eq!(c14n("<a><b/><![CDATA[x]]>\n</a>"), "<a><b></b>x</a>");

    // xml:space="preserve" suspends the blank-run drop until "default".
    assert_eq!(
        c14n("<r xml:space=\"preserve\">\n  <a/>\n</r>"),
        "<r xml:space=\"preserve\">\n  <a></a>\n</r>"
    );
    let nested = "<r xml:space=\"preserve\">\n  <a>\n    <b/>\n  </a>\n  <c xml:space=\"default\">\n    <d/>\n  </c>\n</r>";
    assert_eq!(
        c14n(nested),
        "<r xml:space=\"preserve\">\n  <a>\n    <b></b>\n  </a>\n  <c xml:space=\"default\"><d></d></c>\n</r>"
    );
    assert_eq!(
        c14n("<r xml:space=\"true\">\n  <a/>\n</r>"),
        "<r xml:space=\"true\"><a></a></r>"
    );

    // Comments are dropped by default; document-level PIs render in
    // document order, separated by LF.
    assert_eq!(
        c14n("<?a?><?b  d?><r><!-- gone -->x</r><?c?>"),
        "<?a?>\n<?b d?>\n<r>x</r>\n<?c?>"
    );
    assert_eq!(
        c14n("<?xml version=\"1.0\" encoding=\"UTF-8\"?><root/>"),
        "<root></root>"
    );

    // A UTF-8 BOM is stripped, including a BOM split across chunk
    // boundaries, and CRLF normalization spans chunk boundaries.
    for chunk in [1usize, 2, 3, 64] {
        let bytes =
            canonical_chunks("\u{feff}<r/>".as_bytes(), Format::Xml, chunk, &options).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "<r></r>",
            "BOM split at chunk={chunk}"
        );
        let bytes =
            canonical_chunks("<r>a\r\nb\rc</r>".as_bytes(), Format::Xml, chunk, &options).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "<r>a\nb\nc</r>",
            "CRLF split at chunk={chunk}"
        );
    }

    // A plain DOCTYPE is accepted; malformed input raises XmlParse.
    assert_eq!(c14n("<!DOCTYPE r SYSTEM \"r.dtd\"><r/>"), "<r></r>");
    assert!(matches!(c14n_err("<r><unclosed></r>"), Error::XmlParse(_)));
    assert!(matches!(c14n_err("<r>"), Error::XmlParse(_)));
}

#[test]
fn json_writer_behaviour_contract() {
    let jcs = |json: &str| -> String {
        let bytes = canonical_chunks(
            json.as_bytes(),
            Format::Json,
            3,
            &CanonicalizeOptions::default(),
        )
        .unwrap_or_else(|error| panic!("{json:?}: {error}"));
        String::from_utf8(bytes).unwrap()
    };
    let jcs_err = |json: &str| -> Error {
        canonical_chunks(
            json.as_bytes(),
            Format::Json,
            3,
            &CanonicalizeOptions::default(),
        )
        .unwrap_err()
    };

    // Compact JCS: UTF-16 code-unit key sort, ES6 numbers, no
    // insignificant whitespace.
    assert_eq!(
        jcs(r#"{"b":1,"a":[true,null,{}],"c":{}}"#),
        r#"{"a":[true,null,{}],"b":1,"c":{}}"#
    );
    assert_eq!(jcs("42"), "42");
    assert_eq!(jcs("\"x\""), "\"x\"");
    assert_eq!(
        jcs("[1e21,1e-7,1e-9,1e-10,1.5e300]"),
        "[1e+21,1e-7,1e-9,1e-10,1.5e+300]"
    );
    assert_eq!(jcs("[-0.0,1.0,1e2,0]"), "[0,1,100,0]");

    // Escapes: short forms, lowercase \u00xx controls, verbatim UTF-8.
    assert_eq!(jcs(r#""a\"b\\c\/""#), r#""a\"b\\c/""#);
    assert_eq!(jcs(r#""\ud83d\ude00 ü""#), "\"😀 ü\"");
    assert_eq!(jcs(r#""tab\tquote\"slash\\""#), r#""tab\tquote\"slash\\""#);

    // Duplicate keys, lone surrogates, non-finite numbers, > 2^53
    // integers, trailing content and malformed input are refused.
    assert!(matches!(jcs_err(r#"{"a":1,"a":2}"#), Error::JsonDuplicateKey(ref key) if key == "a"));
    assert!(matches!(jcs_err(r#""\ud800""#), Error::JsonParse(_)));
    assert!(matches!(jcs_err("[1e400]"), Error::JcsNonFiniteNumber));
    assert!(matches!(
        jcs_err("[9007199254740993]"),
        Error::JcsIntegerOutOfRange(_)
    ));
    assert!(matches!(jcs_err("[1] 2"), Error::JsonParse(_)));
    for bad in ["", "tru", "[1,]", "{\"a\"}", "\"\u{1}\""] {
        assert!(
            matches!(jcs_err(bad), Error::JsonParse(_)),
            "expected refusal: {bad:?}"
        );
    }
    // Invalid UTF-8 bytes inside a string are refused.
    let mut stream = DigestStream::new(Format::Json).unwrap();
    stream.update(b"\"\xFF\"").unwrap_err();
    assert!(matches!(stream.finish(), Err(Error::JsonParse(_))));

    // Deep arrays stream; the guard matches the Ruby engine's bound.
    let deep_ok = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    assert_eq!(
        digest_io(Cursor::new(deep_ok.as_bytes()), Format::Json).unwrap(),
        canonical_digest(Format::Json, &deep_ok).unwrap()
    );
}

#[test]
fn json_nesting_guard_matches_the_engine_bound() {
    // `MAX_DEPTH = 1000` (Ruby Canon::Digest::JsonStream::MAX_DEPTH):
    // the deepest accepted document nests 999 containers around a
    // scalar; the guard-depth document is refused.
    let deepest = format!("{}1{}", "[".repeat(999), "]".repeat(999));
    let digest = digest_chunks(deepest.as_bytes(), Format::Json, 64).unwrap();
    assert_eq!(digest.len(), 64);

    let too_deep = format!("{}1{}", "[".repeat(1000), "]".repeat(1000));
    assert!(matches!(
        digest_chunks(too_deep.as_bytes(), Format::Json, 64),
        Err(Error::JsonParse(_))
    ));

    // Ledgered boundary: canon-rs's in-memory recursive parser has no
    // explicit guard, so the in-memory lane accepts the guard-depth
    // document that the streaming lane refuses (Ruby's engine refuses
    // both lanes).
    assert!(canonical_digest(Format::Json, &too_deep).is_ok());
}

#[test]
fn yaml_writer_behaviour_contract() {
    let yaml = |doc: &str| -> String {
        let bytes = canonical_chunks(
            doc.as_bytes(),
            Format::Yaml,
            2,
            &CanonicalizeOptions::default(),
        )
        .unwrap_or_else(|error| panic!("{doc:?}: {error}"));
        String::from_utf8(bytes).unwrap()
    };
    let yaml_err = |doc: &str| -> Error {
        canonical_chunks(
            doc.as_bytes(),
            Format::Yaml,
            2,
            &CanonicalizeOptions::default(),
        )
        .unwrap_err()
    };

    // A top-level block sequence streams item by item.
    assert_eq!(
        yaml("- b: 2\n  a: 1\n- - 1\n  - 2\n- 3\n"),
        "---\n- a: 1\n  b: 2\n- - 1\n  - 2\n- 3\n"
    );
    assert_eq!(yaml("[]\n"), "--- []\n");

    // Every non-sequence root is emitted as one canonical value.
    assert_eq!(yaml("b: 2\na: 1\n"), "---\na: 1\nb: 2\n");
    assert_eq!(yaml("1\n"), "--- 1\n");
    assert_eq!(yaml(""), "--- \n");
    assert_eq!(yaml("---\n"), "--- \n");

    // Aliases and merges: explicit keys win, earlier merge sources win.
    let merged = "base: &b\n  x: 1\nuse:\n  <<: *b\n  y: 2\n";
    assert_eq!(yaml(merged), canonical_form(Format::Yaml, merged).unwrap());
    let override_doc = "base: &b {x: 1}\nuse:\n  x: 9\n  <<: *b\n";
    assert!(yaml(override_doc).contains("  x: 9"));
    let sequence_merge = "a: &a {x: 1, y: 1}\nb: &b {x: 2}\nuse:\n  <<: [*a, *b]\n";
    assert!(yaml(sequence_merge).contains("  x: 1"));

    // Duplicate keys: last wins. Only the first document is read.
    assert_eq!(yaml("a: 1\na: 2\n"), "---\na: 2\n");
    assert_eq!(yaml("a: 1\n---\nb: 2\n"), "---\na: 1\n");

    // Refusals: malformed YAML and constructs outside the subset.
    assert!(matches!(yaml_err("a: [1,"), Error::YamlParse(_)));
    assert!(matches!(
        yaml_err("t: 2020-01-02T03:04:05Z\n"),
        Error::YamlUnsupported(_)
    ));
    // An alias to an unknown anchor is refused.
    assert!(matches!(yaml_err("a: *missing\n"), Error::YamlParse(_)));
}

#[test]
fn format_refusals_and_fallbacks() {
    // String has no canonical form: the streaming lane refuses the same
    // way canonical_form does.
    let memory = canonical_form(Format::String, "x").unwrap_err();
    let streamed = DigestStream::new(Format::String).unwrap_err();
    assert!(matches!(memory, Error::UnsupportedFormat(_)));
    assert!(matches!(streamed, Error::UnsupportedFormat(_)));
    assert_eq!(memory.to_string(), streamed.to_string());
    assert!(matches!(
        CanonicalStream::new(Format::String),
        Err(Error::UnsupportedFormat(_))
    ));

    // HTML has no streaming lane: the input is read whole and the
    // in-memory canonical form is produced at finish (Ruby fallback).
    let html = "<html><body><p>b</p><p>a</p></body></html>";
    assert_eq!(
        digest_io(Cursor::new(html.as_bytes()), Format::Html).unwrap(),
        canonical_digest(Format::Html, html).unwrap()
    );
    for format in [Format::Html, Format::Html4, Format::Html5] {
        let mut out = Vec::new();
        canonicalize_io(Cursor::new(html.as_bytes()), &mut out, format).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            canonical_form(format, html).unwrap(),
            "{format}: HTML fallback canonical form"
        );
    }
    // Invalid UTF-8 HTML input is refused.
    let mut stream = DigestStream::new(Format::Html).unwrap();
    stream.update(b"<p>\xFF</p>").unwrap();
    assert!(matches!(stream.finish(), Err(Error::HtmlParse(_))));
}

#[test]
fn io_errors_map_to_the_io_variant() {
    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("read failed"))
        }
    }
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("write failed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let error = digest_io(FailingReader, Format::Xml).unwrap_err();
    assert!(matches!(error, Error::Io(ref message) if message.contains("read failed")));
    assert!(error.to_string().contains("I/O error"));

    let error = canonicalize_io(FailingReader, Vec::new(), Format::Xml).unwrap_err();
    assert!(matches!(error, Error::Io(_)));

    let error =
        canonicalize_io(Cursor::new(b"<r/>".as_slice()), FailingWriter, Format::Xml).unwrap_err();
    assert!(matches!(error, Error::Io(ref message) if message.contains("write failed")));
}

#[test]
fn streams_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<DigestStream>();
    assert_send::<CanonicalStream>();
}

#[test]
fn stream_state_machine_contract() {
    // After a refusal every later update repeats it and finish returns
    // the original error.
    let mut stream = DigestStream::new(Format::Json).unwrap();
    assert!(matches!(
        stream.update(br#"{"a":1,"a":2}"#),
        Err(Error::JsonDuplicateKey(_))
    ));
    assert!(matches!(
        stream.update(b" "),
        Err(Error::JsonDuplicateKey(_))
    ));
    assert!(matches!(stream.finish(), Err(Error::JsonDuplicateKey(_))));

    let mut stream = CanonicalStream::new(Format::Xml).unwrap();
    // Bytes already returned by earlier chunks are a valid prefix that
    // stays unretracted; the refusal surfaces at finish.
    let _ = stream.update(b"<r>ok</r><bad").unwrap();
    assert!(stream.update(b"").is_ok());
    assert!(matches!(stream.finish(), Err(Error::XmlParse(_))));

    // A successful stream yields every byte through update/finish and
    // nothing else.
    let mut stream = CanonicalStream::new(Format::Xml).unwrap();
    let mut out = stream.update(b"<r b=\"2\" a=\"1\">x").unwrap();
    out.extend(stream.update(b"</r>").unwrap());
    out.extend(stream.finish().unwrap());
    assert_eq!(String::from_utf8(out).unwrap(), "<r a=\"1\" b=\"2\">x</r>");
}
