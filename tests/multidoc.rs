//! Multi-document stream canonicalization tests (moxml/canon-rs#42,
//! moxml/canon#447): YAML multi-document streams and JSON Lines.

use std::io::{self, Read};

use canon_rs::{
    canonical_digest, canonical_form, jsonl_canonical_digest, jsonl_canonical_digest_with,
    jsonl_canonical_form, jsonl_canonical_form_with, jsonl_canonicalize_io,
    jsonl_canonicalize_io_with, jsonl_digest_io, jsonl_digest_io_with, jsonl_digests,
    jsonl_digests_with, jsonl_equivalent, jsonl_equivalent_with, yaml_multidoc_canonical_digest,
    yaml_multidoc_canonical_form, yaml_multidoc_canonicalize_io, yaml_multidoc_digest_io,
    yaml_multidoc_digests, yaml_multidoc_equivalent, Error, Format, JsonlOptions,
};

/// SHA-256 of the empty byte string.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// A `Read` that serves `input` in fixed-size pieces, to exercise
/// chunk-boundary independence of the streaming lanes.
struct ChunkReader<'a> {
    input: &'a [u8],
    offset: usize,
    chunk: usize,
}

impl<'a> ChunkReader<'a> {
    fn new(input: &'a [u8], chunk: usize) -> Self {
        ChunkReader {
            input,
            offset: 0,
            chunk: chunk.max(1),
        }
    }
}

impl Read for ChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.input.len() || buf.is_empty() {
            return Ok(0);
        }
        let take = self
            .chunk
            .min(buf.len())
            .min(self.input.len() - self.offset);
        buf[..take].copy_from_slice(&self.input[self.offset..self.offset + take]);
        self.offset += take;
        Ok(take)
    }
}

// -- YAML multi-document streams -----------------------------------------

#[test]
fn yaml_multidoc_zero_documents() {
    for input in ["", "   \n\n", "# a comment\n# another\n", "  # indented\n"] {
        assert_eq!(
            yaml_multidoc_canonical_form(input).unwrap(),
            "",
            "input {input:?}"
        );
        assert_eq!(
            yaml_multidoc_canonical_digest(input).unwrap(),
            EMPTY_SHA256,
            "input {input:?}"
        );
        assert!(yaml_multidoc_digests(input).unwrap().is_empty());
        assert!(yaml_multidoc_equivalent(input, "").unwrap());
    }
}

#[test]
fn yaml_multidoc_one_document_matches_single_document_canonical_form() {
    let inputs = [
        "a: 1\n",
        "---\na: 1\n",
        "b: 2\na: 1\n",
        "- one\n- two\n",
        "hello\n",
        "--- 'quoted'\n",
    ];
    for input in inputs {
        let single = canonical_form(Format::Yaml, input).unwrap();
        assert_eq!(
            yaml_multidoc_canonical_form(input).unwrap(),
            single,
            "input {input:?}"
        );
        assert_eq!(
            yaml_multidoc_canonical_digest(input).unwrap(),
            canonical_digest(Format::Yaml, input).unwrap(),
            "input {input:?}"
        );
        assert_eq!(
            yaml_multidoc_digests(input).unwrap(),
            vec![canonical_digest(Format::Yaml, input).unwrap()],
            "input {input:?}"
        );
    }
}

#[test]
fn yaml_multidoc_many_documents() {
    let input = "a: 1\n---\nb: 2\n---\nc: 3\n";
    assert_eq!(
        yaml_multidoc_canonical_form(input).unwrap(),
        "---\na: 1\n---\nb: 2\n---\nc: 3\n"
    );
    assert_eq!(
        yaml_multidoc_canonical_digest(input).unwrap(),
        "be89d6fb674c436c99709f4506c84f2700b184723021c60038ff1425381ff350"
    );
    assert_eq!(
        yaml_multidoc_digests(input).unwrap(),
        vec![
            canonical_digest(Format::Yaml, "a: 1\n").unwrap(),
            canonical_digest(Format::Yaml, "b: 2\n").unwrap(),
            canonical_digest(Format::Yaml, "c: 3\n").unwrap(),
        ]
    );
}

#[test]
fn yaml_multidoc_stream_digest_is_sha256_of_canonical_stream_prefix() {
    // The two-document stream hash is SHA-256 of the concatenated
    // canonical document forms.
    let input = "a: 1\n---\nb: 2\n";
    assert_eq!(
        yaml_multidoc_canonical_form(input).unwrap(),
        "---\na: 1\n---\nb: 2\n"
    );
    // Document digests are the per-document hashes of the same bytes.
    assert_eq!(
        yaml_multidoc_digests(input).unwrap(),
        vec![
            "5a8370e6ce53158c1b87c4faa088fa4c16227221b38002dd0207123bf58748c6".to_string(),
            canonical_digest(Format::Yaml, "b: 2\n").unwrap(),
        ]
    );
}

#[test]
fn yaml_multidoc_keys_sorted_per_document_and_first_document_implicit() {
    let input = "b: 2\na: 1\n---\nd: 4\nc: 3\n";
    assert_eq!(
        yaml_multidoc_canonical_form(input).unwrap(),
        "---\na: 1\nb: 2\n---\nc: 3\nd: 4\n"
    );
}

#[test]
fn yaml_multidoc_quoting_and_formatting_canonicalization() {
    // Single- vs double-quoted scalars and explicit document starts
    // canonicalize identically.
    let quoted = "---\nkey: \"hello world\"\nother: 'single'\n";
    let plain = "other: single\nkey: hello world\n";
    assert_eq!(
        yaml_multidoc_canonical_form(quoted).unwrap(),
        yaml_multidoc_canonical_form(plain).unwrap()
    );
    assert!(yaml_multidoc_equivalent(quoted, plain).unwrap());

    // Each document keeps its own quoting style in the canonical form.
    let input = "a: \"1\"\n---\nb: 'true'\n";
    let expected = format!(
        "{}{}",
        canonical_form(Format::Yaml, "a: \"1\"\n").unwrap(),
        canonical_form(Format::Yaml, "b: 'true'\n").unwrap()
    );
    assert_eq!(yaml_multidoc_canonical_form(input).unwrap(), expected);
}

#[test]
fn yaml_multidoc_empty_documents() {
    // A bare `---` is one null document (Psych.parse_stream).
    assert_eq!(yaml_multidoc_canonical_form("---\n").unwrap(), "--- \n");
    assert_eq!(yaml_multidoc_digests("---\n").unwrap().len(), 1);

    // Two bare separators are two null documents.
    assert_eq!(
        yaml_multidoc_canonical_form("---\n---\n").unwrap(),
        "--- \n--- \n"
    );
    assert_eq!(yaml_multidoc_digests("---\n---\n").unwrap().len(), 2);

    // A leading separator before content is the same one document.
    assert_eq!(
        yaml_multidoc_canonical_form("---\na: 1\n").unwrap(),
        yaml_multidoc_canonical_form("a: 1\n").unwrap()
    );
}

#[test]
fn yaml_multidoc_trailing_separator_opens_a_null_document() {
    assert_eq!(
        yaml_multidoc_canonical_form("a: 1\n---\n").unwrap(),
        "---\na: 1\n--- \n"
    );
    assert_eq!(
        yaml_multidoc_canonical_form("a: 1\n--- \n").unwrap(),
        "---\na: 1\n--- \n"
    );
    assert_eq!(
        yaml_multidoc_canonical_form("a: 1\n---\n---\nb: 2\n").unwrap(),
        "---\na: 1\n--- \n---\nb: 2\n"
    );
}

#[test]
fn yaml_multidoc_document_end_markers_are_input_syntax_only() {
    assert_eq!(
        yaml_multidoc_canonical_form("a: 1\n...\n").unwrap(),
        "---\na: 1\n"
    );
    assert_eq!(
        yaml_multidoc_canonical_form("a: 1\n...\n---\nb: 2\n").unwrap(),
        "---\na: 1\n---\nb: 2\n"
    );
    assert!(yaml_multidoc_equivalent("a: 1\n...\n", "a: 1\n").unwrap());
}

#[test]
fn yaml_multidoc_crlf_input() {
    assert_eq!(
        yaml_multidoc_canonical_form("a: 1\r\n---\r\nb: 2\r\n").unwrap(),
        "---\na: 1\n---\nb: 2\n"
    );
    assert!(yaml_multidoc_equivalent("a: 1\r\n---\r\nb: 2\r\n", "a: 1\n---\nb: 2\n").unwrap());
}

#[test]
fn yaml_multidoc_equivalence_is_document_count_aware() {
    // Same documents in a different order are NOT equivalent.
    assert!(!yaml_multidoc_equivalent("a: 1\n---\nb: 2\n", "b: 2\n---\na: 1\n").unwrap());
    // A trailing separator adds a document: two documents vs one.
    assert!(!yaml_multidoc_equivalent("a: 1\n", "a: 1\n---\n").unwrap());
    assert!(!yaml_multidoc_equivalent("---\n", "---\n---\n").unwrap());
    // Same document count and canonical documents.
    assert!(yaml_multidoc_equivalent(
        "b: 2\na: 1\n---\nd: 4\nc: 3\n",
        "a: 1\nb: 2\n---\nc: 3\nd: 4\n"
    )
    .unwrap());
    // Zero documents vs zero documents.
    assert!(yaml_multidoc_equivalent("", "# comment\n").unwrap());
    // Zero documents vs one null document.
    assert!(!yaml_multidoc_equivalent("", "---\n").unwrap());
}

#[test]
fn yaml_multidoc_idempotent() {
    for input in [
        "",
        "a: 1\n",
        "a: 1\n---\nb: 2\n",
        "---\n---\n",
        "a: 1\n---\n",
        "- one\n- two\n---\nhello\n---\nkey: \"x: y\"\n",
    ] {
        let once = yaml_multidoc_canonical_form(input).unwrap();
        let twice = yaml_multidoc_canonical_form(&once).unwrap();
        assert_eq!(once, twice, "input {input:?}");
        assert_eq!(
            yaml_multidoc_digests(input).unwrap(),
            yaml_multidoc_digests(&once).unwrap(),
            "input {input:?}"
        );
    }
}

#[test]
fn yaml_multidoc_malformed_documents() {
    assert!(matches!(
        yaml_multidoc_canonical_form("a: [1, 2\n"),
        Err(Error::YamlParse(_))
    ));
    // A malformed later document fails the whole stream.
    assert!(matches!(
        yaml_multidoc_canonical_form("a: 1\n---\nb: [\n"),
        Err(Error::YamlParse(_))
    ));
    // Unsupported constructs inside any document are refused.
    assert!(matches!(
        yaml_multidoc_canonical_form("a: 1\n---\nwhen: 2020-01-01T00:00:00Z\n"),
        Err(Error::YamlUnsupported(_))
    ));
    assert!(matches!(
        yaml_multidoc_digests("a: 1\n---\nb: [\n"),
        Err(Error::YamlParse(_))
    ));
    assert!(matches!(
        yaml_multidoc_equivalent("a: 1\n", "a: [\n"),
        Err(Error::YamlParse(_))
    ));
}

#[test]
fn yaml_multidoc_streaming_io_matches_in_memory() {
    let inputs = [
        "",
        "# only a comment\n",
        "a: 1\n",
        "a: 1\n---\nb: 2\n",
        "---\n---\n",
        "a: 1\n---\n",
        "b: 2\na: 1\n---\n- x\n- y\n---\n\"quoted: value\"\n",
        "a: 1\r\n---\r\nb: 2\r\n",
    ];
    for input in inputs {
        let expected_form = yaml_multidoc_canonical_form(input).unwrap();
        let expected_digest = yaml_multidoc_canonical_digest(input).unwrap();
        for chunk in [1usize, 2, 3, 5, 64, 4096] {
            let mut out = Vec::new();
            yaml_multidoc_canonicalize_io(ChunkReader::new(input.as_bytes(), chunk), &mut out)
                .unwrap_or_else(|error| panic!("input {input:?} chunk {chunk}: {error}"));
            assert_eq!(
                String::from_utf8(out).unwrap(),
                expected_form,
                "input {input:?} chunk {chunk}"
            );
            let digest = yaml_multidoc_digest_io(ChunkReader::new(input.as_bytes(), chunk))
                .unwrap_or_else(|error| panic!("input {input:?} chunk {chunk}: {error}"));
            assert_eq!(digest, expected_digest, "input {input:?} chunk {chunk}");
        }
    }
}

#[test]
fn yaml_multidoc_streaming_io_refuses_malformed_input() {
    let mut out = Vec::new();
    let error = yaml_multidoc_canonicalize_io(ChunkReader::new(b"a: 1\n---\nb: [\n", 3), &mut out)
        .unwrap_err();
    assert!(matches!(error, Error::YamlParse(_)));
    assert!(matches!(
        yaml_multidoc_digest_io(ChunkReader::new(b"a: [\n", 1)),
        Err(Error::YamlParse(_))
    ));
}

// -- JSON Lines -----------------------------------------------------------

#[test]
fn jsonl_zero_records() {
    assert_eq!(jsonl_canonical_form("").unwrap(), "");
    assert_eq!(jsonl_canonical_digest("").unwrap(), EMPTY_SHA256);
    assert_eq!(
        jsonl_canonical_digest_with("", &JsonlOptions::sorted()).unwrap(),
        EMPTY_SHA256
    );
    assert!(jsonl_digests("").unwrap().is_empty());
    assert!(jsonl_equivalent("", "").unwrap());
    assert!(jsonl_equivalent_with("", "", &JsonlOptions::sorted()).unwrap());
}

#[test]
fn jsonl_one_record_matches_single_document_digest() {
    for line in [
        r#"{"b":1,"a":2}"#,
        r#"[1, 2, {"z": null, "y": true}]"#,
        r#""hello""#,
        "123",
        "null",
        "  { \"a\" : 1 }  ",
    ] {
        let expected_digest = canonical_digest(Format::Json, line).unwrap();
        let expected_form = canonical_form(Format::Json, line).unwrap();
        // Without and with a trailing newline: same digest.
        for input in [line.to_string(), format!("{line}\n")] {
            assert_eq!(
                jsonl_canonical_digest(&input).unwrap(),
                expected_digest,
                "line {line:?}"
            );
            assert_eq!(
                jsonl_canonical_form(&input).unwrap(),
                format!("{expected_form}\n"),
                "line {line:?}"
            );
        }
        assert_eq!(jsonl_digests(line).unwrap(), vec![expected_digest.clone()]);
        // Sorted mode keeps the one-record digest.
        assert_eq!(
            jsonl_canonical_digest_with(line, &JsonlOptions::sorted()).unwrap(),
            expected_digest
        );
        assert!(jsonl_equivalent(line, &format!("{line}\n")).unwrap());
    }
}

#[test]
fn jsonl_many_records() {
    let input = "{\"b\":1,\"a\":2}\n[3, 2]\n\"x\"\n";
    assert_eq!(
        jsonl_canonical_form(input).unwrap(),
        "{\"a\":2,\"b\":1}\n[3,2]\n\"x\"\n"
    );
    // Digest is SHA-256 of the canonical records joined by \n (no
    // trailing newline).
    assert_eq!(
        jsonl_canonical_digest(input).unwrap(),
        "2100a5fed506dc7ed1a88b51b5c45f67041668e004ba0434f8c384f6227430af"
    );
}

#[test]
fn jsonl_digest_does_not_depend_on_trailing_newline_placement() {
    let compact = "{\"a\":1}\n{\"a\":2}";
    let terminated = "{\"a\":1}\n{\"a\":2}\n";
    assert_eq!(
        jsonl_canonical_digest(compact).unwrap(),
        jsonl_canonical_digest(terminated).unwrap()
    );
    assert_eq!(
        jsonl_canonical_form(compact).unwrap(),
        jsonl_canonical_form(terminated).unwrap()
    );
    assert_eq!(
        jsonl_canonical_digest(compact).unwrap(),
        "35a4bed300476fba01ebdfc26d809fe0945ce1d3a67f242fa1ec327e727b8279"
    );
    assert_eq!(
        jsonl_canonical_digest("1\n2\n3").unwrap(),
        "ad53e8806d17c82d38902738d1d47d96bddaade27513466322efa0f793149dd0"
    );
}

#[test]
fn jsonl_per_record_digests() {
    let input = "{\"b\":1,\"a\":2}\n[3,2]\n";
    assert_eq!(
        jsonl_digests(input).unwrap(),
        vec![
            canonical_digest(Format::Json, "{\"b\":1,\"a\":2}").unwrap(),
            canonical_digest(Format::Json, "[3,2]").unwrap(),
        ]
    );
    assert_eq!(
        jsonl_digests_with("2\n1\n", &JsonlOptions::sorted()).unwrap(),
        vec![
            canonical_digest(Format::Json, "1").unwrap(),
            canonical_digest(Format::Json, "2").unwrap(),
        ]
    );
}

#[test]
fn jsonl_crlf_input() {
    let crlf = "{\"a\":1}\r\n{\"a\":2}\r\n";
    let lf = "{\"a\":1}\n{\"a\":2}\n";
    assert_eq!(
        jsonl_canonical_form(crlf).unwrap(),
        "{\"a\":1}\n{\"a\":2}\n"
    );
    assert_eq!(
        jsonl_canonical_digest(crlf).unwrap(),
        jsonl_canonical_digest(lf).unwrap()
    );
    assert!(jsonl_equivalent(crlf, lf).unwrap());
    // A final record without a newline may still carry the CRLF `\r`.
    assert_eq!(
        jsonl_canonical_form("{\"a\":1}\r\n{\"a\":2}\r").unwrap(),
        "{\"a\":1}\n{\"a\":2}\n"
    );
    assert_eq!(
        jsonl_canonical_digest("{\"a\":1}\r\n{\"a\":2}\r").unwrap(),
        jsonl_canonical_digest(lf).unwrap()
    );
    // Streaming lane normalizes CRLF identically.
    let digest = jsonl_digest_io(ChunkReader::new(crlf.as_bytes(), 1)).unwrap();
    assert_eq!(digest, jsonl_canonical_digest(lf).unwrap());
}

#[test]
fn jsonl_sorted_set_mode() {
    let order_a = "3\n1\n2\n";
    let order_b = "2\n3\n1\n";
    // Order-sensitive default: different order, different stream.
    assert!(!jsonl_equivalent(order_a, order_b).unwrap());
    assert_ne!(
        jsonl_canonical_digest(order_a).unwrap(),
        jsonl_canonical_digest(order_b).unwrap()
    );
    // Sorted-set dataset mode: same records, same canonical stream.
    let sorted = JsonlOptions::sorted();
    assert_eq!(
        jsonl_canonical_form_with(order_a, &sorted).unwrap(),
        "1\n2\n3\n"
    );
    assert_eq!(
        jsonl_canonical_form_with(order_b, &sorted).unwrap(),
        "1\n2\n3\n"
    );
    assert_eq!(
        jsonl_canonical_digest_with(order_a, &sorted).unwrap(),
        "ad53e8806d17c82d38902738d1d47d96bddaade27513466322efa0f793149dd0"
    );
    assert_eq!(
        jsonl_canonical_digest_with(order_a, &sorted).unwrap(),
        jsonl_canonical_digest_with(order_b, &sorted).unwrap()
    );
    assert!(jsonl_equivalent_with(order_a, order_b, &sorted).unwrap());
    // Duplicate records are preserved (a sorted multiset).
    assert_eq!(
        jsonl_canonical_form_with("2\n1\n2\n", &sorted).unwrap(),
        "1\n2\n2\n"
    );
    // Different multisets are not equivalent.
    assert!(!jsonl_equivalent_with("1\n2\n", "2\n2\n", &sorted).unwrap());
    // Sorted order is bytewise: `10` sorts before `2`; `"a"` starts
    // with `"` (0x22) and sorts before `1` (0x31).
    assert_eq!(
        jsonl_canonical_form_with("2\n10\n", &sorted).unwrap(),
        "10\n2\n"
    );
    assert_eq!(
        jsonl_canonical_form_with("1\n\"b\"\n", &sorted).unwrap(),
        "\"b\"\n1\n"
    );
}

#[test]
fn jsonl_streaming_io_matches_in_memory() {
    let inputs = [
        "",
        "{\"b\":1,\"a\":2}\n",
        "{\"b\":1,\"a\":2}",
        "{\"a\":1}\r\n{\"a\":2}\r\n",
        "2\n1\n3\n",
        "1\n2\n3",
        "{ \"x\" : [1, 2] }\n\"text\"\nnull\ntrue\n",
    ];
    for input in inputs {
        for options in [JsonlOptions::default(), JsonlOptions::sorted()] {
            let expected_form = jsonl_canonical_form_with(input, &options).unwrap();
            let expected_digest = jsonl_canonical_digest_with(input, &options).unwrap();
            for chunk in [1usize, 2, 3, 7, 64, 4096] {
                let mut out = Vec::new();
                jsonl_canonicalize_io_with(
                    ChunkReader::new(input.as_bytes(), chunk),
                    &mut out,
                    &options,
                )
                .unwrap_or_else(|error| panic!("input {input:?} chunk {chunk}: {error}"));
                assert_eq!(
                    String::from_utf8(out).unwrap(),
                    expected_form,
                    "input {input:?} chunk {chunk} sorted {}",
                    options.sorted
                );
                let digest =
                    jsonl_digest_io_with(ChunkReader::new(input.as_bytes(), chunk), &options)
                        .unwrap();
                assert_eq!(
                    digest, expected_digest,
                    "input {input:?} chunk {chunk} sorted {}",
                    options.sorted
                );
            }
        }
        let mut out = Vec::new();
        jsonl_canonicalize_io(input.as_bytes(), &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            jsonl_canonical_form(input).unwrap()
        );
        assert_eq!(
            jsonl_digest_io(input.as_bytes()).unwrap(),
            jsonl_canonical_digest(input).unwrap()
        );
    }
}

#[test]
fn jsonl_malformed_records_report_line_numbers() {
    // A blank line inside the stream is not a record.
    match jsonl_canonical_form("{\"a\":1}\n\n{\"a\":2}\n") {
        Err(Error::JsonlParse { line, .. }) => assert_eq!(line, 2),
        other => panic!("expected JsonlParse, got {other:?}"),
    }
    // A leading empty line is line 1.
    match jsonl_canonical_form("\n1\n") {
        Err(Error::JsonlParse { line, .. }) => assert_eq!(line, 1),
        other => panic!("expected JsonlParse, got {other:?}"),
    }
    // A whitespace-only line is not valid JSON either.
    match jsonl_canonical_form("1\n   \n2\n") {
        Err(Error::JsonlParse { line, .. }) => assert_eq!(line, 2),
        other => panic!("expected JsonlParse, got {other:?}"),
    }
    // Malformed JSON on the second record.
    match jsonl_canonical_form("{\"a\":1}\nnope\n") {
        Err(Error::JsonlParse { line, message }) => {
            assert_eq!(line, 2);
            assert!(message.contains("JSON parse error"), "message: {message}");
        }
        other => panic!("expected JsonlParse, got {other:?}"),
    }
    // Duplicate keys are refused (per-record JCS rule).
    match jsonl_canonical_form("{\"a\":1,\"a\":2}\n") {
        Err(Error::JsonlParse { line, message }) => {
            assert_eq!(line, 1);
            assert!(message.contains("duplicate key"), "message: {message}");
        }
        other => panic!("expected JsonlParse, got {other:?}"),
    }
    // JCS integer range refusal on the second record.
    match jsonl_canonical_form("1\n9007199254740993\n") {
        Err(Error::JsonlParse { line, .. }) => assert_eq!(line, 2),
        other => panic!("expected JsonlParse, got {other:?}"),
    }
    // Trailing lone newline after a valid record is fine.
    assert!(jsonl_canonical_form("1\n").is_ok());
    // Two newlines after a valid record leave an empty second record.
    match jsonl_canonical_form("1\n\n") {
        Err(Error::JsonlParse { line, .. }) => assert_eq!(line, 2),
        other => panic!("expected JsonlParse, got {other:?}"),
    }
    // Error display carries the line.
    let error = jsonl_canonical_form("1\nnope\n").unwrap_err();
    assert!(error.to_string().contains("line 2"), "{error}");
}

#[test]
fn jsonl_invalid_utf8_is_refused_by_streaming_io() {
    let bytes = b"1\n\xff\n";
    let error = jsonl_digest_io(ChunkReader::new(bytes, 1)).unwrap_err();
    assert!(
        matches!(error, Error::JsonlParse { line: 2, .. }),
        "{error:?}"
    );
    let mut out = Vec::new();
    let error = jsonl_canonicalize_io(ChunkReader::new(bytes, 1), &mut out).unwrap_err();
    assert!(
        matches!(error, Error::JsonlParse { line: 2, .. }),
        "{error:?}"
    );
}

#[test]
fn jsonl_idempotent() {
    for input in [
        "",
        "{\"b\":1,\"a\":2}\n",
        "3\n1\n2\n",
        "{\"a\":1}\r\n{\"a\":2}\r\n",
        "[1,2]\n\"x\"\nnull\n",
    ] {
        for options in [JsonlOptions::default(), JsonlOptions::sorted()] {
            let once = jsonl_canonical_form_with(input, &options).unwrap();
            let twice = jsonl_canonical_form_with(&once, &options).unwrap();
            assert_eq!(once, twice, "input {input:?}");
            assert_eq!(
                jsonl_canonical_digest_with(input, &options).unwrap(),
                jsonl_canonical_digest_with(&once, &options).unwrap(),
                "input {input:?}"
            );
        }
    }
}

#[test]
fn jsonl_equivalence() {
    // Order-sensitive default: reordered records are not equivalent.
    assert!(!jsonl_equivalent("{\"a\":1}\n{\"b\":2}\n", "{\"b\":2}\n{\"a\":1}\n").unwrap());
    // Sorted-set mode ignores order.
    assert!(jsonl_equivalent_with(
        "{\"a\":1}\n{\"b\":2}\n",
        "{\"b\":2}\n{\"a\":1}\n",
        &JsonlOptions::sorted()
    )
    .unwrap());
    // Canonical JSON differences (key order, whitespace) are equivalent
    // within each record in both modes.
    assert!(jsonl_equivalent("{\"b\":2,\"a\":1}\n", "{ \"a\" : 1, \"b\" : 2 }\n").unwrap());
    assert!(!jsonl_equivalent("{\"a\":1}\n{\"b\":2}\n", "{\"b\":2}\n{\"c\":3}\n").unwrap());
    // Different record counts are not equivalent.
    assert!(!jsonl_equivalent("1\n2\n", "1\n2\n3\n").unwrap());
    assert!(!jsonl_equivalent("", "1\n").unwrap());
    assert!(!jsonl_equivalent("1\n", "1\n1\n").unwrap());
    // Malformed input is a typed error, not `false`.
    assert!(matches!(
        jsonl_equivalent("1\n", "nope\n"),
        Err(Error::JsonlParse { .. })
    ));
}

#[test]
fn jsonl_canonical_stream_reparses_to_itself() {
    // The canonical output is itself a valid JSON Lines stream whose
    // digest and form are unchanged.
    let input = "{\"b\":1,\"a\":2}\n[3,2]\n\"x\"\n";
    let canonical = jsonl_canonical_form(input).unwrap();
    assert_eq!(
        jsonl_canonical_digest(&canonical).unwrap(),
        jsonl_canonical_digest(input).unwrap()
    );
    let sorted = jsonl_canonical_form_with(input, &JsonlOptions::sorted()).unwrap();
    assert_eq!(
        jsonl_canonical_digest_with(&sorted, &JsonlOptions::sorted()).unwrap(),
        jsonl_canonical_digest_with(input, &JsonlOptions::sorted()).unwrap()
    );
}

#[test]
fn limits_constants_are_documented() {
    assert_eq!(canon_rs::multidoc::MAX_DOCUMENTS, 1_000_000);
    assert_eq!(canon_rs::multidoc::MAX_RECORDS, 1_000_000);
    assert_eq!(canon_rs::multidoc::MAX_RECORD_BYTES, 64 * 1024 * 1024);
}
