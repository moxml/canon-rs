//! Patch format specs mirroring the Ruby `canon` suite
//! (`spec/canon/patch_spec.rb`, `spec/canon/patch/xml_spec.rb`):
//! RFC 6902 JSON Patch, RFC 7396 JSON Merge Patch, RFC 5261 XML Patch.

use std::fs;
use std::path::PathBuf;

use canon_rs::patch::{self, GeneratedPatch, PatchOperation, PatchValue};
use canon_rs::{canonical_form, canonical_form_with, CanonicalizeOptions, Format};
use serde_json::Value;

fn json_ops(ops: &[PatchOperation]) -> Value {
    serde_json::from_str(&patch::serialize(ops, false).unwrap()).unwrap()
}

fn json_value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn generate_json(from: &str, to: &str) -> (Vec<PatchOperation>, String) {
    let GeneratedPatch::Operations(ops) = patch::generate(from, to, Format::Json).unwrap() else {
        panic!("JSON generate returned XML");
    };
    let text = patch::serialize(&ops, false).unwrap();
    let out = patch::apply(from, &text, Format::Json).unwrap();
    (ops, out)
}

fn generate_yaml(from: &str, to: &str) -> (Vec<PatchOperation>, String) {
    let GeneratedPatch::Operations(ops) = patch::generate(from, to, Format::Yaml).unwrap() else {
        panic!("YAML generate returned XML");
    };
    let text = patch::serialize(&ops, false).unwrap();
    let out = patch::apply(from, &text, Format::Yaml).unwrap();
    (ops, out)
}

fn generate_xml(from: &str, to: &str) -> String {
    match patch::generate(from, to, Format::Xml).unwrap() {
        GeneratedPatch::Xml(diff) => diff,
        GeneratedPatch::Operations(_) => panic!("XML generate returned operations"),
    }
}

fn apply_xml(document: &str, diff: &str) -> String {
    patch::xml::apply(document, diff).unwrap()
}

/// The canonical XML form of a document (what apply returns: C14N 1.1
/// with comments).
fn xml_canonical(document: &str) -> String {
    canonical_form_with(Format::Xml, document, &CanonicalizeOptions::with_comments()).unwrap()
}

fn patch_error(error: canon_rs::Error) -> (String, Option<String>) {
    match error {
        canon_rs::Error::PatchError { message, operation } => (message, operation),
        other => panic!("expected PatchError, got {other:?}"),
    }
}

// -- RFC 6902 generation on JSON -------------------------------------------

#[test]
fn json_generation_matches_ruby_spec() {
    let (ops, out) = generate_json(r#"{"a":1,"b":2}"#, r#"{"a":1,"b":3}"#);
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"replace","path":"/b","value":3}]"#)
    );
    assert_eq!(
        out,
        canon_rs::ruby_canonical_form(Format::Json, r#"{"a":1,"b":3}"#).unwrap()
    );

    let (ops, out) = generate_json(r#"{"a":1,"b":2}"#, r#"{"a":1,"c":3}"#);
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"remove","path":"/b"},{"op":"add","path":"/c","value":3}]"#)
    );
    assert_eq!(
        out,
        canon_rs::ruby_canonical_form(Format::Json, r#"{"a":1,"c":3}"#).unwrap()
    );

    let (ops, out) = generate_json("[1,2,3]", "[1,3,2]");
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"move","from":"/2","path":"/1"}]"#)
    );
    assert_eq!(
        out,
        canon_rs::ruby_canonical_form(Format::Json, "[1,3,2]").unwrap()
    );

    let (ops, _) = generate_json("[1,2]", "[1,2,3,4]");
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"add","path":"/2","value":3},{"op":"add","path":"/3","value":4}]"#)
    );

    let (ops, _) = generate_json("[1,2,3]", "[1]");
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"remove","path":"/2"},{"op":"remove","path":"/1"}]"#)
    );

    let (ops, out) = generate_json("[1,1,2]", "[1,2,2]");
    assert!(!ops.is_empty());
    assert_eq!(
        out,
        canon_rs::ruby_canonical_form(Format::Json, "[1,2,2]").unwrap()
    );

    let (ops, out) = generate_json(r#"{"a":1}"#, "[1,2]");
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"replace","path":"","value":[1,2]}]"#)
    );
    assert_eq!(
        out,
        canon_rs::ruby_canonical_form(Format::Json, "[1,2]").unwrap()
    );

    let (ops, _) = generate_json(r#"{"a/b":1,"m~n":2}"#, r#"{"a/b":9,"m~n":2}"#);
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"replace","path":"/a~1b","value":9}]"#)
    );

    let (ops, _) = generate_json(r#"{"b":2,"a":1}"#, r#"{"a":1,"b":2}"#);
    assert!(ops.is_empty());
    let (ops, _) = generate_json(r#"{"a":{"y":1,"x":2}}"#, r#"{"a":{"x":2,"y":1}}"#);
    assert!(ops.is_empty());

    let (ops, _) = generate_json(r#"{"a":1}"#, r#"{"a":1.0}"#);
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"replace","path":"/a","value":1.0}]"#)
    );
}

#[test]
fn empty_patch_is_canonical_identity() {
    let doc = r#"{"b":2,"a":1}"#;
    assert_eq!(
        patch::apply(doc, "[]", Format::Json).unwrap(),
        canon_rs::ruby_canonical_form(Format::Json, doc).unwrap()
    );
}

// -- RFC 6902 generation on YAML -------------------------------------------

#[test]
fn yaml_generation_matches_ruby_spec() {
    let (ops, out) = generate_yaml("a: 1\nb: [1, 2, 3]\n", "a: 2\nb: [3, 1, 2]\n");
    let ops_value = json_ops(&ops);
    let list = ops_value.as_array().unwrap();
    assert!(list.contains(&json_value(r#"{"op":"replace","path":"/a","value":2}"#)));
    assert!(list.contains(&json_value(r#"{"op":"move","from":"/b/2","path":"/b/0"}"#)));
    assert_eq!(
        out,
        canonical_form(Format::Yaml, "a: 2\nb: [3, 1, 2]\n").unwrap()
    );

    let (ops, _) = generate_yaml("a: 1\n", "a: 1.0\n");
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"replace","path":"/a","value":1.0}]"#)
    );

    let (ops, out) = generate_yaml("1: a\n", "1: b\n");
    assert_eq!(
        json_ops(&ops),
        json_value(r#"[{"op":"replace","path":"/1","value":"b"}]"#)
    );
    assert_eq!(out, canonical_form(Format::Yaml, "1: b\n").unwrap());

    // Keeps the original key object when patching a non-string key.
    let data = PatchValue::Mapping(vec![(
        PatchValue::Int(1),
        PatchValue::String("a".to_string()),
    )]);
    let operation = patch::load_ops(r#"[{"op":"replace","path":"/1","value":"b"}]"#).unwrap();
    let patched = patch::apply_data(&data, &operation, Format::Yaml).unwrap();
    assert_eq!(
        patched,
        PatchValue::Mapping(vec![(
            PatchValue::Int(1),
            PatchValue::String("b".to_string())
        )])
    );
}

#[test]
fn yaml_colliding_pointer_spelling_is_unrepresentable() {
    let error = patch::generate("a: 1\n:a: 2\n", "a: 1\n:a: 3\n", Format::Yaml).unwrap_err();
    match error {
        canon_rs::Error::PatchUnrepresentable(message) => {
            assert!(message.contains("pointer spelling"), "{message}");
        }
        other => panic!("expected PatchUnrepresentable, got {other:?}"),
    }
}

// -- application semantics --------------------------------------------------

#[test]
fn json_application_semantics() {
    let patch_text = r#"[
        {"op":"test","path":"/a","value":1},
        {"op":"replace","path":"/a","value":10},
        {"op":"add","path":"/c","value":true},
        {"op":"move","from":"/c","path":"/d"},
        {"op":"copy","from":"/a","path":"/e"},
        {"op":"remove","path":"/d"}
    ]"#;
    let out = patch::apply(r#"{"a":1}"#, patch_text, Format::Json).unwrap();
    assert_eq!(
        out,
        canon_rs::ruby_canonical_form(Format::Json, r#"{"a":10,"e":10}"#).unwrap()
    );

    let out = patch::apply(
        "[1,2]",
        r#"[{"op":"add","path":"/-","value":3}]"#,
        Format::Json,
    )
    .unwrap();
    assert_eq!(
        out,
        canon_rs::ruby_canonical_form(Format::Json, "[1,2,3]").unwrap()
    );

    // apply_data does not mutate the input.
    let data = PatchValue::Mapping(vec![(
        PatchValue::String("a".to_string()),
        PatchValue::Sequence(vec![PatchValue::Int(1), PatchValue::Int(2)]),
    )]);
    let original = data.clone();
    let operation = patch::load_ops(r#"[{"op":"replace","path":"/a/0","value":9}]"#).unwrap();
    let patched = patch::apply_data(&data, &operation, Format::Json).unwrap();
    assert_eq!(data, original);
    assert_eq!(
        patched,
        PatchValue::Mapping(vec![(
            PatchValue::String("a".to_string()),
            PatchValue::Sequence(vec![PatchValue::Int(9), PatchValue::Int(2)])
        )])
    );

    // Unresolvable pointer names the operation.
    let bad = patch::load_ops(r#"[{"op":"replace","path":"/nope","value":1}]"#).unwrap();
    let error = patch::apply(
        r#"{"a":1}"#,
        &patch::serialize(&bad, false).unwrap(),
        Format::Json,
    )
    .unwrap_err();
    let (message, operation) = patch_error(error);
    assert!(message.contains("/nope"), "{message}");
    let operation = operation.expect("failing operation attached");
    assert!(operation.contains("\"path\":\"/nope\""), "{operation}");
    assert_eq!(operation, r#"{"op":"replace","path":"/nope","value":1}"#);

    let error = patch::apply("[1]", r#"[{"op":"remove","path":"/1"}]"#, Format::Json).unwrap_err();
    let (message, _) = patch_error(error);
    assert!(message.contains("out of range"), "{message}");

    let error = patch::apply(
        r#"{"a":1}"#,
        r#"[{"op":"test","path":"/a","value":2}]"#,
        Format::Json,
    )
    .unwrap_err();
    let (message, _) = patch_error(error);
    assert!(message.contains("test operation failed"), "{message}");

    let error = patch::apply("{}", r#"[{"op":"zip","path":""}]"#, Format::Json).unwrap_err();
    let (message, _) = patch_error(error);
    assert!(message.contains("unknown op"), "{message}");

    let error =
        patch::apply("{}", r#"[{"op":"add","path":"a","value":1}]"#, Format::Json).unwrap_err();
    let (message, _) = patch_error(error);
    assert!(message.contains("must start with"), "{message}");

    let error = patch::apply("{}", r#"{"op":"add"}"#, Format::Json).unwrap_err();
    let (message, _) = patch_error(error);
    assert!(message.contains("array of operations"), "{message}");

    // Operation structural errors.
    let error = patch::apply("{}", r#"[{"op":"add"}]"#, Format::Json).unwrap_err();
    assert!(patch_error(error).0.contains("missing path"));
    let error = patch::apply("{}", r#"[{"op":"move","path":"/a"}]"#, Format::Json).unwrap_err();
    assert!(patch_error(error).0.contains("move needs from"));
    let error = patch::apply("{}", r#"[{"op":"replace","path":"/a"}]"#, Format::Json).unwrap_err();
    assert!(patch_error(error).0.contains("replace needs value"));
    let error = patch::apply("{}", r#"[[]]"#, Format::Json).unwrap_err();
    assert!(patch_error(error).0.contains("not an object"));

    // Serialize / load_ops round-trip.
    let (ops, _) = generate_json(r#"{"a":1}"#, r#"{"a":2,"b":[1,2]}"#);
    let text = patch::serialize(&ops, true).unwrap();
    let parsed = patch::load_ops(&text).unwrap();
    assert_eq!(parsed, ops);
}

// -- RFC 7396 JSON Merge Patch ---------------------------------------------

#[test]
fn merge_patch_rfc7396_table() {
    let table = [
        (r#"{"a":"b"}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
        (r#"{"a":"b"}"#, r#"{"b":"c"}"#, r#"{"a":"b","b":"c"}"#),
        (r#"{"a":"b"}"#, r#"{"a":null}"#, r#"{}"#),
        (r#"{"a":"b","b":"c"}"#, r#"{"a":null}"#, r#"{"b":"c"}"#),
        (r#"{"a":["b"]}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
        (r#"{"a":"c"}"#, r#"{"a":["b"]}"#, r#"{"a":["b"]}"#),
        (
            r#"{"a":{"b":"c"}}"#,
            r#"{"a":{"b":"d","c":null}}"#,
            r#"{"a":{"b":"d"}}"#,
        ),
        (r#"{"a":[{"b":"c"}]}"#, r#"{"a":[1]}"#, r#"{"a":[1]}"#),
        (r#"{"e":null}"#, r#"{"a":1}"#, r#"{"e":null,"a":1}"#),
        ("[1,2]", r#"{"a":"b","c":null}"#, r#"{"a":"b"}"#),
        ("{}", r#"{"a":{"bb":{"ccc":null}}}"#, r#"{"a":{"bb":{}}}"#),
    ];
    for (target, patch, expected) in table {
        assert_eq!(
            patch::merge_patch(target, patch, Format::Json).unwrap(),
            canon_rs::ruby_canonical_form(Format::Json, expected).unwrap(),
            "merge {target} with {patch}"
        );
    }
}

#[test]
fn merge_patch_generate_and_refusal() {
    let from = r#"{"a":1,"b":{"c":2,"d":3},"e":[1,2]}"#;
    let to = r#"{"a":1,"b":{"c":9},"f":"new"}"#;
    let generated = patch::merge_generate(from, to, Format::Json).unwrap();
    let patch_text = generated.to_json().unwrap();
    assert_eq!(
        patch::merge_patch(from, &patch_text, Format::Json).unwrap(),
        canon_rs::ruby_canonical_form(Format::Json, to).unwrap()
    );

    let error = patch::merge_generate(r#"{"a":1}"#, r#"{"a":null}"#, Format::Json).unwrap_err();
    match error {
        canon_rs::Error::PatchUnrepresentable(message) => assert!(message.contains("null")),
        other => panic!("expected PatchUnrepresentable, got {other:?}"),
    }
}

// -- format validation ------------------------------------------------------

#[test]
fn unsupported_patch_formats_are_refused() {
    let error = patch::generate("a", "b", Format::Html).unwrap_err();
    match error {
        canon_rs::Error::UnsupportedPatchFormat(format) => assert_eq!(format, Format::Html),
        other => panic!("expected UnsupportedPatchFormat, got {other:?}"),
    }
    assert!(patch::generate("a", "b", Format::Html)
        .unwrap_err()
        .to_string()
        .contains("Unsupported patch format"));
    assert!(patch::merge_patch("{}", "{}", Format::Xml).is_err());
}

// -- seeded round-trip properties ------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

fn random_json_value(rng: &mut Rng, depth: usize) -> PatchValue {
    let choice = rng.below(if depth == 0 { 4 } else { 7 });
    match choice {
        0 => PatchValue::Null,
        1 => PatchValue::Bool(rng.below(2) == 0),
        2 => PatchValue::Int(rng.below(100) as i128),
        3 => PatchValue::String(["alpha", "beta", "gamma", "delta"][rng.below(4)].to_string()),
        4 => {
            let count = rng.below(4);
            PatchValue::Sequence(
                (0..count)
                    .map(|_| random_json_value(rng, depth - 1))
                    .collect(),
            )
        }
        _ => {
            let keys = ["a", "b", "c", "d", "e"];
            let count = rng.below(4);
            let mut chosen: Vec<&str> = Vec::new();
            while chosen.len() < count {
                let key = keys[rng.below(5)];
                if !chosen.contains(&key) {
                    chosen.push(key);
                }
            }
            PatchValue::Mapping(
                chosen
                    .into_iter()
                    .map(|key| {
                        (
                            PatchValue::String(key.to_string()),
                            random_json_value(rng, depth - 1),
                        )
                    })
                    .collect(),
            )
        }
    }
}

fn strip_nulls(value: &PatchValue) -> PatchValue {
    match value {
        PatchValue::Mapping(entries) => PatchValue::Mapping(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), strip_nulls(item)))
                .collect(),
        ),
        PatchValue::Sequence(items) => {
            PatchValue::Sequence(items.iter().map(strip_nulls).collect())
        }
        PatchValue::Null => PatchValue::String("null-replaced".to_string()),
        other => other.clone(),
    }
}

#[test]
fn json_round_trip_property_holds_for_seeded_pairs() {
    let mut rng = Rng::new(20_261_227);
    for _ in 0..200 {
        let from_value = random_json_value(&mut rng, 3);
        let to_value = random_json_value(&mut rng, 3);
        let from = from_value.to_json().unwrap();
        let to = to_value.to_json().unwrap();
        let GeneratedPatch::Operations(ops) = patch::generate(&from, &to, Format::Json).unwrap()
        else {
            panic!("expected operations");
        };
        let text = patch::serialize(&ops, false).unwrap();
        let actual = patch::apply(&from, &text, Format::Json).unwrap();
        let expected = canon_rs::ruby_canonical_form(Format::Json, &to).unwrap();
        assert_eq!(actual, expected, "from={from} to={to} ops={text}");
    }

    let mut rng = Rng::new(20_261_227);
    for _ in 0..50 {
        let value = random_json_value(&mut rng, 3);
        let text = value.to_json().unwrap();
        let formatted = canon_rs::ruby_canonical_form(Format::Json, &text).unwrap();
        let GeneratedPatch::Operations(ops) =
            patch::generate(&text, &formatted, Format::Json).unwrap()
        else {
            panic!("expected operations");
        };
        assert!(ops.is_empty(), "formatted doc must yield empty patch");
    }

    let mut rng = Rng::new(424_242);
    for _ in 0..100 {
        let from_value = strip_nulls(&random_json_value(&mut rng, 3));
        let to_value = strip_nulls(&random_json_value(&mut rng, 3));
        let from = from_value.to_json().unwrap();
        let to = to_value.to_json().unwrap();
        let patch_value = patch::merge_generate(&from, &to, Format::Json).unwrap();
        let patch_text = patch_value.to_json().unwrap();
        let actual = patch::merge_patch(&from, &patch_text, Format::Json).unwrap();
        let expected = canon_rs::ruby_canonical_form(Format::Json, &to).unwrap();
        assert_eq!(actual, expected, "merge from={from} to={to}");
    }
}

// -- RFC 5261 XML generation ------------------------------------------------

#[test]
fn xml_generation_matches_ruby_spec() {
    let diff = generate_xml("<doc><a>1</a></doc>", "<doc><a>2</a></doc>");
    assert_eq!(
        diff,
        "<diff>\n  <replace sel=\"doc/a/text()[1]\">2</replace>\n</diff>"
    );
    assert_eq!(
        apply_xml("<doc><a>1</a></doc>", &diff),
        xml_canonical("<doc><a>2</a></doc>")
    );

    assert_eq!(
        generate_xml("<doc><a>1</a></doc>", "<doc><a>1</a><b>2</b></doc>"),
        "<diff>\n  <add sel=\"doc\"><b>2</b></add>\n</diff>"
    );
    assert_eq!(
        generate_xml("<doc><a>1</a><b>2</b></doc>", "<doc><a>1</a></doc>"),
        "<diff>\n  <remove sel=\"doc/b\"/>\n</diff>"
    );

    assert_eq!(
        generate_xml("<doc><a>1</a></doc>", "<doc><b>1</b></doc>"),
        "<diff>\n  <replace sel=\"doc/a\"><b>1</b></replace>\n</diff>"
    );

    let diff = generate_xml("<a><x/></a>", "<b><x/></b>");
    assert_eq!(
        diff,
        "<diff>\n  <replace sel=\"a\"><b><x></x></b></replace>\n</diff>"
    );
    assert_eq!(
        apply_xml("<a><x/></a>", &diff),
        xml_canonical("<b><x/></b>")
    );

    assert_eq!(
        generate_xml("<doc><a>1</a><a>2</a></doc>", "<doc><a>1</a><a>3</a></doc>"),
        "<diff>\n  <replace sel=\"doc/a[2]/text()[1]\">3</replace>\n</diff>"
    );
    assert_eq!(
        generate_xml("<r><a>1</a><a>2</a></r>", "<r><a>2</a></r>"),
        "<diff>\n  <remove sel=\"r/a[1]\"/>\n</diff>"
    );

    assert_eq!(
        generate_xml(
            "<doc><a x=\"1\">t</a></doc>",
            "<doc><a x=\"2\" y=\"3\">t</a></doc>"
        ),
        "<diff>\n  \
         <replace sel=\"doc/a/@x\">2</replace>\n  \
         <add sel=\"doc/a\" type=\"@y\">3</add>\n\
         </diff>"
    );
    assert_eq!(
        generate_xml("<r a=\"1\" b=\"2\"/>", "<r b=\"2\"/>"),
        "<diff>\n  <remove sel=\"r/@a\"/>\n</diff>"
    );

    let diff = generate_xml(
        "<root xmlns=\"urn:u\" xmlns:x=\"urn:x\"><item x:k=\"1\">a</item></root>",
        "<root xmlns=\"urn:u\" xmlns:x=\"urn:x\"><item x:k=\"2\">b</item></root>",
    );
    assert_eq!(
        diff,
        "<diff xmlns:ns1=\"urn:u\" xmlns:x=\"urn:x\">\n  \
         <replace sel=\"ns1:root/ns1:item/@x:k\">2</replace>\n  \
         <replace sel=\"ns1:root/ns1:item/text()[1]\">b</replace>\n\
         </diff>"
    );
    assert_eq!(
        apply_xml(
            "<root xmlns=\"urn:u\" xmlns:x=\"urn:x\"><item x:k=\"1\">a</item></root>",
            &diff
        ),
        xml_canonical("<root xmlns=\"urn:u\" xmlns:x=\"urn:x\"><item x:k=\"2\">b</item></root>")
    );

    let diff = generate_xml(
        "<root xmlns=\"urn:u\" xmlns:x=\"urn:x\"/>",
        "<root xmlns=\"urn:u\" xmlns:x=\"urn:x\"><extra x:z=\"9\"/></root>",
    );
    assert_eq!(
        diff,
        "<diff xmlns:ns1=\"urn:u\">\n  \
         <add sel=\"ns1:root\"><extra xmlns=\"urn:u\" xmlns:x=\"urn:x\" x:z=\"9\"></extra></add>\n\
         </diff>"
    );

    assert_eq!(
        generate_xml("<doc><a>1</a></doc>", "<doc><a>1</a></doc>"),
        "<diff/>"
    );
    assert_eq!(
        generate_xml("<a x=\"1\" y=\"2\"/>", "<a y=\"2\" x=\"1\"/>"),
        "<diff/>"
    );

    assert_eq!(
        generate_xml("<r><a/></r>", "<r><!--hi--><a/></r>"),
        "<diff>\n  <add sel=\"r/a\" pos=\"before\"><!--hi--></add>\n</diff>"
    );
    assert_eq!(
        generate_xml("<r><?pi one?></r>", "<r><?pi two?></r>"),
        "<diff>\n  <replace sel=\"r/processing-instruction('pi')\"><?pi two?></replace>\n</diff>"
    );

    let diff = generate_xml("<r a=\"x&amp;y\"/>", "<r a=\"x&lt;y\"/>");
    assert!(diff.contains("sel=\"r/@a\""), "{diff}");
    assert!(diff.contains("x&lt;y"), "{diff}");
}

// -- RFC 5261 XML application -----------------------------------------------

#[test]
fn xml_application_matches_ruby_spec() {
    let patch_text = "<diff>\n  \
        <replace sel=\"doc/a/text()[1]\">10</replace>\n  \
        <add sel=\"doc\"><c>3</c></add>\n  \
        <add sel=\"doc\" type=\"@n\">2</add>\n  \
        <remove sel=\"doc/b\"/>\n\
        </diff>";
    assert_eq!(
        apply_xml("<doc><a>1</a><b>2</b></doc>", patch_text),
        xml_canonical("<doc n=\"2\"><a>10</a><c>3</c></doc>")
    );

    let patch_text = "<diff>\n  \
        <add sel=\"r/b\" pos=\"before\"><x/></add>\n  \
        <add sel=\"r/b\" pos=\"after\"><y/></add>\n  \
        <add sel=\"r\" pos=\"prepend\"><z/></add>\n\
        </diff>";
    assert_eq!(
        apply_xml("<r><b/></r>", patch_text),
        xml_canonical("<r><z/><x/><b/><y/></r>")
    );

    assert_eq!(
        apply_xml(
            "<r/>",
            "<diff xmlns:x=\"urn:x\"><add sel=\"r\" type=\"@x:k\">v</add></diff>"
        ),
        xml_canonical("<r xmlns:x=\"urn:x\" x:k=\"v\"/>")
    );

    let patch_text = "<diff xmlns:p=\"urn:u\">\n  \
        <replace sel=\"p:r/p:a/text()[1]\">new</replace>\n\
        </diff>";
    assert_eq!(
        apply_xml("<r xmlns=\"urn:u\"><a>old</a></r>", patch_text),
        xml_canonical("<r xmlns=\"urn:u\"><a>new</a></r>")
    );

    let error = patch::xml::apply("<doc/>", "<diff><remove sel=\"doc/nope\"/></diff>").unwrap_err();
    assert!(patch_error(error).0.contains("nope"));

    let error = patch::xml::apply(
        "<doc><a/><a/></doc>",
        "<diff><remove sel=\"doc/a\"/></diff>",
    )
    .unwrap_err();
    assert!(patch_error(error).0.contains("ambiguous"));

    let error = patch::xml::apply("<doc/>", "<diff><remove sel=\"p:doc\"/></diff>").unwrap_err();
    assert!(patch_error(error).0.contains("undefined namespace prefix"));

    let error = patch::xml::apply(
        "<doc><a/></doc>",
        "<diff><replace sel=\"doc/a\">text</replace></diff>",
    )
    .unwrap_err();
    assert!(patch_error(error).0.contains("type mismatch"));

    let error = patch::xml::apply("<doc/>", "<patch/>").unwrap_err();
    assert!(patch_error(error).0.contains("must have a <diff> root"));

    let error = patch::xml::apply("<doc/>", "<diff><move sel=\"doc\"/></diff>").unwrap_err();
    assert!(patch_error(error).0.contains("unknown XML patch operation"));

    let error = patch::xml::apply("<doc/>", "<diff><remove sel=\"doc\"/></diff>").unwrap_err();
    assert!(patch_error(error)
        .0
        .contains("cannot remove the document root"));

    assert_eq!(
        apply_xml("<doc><b>2</b><a>1</a></doc>", "<diff/>"),
        xml_canonical("<doc><b>2</b><a>1</a></doc>")
    );
}

// -- XML round-trip properties ---------------------------------------------

fn random_word(rng: &mut Rng) -> &'static str {
    ["alpha", "beta", "gamma", "delta"][rng.below(4)]
}

fn random_xml(rng: &mut Rng, depth: usize) -> String {
    let name = ["a", "b", "c"][rng.below(3)];
    let attribute_names = ["x", "y", "z"];
    let count = rng.below(3);
    let mut chosen: Vec<&str> = Vec::new();
    while chosen.len() < count {
        let key = attribute_names[rng.below(3)];
        if !chosen.contains(&key) {
            chosen.push(key);
        }
    }
    let attributes: String = chosen
        .into_iter()
        .map(|key| format!(" {key}=\"{}\"", random_word(rng)))
        .collect();
    if depth == 0 {
        return format!("<{name}{attributes}/>");
    }
    let mut children = String::new();
    let child_count = rng.below(4);
    for _ in 0..child_count {
        match rng.below(6) {
            1 => children.push_str(random_word(rng)),
            2 => children.push_str(&format!("<!--{}-->", random_word(rng))),
            3 => children.push_str(&format!("<?pi {}?>", random_word(rng))),
            _ => children.push_str(&random_xml(rng, depth - 1)),
        }
    }
    format!("<{name}{attributes}>{children}</{name}>")
}

#[test]
fn xml_round_trip_property_holds_for_seeded_pairs() {
    let mut rng = Rng::new(20_261_227);
    for _ in 0..100 {
        let from = random_xml(&mut rng, 3);
        let to = random_xml(&mut rng, 3);
        let diff = generate_xml(&from, &to);
        let patched = apply_xml(&from, &diff);
        assert!(
            canon_rs::equivalent(Format::Xml, &patched, &to).unwrap(),
            "from={from} to={to} diff={diff} patched={patched}"
        );
    }
}

#[test]
fn xml_round_trip_holds_across_corpus_inputs() {
    let raw = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/conformance.json"),
    )
    .unwrap();
    let gold: Value = serde_json::from_str(&raw).unwrap();
    let mut inputs: Vec<String> = Vec::new();
    for (_name, case) in gold["xml_c14n"].as_object().unwrap() {
        if case.get("error").is_some() || case["canonical"].is_object() {
            continue;
        }
        let input = case["input"].as_str().unwrap().to_string();
        // Ruby's XML fixture corpus carries no document-level processing
        // instructions, and namespace declaration changes are out of the
        // root-level diff's scope (the docs: carried by added/replaced
        // content, not by namespace:: axis operations).
        let trimmed = input.trim_start();
        if trimmed.starts_with("<?") && !trimmed.starts_with("<?xml ") {
            continue;
        }
        if input.contains("xmlns") {
            continue;
        }
        // C14N (the apply result's canonical form) drops ignorable
        // blank runs under the per-element areBlanks classification
        // (indentation between elements); an input whose raw tree is
        // not equivalent to its canonical form (whitespace-only
        // leaves, blanks in mixed content, CDATA-adjacent blanks)
        // cannot round-trip the raw document, and xml:space="preserve"
        // is not consulted by C14N. The Ruby fixture corpus carries no
        // such whitespace-sensitive shapes either.
        if input.contains("xml:space") {
            continue;
        }
        if !canon_rs::equivalent(Format::Xml, &input, &xml_canonical(&input)).unwrap_or(false) {
            continue;
        }
        if !inputs.contains(&input) {
            inputs.push(input);
        }
    }
    for input in &inputs {
        assert_eq!(generate_xml(input, input), "<diff/>");
    }
    for from in &inputs {
        for to in &inputs {
            if from == to {
                continue;
            }
            let diff = generate_xml(from, to);
            let patched = apply_xml(from, &diff);
            assert!(
                canon_rs::equivalent(Format::Xml, &patched, to).unwrap(),
                "from={from} to={to} diff={diff} patched={patched}"
            );
        }
    }
}

#[test]
fn xml_namespace_prefix_and_attribute_rules_match_ruby() {
    let diff = generate_xml("<r xml:lang=\"en\"/>", "<r xml:lang=\"fr\"/>");
    assert_eq!(
        diff,
        "<diff>\n  <replace sel=\"r/@xml:lang\">fr</replace>\n</diff>"
    );
    assert_eq!(
        apply_xml("<r xml:lang=\"en\"/>", &diff),
        xml_canonical("<r xml:lang=\"fr\"/>")
    );

    assert_eq!(
        apply_xml(
            "<r xmlns=\"urn:u\"/>",
            "<diff xmlns:p=\"urn:u\"><add sel=\"p:r\" type=\"@n\">v</add></diff>"
        ),
        xml_canonical("<r xmlns=\"urn:u\" n=\"v\"/>")
    );

    assert_eq!(
        apply_xml(
            "<r xmlns=\"urn:u\"/>",
            "<diff xmlns:p=\"urn:u\"><add sel=\"p:r\" type=\"@p:k\">v</add></diff>"
        ),
        xml_canonical("<r xmlns=\"urn:u\" xmlns:p=\"urn:u\" p:k=\"v\"/>")
    );
}

#[test]
fn generated_patch_text_round_trips() {
    let generated = patch::generate(r#"{"a":1}"#, r#"{"a":2,"b":1}"#, Format::Json).unwrap();
    let text = generated.to_text(false).unwrap();
    assert_eq!(
        text,
        r#"[{"op":"replace","path":"/a","value":2},{"op":"add","path":"/b","value":1}]"#
    );
    let ops = patch::load_ops(&text).unwrap();
    assert_eq!(GeneratedPatch::Operations(ops), generated);

    let pretty = patch::serialize(&generated_ops(), true).unwrap();
    assert_eq!(
        pretty,
        "[\n  {\n    \"op\": \"replace\",\n    \"path\": \"/b\",\n    \"value\": 3\n  }\n]"
    );
}

fn generated_ops() -> Vec<PatchOperation> {
    let GeneratedPatch::Operations(ops) =
        patch::generate(r#"{"a":1,"b":2}"#, r#"{"a":1,"b":3}"#, Format::Json).unwrap()
    else {
        panic!("expected operations");
    };
    ops
}
