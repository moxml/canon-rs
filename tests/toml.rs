//! TOML 1.1 canonical form, canonical digest, equivalence, diff and
//! patch tests (moxml/canon#444).
//!
//! The canonical-form expectations are the shared canon TOML contract
//! (`docs/_references/toml-canonical-form.adoc` in the Ruby canon
//! repository): the same vectors are asserted by
//! `spec/canon/toml_spec.rb` and re-derived by
//! `scripts/cross_runtime_identity.rb`.

use std::fs;
use std::path::{Path, PathBuf};

use canon_rs::patch::{self, GeneratedPatch};
use canon_rs::toml::{self, TomlDatetimeKind, TomlValue};
use canon_rs::{
    canonical_digest, canonical_form, diff_with_match_options, diff_with_profile, digest_io,
    equivalent, equivalent_with_profile, merge, parse_toml, ruby_canonical_form,
    toml_canonical_digest, toml_canonical_form, toml_diff, toml_equivalent, CompareOptions,
    CustomMatchOptions, DiffCode, DiffValue, Error, Format, KeyOrderBehavior, Profile,
    TomlMatchOptions,
};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The canonical-form vectors shared with the Ruby canon spec.
fn canonical_vectors() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "scalars",
            r#"str = "hello"
lit = 'raw\text'
int = 42
neg = -7
hex = 0x10
oct = 0o17
bin = 0b101
under = 1_000_000
plus = +99
negzero = -0
flt = 1.0
exp = 3e5
small = 1e-7
tiny = 2.5e-10
big = 1e300
huge = 1e21
zero = 0.1
negzero_f = -0.0
notnum = nan
pinf = +inf
ninf = -inf
yes = true
no = false
"#,
            concat!(
                "big = 1e+300\n",
                "bin = 5\n",
                "exp = 300000.0\n",
                "flt = 1.0\n",
                "hex = 16\n",
                "huge = 1e+21\n",
                "int = 42\n",
                "lit = \"raw\\\\text\"\n",
                "neg = -7\n",
                "negzero = 0\n",
                "negzero_f = 0.0\n",
                "ninf = -inf\n",
                "no = false\n",
                "notnum = nan\n",
                "oct = 15\n",
                "pinf = inf\n",
                "plus = 99\n",
                "small = 1e-7\n",
                "str = \"hello\"\n",
                "tiny = 2.5e-10\n",
                "under = 1000000\n",
                "yes = true\n",
                "zero = 0.1\n",
            ),
        ),
        (
            "strings",
            "a = \"tab\\there \\b\\f\\r\\n\\\"q\\\" \\\\ \\u0007 \\u007F \\u0080 \u{00e9} \u{1f600}\"\n\
             b = \"\"\"\nmulti\nline\\\n  joined\"\"\"\n",
            "a = \"tab\\there \\b\\f\\r\\n\\\"q\\\" \\\\ \\u0007 \\u007F \u{0080} \u{00e9} \u{1f600}\"\n\
             b = \"multi\\nlinejoined\"\n",
        ),
        (
            "keys",
            "plain = 1\n\"a b\" = 2\n'c.d' = 3\n\"\" = 4\n\"a'b\" = 5\n_x = 6\n-a-b = 7\n",
            "\"\" = 4\n-a-b = 7\n_x = 6\n\"a b\" = 2\n\"a'b\" = 5\n\"c.d\" = 3\nplain = 1\n",
        ),
        (
            "tables",
            "[z]\ny = 3\n[z.x]\nw = 1\n[a]\nb = 2\n[empty]\n",
            "[a]\nb = 2\n\n[empty]\n\n[z]\ny = 3\n\n[z.x]\nw = 1\n",
        ),
        (
            "dotted",
            "fruit.apple.color = \"red\"\nfruit.apple.taste.sweet = true\nfruit.orange = 2\n",
            concat!(
                "[fruit]\n",
                "orange = 2\n",
                "\n",
                "[fruit.apple]\n",
                "color = \"red\"\n",
                "\n",
                "[fruit.apple.taste]\n",
                "sweet = true\n",
            ),
        ),
        (
            "arrays-of-tables",
            "[[fruit]]\nname = \"apple\"\n[fruit.physical]\ncolor = \"red\"\n\
             [[fruit.variety]]\nname = \"red delicious\"\n[[fruit.variety]]\nname = \"granny smith\"\n\
             [[fruit]]\nname = \"banana\"\n[[fruit.variety]]\nname = \"plantain\"\n",
            concat!(
                "[[fruit]]\n",
                "name = \"apple\"\n",
                "\n",
                "[fruit.physical]\n",
                "color = \"red\"\n",
                "\n",
                "[[fruit.variety]]\n",
                "name = \"red delicious\"\n",
                "\n",
                "[[fruit.variety]]\n",
                "name = \"granny smith\"\n",
                "\n",
                "[[fruit]]\n",
                "name = \"banana\"\n",
                "\n",
                "[[fruit.variety]]\n",
                "name = \"plantain\"\n",
            ),
        ),
        (
            "inline-normalization",
            "point = { x = 1, y = 2 }\nnested = { a = { b = 1 }, c = [1, { d = 2 }] }\n\
             arr = [{ z = 1 }, { a = 2 }]\nmixed = [1, \"two\", true, { k = 'v' }]\n\
             empty_t = {}\nempty_a = []\n",
            concat!(
                "empty_a = []\n",
                "mixed = [1, \"two\", true, {k = \"v\"}]\n",
                "\n",
                "[[arr]]\n",
                "z = 1\n",
                "\n",
                "[[arr]]\n",
                "a = 2\n",
                "\n",
                "[empty_t]\n",
                "\n",
                "[nested]\n",
                "c = [1, {d = 2}]\n",
                "\n",
                "[nested.a]\n",
                "b = 1\n",
                "\n",
                "[point]\n",
                "x = 1\n",
                "y = 2\n",
            ),
        ),
        (
            "datetimes",
            "odt1 = 1979-05-27T07:32:00Z\nodt2 = 1979-05-27T07:32:00-07:00\n\
             odt3 = 1979-05-27T00:32:00.999999-07:00\nodt4 = 1979-05-27 07:32:00z\n\
             ldt1 = 1979-05-27T07:32:00\nldt2 = 1979-05-27T00:32:00.999999\n\
             ld1 = 1979-05-27\nlt1 = 07:32:00\nlt2 = 00:32:00.999999\nshort = 07:32\n",
            concat!(
                "ld1 = 1979-05-27\n",
                "ldt1 = 1979-05-27T07:32:00\n",
                "ldt2 = 1979-05-27T00:32:00.999999\n",
                "lt1 = 07:32:00\n",
                "lt2 = 00:32:00.999999\n",
                "odt1 = 1979-05-27T07:32:00Z\n",
                "odt2 = 1979-05-27T07:32:00-07:00\n",
                "odt3 = 1979-05-27T00:32:00.999999-07:00\n",
                "odt4 = 1979-05-27T07:32:00Z\n",
                "short = 07:32:00\n",
            ),
        ),
        (
            "comments-dropped",
            "# top\n\n# about a\na = 1 # trailing\n\n[t] # header comment\nb = 2\n",
            "a = 1\n\n[t]\nb = 2\n",
        ),
        ("empty-document", "# only a comment\n", ""),
        (
            "toml-1-1-surface",
            "a = \"\\e[0m\"\nb = \"\\x41\\x7f\"\nc = 07:32\nd = { x = 1,\n  y = 2, }\n",
            "a = \"\\u001B[0m\"\nb = \"A\\u007F\"\nc = 07:32:00\n\n[d]\nx = 1\ny = 2\n",
        ),
    ]
}

#[test]
fn canonical_form_vectors() {
    for (name, input, expected) in canonical_vectors() {
        assert_eq!(
            toml_canonical_form(input).unwrap_or_else(|error| panic!("{name}: {error}")),
            expected,
            "{name}: canonical TOML"
        );
    }
}

#[test]
fn canonical_form_is_idempotent_and_a_fixed_point() {
    for (name, input, expected) in canonical_vectors() {
        let canonical = toml_canonical_form(input).unwrap();
        assert_eq!(canonical, expected, "{name}");
        assert_eq!(
            toml_canonical_form(&canonical).unwrap(),
            canonical,
            "{name}: canonical form is idempotent"
        );
    }
}

#[test]
fn canonical_digest_is_sha256_of_the_canonical_form() {
    let input = "b = 2\na = 1\n";
    let canonical = toml_canonical_form(input).unwrap();
    assert_eq!(
        toml_canonical_digest(input).unwrap(),
        sha256_hex(canonical.as_bytes())
    );
    assert_eq!(
        toml_canonical_digest(input).unwrap(),
        canonical_digest(Format::Toml, input).unwrap()
    );
    // 64 lowercase hex characters.
    let digest = toml_canonical_digest(input).unwrap();
    assert_eq!(digest.len(), 64);
    assert!(digest
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
}

#[test]
fn equivalent_across_surface_forms() {
    let pairs = [
        ("a = {b = 1, c = 2}\n", "[a]\nc = 2\nb = 1\n"),
        ("a.b = 1\n", "[a]\nb = 1\n"),
        ("a = [{x = 1}, {y = 2}]\n", "[[a]]\nx = 1\n[[a]]\ny = 2\n"),
        ("s = 'raw'\n", "s = \"raw\"\n"),
        ("s = \"\\u0041\"\n", "s = \"A\"\n"),
        ("s = \"\"\"\nline\\nnext\"\"\"\n", "s = \"line\\nnext\"\n"),
        ("i = 0x10\n", "i = 16\n"),
        ("i = 1_000\n", "i = 1000\n"),
        ("f = 3e2\n", "f = 300.0\n"),
        ("f = -0.0\n", "f = 0.0\n"),
        ("f = nan\n", "f = +nan\n"),
        (
            "t = 1979-05-27T07:32:00Z\n",
            "t = 1979-05-27T07:32:00+00:00\n",
        ),
        ("t = 1979-05-27t07:32:00z\n", "t = 1979-05-27 07:32:00Z\n"),
        (
            "t = 1979-05-27T07:32:00.5\n",
            "t = 1979-05-27T07:32:00.500\n",
        ),
        ("t = 07:32\n", "t = 07:32:00\n"),
        ("a = \"\\e\"\n", "a = \"\\u001B\"\n"),
        ("a = \"\\x41\"\n", "a = \"A\"\n"),
        ("# c\nb = 2\na = 1\n", "a = 1\nb = 2\n"),
    ];
    for (first, second) in pairs {
        assert!(
            toml_equivalent(first, second).unwrap(),
            "expected equivalent: {first:?} vs {second:?}"
        );
        assert_eq!(
            toml_canonical_form(first).unwrap(),
            toml_canonical_form(second).unwrap(),
            "canonical forms agree: {first:?} vs {second:?}"
        );
    }
}

#[test]
fn inequivalent_values() {
    let pairs = [
        ("a = 1\n", "a = 1.0\n"),
        ("a = \"1\"\n", "a = 1\n"),
        ("a = true\n", "a = \"true\"\n"),
        // the offset is part of the date-time value
        (
            "t = 1979-05-27T07:32:00+05:30\n",
            "t = 1979-05-27T02:02:00Z\n",
        ),
        // date and local date-time are distinct kinds
        ("t = 1979-05-27\n", "t = 1979-05-27T00:00:00\n"),
        ("t = 07:32:00\n", "t = \"07:32:00\"\n"),
        ("a = []\n", "a = [{x = 1}]\n"),
        ("a = [1, 2]\n", "a = [1, 2, 3]\n"),
        ("a = 1\nb = 2\n", "a = 1\n"),
    ];
    for (first, second) in pairs {
        assert!(
            !toml_equivalent(first, second).unwrap(),
            "expected inequivalent: {first:?} vs {second:?}"
        );
        assert_ne!(
            toml_canonical_form(first).unwrap(),
            toml_canonical_form(second).unwrap()
        );
    }
}

#[test]
fn parse_tree_preserves_document_order_and_types() {
    let tree = parse_toml("b = 2\n[t]\nz = 1979-05-27\nx = 1.5\na = [1, \"two\", true]\n").unwrap();
    let TomlValue::Table(entries) = &tree else {
        panic!("root must be a table");
    };
    assert_eq!(entries[0].0, "b");
    assert_eq!(entries[1].0, "t");
    assert_eq!(tree.get("b"), Some(&TomlValue::Integer(2)));
    let Some(TomlValue::Table(table)) = tree.get("t") else {
        panic!("t is a table");
    };
    assert_eq!(table[0].0, "z");
    assert_eq!(table[1].0, "x");
    let Some(TomlValue::Datetime(datetime)) = tree.get("t").and_then(|t| t.get("z")) else {
        panic!("z is a datetime");
    };
    assert_eq!(datetime.kind, TomlDatetimeKind::Date);
    assert_eq!((datetime.year, datetime.month, datetime.day), (1979, 5, 27));
    assert_eq!(
        tree.get("t").and_then(|t| t.get("x")),
        Some(&TomlValue::Float(1.5))
    );
    let Some(TomlValue::Array(items)) = tree.get("t").and_then(|t| t.get("a")) else {
        panic!("a is an array");
    };
    assert_eq!(
        items,
        &vec![
            TomlValue::Integer(1),
            TomlValue::String("two".to_string()),
            TomlValue::Boolean(true),
        ]
    );
}

#[test]
fn diff_reports_structured_differences() {
    // primitive mismatch at a key path
    let result = toml_diff("a = 1\n", "a = 2\n").unwrap();
    assert!(!result.equivalent);
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].path, "a");
    assert_eq!(result.differences[0].code, DiffCode::UnequalPrimitives);
    assert_eq!(result.differences[0].value_a, Some(DiffValue::Int(1)));
    assert_eq!(result.differences[0].value_b, Some(DiffValue::Int(2)));

    // type mismatch: integer vs float
    let result = toml_diff("a = 1\n", "a = 1.0\n").unwrap();
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].path, "a");
    assert_eq!(result.differences[0].code, DiffCode::UnequalTypes);

    // missing keys on both sides
    let result = toml_diff("a = 1\nb = 2\n", "a = 1\nc = 3\n").unwrap();
    assert!(!result.equivalent);
    let pairs: Vec<(&str, DiffCode)> = result
        .differences
        .iter()
        .map(|d| (d.path.as_str(), d.code))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("b", DiffCode::MissingHashKey),
            ("c", DiffCode::MissingHashKey),
        ]
    );
    assert_eq!(result.differences[0].value_a, Some(DiffValue::Int(2)));
    assert_eq!(result.differences[0].value_b, None);
    assert_eq!(result.differences[1].value_a, None);
    assert_eq!(result.differences[1].value_b, Some(DiffValue::Int(3)));

    // array length difference at the array path
    let result = toml_diff("a = [1, 2]\n", "a = [1, 2, 3]\n").unwrap();
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].path, "a");
    assert_eq!(result.differences[0].code, DiffCode::UnequalArrayLengths);

    // array element mismatch at an indexed path
    let result = toml_diff("a = [1, 2, 3]\n", "a = [1, 9, 3]\n").unwrap();
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].path, "a[1]");
    assert_eq!(result.differences[0].code, DiffCode::UnequalPrimitives);

    // nested table path
    let result = toml_diff("[t]\nx = 1\n", "[t]\nx = \"one\"\n").unwrap();
    assert_eq!(result.differences[0].path, "t.x");
    assert_eq!(result.differences[0].code, DiffCode::UnequalTypes);

    // date-time kind mismatch is a type difference
    let result = toml_diff("t = 1979-05-27\n", "t = 1979-05-27T00:00:00\n").unwrap();
    assert_eq!(result.differences[0].code, DiffCode::UnequalTypes);

    // nan equals nan (both canonicalize to `nan`)
    assert!(toml_diff("f = nan\n", "f = nan\n").unwrap().equivalent);
}

#[test]
fn comparison_profiles() {
    let a = "b = 1\na = 2\n";
    let b = "a = 2\nb = 1\n";

    // default profile ignores table key order
    assert!(equivalent(Format::Toml, a, b).unwrap());
    assert!(equivalent_with_profile(Format::Toml, a, b, Profile::SpecFriendly).unwrap());
    assert!(equivalent_with_profile(Format::Toml, a, b, Profile::ContentOnly).unwrap());

    // strict profile: key order is significant
    assert!(!equivalent_with_profile(Format::Toml, a, b, Profile::Strict).unwrap());
    let result = diff_with_profile(Format::Toml, a, b, Profile::Strict).unwrap();
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].path, "(key order)");
    assert_eq!(result.differences[0].code, DiffCode::UnequalHashKeyOrder);

    let nested_a = "[t]\nb = 1\na = 2\n";
    let nested_b = "[t]\na = 2\nb = 1\n";
    let result = diff_with_profile(Format::Toml, nested_a, nested_b, Profile::Strict).unwrap();
    assert_eq!(result.differences[0].path, "t.(key order)");

    // custom match options: strict key order via TomlMatchOptions
    let custom = CustomMatchOptions::Toml(TomlMatchOptions {
        key_order: KeyOrderBehavior::Strict,
    });
    let result = diff_with_match_options(Format::Toml, a, b, &custom).unwrap();
    assert!(!result.equivalent);
    assert_eq!(result.differences[0].code, DiffCode::UnequalHashKeyOrder);

    // profiles TOML does not define are refused
    for profile in [Profile::Rendered, Profile::Html4, Profile::Html5] {
        let error = equivalent_with_profile(Format::Toml, a, b, profile).unwrap_err();
        assert!(
            matches!(
                error,
                Error::UnsupportedProfile {
                    format: Format::Toml,
                    ..
                }
            ),
            "unexpected error for {profile}: {error:?}"
        );
    }
}

#[test]
fn format_enum_wiring() {
    assert_eq!("toml".parse::<Format>().unwrap(), Format::Toml);
    assert_eq!(Format::Toml.as_str(), "toml");
    assert_eq!(Format::Toml.to_string(), "toml");

    let a = "b = 2\na = 1\n";
    let canonical = toml_canonical_form(a).unwrap();
    assert_eq!(canonical_form(Format::Toml, a).unwrap(), canonical);
    assert_eq!(
        canon_rs::canonical_form_with(Format::Toml, a, &canon_rs::CanonicalizeOptions::default(),)
            .unwrap(),
        canonical
    );
    assert_eq!(ruby_canonical_form(Format::Toml, a).unwrap(), canonical);
    assert_eq!(
        canonical_digest(Format::Toml, a).unwrap(),
        toml_canonical_digest(a).unwrap()
    );
    assert!(equivalent(Format::Toml, a, &canonical).unwrap());

    let result = canon_rs::diff(Format::Toml, "a = 1\n", "a = 2\n").unwrap();
    assert_eq!(result.format, Format::Toml);
    assert!(!result.equivalent);

    // streaming TOML digest agrees with the in-memory digest
    assert_eq!(
        digest_io(a.as_bytes(), Format::Toml).unwrap(),
        toml_canonical_digest(a).unwrap()
    );

    // semantic tree diff runs over parsed TOML
    let tree_diff =
        canon_rs::semantic_diff(Format::Toml, "a = 1\nb = 2\n", "a = 1\nb = 3\n").unwrap();
    assert!(!tree_diff.equivalent);
}

#[test]
fn patch_generate_and_apply_roundtrip() {
    let from = "a = 1\nb = 2\n[t]\nx = \"one\"\narr = [1, 2]\n";
    let to = "a = 1\nb = 3\n[t]\nx = \"one\"\narr = [1, 2, 3]\n[c]\nd = true\n";

    let generated = patch::generate(from, to, Format::Toml).unwrap();
    let GeneratedPatch::Operations(ops) = &generated else {
        panic!("TOML patches are RFC 6902 operation lists");
    };
    assert!(!ops.is_empty());
    let text = generated.to_text(false).unwrap();
    let applied = patch::apply(from, &text, Format::Toml).unwrap();
    assert_eq!(applied, toml_canonical_form(to).unwrap());
    assert_eq!(applied, toml_canonical_form(&applied).unwrap());

    // generate(a, a) is empty
    let empty = patch::generate(from, from, Format::Toml).unwrap();
    assert_eq!(empty.to_text(false).unwrap(), "[]");

    // apply_ops works on the parsed operations
    let applied_ops = patch::apply_ops(from, ops, Format::Toml).unwrap();
    assert_eq!(applied_ops, toml_canonical_form(to).unwrap());

    // RFC 7396 merge patch
    let merged = patch::merge_patch("[t]\nx = 1\ny = 2\n", "[t]\nx = 9\n", Format::Toml).unwrap();
    assert_eq!(merged, "[t]\nx = 9\ny = 2\n");
}

#[test]
fn patch_refuses_datetime_operations_and_null_values() {
    // A date-time change cannot ride a JSON Patch operation.
    let error = patch::generate("t = 1979-05-27\n", "t = 1980-01-01\n", Format::Toml).unwrap_err();
    assert!(
        matches!(error, Error::PatchUnrepresentable(_)),
        "unexpected error: {error:?}"
    );
    let nested_error =
        patch::generate("a = 1\n", "[t]\nwhen = 1979-05-27\n", Format::Toml).unwrap_err();
    assert!(matches!(nested_error, Error::PatchUnrepresentable(_)));

    // A patch that does not touch the date-time applies and keeps it typed.
    let applied = patch::apply(
        "t = 1979-05-27\na = 1\n",
        r#"[{"op":"replace","path":"/a","value":2}]"#,
        Format::Toml,
    )
    .unwrap();
    assert_eq!(applied, "a = 2\nt = 1979-05-27\n");

    // TOML has no null: an operation that would introduce one is refused.
    let null_error = patch::apply(
        "a = 1\n",
        r#"[{"op":"replace","path":"/a","value":null}]"#,
        Format::Toml,
    )
    .unwrap_err();
    assert!(
        matches!(null_error, Error::PatchUnrepresentable(_)),
        "unexpected error: {null_error:?}"
    );

    // An integer outside the TOML i64 range is refused, not truncated.
    let big_error = patch::apply(
        "a = 1\n",
        r#"[{"op":"replace","path":"/a","value":18446744073709551616}]"#,
        Format::Toml,
    )
    .unwrap_err();
    assert!(
        matches!(big_error, Error::PatchUnrepresentable(_)),
        "unexpected error: {big_error:?}"
    );
}

#[test]
fn merge_three_way() {
    let base = "a = 1\n[t]\nx = \"base\"\n";
    let ours = "a = 2\n[t]\nx = \"base\"\n";
    let theirs = "a = 1\n[t]\nx = \"theirs\"\n";
    let result = merge(Format::Toml, base, ours, theirs).unwrap();
    assert!(result.clean);
    assert_eq!(result.merged, "a = 2\n\n[t]\nx = \"theirs\"\n");
}

#[test]
fn malformed_inputs_are_typed() {
    let cases = [
        ("a = ", "expected value"),
        ("a = 1\na = 2\n", "duplicate key"),
        ("a = \"unterminated\n", "unterminated string"),
        ("a = 99999999999999999999\n", "integer out of range"),
        ("a = 1979-13-45T99:00:00Z\n", "invalid month"),
        ("[a\n", "expected ']'"),
        ("a = {b = 1}\n[a]\nc = 2\n", "defined more than once"),
    ];
    for (input, needle) in cases {
        let error = toml_canonical_form(input).expect_err(input);
        assert!(
            matches!(error, Error::TomlParse(_)),
            "{input:?}: unexpected error variant {error:?}"
        );
        let message = error.to_string();
        assert!(
            message.contains(needle),
            "{input:?}: message {message:?} lacks {needle:?}"
        );
        assert!(
            message.contains("(line "),
            "{input:?}: message {message:?} lacks a position"
        );
    }
}

#[test]
fn hazard_limits() {
    // depth: the teptris engine refuses nesting past MAX_DEPTH (512)
    let deep = format!(
        "a = {}0{}\n",
        "[".repeat(toml::MAX_DEPTH + 20),
        "]".repeat(toml::MAX_DEPTH + 20)
    );
    let error = toml_canonical_form(&deep).unwrap_err();
    assert!(
        matches!(&error, Error::SizeLimitExceeded { kind, .. } if kind == "toml_depth"),
        "unexpected error: {error:?}"
    );

    // node count: past MAX_NODES values the parse refuses
    let mut big = String::from("a = [");
    for index in 0..toml::MAX_NODES {
        if index > 0 {
            big.push_str(", ");
        }
        big.push('0');
    }
    big.push_str("]\n");
    let error = toml_canonical_form(&big).unwrap_err();
    match error {
        Error::SizeLimitExceeded {
            kind,
            actual,
            limit,
        } => {
            assert_eq!(kind, "toml_nodes");
            assert_eq!(limit, toml::MAX_NODES);
            assert!(actual > limit);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn toml_1_1_and_1_0_features() {
    // TOML 1.1 legalized: \e, \xHH, optional seconds, inline table
    // newlines/comments/trailing comma. The canonical form emits only
    // TOML 1.0-compatible syntax.
    let input = "a = \"\\e\"\nb = \"\\x41\"\nc = 07:32\nd = {\n  x = 1, # comment\n  y = 2,\n}\n";
    let canonical = toml_canonical_form(input).unwrap();
    assert_eq!(
        canonical,
        "a = \"\\u001B\"\nb = \"A\"\nc = 07:32:00\n\n[d]\nx = 1\ny = 2\n"
    );
    // The canonical form is portable to a strict TOML 1.0 engine.
    let strict = teptris::Document::parse_with(
        canonical.as_bytes(),
        &teptris::LoadOptions::strict_toml_1_0(true),
    );
    assert!(strict.is_ok(), "canonical TOML must be TOML 1.0-clean");
}

#[test]
fn string_escaping_is_canonical_and_portable() {
    // Every code point that must be escaped: C0 controls, DEL, quote,
    // backslash; tab keeps its short escape; other Unicode is literal.
    let input = "s = \"\\u0000\\u0001\\b\\t\\n\\f\\r\\u001B\\u001F \\\"q\\\" \\\\ \\u007F \u{0080} \u{00e9} \u{1f600}\"\n";
    let canonical = toml_canonical_form(input).unwrap();
    assert_eq!(
        canonical,
        "s = \"\\u0000\\u0001\\b\\t\\n\\f\\r\\u001B\\u001F \\\"q\\\" \\\\ \\u007F \u{0080} \u{00e9} \u{1f600}\"\n"
    );
    // roundtrip through the strict TOML 1.0 grammar
    let parsed = teptris::loads(canonical.as_bytes()).unwrap();
    let expected = teptris::loads(input.as_bytes()).unwrap();
    assert_eq!(parsed, expected);
}

#[test]
fn diff_value_shapes_match_json_yaml_vocabulary() {
    // DiffValue conversions for TOML scalars, arrays and date-times.
    let result = toml_diff(
        "a = [1, 2]\nt = 1979-05-27\n",
        "a = [1, 9]\nt = 1980-01-01\n",
    )
    .unwrap();
    let paths: Vec<&str> = result.differences.iter().map(|d| d.path.as_str()).collect();
    assert_eq!(paths, vec!["a[1]", "t"]);
    assert_eq!(result.differences[0].value_a, Some(DiffValue::Int(2)));
    assert_eq!(
        result.differences[1].value_a,
        Some(DiffValue::String("1979-05-27".to_string()))
    );
}

fn collect_toml_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
    {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_toml_files(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "toml") {
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            out.push((relative, path));
        }
    }
}

/// The vendored toml-test subset (tests/fixtures/toml/toml-test, see
/// PROVENANCE.md): valid vectors canonicalize to a strict TOML 1.0
/// fixed point equivalent to the input; invalid vectors are refused
/// with `Error::TomlParse`.
#[test]
fn toml_test_corpus_vectors() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/toml/toml-test");
    let mut valid = Vec::new();
    collect_toml_files(&root.join("valid"), &root.join("valid"), &mut valid);
    valid.sort();
    assert!(valid.len() >= 20, "toml-test valid corpus shrank");
    for (name, path) in &valid {
        let input = fs::read_to_string(path).unwrap();
        let canonical = toml_canonical_form(&input)
            .unwrap_or_else(|error| panic!("valid vector {name}: {error}"));
        assert_eq!(
            toml_canonical_form(&canonical).unwrap(),
            canonical,
            "valid vector {name}: canonical TOML is a fixed point"
        );
        assert!(
            toml_equivalent(&input, &canonical).unwrap(),
            "valid vector {name}: canonical TOML is equivalent to the input"
        );
        // The canonical form is portable to a strict TOML 1.0 parser.
        let strict = teptris::Document::parse_with(
            canonical.as_bytes(),
            &teptris::LoadOptions::strict_toml_1_0(true),
        );
        assert!(
            strict.is_ok(),
            "valid vector {name}: canonical TOML is not TOML 1.0-clean"
        );
    }

    let mut invalid = Vec::new();
    collect_toml_files(&root.join("invalid"), &root.join("invalid"), &mut invalid);
    invalid.sort();
    assert!(invalid.len() >= 10, "toml-test invalid corpus shrank");
    for (name, path) in &invalid {
        let input = fs::read_to_string(path).unwrap();
        let error = toml_canonical_form(&input).expect_err(&format!("invalid vector {name}"));
        assert!(
            matches!(error, Error::TomlParse(_)),
            "invalid vector {name}: unexpected error variant {error:?}"
        );
    }
}

#[test]
fn canonical_bytes_and_compare_options_are_consistent() {
    // CompareOptions::new(Profile::Strict) routes through opts.
    let options = CompareOptions::new(Profile::Strict);
    let result =
        canon_rs::diff_with_options(Format::Toml, "b = 1\na = 2\n", "a = 2\nb = 1\n", &options)
            .unwrap();
    assert!(!result.equivalent);
    assert_eq!(
        canon_rs::canonical_bytes(Format::Toml, "b = 1\na = 2\n").unwrap(),
        b"a = 2\nb = 1\n"
    );
}
