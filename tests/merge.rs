//! Structural three-way merge specs (moxml/canon#442): semantics,
//! conflict shape, canonical output, determinism and seeded properties
//! over JSON and YAML.

use canon_rs::merge::{self, ConflictReason, MergeResult};
use canon_rs::{canonical_form, equivalent, Error, Format, PatchValue};

fn merge_json(base: &str, ours: &str, theirs: &str) -> MergeResult {
    merge::merge(Format::Json, base, ours, theirs).unwrap()
}

fn merge_yaml(base: &str, ours: &str, theirs: &str) -> MergeResult {
    merge::merge(Format::Yaml, base, ours, theirs).unwrap()
}

/// A clean merge's `merged` text is canonical output for the format and
/// canon-equivalent to `expected`.
fn assert_clean_equiv(result: &MergeResult, format: Format, expected: &str) {
    assert!(
        result.clean,
        "expected a clean merge, got conflicts: {:?}",
        result.conflicts
    );
    assert!(result.conflicts.is_empty());
    assert_eq!(
        result.merged,
        canonical_form(format, &result.merged).unwrap(),
        "merged output must already be canonical"
    );
    assert!(
        equivalent(format, &result.merged, expected).unwrap(),
        "merged {:?} is not canon-equivalent to {expected:?}",
        result.merged
    );
}

fn assert_conflicts_symmetric(format: Format, base: &str, ours: &str, theirs: &str) {
    let forward = merge::merge(format, base, ours, theirs).unwrap();
    let reverse = merge::merge(format, base, theirs, ours).unwrap();
    assert_eq!(forward.clean, reverse.clean, "clean flag must be symmetric");
    assert_eq!(
        forward.conflicts.len(),
        reverse.conflicts.len(),
        "conflict count must be symmetric"
    );
    for (left, right) in forward.conflicts.iter().zip(&reverse.conflicts) {
        assert_eq!(left.path, right.path, "conflict path must be symmetric");
        assert_eq!(
            left.reason, right.reason,
            "conflict reason must be symmetric"
        );
        assert_eq!(left.base, right.base, "conflict base must be symmetric");
        assert_eq!(left.ours, right.theirs, "ours/theirs values must swap");
        assert_eq!(left.theirs, right.ours, "ours/theirs values must swap");
    }
    if forward.clean {
        assert_eq!(
            forward.merged, reverse.merged,
            "a clean merge must be commutative"
        );
    }
}

// -- mapping merge semantics ------------------------------------------------

#[test]
fn json_non_overlapping_changes_compose() {
    let base = r#"{"a":1,"b":{"c":2,"d":3},"list":[1,2,3]}"#;
    let ours = r#"{"a":10,"b":{"c":20,"d":3},"list":[1,2,3]}"#;
    let theirs = r#"{"a":1,"b":{"c":2,"d":30},"list":[1,2,3,4]}"#;
    let result = merge_json(base, ours, theirs);
    assert!(result.clean);
    assert_eq!(
        result.merged,
        r#"{"a":10,"b":{"c":20,"d":30},"list":[1,2,3,4]}"#
    );
}

#[test]
fn json_identical_changes_merge_once() {
    let result = merge_json(
        r#"{"a":1,"b":[1,2]}"#,
        r#"{"a":2,"b":[1,2,3]}"#,
        r#"{"a":2,"b":[1,2,3]}"#,
    );
    assert_clean_equiv(&result, Format::Json, r#"{"a":2,"b":[1,2,3]}"#);

    // Identical deletions merge cleanly too.
    let result = merge_json(r#"{"a":1,"b":2}"#, r#"{"b":2}"#, r#"{"b":2}"#);
    assert_clean_equiv(&result, Format::Json, r#"{"b":2}"#);
}

#[test]
fn json_key_added_and_deleted_by_one_side() {
    let result = merge_json(r#"{"a":1}"#, r#"{"a":1,"b":2}"#, r#"{"a":1}"#);
    assert_clean_equiv(&result, Format::Json, r#"{"a":1,"b":2}"#);

    let result = merge_json(r#"{"a":1,"b":2}"#, r#"{"a":1}"#, r#"{"a":1,"b":2}"#);
    assert_clean_equiv(&result, Format::Json, r#"{"a":1}"#);

    // Deletion by theirs, ours unchanged: deletion accepted.
    let result = merge_json(r#"{"a":1,"b":2}"#, r#"{"a":1,"b":2}"#, r#"{"a":1}"#);
    assert_clean_equiv(&result, Format::Json, r#"{"a":1}"#);

    // Deletion by both sides.
    let result = merge_json(r#"{"a":1,"b":2}"#, r#"{"a":1}"#, r#"{"a":1}"#);
    assert_clean_equiv(&result, Format::Json, r#"{"a":1}"#);
}

#[test]
fn json_value_conflict_keeps_ours_and_reports_pointer() {
    let result = merge_json(r#"{"a":1}"#, r#"{"a":2}"#, r#"{"a":3}"#);
    assert!(!result.clean);
    assert_eq!(result.merged, r#"{"a":2}"#);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/a");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.base, Some(PatchValue::Int(1)));
    assert_eq!(conflict.ours, Some(PatchValue::Int(2)));
    assert_eq!(conflict.theirs, Some(PatchValue::Int(3)));
    assert_conflicts_symmetric(Format::Json, r#"{"a":1}"#, r#"{"a":2}"#, r#"{"a":3}"#);
}

#[test]
fn json_add_add_conflict_and_identical_add() {
    let result = merge_json(r#"{}"#, r#"{"x":1}"#, r#"{"x":2}"#);
    assert!(!result.clean);
    assert_eq!(result.merged, r#"{"x":1}"#);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/x");
    assert_eq!(conflict.reason, ConflictReason::AddAdd);
    assert_eq!(conflict.base, None);
    assert_eq!(conflict.ours, Some(PatchValue::Int(1)));
    assert_eq!(conflict.theirs, Some(PatchValue::Int(2)));
    assert_conflicts_symmetric(Format::Json, r#"{}"#, r#"{"x":1}"#, r#"{"x":2}"#);

    // The same key added with canonically equal values is not a conflict.
    let result = merge_json(r#"{}"#, r#"{"x":{"a":1}}"#, r#"{ "x" : { "a" : 1 } }"#);
    assert_clean_equiv(&result, Format::Json, r#"{"x":{"a":1}}"#);
}

#[test]
fn json_modify_delete_conflict_both_directions() {
    // Theirs deletes, ours modifies: conflict, ours modification kept.
    let result = merge_json(r#"{"a":1}"#, r#"{"a":2}"#, r#"{}"#);
    assert!(!result.clean);
    assert_eq!(result.merged, r#"{"a":2}"#);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/a");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.base, Some(PatchValue::Int(1)));
    assert_eq!(conflict.ours, Some(PatchValue::Int(2)));
    assert_eq!(conflict.theirs, None);
    assert_conflicts_symmetric(Format::Json, r#"{"a":1}"#, r#"{"a":2}"#, r#"{}"#);

    // Ours deletes, theirs modifies: conflict, ours deletion kept.
    let result = merge_json(r#"{"a":1}"#, r#"{}"#, r#"{"a":2}"#);
    assert!(!result.clean);
    assert_eq!(result.merged, r#"{}"#);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/a");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.base, Some(PatchValue::Int(1)));
    assert_eq!(conflict.ours, None);
    assert_eq!(conflict.theirs, Some(PatchValue::Int(2)));
}

#[test]
fn json_root_scalar_and_type_conflicts() {
    let result = merge_json("1", "2", "3");
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    assert_eq!(result.conflicts[0].path, "");
    assert_eq!(result.conflicts[0].reason, ConflictReason::Value);
    assert_eq!(result.merged, "2");
    assert_conflicts_symmetric(Format::Json, "1", "2", "3");

    let result = merge_json(r#"{"a":1}"#, "[1]", r#"{"a":2}"#);
    assert!(!result.clean);
    assert_eq!(result.conflicts[0].path, "");
    assert_eq!(result.conflicts[0].reason, ConflictReason::Value);
    assert_eq!(result.merged, "[1]");

    // One side replacing the root applies cleanly.
    let result = merge_json(r#"{"a":1}"#, "[1]", r#"{"a":1}"#);
    assert_clean_equiv(&result, Format::Json, "[1]");
}

#[test]
fn json_conflict_paths_escape_pointer_tokens() {
    let result = merge_json(
        r#"{"a/b":1,"m~n":2}"#,
        r#"{"a/b":10,"m~n":20}"#,
        r#"{"a/b":11,"m~n":21}"#,
    );
    assert!(!result.clean);
    let paths: Vec<&str> = result
        .conflicts
        .iter()
        .map(|conflict| conflict.path.as_str())
        .collect();
    assert_eq!(paths, vec!["/a~1b", "/m~0n"]);
    assert_eq!(result.merged, r#"{"a/b":10,"m~n":20}"#);
}

#[test]
fn json_formatting_and_key_order_are_not_changes() {
    let base = r#"{"a":1,"b":{"x":2,"y":3}}"#;
    let ours = "{\n  \"b\" : {\n    \"y\": 3,\n    \"x\": 2\n  },\n  \"a\": 1\n}";
    let theirs = r#"{"a":1,"b":{"x":2,"y":4}}"#;
    let result = merge_json(base, ours, theirs);
    assert_clean_equiv(&result, Format::Json, r#"{"a":1,"b":{"x":2,"y":4}}"#);

    // Escaped-but-equal strings are the same data.
    let result = merge_json(r#"{"a":1}"#, r#"{"\u0061":1}"#, r#"{"a":2}"#);
    assert_clean_equiv(&result, Format::Json, r#"{"a":2}"#);
}

#[test]
fn json_conflicts_are_ordered_by_pointer() {
    let base = r#"{"z":1,"a":1,"m":{"q":1,"b":1}}"#;
    let ours = r#"{"z":2,"a":2,"m":{"q":2,"b":2}}"#;
    let theirs = r#"{"z":3,"a":3,"m":{"q":3,"b":3}}"#;
    let result = merge_json(base, ours, theirs);
    assert!(!result.clean);
    let paths: Vec<&str> = result
        .conflicts
        .iter()
        .map(|conflict| conflict.path.as_str())
        .collect();
    assert_eq!(paths, vec!["/a", "/m/b", "/m/q", "/z"]);
    assert!(result
        .conflicts
        .iter()
        .all(|conflict| conflict.reason == ConflictReason::Value));
    assert_eq!(result.merged, canonical_form(Format::Json, ours).unwrap());
}

// -- sequence merge semantics ----------------------------------------------

#[test]
fn json_sequence_positional_changes_compose() {
    let result = merge_json("[1,2,3]", "[10,2,3]", "[1,2,30]");
    assert_clean_equiv(&result, Format::Json, "[10,2,30]");

    // Insertions at different positions compose.
    let result = merge_json("[1,2,3]", "[1,9,2,3]", "[1,2,3,8]");
    assert_clean_equiv(&result, Format::Json, "[1,9,2,3,8]");

    let result = merge_json("[1,2,3,4,5]", "[1,2,30,4,5]", "[1,2,3,40,5,6]");
    assert_clean_equiv(&result, Format::Json, "[1,2,30,40,5,6]");
}

#[test]
fn json_sequence_deletions_of_distinct_elements_compose() {
    let result = merge_json("[1,2,3]", "[2,3]", "[1,3]");
    assert_clean_equiv(&result, Format::Json, "[3]");
}

#[test]
fn json_sequence_identical_edits_merge_once() {
    let result = merge_json("[1,2]", "[1,9,2]", "[1,9,2]");
    assert_clean_equiv(&result, Format::Json, "[1,9,2]");

    let result = merge_json("[1,2,3]", "[1,3]", "[1,3]");
    assert_clean_equiv(&result, Format::Json, "[1,3]");
}

#[test]
fn json_sequence_insert_vs_modify_rules() {
    // An insertion at the boundary of a modified element composes:
    // the insertion lands before the element theirs modified.
    let result = merge_json("[1,2,3]", "[9,1,2,3]", "[10,2,3]");
    assert_clean_equiv(&result, Format::Json, "[9,10,2,3]");

    // An insertion strictly inside a replaced range conflicts, reported
    // at the sequence pointer with the conflicting slices.
    let result = merge_json("[1,2,3]", "[1,9,2,3]", "[10,3]");
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "");
    assert_eq!(conflict.reason, ConflictReason::SequenceOverlap);
    assert_eq!(
        conflict.base,
        Some(PatchValue::Sequence(vec![
            PatchValue::Int(1),
            PatchValue::Int(2)
        ]))
    );
    assert_eq!(
        conflict.ours,
        Some(PatchValue::Sequence(vec![
            PatchValue::Int(1),
            PatchValue::Int(9),
            PatchValue::Int(2)
        ]))
    );
    assert_eq!(
        conflict.theirs,
        Some(PatchValue::Sequence(vec![PatchValue::Int(10)]))
    );
    assert_eq!(result.merged, "[1,9,2,3]");
    assert_conflicts_symmetric(Format::Json, "[1,2,3]", "[1,9,2,3]", "[10,3]");
}

#[test]
fn json_sequence_conflicting_insertions_at_same_position() {
    let result = merge_json("[1,2]", "[1,9,2]", "[1,8,2]");
    assert!(!result.clean);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "");
    assert_eq!(conflict.reason, ConflictReason::SequenceOverlap);
    assert_eq!(conflict.base, Some(PatchValue::Sequence(Vec::new())));
    assert_eq!(
        conflict.ours,
        Some(PatchValue::Sequence(vec![PatchValue::Int(9)]))
    );
    assert_eq!(
        conflict.theirs,
        Some(PatchValue::Sequence(vec![PatchValue::Int(8)]))
    );
    assert_eq!(result.merged, "[1,9,2]");
    assert_conflicts_symmetric(Format::Json, "[1,2]", "[1,9,2]", "[1,8,2]");
}

#[test]
fn json_sequence_delete_vs_modify_conflicts() {
    let result = merge_json("[1,2]", "[2]", "[10,2]");
    assert!(!result.clean);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "");
    assert_eq!(conflict.reason, ConflictReason::SequenceOverlap);
    assert_eq!(
        conflict.base,
        Some(PatchValue::Sequence(vec![PatchValue::Int(1)]))
    );
    assert_eq!(conflict.ours, Some(PatchValue::Sequence(Vec::new())));
    assert_eq!(
        conflict.theirs,
        Some(PatchValue::Sequence(vec![PatchValue::Int(10)]))
    );
    assert_eq!(result.merged, "[2]");
}

#[test]
fn json_sequence_element_conflicts_are_reported_at_element_paths() {
    // Same-length scalar edits recurse element-wise.
    let result = merge_json(
        r#"{"list":[1,2]}"#,
        r#"{"list":[10,2]}"#,
        r#"{"list":[11,2]}"#,
    );
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/list/0");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.base, Some(PatchValue::Int(1)));
    assert_eq!(conflict.ours, Some(PatchValue::Int(10)));
    assert_eq!(conflict.theirs, Some(PatchValue::Int(11)));
    assert_eq!(result.merged, r#"{"list":[10,2]}"#);
    assert_conflicts_symmetric(
        Format::Json,
        r#"{"list":[1,2]}"#,
        r#"{"list":[10,2]}"#,
        r#"{"list":[11,2]}"#,
    );
}

#[test]
fn json_sequence_objects_merge_structurally() {
    let base = r#"[{"id":1,"name":"a","note":"x"}]"#;
    let ours = r#"[{"id":1,"name":"a2","note":"x"}]"#;
    let theirs = r#"[{"id":1,"name":"a","note":"y"}]"#;
    let result = merge_json(base, ours, theirs);
    assert_clean_equiv(
        &result,
        Format::Json,
        r#"[{"id":1,"name":"a2","note":"y"}]"#,
    );

    // A conflicting field inside an element reports the element path
    // followed by the field.
    let ours = r#"[{"id":1,"name":"b","note":"x"}]"#;
    let theirs = r#"[{"id":1,"name":"c","note":"x"}]"#;
    let result = merge_json(base, ours, theirs);
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    assert_eq!(result.conflicts[0].path, "/0/name");
    assert_eq!(result.conflicts[0].reason, ConflictReason::Value);
    assert_eq!(
        result.conflicts[0].ours,
        Some(PatchValue::String("b".to_string()))
    );
    assert_eq!(
        result.conflicts[0].theirs,
        Some(PatchValue::String("c".to_string()))
    );
    assert_eq!(
        result.merged,
        canonical_form(Format::Json, r#"[{"id":1,"name":"b","note":"x"}]"#).unwrap()
    );
    assert_conflicts_symmetric(Format::Json, base, ours, theirs);
}

#[test]
fn json_sequence_lcs_handles_duplicate_values() {
    let result = merge_json(
        r#"["a","b","a"]"#,
        r#"["a","x","b","a"]"#,
        r#"["a","b","a","y"]"#,
    );
    assert_clean_equiv(&result, Format::Json, r#"["a","x","b","a","y"]"#);
}

#[test]
fn json_sequence_region_conflict_paths_address_the_sequence() {
    let base = r#"{"list":[1,2]}"#;
    let ours = r#"{"list":[1]}"#;
    let theirs = r#"{"list":[1,9]}"#;
    let result = merge_json(base, ours, theirs);
    assert!(!result.clean);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/list");
    assert_eq!(conflict.reason, ConflictReason::SequenceOverlap);
    assert_eq!(
        conflict.base,
        Some(PatchValue::Sequence(vec![PatchValue::Int(2)]))
    );
    assert_eq!(conflict.ours, Some(PatchValue::Sequence(Vec::new())));
    assert_eq!(
        conflict.theirs,
        Some(PatchValue::Sequence(vec![PatchValue::Int(9)]))
    );
    assert_eq!(result.merged, r#"{"list":[1]}"#);
    assert_conflicts_symmetric(Format::Json, base, ours, theirs);

    // Conflicting insertions at the end of the same array.
    let result = merge_json(
        r#"{"list":[1,2]}"#,
        r#"{"list":[1,2,3]}"#,
        r#"{"list":[1,2,4]}"#,
    );
    assert!(!result.clean);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/list");
    assert_eq!(conflict.reason, ConflictReason::SequenceOverlap);
    assert_eq!(conflict.base, Some(PatchValue::Sequence(Vec::new())));
    assert_eq!(
        conflict.ours,
        Some(PatchValue::Sequence(vec![PatchValue::Int(3)]))
    );
    assert_eq!(
        conflict.theirs,
        Some(PatchValue::Sequence(vec![PatchValue::Int(4)]))
    );
    assert_eq!(result.merged, r#"{"list":[1,2,3]}"#);
}

#[test]
fn json_sequence_multiple_region_conflicts_keep_base_order() {
    let base = r#"["a","b","c","d","e","f","g"]"#;
    let ours = r#"["a","b","C1","C2","d","e","F1","F2","g"]"#;
    let theirs = r#"["a","b","T1","d","e","T2","T3","T4","g"]"#;
    let result = merge_json(base, ours, theirs);
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 2);
    assert!(result
        .conflicts
        .iter()
        .all(|conflict| conflict.path.is_empty()
            && conflict.reason == ConflictReason::SequenceOverlap));
    assert_eq!(
        result.conflicts[0].base,
        Some(PatchValue::Sequence(vec![PatchValue::String(
            "c".to_string()
        )]))
    );
    assert_eq!(
        result.conflicts[1].base,
        Some(PatchValue::Sequence(vec![PatchValue::String(
            "f".to_string()
        )]))
    );
    assert_eq!(
        result.merged,
        r#"["a","b","C1","C2","d","e","F1","F2","g"]"#
    );
    assert_conflicts_symmetric(Format::Json, base, ours, theirs);
}

// -- YAML -------------------------------------------------------------------

#[test]
fn yaml_non_overlapping_changes_compose() {
    let base = "a: 1\nb:\n  c: 2\n  d: 3\n";
    let ours = "a: 10\nb:\n  c: 20\n  d: 3\n";
    let theirs = "a: 1\nb:\n  c: 2\n  d: 30\n";
    let result = merge_yaml(base, ours, theirs);
    assert_clean_equiv(&result, Format::Yaml, "a: 10\nb:\n  c: 20\n  d: 30\n");
    assert_eq!(result.merged, "---\na: 10\nb:\n  c: 20\n  d: 30\n");
}

#[test]
fn yaml_formatting_comments_and_key_order_are_not_changes() {
    let base = "a: 1\nb: 2\n";
    let ours = "# reordered and commented\nb: 2\na: 1\n";
    let theirs = "a: 1\nb: 3\n";
    let result = merge_yaml(base, ours, theirs);
    assert_clean_equiv(&result, Format::Yaml, "a: 1\nb: 3\n");
    assert_eq!(result.merged, "---\na: 1\nb: 3\n");
}

#[test]
fn yaml_value_conflict_shape() {
    let result = merge_yaml("a: 1\n", "a: 2\n", "a: 3\n");
    assert!(!result.clean);
    assert_eq!(result.merged, "---\na: 2\n");
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "/a");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.base, Some(PatchValue::Int(1)));
    assert_eq!(conflict.ours, Some(PatchValue::Int(2)));
    assert_eq!(conflict.theirs, Some(PatchValue::Int(3)));
    assert_conflicts_symmetric(Format::Yaml, "a: 1\n", "a: 2\n", "a: 3\n");
}

#[test]
fn yaml_non_string_keys_merge_by_key_identity() {
    let base = "1: a\ntwo: b\n";
    let ours = "1: x\ntwo: b\n";
    let theirs = "1: a\ntwo: y\n";
    let result = merge_yaml(base, ours, theirs);
    assert_clean_equiv(&result, Format::Yaml, "1: x\ntwo: y\n");

    // Conflicting edits on an integer key report its pointer spelling.
    let result = merge_yaml("1: a\n", "1: x\n", "1: y\n");
    assert!(!result.clean);
    assert_eq!(result.conflicts[0].path, "/1");
    assert_eq!(result.conflicts[0].reason, ConflictReason::Value);
}

#[test]
fn yaml_int_and_float_stay_distinct_values() {
    // The patch/merge data model compares Int and Float as distinct
    // canonical keys (as the patch layer does), so ours' 1 -> 1.0 is a
    // change and the canonical YAML keeps the float spelling.
    let result = merge_yaml("a: 1\n", "a: 1.0\n", "a: 1\n");
    assert!(result.clean);
    assert_eq!(
        result.merged,
        canonical_form(Format::Yaml, "a: 1.0\n").unwrap()
    );
    assert_ne!(
        result.merged,
        canonical_form(Format::Yaml, "a: 1\n").unwrap()
    );
}

#[test]
fn yaml_colliding_pointer_spelling_is_unrepresentable() {
    let error = merge::merge(
        Format::Yaml,
        "1: a\n\"1\": b\n",
        "1: x\n\"1\": b\n",
        "x: 1\n",
    )
    .unwrap_err();
    match error {
        Error::PatchUnrepresentable(message) => {
            assert!(message.contains("pointer spelling"), "{message}");
        }
        other => panic!("expected PatchUnrepresentable, got {other:?}"),
    }
}

// -- formats, errors, root API ---------------------------------------------

#[test]
fn unsupported_merge_formats_are_refused() {
    for format in [
        Format::Xml,
        Format::Html,
        Format::Html4,
        Format::Html5,
        Format::String,
    ] {
        let error = merge::merge(format, "a", "b", "c").unwrap_err();
        match error {
            Error::UnsupportedMergeFormat(refused) => assert_eq!(refused, format),
            other => panic!("expected UnsupportedMergeFormat, got {other:?}"),
        }
        assert!(
            merge::merge(format, "a", "b", "c")
                .unwrap_err()
                .to_string()
                .contains("Unsupported merge format"),
            "{format}"
        );
    }
}

#[test]
fn malformed_inputs_return_parse_errors() {
    let error = merge::merge(Format::Json, "{", "{}", "{}").unwrap_err();
    assert!(matches!(error, Error::JsonParse(_)), "{error:?}");
    let error = merge::merge(Format::Json, "{}", "[]]", "{}").unwrap_err();
    assert!(matches!(error, Error::JsonParse(_)), "{error:?}");

    let error = merge::merge(Format::Yaml, "a: [1, 2\n", "a: 1\n", "a: 1\n").unwrap_err();
    assert!(
        matches!(error, Error::YamlParse(_) | Error::YamlUnsupported(_)),
        "{error:?}"
    );
}

#[test]
fn root_reexport_merges() {
    let merge_fn: fn(Format, &str, &str, &str) -> canon_rs::Result<canon_rs::merge::MergeResult> =
        canon_rs::merge;
    let result = merge_fn(
        Format::Json,
        r#"{"a":1,"b":2}"#,
        r#"{"a":9,"b":2}"#,
        r#"{"a":1,"b":8}"#,
    )
    .unwrap();
    assert_eq!(result.merged, r#"{"a":9,"b":8}"#);
    assert!(result.clean);

    let conflict = canon_rs::merge::Conflict {
        path: "/x".to_string(),
        base: None,
        ours: Some(PatchValue::Int(1)),
        theirs: Some(PatchValue::Int(2)),
        reason: canon_rs::merge::ConflictReason::AddAdd,
    };
    assert_eq!(conflict.reason.as_str(), "add_add");
    assert_eq!(
        conflict.reason.to_string(),
        "both sides added the same key with different values"
    );
}

// -- seeded property tests --------------------------------------------------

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

fn key_token(key: &PatchValue) -> String {
    match key {
        PatchValue::String(text) => text.clone(),
        other => other.ruby_to_s(),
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

/// Renders a value as JSON with shuffled object key order and irregular
/// whitespace — a formatting-only variant of the same data.
fn render_json_shuffled(value: &PatchValue, rng: &mut Rng) -> String {
    match value {
        PatchValue::Mapping(entries) => {
            let mut order: Vec<usize> = (0..entries.len()).collect();
            for index in (1..order.len()).rev() {
                let swap = rng.below(index + 1);
                order.swap(index, swap);
            }
            let parts: Vec<String> = order
                .iter()
                .map(|&index| {
                    format!(
                        "\"{}\" : {}",
                        key_token(&entries[index].0),
                        render_json_shuffled(&entries[index].1, rng)
                    )
                })
                .collect();
            format!("{{ {} }}", parts.join(" , "))
        }
        PatchValue::Sequence(items) => {
            let parts: Vec<String> = items
                .iter()
                .map(|item| render_json_shuffled(item, rng))
                .collect();
            format!("[ {} ]", parts.join(" , "))
        }
        scalar => scalar.to_json().unwrap(),
    }
}

fn with_field(value: &PatchValue, path: &[&str], replacement: PatchValue) -> PatchValue {
    let PatchValue::Mapping(entries) = value else {
        panic!("with_field expects a mapping");
    };
    let key = PatchValue::String(path[0].to_string());
    let mut out = entries.clone();
    let Some(index) = out.iter().position(|(existing, _)| existing == &key) else {
        panic!("missing path segment {}", path[0]);
    };
    if path.len() == 1 {
        out[index].1 = replacement;
    } else {
        out[index].1 = with_field(&out[index].1, &path[1..], replacement);
    }
    PatchValue::Mapping(out)
}

#[test]
fn property_json_merge_with_itself_is_clean_and_equivalent() {
    let mut rng = Rng::new(20_261_231);
    for _ in 0..150 {
        let base_value = random_json_value(&mut rng, 3);
        let x_value = random_json_value(&mut rng, 3);
        let base = base_value.to_json().unwrap();
        let x = x_value.to_json().unwrap();
        let x_shuffled = render_json_shuffled(&x_value, &mut rng);
        for formatted in [&x, &x_shuffled] {
            let result = merge_json(&base, formatted, formatted);
            assert_clean_equiv(&result, Format::Json, &x);
            assert_eq!(
                result.merged,
                merge_json(&base, &x, &x).merged,
                "formatting variants must yield the same merged bytes"
            );
        }
    }
}

#[test]
fn property_json_unchanged_side_yields_the_other_side() {
    let mut rng = Rng::new(20_261_232);
    for _ in 0..150 {
        let base_value = random_json_value(&mut rng, 3);
        let side_value = random_json_value(&mut rng, 3);
        let base = base_value.to_json().unwrap();
        let base_shuffled = render_json_shuffled(&base_value, &mut rng);
        let other = side_value.to_json().unwrap();

        let result = merge_json(&base, &base, &other);
        assert_clean_equiv(&result, Format::Json, &other);
        let result = merge_json(&base, &other, &base);
        assert_clean_equiv(&result, Format::Json, &other);
        let result = merge_json(&base, &base_shuffled, &other);
        assert_clean_equiv(&result, Format::Json, &other);
    }
}

#[test]
fn property_json_non_overlapping_edits_compose() {
    let mut rng = Rng::new(20_261_233);
    let paths: [&[&str]; 5] = [&["a", "x"], &["a", "y"], &["b", "x"], &["b", "y"], &["c"]];
    for _ in 0..100 {
        let base = PatchValue::Mapping(vec![
            (
                PatchValue::String("a".to_string()),
                PatchValue::Mapping(vec![
                    (PatchValue::String("x".to_string()), PatchValue::Int(1)),
                    (PatchValue::String("y".to_string()), PatchValue::Int(2)),
                ]),
            ),
            (
                PatchValue::String("b".to_string()),
                PatchValue::Mapping(vec![
                    (PatchValue::String("x".to_string()), PatchValue::Int(3)),
                    (PatchValue::String("y".to_string()), PatchValue::Int(4)),
                ]),
            ),
            (PatchValue::String("c".to_string()), PatchValue::Int(5)),
        ]);
        let mut ours = base.clone();
        let mut theirs = base.clone();
        let mut expected = base.clone();
        let mut changed = false;
        for (index, path) in paths.iter().enumerate() {
            let value = PatchValue::Int(100 + (rng.below(100) as i128) + index as i128 * 1000);
            match rng.below(3) {
                0 => {
                    ours = with_field(&ours, path, value.clone());
                    expected = with_field(&expected, path, value);
                    changed = true;
                }
                1 => {
                    theirs = with_field(&theirs, path, value.clone());
                    expected = with_field(&expected, path, value);
                    changed = true;
                }
                _ => {}
            }
        }
        if !changed {
            ours = with_field(&ours, &["a", "x"], PatchValue::Int(999));
            expected = with_field(&expected, &["a", "x"], PatchValue::Int(999));
        }
        let base_text = base.to_json().unwrap();
        let result = merge_json(
            &base_text,
            &ours.to_json().unwrap(),
            &theirs.to_json().unwrap(),
        );
        assert_clean_equiv(&result, Format::Json, &expected.to_json().unwrap());
    }
}

#[test]
fn property_json_conflicting_edits_report_value_conflicts() {
    let mut rng = Rng::new(20_261_234);
    for iteration in 0..100 {
        let base = 1 + rng.below(50) as i128;
        let ours = 100 + rng.below(50) as i128;
        let theirs = 200 + iteration as i128;
        let base_text = format!(r#"{{"outer":{{"key":{base}}}}}"#);
        let ours_text = format!(r#"{{"outer":{{"key":{ours}}}}}"#);
        let theirs_text = format!(r#"{{"outer":{{"key":{theirs}}}}}"#);
        let result = merge_json(&base_text, &ours_text, &theirs_text);
        assert!(!result.clean);
        assert_eq!(result.conflicts.len(), 1);
        let conflict = &result.conflicts[0];
        assert_eq!(conflict.path, "/outer/key");
        assert_eq!(conflict.reason, ConflictReason::Value);
        assert_eq!(conflict.base, Some(PatchValue::Int(base)));
        assert_eq!(conflict.ours, Some(PatchValue::Int(ours)));
        assert_eq!(conflict.theirs, Some(PatchValue::Int(theirs)));
        assert_eq!(
            result.merged,
            canonical_form(Format::Json, &ours_text).unwrap()
        );
        assert_conflicts_symmetric(Format::Json, &base_text, &ours_text, &theirs_text);
    }
}

#[test]
fn property_json_conflicts_are_symmetric_and_merge_is_deterministic() {
    let mut rng = Rng::new(20_261_235);
    for _ in 0..120 {
        let base_value = random_json_value(&mut rng, 2);
        let ours_value = random_json_value(&mut rng, 2);
        let theirs_value = random_json_value(&mut rng, 2);
        let base = base_value.to_json().unwrap();
        let ours = ours_value.to_json().unwrap();
        let theirs = theirs_value.to_json().unwrap();
        assert_conflicts_symmetric(Format::Json, &base, &ours, &theirs);
        let first = merge_json(&base, &ours, &theirs);
        let second = merge_json(&base, &ours, &theirs);
        assert_eq!(first, second, "merge must be deterministic");
        assert_eq!(
            first.merged,
            canonical_form(Format::Json, &first.merged).unwrap()
        );
    }
}

fn random_int_array(rng: &mut Rng) -> String {
    let len = rng.below(9);
    let items: Vec<String> = (0..len).map(|_| rng.below(5).to_string()).collect();
    format!("[{}]", items.join(","))
}

#[test]
fn property_json_random_arrays_are_symmetric_and_deterministic() {
    let mut rng = Rng::new(20_261_237);
    for _ in 0..300 {
        let base = random_int_array(&mut rng);
        let ours = random_int_array(&mut rng);
        let theirs = random_int_array(&mut rng);
        assert_conflicts_symmetric(Format::Json, &base, &ours, &theirs);
        let first = merge_json(&base, &ours, &theirs);
        let second = merge_json(&base, &ours, &theirs);
        assert_eq!(first, second);
        assert_eq!(
            first.merged,
            canonical_form(Format::Json, &first.merged).unwrap()
        );
        let result = merge_json(&base, &ours, &ours);
        assert_clean_equiv(&result, Format::Json, &ours);
        let result = merge_json(&base, &base, &theirs);
        assert_clean_equiv(&result, Format::Json, &theirs);
    }
}

// -- YAML seeded properties -------------------------------------------------

fn random_yaml_scalar(rng: &mut Rng) -> PatchValue {
    match rng.below(3) {
        0 => PatchValue::Bool(rng.below(2) == 0),
        1 => PatchValue::Int(rng.below(50) as i128),
        _ => PatchValue::String(["alpha", "beta", "gamma", "delta"][rng.below(4)].to_string()),
    }
}

fn random_yaml_value(rng: &mut Rng) -> PatchValue {
    let keys = ["a", "b", "c", "d", "e"];
    let count = 1 + rng.below(4);
    let mut chosen: Vec<&str> = Vec::new();
    while chosen.len() < count {
        let key = keys[rng.below(keys.len())];
        if !chosen.contains(&key) {
            chosen.push(key);
        }
    }
    let entries: Vec<(PatchValue, PatchValue)> = chosen
        .into_iter()
        .map(|key| {
            let value = match rng.below(3) {
                0 => random_yaml_scalar(rng),
                1 => {
                    let len = rng.below(3);
                    PatchValue::Sequence((0..len).map(|_| random_yaml_scalar(rng)).collect())
                }
                _ => {
                    let inner_keys = ["x", "y", "z"];
                    let mut inner_chosen: Vec<&str> = Vec::new();
                    let inner_count = rng.below(3);
                    while inner_chosen.len() < inner_count {
                        let inner = inner_keys[rng.below(inner_keys.len())];
                        if !inner_chosen.contains(&inner) {
                            inner_chosen.push(inner);
                        }
                    }
                    PatchValue::Mapping(
                        inner_chosen
                            .into_iter()
                            .map(|inner| {
                                (
                                    PatchValue::String(inner.to_string()),
                                    random_yaml_scalar(rng),
                                )
                            })
                            .collect(),
                    )
                }
            };
            (PatchValue::String(key.to_string()), value)
        })
        .collect();
    PatchValue::Mapping(entries)
}

fn render_yaml_scalar(value: &PatchValue) -> String {
    match value {
        PatchValue::Bool(flag) => flag.to_string(),
        PatchValue::Int(number) => number.to_string(),
        PatchValue::String(text) => text.clone(),
        other => panic!("unexpected YAML scalar {other:?}"),
    }
}

fn render_yaml(value: &PatchValue) -> String {
    let PatchValue::Mapping(entries) = value else {
        panic!("render_yaml expects a mapping");
    };
    let mut out = String::new();
    for (key, item) in entries {
        let key = key_token(key);
        match item {
            PatchValue::Mapping(inner) => {
                if inner.is_empty() {
                    out.push_str(&format!("{key}: {{}}\n"));
                } else {
                    out.push_str(&format!("{key}:\n"));
                    for (inner_key, inner_value) in inner {
                        out.push_str(&format!(
                            "  {}: {}\n",
                            key_token(inner_key),
                            render_yaml_scalar(inner_value)
                        ));
                    }
                }
            }
            PatchValue::Sequence(items) => {
                if items.is_empty() {
                    out.push_str(&format!("{key}: []\n"));
                } else {
                    out.push_str(&format!("{key}:\n"));
                    for inner in items {
                        out.push_str(&format!("  - {}\n", render_yaml_scalar(inner)));
                    }
                }
            }
            scalar => out.push_str(&format!("{key}: {}\n", render_yaml_scalar(scalar))),
        }
    }
    out
}

fn render_yaml_shuffled(value: &PatchValue, rng: &mut Rng) -> String {
    let PatchValue::Mapping(entries) = value else {
        panic!("render_yaml_shuffled expects a mapping");
    };
    let mut order: Vec<usize> = (0..entries.len()).collect();
    for index in (1..order.len()).rev() {
        let swap = rng.below(index + 1);
        order.swap(index, swap);
    }
    let shuffled: Vec<(PatchValue, PatchValue)> = order
        .into_iter()
        .map(|index| entries[index].clone())
        .collect();
    format!(
        "# formatting variant\n{}",
        render_yaml(&PatchValue::Mapping(shuffled))
    )
}

#[test]
fn property_yaml_merge_properties() {
    let mut rng = Rng::new(20_261_236);
    for _ in 0..120 {
        let base_value = random_yaml_value(&mut rng);
        let x_value = random_yaml_value(&mut rng);
        let y_value = random_yaml_value(&mut rng);
        let base = render_yaml(&base_value);
        let base_shuffled = render_yaml_shuffled(&base_value, &mut rng);
        let x = render_yaml(&x_value);
        let x_shuffled = render_yaml_shuffled(&x_value, &mut rng);
        let y = render_yaml(&y_value);

        // merge(base, x, x) is clean and equivalent to x (even when one
        // side is formatted differently).
        let result = merge_yaml(&base, &x, &x);
        assert_clean_equiv(&result, Format::Yaml, &x);
        let result = merge_yaml(&base, &x, &x_shuffled);
        assert_clean_equiv(&result, Format::Yaml, &x);

        // merge(base, base, theirs) and merge(base, ours, base).
        let result = merge_yaml(&base, &base, &y);
        assert_clean_equiv(&result, Format::Yaml, &y);
        let result = merge_yaml(&base, &x, &base);
        assert_clean_equiv(&result, Format::Yaml, &x);
        let result = merge_yaml(&base, &base_shuffled, &y);
        assert_clean_equiv(&result, Format::Yaml, &y);

        // Determinism and conflict symmetry.
        assert_conflicts_symmetric(Format::Yaml, &base, &x, &y);
        let first = merge_yaml(&base, &x, &y);
        let second = merge_yaml(&base, &x, &y);
        assert_eq!(first, second);
    }
}
