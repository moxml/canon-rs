//! Semantic tree diff tests: Ruby 0.3.149 corpus parity, keyed
//! matching, moves/renames, duplicate subtrees and MB-scale
//! near-linear performance.

use canon_rs::{
    semantic_diff, semantic_diff_with_options, Format, OperationType, Profile, SemanticDiffOptions,
};
use serde_json::Value;

#[test]
fn semantic_diff_smoke_api() {
    let result = semantic_diff(
        Format::Xml,
        "<root><child>old</child></root>",
        "<root><child>new</child></root>",
    )
    .expect("diff runs");
    assert!(!result.equivalent);
    assert_eq!(result.operations.len(), 1);
    assert_eq!(result.operations[0].kind, OperationType::Update);
    assert_eq!(result.differences[0].dimension, "text_content");
    assert_eq!(
        result.differences[0].path.as_deref(),
        Some("/root[0]/child[0]/child/text()[0]")
    );
    assert!(result
        .summary()
        .starts_with("Not equivalent: Text content changed:"));
    assert_eq!(
        result.statistics.phases_executed,
        vec!["hash_matching", "similarity_matching", "propagation"]
    );
}

// ---------------------------------------------------------------------------
// Keyed matching (`match_by`)
// ---------------------------------------------------------------------------

#[test]
fn keyed_xml_list_insert_has_no_positional_cascade() {
    let a = r#"<root><item id="a">one</item><item id="c">three</item></root>"#;
    let b =
        r#"<root><item id="a">one</item><item id="b">two</item><item id="c">three</item></root>"#;
    let options = SemanticDiffOptions::default().with_match_by(Format::Xml, "@id");
    let result = semantic_diff_with_options(Format::Xml, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    assert_eq!(result.operations.len(), 1, "one insert, no cascade");
    let operation = &result.operations[0];
    assert_eq!(operation.kind, OperationType::Insert);
    let node = operation.node.as_ref().expect("insert node");
    assert_eq!(node.label, "item");
    assert_eq!(node.attributes, vec![("id".to_string(), "b".to_string())]);
    assert_eq!(node.path, "/root/item[2]");
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].dimension, "element_structure");
    assert_eq!(
        result.differences[0].path.as_deref(),
        Some("/root[0]/item[1]")
    );
    // Root + item a + item c + their two texts.
    assert_eq!(result.statistics.total_matches, 5);
}

#[test]
fn keyed_xml_reorder_reports_moves() {
    let a =
        r#"<root><item id="a">one</item><item id="b">two</item><item id="c">three</item></root>"#;
    let b =
        r#"<root><item id="c">three</item><item id="a">one</item><item id="b">two</item></root>"#;
    let options = SemanticDiffOptions::default().with_match_by(Format::Xml, "id");
    let result = semantic_diff_with_options(Format::Xml, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    let moves: Vec<_> = result.operations_of(OperationType::Move).collect();
    assert_eq!(moves.len(), 1);
    let move_op = moves[0];
    assert_eq!(move_op.old_position, Some(2));
    assert_eq!(move_op.new_position, Some(0));
    assert_eq!(move_op.old_path.as_deref(), Some("/root/item[3]"));
    assert_eq!(move_op.new_path.as_deref(), Some("/root/item[1]"));
    assert_eq!(
        move_op.node1.as_ref().expect("node1").attributes,
        vec![("id".to_string(), "c".to_string())]
    );
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].dimension, "element_position");
    assert!(result.differences[0].normative);
    // `MetadataEnricher` prefers the first-side tree node path.
    assert_eq!(
        result.differences[0].path.as_deref(),
        Some("/root[0]/item[2]")
    );
    assert_eq!(result.statistics.total_matches, 7);
}

#[test]
fn keyed_xml_delete_is_one_operation() {
    let a =
        r#"<root><item id="a">one</item><item id="b">two</item><item id="c">three</item></root>"#;
    let b = r#"<root><item id="a">one</item><item id="c">three</item></root>"#;
    let options = SemanticDiffOptions::default().with_match_by(Format::Xml, "@id");
    let result = semantic_diff_with_options(Format::Xml, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    assert_eq!(result.operations.len(), 1);
    assert_eq!(result.operations[0].kind, OperationType::Delete);
    assert_eq!(
        result.operations[0].node.as_ref().expect("node").path,
        "/root/item[2]"
    );
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].dimension, "element_structure");
}

#[test]
fn keyed_json_array_insert_has_no_positional_cascade() {
    let a = r#"{"items":[{"id":"a","v":1},{"id":"c","v":3}]}"#;
    let b = r#"{"items":[{"id":"a","v":1},{"id":"b","v":2},{"id":"c","v":3}]}"#;
    let options = SemanticDiffOptions::default().with_match_by(Format::Json, "id");
    let result = semantic_diff_with_options(Format::Json, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    assert_eq!(result.operations.len(), 1);
    let operation = &result.operations[0];
    assert_eq!(operation.kind, OperationType::Insert);
    let node = operation.node.as_ref().expect("insert node");
    assert_eq!(node.label, "object");
    assert_eq!(node.path, "/object/array[1]/object[2]");
    assert_eq!(
        operation.content.as_deref(),
        Some(r#"<object> [key="1"] (2 children)"#)
    );
    assert_eq!(result.differences.len(), 1);
    assert_eq!(
        result.differences[0].path.as_deref(),
        Some("/object[0]/array[0]/object[1]")
    );
    assert_eq!(result.statistics.keyed_matches, 3);
    assert_eq!(result.statistics.total_matches, 8);
}

#[test]
fn keyed_json_array_reorder_reports_moves() {
    let a = r#"{"items":[{"id":"a","v":1},{"id":"b","v":2},{"id":"c","v":3}]}"#;
    let b = r#"{"items":[{"id":"c","v":3},{"id":"a","v":1},{"id":"b","v":2}]}"#;
    let options = SemanticDiffOptions::default().with_match_by(Format::Json, "id");
    let result = semantic_diff_with_options(Format::Json, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    let moves: Vec<_> = result.operations_of(OperationType::Move).collect();
    assert_eq!(moves.len(), 1);
    let move_op = moves[0];
    assert_eq!(
        move_op.old_path.as_deref(),
        Some("/object/array[1]/object[3]")
    );
    assert_eq!(
        move_op.new_path.as_deref(),
        Some("/object/array[1]/object[1]")
    );
    assert_eq!(move_op.old_position, Some(2));
    assert_eq!(move_op.new_position, Some(0));
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].dimension, "element_position");
    // JSON has no configured element_position dimension, so the move
    // stays normative (Ruby `behavior_for` returns nil).
    assert!(result.differences[0].normative);
    assert_eq!(result.statistics.total_matches, 11);
}

#[test]
fn keyed_json_nested_field_path() {
    let a = r#"{"items":[{"metadata":{"name":"a"},"v":1},{"metadata":{"name":"b"},"v":2}]}"#;
    let b = r#"{"items":[{"metadata":{"name":"b"},"v":2},{"metadata":{"name":"a"},"v":1}]}"#;
    let options = SemanticDiffOptions::default().with_match_by(Format::Json, "metadata.name");
    let result = semantic_diff_with_options(Format::Json, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    assert_eq!(result.operations_of(OperationType::Move).count(), 1);
    assert_eq!(result.operations_of(OperationType::Insert).count(), 0);
    assert_eq!(result.operations_of(OperationType::Delete).count(), 0);
    assert_eq!(result.operations_of(OperationType::Update).count(), 0);
}

// ---------------------------------------------------------------------------
// Moves by hash identity and rename detection (opt-in)
// ---------------------------------------------------------------------------

#[test]
fn hash_identity_move_matching_reports_cross_parent_move() {
    let a = "<root><a><x><leaf>v</leaf></x><keep1>k1</keep1></a><b><keep2>k2</keep2></b></root>";
    let b = "<root><a><keep1>k1</keep1></a><b><keep2>k2</keep2><x><leaf>v</leaf></x></b></root>";
    // Default Ruby-compatible behaviour: the moved subtree is deleted
    // from `<a>` and inserted under `<b>`.
    let default_result = semantic_diff(Format::Xml, a, b).expect("default semantic diff runs");
    assert!(!default_result.equivalent);
    assert_eq!(default_result.operations_of(OperationType::Move).count(), 0);
    assert_eq!(
        default_result.operations_of(OperationType::Insert).count(),
        1
    );
    assert_eq!(
        default_result.operations_of(OperationType::Delete).count(),
        1
    );
    assert_eq!(default_result.operations.len(), 2);

    let options = SemanticDiffOptions::default().with_move_matching(true);
    let result = semantic_diff_with_options(Format::Xml, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    let moves: Vec<_> = result.operations_of(OperationType::Move).collect();
    assert_eq!(moves.len(), 1);
    let move_op = moves[0];
    assert_eq!(move_op.old_path.as_deref(), Some("/root/a[1]/x[1]"));
    assert_eq!(move_op.new_path.as_deref(), Some("/root/b[1]/x[1]"));
    assert_eq!(move_op.old_position, Some(0));
    assert_eq!(move_op.new_position, Some(1));
    assert_eq!(result.operations.len(), 1, "no insert/delete noise");
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].dimension, "element_position");
    assert!(result.differences[0].normative);
}

#[test]
fn rename_detection_reports_label_update() {
    let a = "<root><a>1</a><para>shared text here</para></root>";
    let b = "<root><a>1</a><section>shared text here</section></root>";
    // Default: Ruby reports delete+insert for a renamed child.
    let default_result = semantic_diff(Format::Xml, a, b).expect("default diff runs");
    assert!(!default_result.equivalent);
    assert_eq!(
        default_result.operations_of(OperationType::Update).count(),
        0
    );
    assert_eq!(
        default_result.operations_of(OperationType::Insert).count(),
        1
    );
    assert_eq!(
        default_result.operations_of(OperationType::Delete).count(),
        1
    );

    let options = SemanticDiffOptions::default().with_rename_detection(true);
    let result = semantic_diff_with_options(Format::Xml, a, b, &options).expect("diff runs");
    assert!(!result.equivalent);
    let updates: Vec<_> = result.operations_of(OperationType::Update).collect();
    assert_eq!(updates.len(), 1);
    let update = updates[0];
    assert_eq!(
        update
            .changes
            .as_ref()
            .expect("changes")
            .label
            .as_ref()
            .expect("label change"),
        &canon_rs::LabelChange {
            old: "para".to_string(),
            new: "section".to_string(),
        }
    );
    assert_eq!(update.node1.as_ref().expect("node1").label, "para");
    assert_eq!(update.node2.as_ref().expect("node2").label, "section");
    assert_eq!(result.operations.len(), 1, "no stray text insert/delete");
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].dimension, "element_structure");
    assert_eq!(
        result.differences[0].reason,
        "Element name changed: <para> → <section>"
    );
    assert_eq!(
        result.differences[0].serialized_before.as_deref(),
        Some("<para>shared text here</para>")
    );
    assert_eq!(
        result.differences[0].serialized_after.as_deref(),
        Some("<section>shared text here</section>")
    );
}

// ---------------------------------------------------------------------------
// Duplicate subtrees
// ---------------------------------------------------------------------------

#[test]
fn duplicate_subtrees_align_by_content_and_report_one_update() {
    let a = "<root><i><v>1</v></i><i><v>1</v></i><i><v>2</v></i></root>";
    let b = "<root><i><v>1</v></i><i><v>1</v></i><i><v>3</v></i></root>";
    let result = semantic_diff(Format::Xml, a, b).expect("diff runs");
    assert!(!result.equivalent);
    assert_eq!(result.operations.len(), 1);
    assert_eq!(result.operations[0].kind, OperationType::Update);
    assert_eq!(
        result.operations[0].changes.as_ref().unwrap().value,
        Some(canon_rs::ValueChange {
            old: Some("2".to_string()),
            new: Some("3".to_string()),
        })
    );
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.differences[0].dimension, "text_content");
    // All 10 nodes pair up (the identical duplicate subtrees swap).
    assert_eq!(result.statistics.total_matches, 10);
}

#[test]
fn identical_duplicate_subtrees_are_equivalent() {
    let doc = "<root><i><v>1</v></i><i><v>1</v></i><i><v>2</v></i></root>";
    let result = semantic_diff(Format::Xml, doc, doc).expect("diff runs");
    assert!(result.equivalent);
    assert!(result.operations.is_empty());
    assert_eq!(result.statistics.total_matches, 10);
}

// ---------------------------------------------------------------------------
// JSON shape and options
// ---------------------------------------------------------------------------

#[test]
fn semantic_diff_json_shape_matches_contract() {
    let json = canon_rs::semantic_diff_json(Format::Json, r#"{"a":1,"b":2}"#, r#"{"a":1,"b":3}"#)
        .expect("json diff runs");
    let value: Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(value["format"], "json");
    assert_eq!(value["algorithm"], "semantic");
    assert_eq!(value["profile"], "default");
    assert_eq!(value["equivalent"], false);
    assert!(value["summary"]
        .as_str()
        .unwrap()
        .starts_with("Not equivalent: Text content changed:"));
    let difference = &value["differences"][0];
    for key in [
        "path",
        "dimension",
        "reason",
        "normative",
        "serialized_before",
        "serialized_after",
        "attributes_before",
        "attributes_after",
    ] {
        assert!(difference.get(key).is_some(), "difference.{key} present");
    }
    assert_eq!(difference["dimension"], "text_content");
    assert_eq!(difference["path"], "/object[0]/value[1]");
    assert_eq!(difference["serialized_before"], "");
    assert_eq!(difference["serialized_after"], "");
    assert_eq!(value["operations"][0]["type"], "update");
    assert_eq!(value["operations"][0]["path"], "/object/value[2]");
    assert_eq!(value["operations"][0]["changes"]["value"]["old"], "2");
    assert_eq!(value["operations"][0]["changes"]["value"]["new"], "3");
    for key in [
        "tree1_nodes",
        "tree2_nodes",
        "hash_matches",
        "similarity_matches",
        "propagation_matches",
        "total_matches",
        "match_ratio_tree1",
        "match_ratio_tree2",
        "phases_executed",
    ] {
        assert!(value["statistics"].get(key).is_some(), "statistics.{key}");
    }
    assert!(value["matches"].is_array());
    let matches = value["matches"].as_array().unwrap();
    assert!(matches
        .iter()
        .any(|entry| entry["a"] == "/object" && entry["b"] == "/object"));
    assert_eq!(value["matcher"]["keyed_matches"], 0);
}

#[test]
fn semantic_diff_unsupported_profiles_and_string_format() {
    let error = semantic_diff_with_options(
        Format::Json,
        "{}",
        "{}",
        &SemanticDiffOptions::with_profile(Profile::Rendered),
    )
    .expect_err("JSON has no rendered profile");
    assert!(matches!(error, canon_rs::Error::UnsupportedProfile { .. }));
    let error = semantic_diff(Format::String, "a", "a").expect_err("string has no tree");
    assert!(matches!(error, canon_rs::Error::UnsupportedFormat(_)));
}

#[test]
fn semantic_diff_node_count_limit() {
    let doc = "<root><a>1</a></root>";
    let mut options = SemanticDiffOptions {
        max_node_count: 2,
        ..SemanticDiffOptions::default()
    };
    let error = semantic_diff_with_options(Format::Xml, doc, doc, &options)
        .expect_err("node limit exceeded");
    assert!(matches!(
        error,
        canon_rs::Error::SizeLimitExceeded {
            actual: 3,
            limit: 2,
            ..
        }
    ));
    options.max_node_count = 0;
    assert!(semantic_diff_with_options(Format::Xml, doc, doc, &options).is_ok());
}

// ---------------------------------------------------------------------------
// MB-scale performance sanity (near-linear matcher)
// ---------------------------------------------------------------------------

#[test]
fn duplicate_anchor_matching_is_near_linear() {
    // Thousands of identical subtrees put every candidate in one
    // signature bucket; the anchor index must pair them without the
    // quadratic per-candidate scan.
    let count = 5000;
    let mut doc = String::from("<root>");
    for _ in 0..count {
        doc.push_str("<i><v>1</v></i>");
    }
    doc.push_str("</root>");
    let start = std::time::Instant::now();
    let result = semantic_diff(Format::Xml, &doc, &doc).expect("diff runs");
    let elapsed = start.elapsed();
    assert!(result.equivalent);
    assert_eq!(result.statistics.total_matches, count * 3 + 1);
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "duplicate anchor matching took {elapsed:?}"
    );
}

#[test]
fn mb_scale_semantic_diff_is_near_linear() {
    let count = 5_000usize;
    let padding = "x".repeat(160);
    let mut a = String::from("<root><meta><version>1</version></meta>");
    let mut b = String::from("<root><meta><version>2</version></meta>");
    for index in 0..count {
        a.push_str(&format!(
            "<item id=\"i{index}\"><name>Item {index} {padding}</name></item>"
        ));
        if index % 15 == 0 {
            // Changed value: exercises the similarity path on a group
            // large enough for the inverted-index probe.
            b.push_str(&format!(
                "<item id=\"i{index}\"><name>Changed {index} {padding}</name></item>"
            ));
        } else {
            b.push_str(&format!(
                "<item id=\"i{index}\"><name>Item {index} {padding}</name></item>"
            ));
        }
    }
    // Insert a few new items and drop one existing item.
    a.push_str("<item id=\"removed\"><name>Removed</name></item>");
    for extra in 0..10 {
        b.push_str(&format!(
            "<item id=\"new{extra}\"><name>New {extra}</name></item>"
        ));
    }
    a.push_str("</root>");
    b.push_str("</root>");
    assert!(a.len() > 1_000_000, "fixture is MB-scale ({})", a.len());

    let start = std::time::Instant::now();
    let result = semantic_diff_with_options(
        Format::Xml,
        &a,
        &b,
        &SemanticDiffOptions {
            max_node_count: 0,
            ..SemanticDiffOptions::default()
        },
    )
    .expect("MB semantic diff runs");
    let elapsed = start.elapsed();
    assert!(!result.equivalent);
    assert!(result.operations_of(OperationType::Update).count() >= 1);
    assert!(result.operations_of(OperationType::Insert).count() >= 10);
    assert!(result.operations_of(OperationType::Delete).count() >= 1);
    assert!(
        elapsed < std::time::Duration::from_secs(60),
        "1 MB semantic diff took {elapsed:?}"
    );
    // The unchanged bulk matches by exact anchors (no exponential or
    // quadratic blow-up in the match set); the changed values go
    // through the large-group similarity probe.
    assert!(result.statistics.total_matches > 10_000);
    assert!(result.statistics.similarity_matches > 0);
    assert_eq!(result.differences.len(), result.operations.len());
}
