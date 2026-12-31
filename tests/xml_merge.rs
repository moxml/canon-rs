//! XML and HTML structural three-way merge (moxml/canon-rs#41,
//! moxml/canon#478): clean merges, the four conflict reasons, identity
//! alignment, selector paths, canonical output, symmetry and seeded
//! property invariants.

use canon_rs::merge::{self, ConflictReason, MergeOptions, MergeResult};
use canon_rs::{
    canonical_form, canonical_form_with, equivalent_with_profile, CanonicalizeOptions, Error,
    Format, PatchValue, Profile,
};

fn merge_xml(base: &str, ours: &str, theirs: &str) -> MergeResult {
    merge::merge(Format::Xml, base, ours, theirs).unwrap()
}

fn merge_html(base: &str, ours: &str, theirs: &str) -> MergeResult {
    merge::merge(Format::Html, base, ours, theirs).unwrap()
}

fn xml_canonical(input: &str) -> String {
    canonical_form_with(Format::Xml, input, &CanonicalizeOptions::with_comments()).unwrap()
}

fn assert_clean_xml(result: &MergeResult, expected: &str) {
    assert!(
        result.clean,
        "expected a clean merge, got conflicts: {:?}",
        result.conflicts
    );
    assert!(result.conflicts.is_empty());
    assert_eq!(
        result.merged,
        xml_canonical(&result.merged),
        "merged XML must already be canonical"
    );
    assert_eq!(
        result.merged,
        xml_canonical(expected),
        "merged XML differs from the canonical expected document"
    );
}

fn assert_clean_html(result: &MergeResult, expected: &str) {
    assert!(
        result.clean,
        "expected a clean merge, got conflicts: {:?}",
        result.conflicts
    );
    assert!(result.conflicts.is_empty());
    assert_eq!(
        result.merged,
        canonical_form(Format::Html, &result.merged).unwrap(),
        "merged HTML must already be canonical"
    );
    assert_eq!(
        result.merged,
        canonical_form(Format::Html, expected).unwrap(),
        "merged HTML differs from the canonical expected document"
    );
}

fn assert_conflicts_symmetric(format: Format, base: &str, ours: &str, theirs: &str) -> MergeResult {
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
    forward
}

fn string(value: &str) -> PatchValue {
    PatchValue::String(value.to_string())
}

// -- XML clean merges ------------------------------------------------------

#[test]
fn xml_disjoint_element_edits_compose() {
    let result = merge_xml(
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a>10</a><b>2</b></doc>",
        "<doc><a>1</a><b>20</b></doc>",
    );
    assert_clean_xml(&result, "<doc><a>10</a><b>20</b></doc>");
    assert_conflicts_symmetric(
        Format::Xml,
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a>10</a><b>2</b></doc>",
        "<doc><a>1</a><b>20</b></doc>",
    );
}

#[test]
fn xml_disjoint_attribute_edits_compose() {
    let result = merge_xml(
        r#"<doc><item id="a" x="1" y="2">t</item></doc>"#,
        r#"<doc><item id="a" x="10" y="2">t</item></doc>"#,
        r#"<doc><item id="a" x="1" y="20">t</item></doc>"#,
    );
    assert_clean_xml(&result, r#"<doc><item id="a" x="10" y="20">t</item></doc>"#);
}

#[test]
fn xml_one_sided_change_and_identical_change_apply() {
    // One side unchanged: the other side wins, including deletions.
    let result = merge_xml(
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a>1</a></doc>",
    );
    assert_clean_xml(&result, "<doc><a>1</a></doc>");

    let result = merge_xml(
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a/>text<b>2</b></doc>",
    );
    assert_clean_xml(&result, "<doc><a></a>text<b>2</b></doc>");

    // Identical edits merge once.
    let result = merge_xml(
        "<doc><a>1</a><b>2</b></doc>",
        "<doc><a>9</a><b>2</b></doc>",
        "<doc><a>9</a><b>2</b></doc>",
    );
    assert_clean_xml(&result, "<doc><a>9</a><b>2</b></doc>");
}

#[test]
fn xml_reformatting_attribute_order_and_entity_spelling_are_not_changes() {
    let base = r#"<doc><item a="1" b="2">x &amp; y</item></doc>"#;
    let ours = "<doc>\n  <item b='2' a='1'>x &#38; y</item>\n</doc>\n";
    let theirs = r#"<doc><item a="1" b="2">changed</item></doc>"#;
    let result = merge_xml(base, ours, theirs);
    assert_clean_xml(&result, r#"<doc><item a="1" b="2">changed</item></doc>"#);
    assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
}

#[test]
fn xml_prefix_only_differences_are_not_changes() {
    let base = r#"<doc xmlns:p="urn:x"><p:a>1</p:a><p:b>2</p:b></doc>"#;
    let ours = r#"<doc xmlns:q="urn:x"><q:a>10</q:a><q:b>2</q:b></doc>"#;
    let theirs = r#"<doc xmlns:p="urn:x"><p:a>1</p:a><p:b>20</p:b></doc>"#;
    let result = merge_xml(base, ours, theirs);
    assert!(
        result.clean,
        "prefix-only change must not conflict: {:?}",
        result.conflicts
    );
    assert_eq!(result.merged, xml_canonical(&result.merged));
    assert!(
        equivalent_with_profile(
            Format::Xml,
            &result.merged,
            r#"<doc xmlns:p="urn:x"><p:a>10</p:a><p:b>20</p:b></doc>"#,
            Profile::SpecFriendly,
        )
        .unwrap(),
        "merged {:?} is not spec-friendly equivalent to the composed document",
        result.merged
    );
    assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
}

#[test]
fn xml_comments_survive_a_clean_merge() {
    let result = merge_xml(
        "<doc><!-- keep --><a>1</a></doc>",
        "<doc><!-- keep --><a>10</a></doc>",
        "<doc><!-- keep --><a>1</a></doc>",
    );
    assert_clean_xml(&result, "<doc><!-- keep --><a>10</a></doc>");
    assert!(result.merged.contains("<!-- keep -->"));
}

// -- XML conflicts ---------------------------------------------------------

#[test]
fn xml_value_conflicts_report_selectors_and_keep_ours() {
    let attr = assert_conflicts_symmetric(
        Format::Xml,
        r#"<doc><a x="1">old</a></doc>"#,
        r#"<doc><a x="2">old</a></doc>"#,
        r#"<doc><a x="3">old</a></doc>"#,
    );
    assert!(!attr.clean);
    assert_eq!(attr.merged, xml_canonical(r#"<doc><a x="2">old</a></doc>"#));
    assert_eq!(attr.conflicts.len(), 1);
    let conflict = &attr.conflicts[0];
    assert_eq!(conflict.path, "doc/a/@x");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.base, Some(string("1")));
    assert_eq!(conflict.ours, Some(string("2")));
    assert_eq!(conflict.theirs, Some(string("3")));

    let text = assert_conflicts_symmetric(
        Format::Xml,
        "<doc><a>old</a></doc>",
        "<doc><a>ours</a></doc>",
        "<doc><a>theirs</a></doc>",
    );
    assert!(!text.clean);
    assert_eq!(text.merged, xml_canonical("<doc><a>ours</a></doc>"));
    assert_eq!(text.conflicts.len(), 1);
    let conflict = &text.conflicts[0];
    assert_eq!(conflict.path, "doc/a/text()[1]");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.base, Some(string("old")));
    assert_eq!(conflict.ours, Some(string("ours")));
    assert_eq!(conflict.theirs, Some(string("theirs")));

    // Element renamed differently on both sides.
    let renamed = assert_conflicts_symmetric(
        Format::Xml,
        "<doc><a>1</a></doc>",
        "<doc><x>1</x></doc>",
        "<doc><y>1</y></doc>",
    );
    assert!(!renamed.clean);
    assert_eq!(renamed.conflicts[0].path, "doc/a");
    assert_eq!(renamed.conflicts[0].reason, ConflictReason::Value);
    assert_eq!(renamed.merged, xml_canonical("<doc><x>1</x></doc>"));
}

#[test]
fn xml_add_add_attribute_conflict() {
    let result = assert_conflicts_symmetric(
        Format::Xml,
        "<doc><a/></doc>",
        r#"<doc><a x="1"/></doc>"#,
        r#"<doc><a x="2"/></doc>"#,
    );
    assert!(!result.clean);
    assert_eq!(result.merged, xml_canonical(r#"<doc><a x="1"></a></doc>"#));
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/a/@x");
    assert_eq!(conflict.reason, ConflictReason::AddAdd);
    assert_eq!(conflict.base, None);
    assert_eq!(conflict.ours, Some(string("1")));
    assert_eq!(conflict.theirs, Some(string("2")));

    // Identical additions merge cleanly.
    let clean = merge_xml(
        "<doc><a/></doc>",
        r#"<doc><a x="1"/></doc>"#,
        r#"<doc><a x="1"/></doc>"#,
    );
    assert_clean_xml(&clean, r#"<doc><a x="1"></a></doc>"#);
}

#[test]
fn xml_add_add_identity_keyed_element_conflict() {
    let base = r#"<doc><item xml:id="a">1</item></doc>"#;
    let ours = r#"<doc><item xml:id="a">1</item><item xml:id="b">ours</item></doc>"#;
    let theirs = r#"<doc><item xml:id="a">1</item><item xml:id="b">theirs</item></doc>"#;
    let result = assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
    assert!(!result.clean);
    assert_eq!(result.merged, xml_canonical(ours));
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/item[2]");
    assert_eq!(conflict.reason, ConflictReason::AddAdd);
    assert_eq!(conflict.base, None);
    assert_eq!(
        conflict.ours,
        Some(string(r#"<item xml:id="b">ours</item>"#))
    );
    assert_eq!(
        conflict.theirs,
        Some(string(r#"<item xml:id="b">theirs</item>"#))
    );

    // Distinct identities added at the same position compose cleanly.
    let clean = merge_xml(
        base,
        r#"<doc><item xml:id="a">1</item><item xml:id="ours">o</item></doc>"#,
        r#"<doc><item xml:id="a">1</item><item xml:id="theirs">t</item></doc>"#,
    );
    assert!(
        clean.clean,
        "distinct added identities compose: {:?}",
        clean.conflicts
    );
    assert!(clean.merged.contains(r#"<item xml:id="ours">o</item>"#));
    assert!(clean.merged.contains(r#"<item xml:id="theirs">t</item>"#));
}

#[test]
fn xml_modify_delete_attribute_conflict_both_directions() {
    // Theirs deletes, ours modifies: conflict, ours modification kept.
    let result = assert_conflicts_symmetric(
        Format::Xml,
        r#"<doc><a x="1"/></doc>"#,
        r#"<doc><a x="2"/></doc>"#,
        "<doc><a/></doc>",
    );
    assert!(!result.clean);
    assert_eq!(result.merged, xml_canonical(r#"<doc><a x="2"></a></doc>"#));
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/a/@x");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.base, Some(string("1")));
    assert_eq!(conflict.ours, Some(string("2")));
    assert_eq!(conflict.theirs, None);

    // Ours deletes, theirs modifies: conflict, ours deletion kept.
    let result = assert_conflicts_symmetric(
        Format::Xml,
        r#"<doc><a x="1"/></doc>"#,
        "<doc><a/></doc>",
        r#"<doc><a x="2"/></doc>"#,
    );
    assert!(!result.clean);
    assert_eq!(result.merged, xml_canonical("<doc><a></a></doc>"));
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/a/@x");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.base, Some(string("1")));
    assert_eq!(conflict.ours, None);
    assert_eq!(conflict.theirs, Some(string("2")));
}

#[test]
fn xml_modify_delete_keyed_element_conflict() {
    let base = r#"<doc><item xml:id="a">1</item><item xml:id="b">2</item></doc>"#;
    let ours = r#"<doc><item xml:id="b">2</item></doc>"#;
    let theirs = r#"<doc><item xml:id="a">10</item><item xml:id="b">2</item></doc>"#;
    let result = assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
    assert!(!result.clean);
    assert_eq!(result.merged, xml_canonical(ours));
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/item[1]");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.base, Some(string(r#"<item xml:id="a">1</item>"#)));
    assert_eq!(conflict.ours, None);
    assert_eq!(
        conflict.theirs,
        Some(string(r#"<item xml:id="a">10</item>"#))
    );

    // Ours modifies, theirs deletes: ours modification is kept.
    let result = merge_xml(
        base,
        r#"<doc><item xml:id="a">10</item><item xml:id="b">2</item></doc>"#,
        ours,
    );
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/item[1]");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.ours, Some(string(r#"<item xml:id="a">10</item>"#)));
    assert_eq!(conflict.theirs, None);
    assert_eq!(
        result.merged,
        xml_canonical(r#"<doc><item xml:id="a">10</item><item xml:id="b">2</item></doc>"#)
    );
}

#[test]
fn xml_unkeyed_element_sequence_overlap_conflict() {
    // One side deletes an element the other modified.
    let result = assert_conflicts_symmetric(
        Format::Xml,
        "<doc><p>a</p><p>b</p></doc>",
        "<doc><p>b</p></doc>",
        "<doc><p>A</p><p>b</p></doc>",
    );
    assert!(!result.clean);
    assert_eq!(result.merged, xml_canonical("<doc><p>b</p></doc>"));
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc");
    assert_eq!(conflict.reason, ConflictReason::SequenceOverlap);
    assert_eq!(
        conflict.base,
        Some(PatchValue::Sequence(vec![string("<p>a</p>")]))
    );
    assert_eq!(conflict.ours, Some(PatchValue::Sequence(Vec::new())));
    assert_eq!(
        conflict.theirs,
        Some(PatchValue::Sequence(vec![string("<p>A</p>")]))
    );

    // Both sides insert different unkeyed elements at the same position.
    let result = assert_conflicts_symmetric(
        Format::Xml,
        "<doc><p>a</p></doc>",
        "<doc><p>new-ours</p><p>a</p></doc>",
        "<doc><p>new-theirs</p><p>a</p></doc>",
    );
    assert!(!result.clean);
    assert_eq!(
        result.merged,
        xml_canonical("<doc><p>new-ours</p><p>a</p></doc>")
    );
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc");
    assert_eq!(conflict.reason, ConflictReason::SequenceOverlap);
    assert_eq!(conflict.base, Some(PatchValue::Sequence(Vec::new())));
    assert_eq!(
        conflict.ours,
        Some(PatchValue::Sequence(vec![string("<p>new-ours</p>")]))
    );
    assert_eq!(
        conflict.theirs,
        Some(PatchValue::Sequence(vec![string("<p>new-theirs</p>")]))
    );
}

#[test]
fn xml_conflicts_are_ordered_by_selector_path() {
    let base = r#"<doc z="1"><a x="1">t</a></doc>"#;
    let ours = r#"<doc z="2"><a x="2">ours</a></doc>"#;
    let theirs = r#"<doc z="3"><a x="3">theirs</a></doc>"#;
    let result = merge_xml(base, ours, theirs);
    assert!(!result.clean);
    let paths: Vec<&str> = result
        .conflicts
        .iter()
        .map(|conflict| conflict.path.as_str())
        .collect();
    assert_eq!(paths, vec!["doc/@z", "doc/a/@x", "doc/a/text()[1]"]);
    assert!(result
        .conflicts
        .iter()
        .all(|conflict| conflict.reason == ConflictReason::Value));
    assert_eq!(result.merged, xml_canonical(ours));
    assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
}

#[test]
fn xml_comment_conflict_keeps_ours_comment() {
    let result = assert_conflicts_symmetric(
        Format::Xml,
        "<doc><!-- old --><a>1</a></doc>",
        "<doc><!-- ours --><a>1</a></doc>",
        "<doc><!-- theirs --><a>1</a></doc>",
    );
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/comment()[1]");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.base, Some(string(" old ")));
    assert_eq!(conflict.ours, Some(string(" ours ")));
    assert_eq!(conflict.theirs, Some(string(" theirs ")));
    assert_eq!(
        result.merged,
        xml_canonical("<doc><!-- ours --><a>1</a></doc>")
    );
}

// -- XML identity alignment ------------------------------------------------

#[test]
fn xml_identity_alignment_matches_moved_and_edited_elements() {
    let base =
        r#"<doc><item xml:id="a">1</item><item xml:id="b">2</item><item xml:id="c">3</item></doc>"#;
    let ours =
        r#"<doc><item xml:id="c">3</item><item xml:id="a">1</item><item xml:id="b">2</item></doc>"#;
    let theirs = r#"<doc><item xml:id="a">10</item><item xml:id="b">2</item><item xml:id="c">3</item></doc>"#;
    let result = assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
    assert_clean_xml(
        &result,
        r#"<doc><item xml:id="c">3</item><item xml:id="a">10</item><item xml:id="b">2</item></doc>"#,
    );
}

#[test]
fn xml_identity_alignment_merges_children_of_the_same_keyed_element() {
    let base = r#"<doc><item xml:id="a"><title>t</title><desc>d</desc></item></doc>"#;
    let ours = r#"<doc><item xml:id="a"><title>T</title><desc>d</desc></item></doc>"#;
    let theirs = r#"<doc><item xml:id="a"><title>t</title><desc>D</desc></item></doc>"#;
    let result = assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
    assert_clean_xml(
        &result,
        r#"<doc><item xml:id="a"><title>T</title><desc>D</desc></item></doc>"#,
    );
}

#[test]
fn xml_conflict_inside_a_keyed_element_reports_the_child_path() {
    let base = r#"<doc><item xml:id="a"><title>t</title></item></doc>"#;
    let ours = r#"<doc><item xml:id="a"><title>ours</title></item></doc>"#;
    let theirs = r#"<doc><item xml:id="a"><title>theirs</title></item></doc>"#;
    let result = assert_conflicts_symmetric(Format::Xml, base, ours, theirs);
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "doc/item/title/text()[1]");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.ours, Some(string("ours")));
    assert_eq!(conflict.theirs, Some(string("theirs")));
}

#[test]
fn xml_identity_attribute_option_selects_the_key() {
    // Without the option, `id` is an ordinary attribute (XML default is
    // xml:id), so the move collides with the edit.
    let base = r#"<doc><item id="a">1</item><item id="b">2</item></doc>"#;
    let ours = r#"<doc><item id="b">2</item><item id="a">1</item></doc>"#;
    let theirs = r#"<doc><item id="a">10</item><item id="b">2</item></doc>"#;
    let default = merge_xml(base, ours, theirs);
    assert!(!default.clean, "unkeyed move + edit overlaps");

    let options = MergeOptions::with_identity_attribute("id");
    let result = merge::merge_with_options(Format::Xml, base, ours, theirs, &options).unwrap();
    assert!(
        result.clean,
        "custom identity attribute aligns the move: {:?}",
        result.conflicts
    );
    assert_eq!(
        result.merged,
        xml_canonical(r#"<doc><item id="b">2</item><item id="a">10</item></doc>"#)
    );
    // Swapping the sides is symmetric under the same options.
    let reverse = merge::merge_with_options(Format::Xml, base, theirs, ours, &options).unwrap();
    assert_eq!(reverse.conflicts, result.conflicts);
    assert_eq!(reverse.merged, result.merged);

    // Empty name disables identity alignment entirely.
    let disabled = MergeOptions::with_identity_attribute("");
    let result = merge::merge_with_options(
        Format::Xml,
        r#"<doc><item xml:id="a">1</item><item xml:id="b">2</item></doc>"#,
        r#"<doc><item xml:id="b">2</item><item xml:id="a">1</item></doc>"#,
        r#"<doc><item xml:id="a">10</item><item xml:id="b">2</item></doc>"#,
        &disabled,
    )
    .unwrap();
    assert!(!result.clean, "disabled identity falls back to positional");
}

#[test]
fn xml_identity_key_accepts_clark_notation_and_unprefixed_names() {
    let base = r#"<doc xmlns:x="urn:id"><item x:key="a">1</item><item x:key="b">2</item></doc>"#;
    let ours = r#"<doc xmlns:x="urn:id"><item x:key="b">2</item><item x:key="a">1</item></doc>"#;
    let theirs = r#"<doc xmlns:x="urn:id"><item x:key="a">10</item><item x:key="b">2</item></doc>"#;
    let options = MergeOptions::with_identity_attribute("{urn:id}key");
    let result = merge::merge_with_options(Format::Xml, base, ours, theirs, &options).unwrap();
    assert!(result.clean, "Clark identity key: {:?}", result.conflicts);
    assert_eq!(
        result.merged,
        xml_canonical(
            r#"<doc xmlns:x="urn:id"><item x:key="b">2</item><item x:key="a">10</item></doc>"#
        )
    );
}

// -- XML errors and unsupported formats ------------------------------------

#[test]
fn xml_malformed_inputs_return_parse_errors() {
    let error = merge::merge(Format::Xml, "<doc>", "<doc/>", "<doc/>").unwrap_err();
    assert!(matches!(error, Error::XmlParse(_)), "{error:?}");
    let error = merge::merge(Format::Xml, "<doc/>", "<doc><a></doc>", "<doc/>").unwrap_err();
    assert!(matches!(error, Error::XmlParse(_)), "{error:?}");
    let error = merge::merge(Format::Xml, "<doc/>", "<doc/>", "").unwrap_err();
    assert!(
        matches!(error, Error::XmlParse(_) | Error::C14n(_)),
        "{error:?}"
    );
    let error = merge::merge(
        Format::Xml,
        r#"<doc xmlns:p="relative"/>"#,
        "<doc/>",
        "<doc/>",
    )
    .unwrap_err();
    assert!(
        matches!(error, Error::XmlRelativeNamespaceUri(_)),
        "{error:?}"
    );
}

#[test]
fn unsupported_merge_formats_are_refused() {
    // `string` is comparison-only; XML/HTML/JSON/YAML all merge.
    let error = merge::merge(Format::String, "a", "b", "c").unwrap_err();
    match error {
        Error::UnsupportedMergeFormat(refused) => assert_eq!(refused, Format::String),
        other => panic!("expected UnsupportedMergeFormat, got {other:?}"),
    }
    assert!(merge::merge(Format::String, "a", "b", "c")
        .unwrap_err()
        .to_string()
        .contains("Unsupported merge format"));
}

// -- HTML ------------------------------------------------------------------

#[test]
fn html_clean_merge_with_id_alignment() {
    let base = r#"<div><p id="a">one</p><p id="b">two</p></div>"#;
    let ours = r#"<div><p id="a" class="lead">one</p><p id="b">two</p></div>"#;
    let theirs = r#"<div><p id="a">one</p><p id="b">TWO</p></div>"#;
    let result = merge_html(base, ours, theirs);
    assert_clean_html(
        &result,
        r#"<div><p id="a" class="lead">one</p><p id="b">TWO</p></div>"#,
    );
    assert_conflicts_symmetric(Format::Html, base, ours, theirs);
}

#[test]
fn html_attribute_order_and_case_are_not_changes() {
    let base = r#"<div><p id="a" class="c">one</p></div>"#;
    let ours = r#"<DIV><P CLASS="c" ID="a">one</P></DIV>"#;
    let theirs = r#"<div><p id="a" class="c">ONE</p></div>"#;
    let result = merge_html(base, ours, theirs);
    assert!(
        result.clean,
        "attribute-order/case difference must not conflict: {:?}",
        result.conflicts
    );
    assert_clean_html(&result, r#"<div><p id="a" class="c">ONE</p></div>"#);
    assert_conflicts_symmetric(Format::Html, base, ours, theirs);
}

#[test]
fn html_value_conflict_reports_selector_and_keeps_ours() {
    let base = r#"<p id="a">one</p>"#;
    let ours = r#"<p id="a">ours</p>"#;
    let theirs = r#"<p id="a">theirs</p>"#;
    let result = assert_conflicts_symmetric(Format::Html, base, ours, theirs);
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "html/body/p/text()[1]");
    assert_eq!(conflict.reason, ConflictReason::Value);
    assert_eq!(conflict.base, Some(string("one")));
    assert_eq!(conflict.ours, Some(string("ours")));
    assert_eq!(conflict.theirs, Some(string("theirs")));
    assert_eq!(
        result.merged,
        canonical_form(Format::Html, r#"<p id="a">ours</p>"#).unwrap()
    );
}

#[test]
fn html_add_add_and_modify_delete_conflicts() {
    let add_add = assert_conflicts_symmetric(
        Format::Html,
        r#"<p id="a">x</p>"#,
        r#"<p id="a" class="ours">x</p>"#,
        r#"<p id="a" class="theirs">x</p>"#,
    );
    assert!(!add_add.clean);
    assert_eq!(add_add.conflicts.len(), 1);
    let conflict = &add_add.conflicts[0];
    assert_eq!(conflict.path, "html/body/p/@class");
    assert_eq!(conflict.reason, ConflictReason::AddAdd);
    assert_eq!(conflict.base, None);
    assert_eq!(conflict.ours, Some(string("ours")));
    assert_eq!(conflict.theirs, Some(string("theirs")));

    let modify_delete = assert_conflicts_symmetric(
        Format::Html,
        r#"<p id="a" class="c">one</p>"#,
        r#"<p id="a" class="ours">one</p>"#,
        r#"<p id="a">one</p>"#,
    );
    assert!(!modify_delete.clean);
    assert_eq!(modify_delete.conflicts.len(), 1);
    let conflict = &modify_delete.conflicts[0];
    assert_eq!(conflict.path, "html/body/p/@class");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.base, Some(string("c")));
    assert_eq!(conflict.ours, Some(string("ours")));
    assert_eq!(conflict.theirs, None);
    assert_eq!(
        modify_delete.merged,
        canonical_form(Format::Html, r#"<p id="a" class="ours">one</p>"#).unwrap()
    );
}

#[test]
fn html_identity_keyed_element_modify_delete_and_move() {
    // Move on one side, edit on the other: keyed by the default `id`.
    let base = r#"<div><p id="a">one</p><p id="b">two</p></div>"#;
    let ours = r#"<div><p id="b">two</p><p id="a">one</p></div>"#;
    let theirs = r#"<div><p id="a">ONE</p><p id="b">two</p></div>"#;
    let result = assert_conflicts_symmetric(Format::Html, base, ours, theirs);
    assert!(
        result.clean,
        "HTML id-keyed move + edit: {:?}",
        result.conflicts
    );
    assert_clean_html(&result, r#"<div><p id="b">two</p><p id="a">ONE</p></div>"#);

    // Delete vs modify of the same id.
    let base = r#"<div><p id="a">one</p><p id="b">two</p></div>"#;
    let ours = r#"<div><p id="b">two</p></div>"#;
    let theirs = r#"<div><p id="a">ONE</p><p id="b">two</p></div>"#;
    let result = assert_conflicts_symmetric(Format::Html, base, ours, theirs);
    assert!(!result.clean);
    assert_eq!(result.conflicts.len(), 1);
    let conflict = &result.conflicts[0];
    assert_eq!(conflict.path, "html/body/div/p[1]");
    assert_eq!(conflict.reason, ConflictReason::ModifyDelete);
    assert_eq!(conflict.base, Some(string(r#"<p id="a">one</p>"#)));
    assert_eq!(conflict.ours, None);
    assert_eq!(conflict.theirs, Some(string(r#"<p id="a">ONE</p>"#)));
    assert_eq!(
        result.merged,
        canonical_form(Format::Html, r#"<div><p id="b">two</p></div>"#).unwrap()
    );
}

#[test]
fn html_scripts_and_void_elements_round_trip_through_the_merge() {
    let base = r#"<div><img src="a.png"><p id="a">one</p><script>if (a < b) { x("&amp;"); }</script></div>"#;
    let ours = r#"<div><img src="a.png"><p id="a">ours</p><script>if (a < b) { x("&amp;"); }</script></div>"#;
    let theirs = r#"<div><img src="b.png"><p id="a">one</p><script>if (a < b) { x("&amp;"); }</script></div>"#;
    let result = merge_html(base, ours, theirs);
    assert!(result.clean, "vocabulary merge: {:?}", result.conflicts);
    assert_clean_html(
        &result,
        r#"<div><img src="b.png"><p id="a">ours</p><script>if (a < b) { x("&amp;"); }</script></div>"#,
    );
}

#[test]
fn html4_and_html5_formats_merge_too() {
    for format in [Format::Html4, Format::Html5, Format::Html] {
        let result = merge::merge(
            format,
            r#"<div><p id="a">one</p></div>"#,
            r#"<div><p id="a" class="x">one</p></div>"#,
            r#"<div><p id="a">ONE</p></div>"#,
        )
        .unwrap();
        assert!(result.clean, "{format}: {:?}", result.conflicts);
        assert_eq!(
            result.merged,
            canonical_form(Format::Html, r#"<div><p id="a" class="x">ONE</p></div>"#).unwrap(),
            "{format}"
        );
    }
}

// -- seeded property tests -------------------------------------------------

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

#[derive(Clone)]
struct Item {
    id: Option<String>,
    a: String,
    b: String,
    text: String,
}

fn render_items(items: &[Item]) -> String {
    let mut out = String::from("<doc>");
    for item in items {
        out.push_str("<item");
        if let Some(id) = &item.id {
            out.push_str(&format!(" xml:id=\"{id}\""));
        }
        out.push_str(&format!(" a=\"{}\" b=\"{}\"", item.a, item.b));
        out.push('>');
        out.push_str(&item.text);
        out.push_str("</item>");
    }
    out.push_str("</doc>");
    out
}

/// A formatting-only variant of the same items: attribute order
/// shuffled, single-quoted attributes, whitespace between elements.
fn render_items_shuffled(items: &[Item], rng: &mut Rng) -> String {
    let mut out = String::from("<doc>");
    if !items.is_empty() {
        out.push('\n');
    }
    for item in items {
        let mut attrs: Vec<(String, String)> = Vec::new();
        if let Some(id) = &item.id {
            attrs.push(("xml:id".to_string(), id.clone()));
        }
        attrs.push(("a".to_string(), item.a.clone()));
        attrs.push(("b".to_string(), item.b.clone()));
        for index in (1..attrs.len()).rev() {
            let swap = rng.below(index + 1);
            attrs.swap(index, swap);
        }
        out.push_str("  <item");
        for (name, value) in attrs {
            out.push_str(&format!(" {name}='{value}'"));
        }
        out.push('>');
        out.push_str(&item.text);
        out.push_str("</item>\n");
    }
    out.push_str("</doc>");
    out
}

fn random_items(rng: &mut Rng) -> Vec<Item> {
    let ids = ["x1", "x2", "x3", "x4", "x5", "x6"];
    let values = ["1", "2", "3", "V", "W"];
    let count = rng.below(5);
    let mut items = Vec::new();
    let mut used: Vec<usize> = Vec::new();
    for _ in 0..count {
        let id = if rng.below(4) == 0 {
            None
        } else {
            let mut pick = rng.below(ids.len());
            let mut tries = 0;
            while used.contains(&pick) && tries < ids.len() {
                pick = (pick + 1) % ids.len();
                tries += 1;
            }
            if used.contains(&pick) {
                None
            } else {
                used.push(pick);
                Some(ids[pick].to_string())
            }
        };
        items.push(Item {
            id,
            a: values[rng.below(values.len())].to_string(),
            b: values[rng.below(values.len())].to_string(),
            text: values[rng.below(values.len())].to_string(),
        });
    }
    items
}

#[test]
fn property_xml_merge_invariants() {
    let mut rng = Rng::new(20_260_101);
    for _ in 0..120 {
        let base_items = random_items(&mut rng);
        let ours_items = random_items(&mut rng);
        let theirs_items = random_items(&mut rng);
        let base = render_items(&base_items);
        let ours = render_items(&ours_items);
        let theirs = render_items(&theirs_items);

        // merge(base, x, x) is clean and equals canonical(x), even when
        // one side is a formatting variant of x.
        let result = merge_xml(&base, &ours, &ours);
        assert_clean_xml(&result, &ours);
        assert_eq!(result.merged, xml_canonical(&ours));
        let ours_shuffled = render_items_shuffled(&ours_items, &mut Rng::new(7));
        let result = merge_xml(&base, &ours, &ours_shuffled);
        assert!(
            result.clean,
            "formatting variant conflicts: {:?}",
            result.conflicts
        );
        assert_eq!(result.merged, xml_canonical(&ours));
        let base_shuffled = render_items_shuffled(&base_items, &mut Rng::new(9));
        let result = merge_xml(&base, &base, &theirs);
        assert_clean_xml(&result, &theirs);
        assert_eq!(result.merged, xml_canonical(&theirs));
        let result = merge_xml(&base_shuffled, &base, &theirs);
        assert!(
            result.clean,
            "base_shuffled conflict: canonical={:?} base={:?} theirs={:?} conflicts={:?}",
            xml_canonical(&base_shuffled),
            base,
            theirs,
            result.conflicts
        );
        assert_eq!(result.merged, xml_canonical(&theirs));
        let result = merge_xml(&base, &ours, &base);
        assert_clean_xml(&result, &ours);
        assert_eq!(result.merged, xml_canonical(&ours));

        // Symmetry and determinism.
        assert_conflicts_symmetric(Format::Xml, &base, &ours, &theirs);
        let first = merge_xml(&base, &ours, &theirs);
        let second = merge_xml(&base, &ours, &theirs);
        assert_eq!(first, second, "merge must be deterministic");
        assert_eq!(first.merged, xml_canonical(&first.merged));
    }
}

fn render_paragraphs(values: &[String]) -> String {
    let mut out = String::from("<div>");
    for (index, value) in values.iter().enumerate() {
        out.push_str(&format!("<p id=\"i{index}\">{value}</p>"));
    }
    out.push_str("</div>");
    canonical_form(Format::Html, &out).unwrap()
}

#[test]
fn property_html_merge_invariants() {
    let cases: Vec<String> = [
        r#"<div><p id="a">one</p><p id="b">two</p></div>"#,
        r#"<section><h1 id="t">Title</h1><p id="p">Body <b>bold</b> text</p></section>"#,
        r#"<ul><li id="i1">one</li><li id="i2">two</li></ul>"#,
        r##"<p id="x">a <a href="#f">link</a> b</p>"##,
    ]
    .iter()
    .map(|input| canonical_form(Format::Html, input).unwrap())
    .collect();
    for canonical in &cases {
        let result = merge_html(canonical, canonical, canonical);
        assert_clean_html(&result, canonical);
        assert_eq!(result.merged, *canonical);
        let result = assert_conflicts_symmetric(Format::Html, canonical, canonical, canonical);
        assert_eq!(result.merged, *canonical);
    }

    // Random variants: edits on both sides stay symmetric/deterministic.
    let mut rng = Rng::new(20_260_102);
    let variants = ["one", "two", "three"];
    for _ in 0..60 {
        let count = rng.below(4);
        let ids: Vec<usize> = (0..count).collect();
        let random_values = |rng: &mut Rng| -> Vec<String> {
            ids.iter()
                .map(|_| variants[rng.below(variants.len())].to_string())
                .collect()
        };
        let base = render_paragraphs(&random_values(&mut rng));
        let ours = render_paragraphs(&random_values(&mut rng));
        let theirs = render_paragraphs(&random_values(&mut rng));
        let result = merge_html(&base, &base, &theirs);
        assert_clean_html(&result, &theirs);
        let result = merge_html(&base, &ours, &ours);
        assert_clean_html(&result, &ours);
        let symmetric = assert_conflicts_symmetric(Format::Html, &base, &ours, &theirs);
        let again = merge_html(&base, &ours, &theirs);
        assert_eq!(symmetric, again);
        assert_eq!(
            again.merged,
            canonical_form(Format::Html, &again.merged).unwrap()
        );
    }
}
