//! C14N blank-run classification (moxml/canon-rs#23, canon#440):
//! the inclusive lanes drop a whitespace-only character run only as
//! indentation between elements. The run survives when an earlier
//! sibling is a text node (mixed-content state) or when it is the
//! element's only child (a whitespace-only leaf such as
//! `<spec>\n</spec>`). CDATA is literal content and never enters the
//! mixed-content state; a kept CR serializes as `&#xD;`; an inherited
//! `xml:space="preserve"` suspends the drop until `xml:space="default"`
//! (libxml2 areBlanks; leptris/leptris#2591). Goldens are Ruby canon
//! bytes.
//!
//! The two previously excluded magnus differential fixtures
//! (`isodoc-blockquotes-expected.xml`, `isodoc-figures-spec-2-prex.xml`)
//! are pinned in the shared corpus (`tests/fixtures/conformance.json`,
//! `xml_c14n` rows `fixture-*`), which both the Rust conformance suite
//! and the Ruby identity script re-derive.

use canon_rs::{
    canonical_form, canonicalize_exclusive, canonicalize_exclusive_with, canonicalize_subset,
    ExclusiveC14nOptions, Format,
};

#[test]
fn indentation_between_elements_is_dropped() {
    // Leading/trailing blanks around an element child are formatting;
    // the whitespace-only LEAF `<x> </x>` keeps its run.
    assert_eq!(
        canonical_form(Format::Xml, "<r>  <x> </x>  </r>").unwrap(),
        "<r><x> </x></r>"
    );
    assert_eq!(
        canonical_form(Format::Xml, "<r>\n  <a>\n    <b/>\n  </a>\n</r>").unwrap(),
        "<r><a><b></b></a></r>"
    );
    // Text boundaries are data, not blanks: the whole text node stays.
    assert_eq!(
        canonical_form(Format::Xml, "<r>  x  </r>").unwrap(),
        "<r>  x  </r>"
    );
}

#[test]
fn blank_run_survives_in_mixed_content() {
    // The first kept child is text: later blank runs are content
    // (libxml2 areBlanks' first-child-text check).
    assert_eq!(
        canonical_form(Format::Xml, "<r>a <b>x</b> </r>").unwrap(),
        "<r>a <b>x</b> </r>"
    );
    // A leading blank before the first text-bearing sibling is still
    // indentation (the first kept child is an element).
    assert_eq!(
        canonical_form(Format::Xml, "<r> <b/> a</r>").unwrap(),
        "<r><b></b> a</r>"
    );
}

#[test]
fn blank_run_after_element_requires_first_or_previous_text() {
    // libxml2 areBlanks mixed-content checks (leptris/leptris#2605):
    // text between elements that is neither the element's first kept
    // child nor the run's preceding sibling does not keep a later run.
    assert_eq!(
        canonical_form(Format::Xml, "<a><b/>x<c/>\n</a>").unwrap(),
        "<a><b></b>x<c></c></a>"
    );
    assert_eq!(
        canonical_form(Format::Xml, "<a><b/>x<c/>\n<d/>\n</a>").unwrap(),
        "<a><b></b>x<c></c><d></d></a>"
    );
    // First kept child is text: later runs survive.
    assert_eq!(
        canonical_form(Format::Xml, "<a>x<b/>\n<c/>\n</a>").unwrap(),
        "<a>x<b></b>\n<c></c>\n</a>"
    );
    // Preceding kept sibling is text: the run survives.
    assert_eq!(
        canonical_form(Format::Xml, "<a><b/>x\n</a>").unwrap(),
        "<a><b></b>x\n</a>"
    );
    // Comments, PIs and CDATA are not text nodes for the checks.
    assert_eq!(
        canonical_form(Format::Xml, "<a><b/>x<!--c-->\n</a>").unwrap(),
        "<a><b></b>x</a>"
    );
    assert_eq!(
        canonical_form(Format::Xml, "<a><b/><![CDATA[x]]>\n</a>").unwrap(),
        "<a><b></b>x</a>"
    );
}

#[test]
fn whitespace_only_leaf_keeps_its_run() {
    assert_eq!(
        canonical_form(Format::Xml, "<spec>\n</spec>").unwrap(),
        "<spec>\n</spec>"
    );
    assert_eq!(
        canonical_form(Format::Xml, "<a>\n<b>\n</b>\n</a>").unwrap(),
        "<a><b>\n</b></a>"
    );
    // A blank run that is not the only child drops even before the end tag.
    assert_eq!(
        canonical_form(Format::Xml, "<r> <a/> </r>").unwrap(),
        "<r><a></a></r>"
    );
}

#[test]
fn cdata_whitespace_is_literal_and_not_mixed_state() {
    // The CDATA content survives; the surrounding blank runs are still
    // indentation (CDATA does not put the element in mixed content), so
    // only the CDATA's own space renders.
    assert_eq!(
        canonical_form(Format::Xml, "<r> <![CDATA[ ]]> </r>").unwrap(),
        "<r> </r>"
    );
    // A blank run after a CDATA child is not adjacent to a text child.
    assert_eq!(
        canonical_form(Format::Xml, "<r><![CDATA[x]]> <a/> </r>").unwrap(),
        "<r>x<a></a></r>"
    );
    assert_eq!(
        canonical_form(Format::Xml, "<r><![CDATA[a<b]]>t</r>").unwrap(),
        "<r>a&lt;bt</r>"
    );
}

#[test]
fn kept_carriage_return_serializes_as_character_reference() {
    // A character-reference CR inside mixed content survives and renders
    // as the C14N 1.1 character reference.
    assert_eq!(
        canonical_form(Format::Xml, "<r>a&#xD; <b/> </r>").unwrap(),
        "<r>a&#xD; <b></b> </r>"
    );
    // The CR alone is a whitespace-only leaf run and keeps its content.
    assert_eq!(
        canonical_form(Format::Xml, "<r>&#xD;</r>").unwrap(),
        "<r>&#xD;</r>"
    );
}

#[test]
fn xml_space_preserve_keeps_blank_runs() {
    // libxml2 areBlanks (leptris/leptris#2591): xml:space="preserve"
    // suspends the blank-run drop for the element and its descendants;
    // xml:space="default" restores the heuristic.
    assert_eq!(
        canonical_form(Format::Xml, "<r xml:space=\"preserve\">\n  <a/>\n</r>").unwrap(),
        "<r xml:space=\"preserve\">\n  <a></a>\n</r>"
    );
    assert_eq!(
        canonical_form(
            Format::Xml,
            "<r xml:space=\"preserve\">\n  <a>\n    <x/>\n  </a>\n</r>"
        )
        .unwrap(),
        "<r xml:space=\"preserve\">\n  <a>\n    <x></x>\n  </a>\n</r>"
    );
    assert_eq!(
        canonical_form(
            Format::Xml,
            "<r xml:space=\"preserve\">\n  <b xml:space=\"default\">\n    <c/>\n  </b>\n</r>"
        )
        .unwrap(),
        "<r xml:space=\"preserve\">\n  <b xml:space=\"default\"><c></c></b>\n</r>"
    );
}

#[test]
fn subset_canonicalization_uses_the_same_blank_run_rule() {
    // Ruby `C14n.canonicalize_subset` shares `c14n_data_model`'s prune.
    assert_eq!(
        canonicalize_subset("<r> <x> </x> </r>", "//x", false).unwrap(),
        "<x> </x>"
    );
    assert_eq!(
        canonicalize_subset("<r> <x> </x> </r>", "/r", false).unwrap(),
        "<r><x> </x></r>"
    );
    assert_eq!(
        canonicalize_subset("<spec>\n</spec>", "/spec", false).unwrap(),
        "<spec>\n</spec>"
    );
    assert_eq!(
        canonicalize_subset("<r>a <b>x</b> </r>", "//b", false).unwrap(),
        "<b>x</b>"
    );
    assert_eq!(
        canonicalize_subset("<r> <![CDATA[ ]]> </r>", "/r", false).unwrap(),
        "<r> </r>"
    );
}

#[test]
fn exclusive_c14n_keeps_every_whitespace_run() {
    // REC xml-exc-c14n keeps all character content whitespace.
    assert_eq!(
        canonicalize_exclusive("<r> <x> </x> </r>").unwrap(),
        "<r> <x> </x> </r>"
    );
    assert_eq!(
        canonicalize_exclusive("<spec>\n</spec>").unwrap(),
        "<spec>\n</spec>"
    );
    assert_eq!(
        canonicalize_exclusive("<r>a <b>x</b> </r>").unwrap(),
        "<r>a <b>x</b> </r>"
    );
    // Comment mode shares the same inclusive rule.
    assert_eq!(
        canonicalize_exclusive_with(
            "<r><!-- c --> <x/> </r>",
            &ExclusiveC14nOptions::with_comments()
        )
        .unwrap(),
        "<r><!-- c --> <x></x> </r>"
    );
}
