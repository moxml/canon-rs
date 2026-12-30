//! HTML/XHTML canonical-form parity (moxml/canon-rs#24): the XHTML
//! branch of `Format::Html` follows Ruby canon's contract — the XML
//! declaration is emitted only when the input carried one, a leading
//! whitespace/BOM run ahead of the declaration is trimmed for the
//! strict parse, and attributes sort by local name (Ruby
//! `Canon::Xml::AttributeSorter` over Moxml's `Attribute#name`).
//!
//! The previously excluded HTML fixtures (blocks-notes-*, the
//! isodoc-cleanup-* set, isodoc-figures-*, isodoc-section-names-*) are
//! pinned in the shared corpus (`tests/fixtures/html_conformance.json`,
//! `html_canon` rows `fixture-*`).

use canon_rs::{canonical_form, Format};

const XHTML_DECL_FORM: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\n  <body>\n    <p>x</p>\n  </body>\n</html>";

const XHTML_NO_DECL_FORM: &str =
    "<html xmlns=\"http://www.w3.org/1999/xhtml\">\n  <body>\n    <p>x</p>\n  </body>\n</html>";

#[test]
fn xhtml_declaration_presence_follows_the_input() {
    assert_eq!(
        canonical_form(
            Format::Html,
            "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><p>x</p></body></html>"
        )
        .unwrap(),
        XHTML_NO_DECL_FORM
    );
    assert_eq!(
        canonical_form(
            Format::Html,
            "<?xml version=\"1.0\"?><html xmlns=\"http://www.w3.org/1999/xhtml\"><body><p>x</p></body></html>"
        )
        .unwrap(),
        XHTML_DECL_FORM
    );
}

#[test]
fn xhtml_leading_whitespace_or_bom_before_declaration_is_trimmed() {
    // Generated XHTML (isodoc/Word output) carries a leading run ahead
    // of the declaration; Ruby trims it for the XHTML parse.
    assert_eq!(
        canonical_form(
            Format::Html,
            "  \n <?xml version=\"1.0\"?>\n<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><p>x</p></body></html>"
        )
        .unwrap(),
        XHTML_DECL_FORM
    );
    assert_eq!(
        canonical_form(
            Format::Html,
            "\u{feff}<?xml version=\"1.0\"?><html xmlns=\"http://www.w3.org/1999/xhtml\"><body><p>x</p></body></html>"
        )
        .unwrap(),
        XHTML_DECL_FORM
    );
}

#[test]
fn xhtml_attributes_sort_by_local_name() {
    // Ruby sorts by Moxml `Attribute#name` (local part): `href` <
    // `type`, so `href` stays ahead of `epub:type`; an already-sorted
    // element keeps its qualified spelling.
    assert_eq!(
        canonical_form(
            Format::Html,
            "<html xmlns=\"http://www.w3.org/1999/xhtml\" xmlns:epub=\"urn:e\"><body><p><a href=\"#f\" epub:type=\"fn\">x</a></p></body></html>"
        )
        .unwrap(),
        "<html xmlns=\"http://www.w3.org/1999/xhtml\" xmlns:epub=\"urn:e\">\n  <body>\n    <p>\n      <a href=\"#f\" epub:type=\"fn\">x</a>\n    </p>\n  </body>\n</html>"
    );
}

#[test]
fn xhtml_reordered_namespaced_attribute_matches_ruby_readd() {
    // Ruby's reorder path removes attributes and re-adds them through
    // `element[attr.name] = value`, a bare-name assignment: the
    // reordered attribute loses its prefix (`epub:type` -> `type`).
    // This is Ruby canon 0.3.148's exact output.
    assert_eq!(
        canonical_form(
            Format::Html,
            "<html xmlns=\"http://www.w3.org/1999/xhtml\" xmlns:epub=\"urn:e\"><body><p><a epub:type=\"fn\" href=\"#f\">x</a></p></body></html>"
        )
        .unwrap(),
        "<html xmlns=\"http://www.w3.org/1999/xhtml\" xmlns:epub=\"urn:e\">\n  <body>\n    <p>\n      <a href=\"#f\" type=\"fn\">x</a>\n    </p>\n  </body>\n</html>"
    );
}
