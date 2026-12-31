//! Exclusive C14N and subset canonicalization API surface: the
//! refusals, option handling, and edge semantics of
//! `canonicalize_exclusive` / `canonicalize_exclusive_with` /
//! `canonicalize_subset`. The byte-level Ruby parity corpus lives in
//! `tests/conformance.rs` (`xml_excl_c14n`, `xml_c14n_subset`).

use canon_rs::{
    canonicalize_exclusive, canonicalize_exclusive_with, canonicalize_subset, Error,
    ExclusiveC14nOptions,
};

#[test]
fn exclusive_c14n_whole_document_defaults() {
    assert_eq!(canonicalize_exclusive("<r/>").unwrap(), "<r></r>");
    assert_eq!(
        canonicalize_exclusive("<r xmlns=\"urn:d\"><c/></r>").unwrap(),
        "<r xmlns=\"urn:d\"><c></c></r>"
    );
    assert_eq!(
        canonicalize_exclusive("<r xmlns:a=\"urn:a\" xmlns:b=\"urn:b\"><x/></r>").unwrap(),
        "<r><x></x></r>"
    );
    assert_eq!(
        canonicalize_exclusive("<r><!-- c -->x</r>").unwrap(),
        "<r>x</r>"
    );
    let options = ExclusiveC14nOptions::with_comments();
    assert!(options.with_comments);
    assert_eq!(
        canonicalize_exclusive_with("<r><!-- c -->x</r>", &options).unwrap(),
        "<r><!-- c -->x</r>"
    );
}

#[test]
fn exclusive_c14n_prefix_list_tokens_match_ruby() {
    let xml = "<r xmlns:a=\"urn:a\" xmlns:b=\"urn:b\"><x/></r>";
    let options = |prefixes: &[&str]| ExclusiveC14nOptions {
        with_comments: false,
        inclusive_ns_prefixes: prefixes.iter().map(|p| p.to_string()).collect(),
        xpath: None,
    };
    assert_eq!(
        canonicalize_exclusive_with(xml, &options(&["a"])).unwrap(),
        "<r xmlns:a=\"urn:a\"><x></x></r>"
    );
    // A trailing ':' is spelling, as in Ruby.
    assert_eq!(
        canonicalize_exclusive_with(xml, &options(&["a:"])).unwrap(),
        "<r xmlns:a=\"urn:a\"><x></x></r>"
    );
    // Ruby compares each entry verbatim against namespace prefixes; a
    // whitespace-separated token never matches one.
    assert_eq!(
        canonicalize_exclusive_with(xml, &options(&["a b"])).unwrap(),
        "<r><x></x></r>"
    );
    assert_eq!(
        canonicalize_exclusive_with(xml, &options(&["nosuch"])).unwrap(),
        "<r><x></x></r>"
    );
    assert_eq!(
        canonicalize_exclusive_with(
            "<a:r xmlns:a=\"urn:a\" xmlns=\"urn:d\"><a:c/></a:r>",
            &options(&["#default"])
        )
        .unwrap(),
        "<a:r xmlns=\"urn:d\" xmlns:a=\"urn:a\"><a:c></a:c></a:r>"
    );
}

#[test]
fn exclusive_c14n_subset_selection_paths() {
    let options = ExclusiveC14nOptions {
        with_comments: false,
        inclusive_ns_prefixes: Vec::new(),
        xpath: Some(
            "<XPath xmlns:x=\"urn:x\">(//. | //@* | //namespace::*)[ancestor-or-self::x:b]</XPath>"
                .to_string(),
        ),
    };
    assert_eq!(
        canonicalize_exclusive_with(
            "<root xmlns:x=\"urn:x\"><a/><x:b><x:c/></x:b><x:d/></root>",
            &options
        )
        .unwrap(),
        "<x:b xmlns:x=\"urn:x\"><x:c></x:c></x:b>"
    );

    // Predicate evaluator on per-node candidates.
    let predicate = ExclusiveC14nOptions {
        with_comments: false,
        inclusive_ns_prefixes: Vec::new(),
        xpath: Some(
            "<XPath>(//. | //@* | //namespace::*)[self::text() and parent::keep]</XPath>"
                .to_string(),
        ),
    };
    assert_eq!(
        canonicalize_exclusive_with("<root><keep>1</keep><drop>2</drop></root>", &predicate)
            .unwrap(),
        "1"
    );

    // Namespace-only node-set selection (the W3C merlin-c14n-two-24
    // shape): declarations render without their owner elements.
    let namespace_only = ExclusiveC14nOptions {
        with_comments: false,
        inclusive_ns_prefixes: vec!["#default".to_string()],
        xpath: Some(
            "<XPath xmlns:foo=\"urn:foo\">(//. | //@* | //namespace::*)[ancestor-or-self::foo:b and count(parent::node()/namespace::*) = count(parent::node()/namespace::* | self::node())]</XPath>"
                .to_string(),
        ),
    };
    assert_eq!(
        canonicalize_exclusive_with(
            "<foo:Root xmlns:foo=\"urn:foo\" xmlns=\"urn:d\"><foo:b/></foo:Root>",
            &namespace_only
        )
        .unwrap(),
        " xmlns=\"urn:d\""
    );

    // A generic XPath expression (not the selection idiom) rides the
    // path evaluator; an unmatched expression canonicalizes the whole
    // document.
    let generic = ExclusiveC14nOptions {
        with_comments: false,
        inclusive_ns_prefixes: Vec::new(),
        xpath: Some("//b".to_string()),
    };
    assert_eq!(
        canonicalize_exclusive_with("<root><a>1</a><b>2</b></root>", &generic).unwrap(),
        "<b>2</b>"
    );
    let unmatched = ExclusiveC14nOptions {
        xpath: Some("//nonexistent".to_string()),
        ..ExclusiveC14nOptions::default()
    };
    assert_eq!(
        canonicalize_exclusive_with("<root><a>1</a></root>", &unmatched).unwrap(),
        "<root><a>1</a></root>"
    );
}

#[test]
fn exclusive_c14n_refusals_are_typed() {
    let relative = canonicalize_exclusive("<root xmlns:bad=\"relative/uri\"/>").unwrap_err();
    assert!(matches!(relative, Error::XmlRelativeNamespaceUri(ref uri) if uri == "relative/uri"));

    let subset_relative =
        canonicalize_subset("<root xmlns:bad=\"relative/uri\"><b/></root>", "//b", false)
            .unwrap_err();
    assert!(matches!(
        subset_relative,
        Error::XmlRelativeNamespaceUri(ref uri) if uri == "relative/uri"
    ));

    let bad_predicate = ExclusiveC14nOptions {
        xpath: Some("<XPath>(//. | //@* | //namespace::*)[self::text(]</XPath>".to_string()),
        ..ExclusiveC14nOptions::default()
    };
    let error = canonicalize_exclusive_with("<r><a/></r>", &bad_predicate).unwrap_err();
    assert!(matches!(error, Error::C14n(_)), "got {error:?}");

    let unknown_function = ExclusiveC14nOptions {
        xpath: Some("<XPath>(//. | //@* | //namespace::*)[foo()]</XPath>".to_string()),
        ..ExclusiveC14nOptions::default()
    };
    let error = canonicalize_exclusive_with("<r><a/></r>", &unknown_function).unwrap_err();
    assert!(matches!(error, Error::C14n(ref message) if message.contains("foo()")));
}

#[test]
fn subset_canonicalization_semantics() {
    assert_eq!(
        canonicalize_subset("<root><a>1</a><b>2</b></root>", "//b", false).unwrap(),
        "<b>2</b>"
    );
    // Whitespace-only text is dropped (Ruby's default subset parse).
    assert_eq!(
        canonicalize_subset("<root>  <a>1</a>  </root>", "//a", false).unwrap(),
        "<a>1</a>"
    );
    // An element outside the node set still renders its in-set
    // attributes bare (C14N processing model).
    assert_eq!(
        canonicalize_subset("<root><x id=\"1\">t</x></root>", "//@id", false).unwrap(),
        " id=\"1\""
    );
    // Comments follow with_comments.
    assert_eq!(
        canonicalize_subset("<root><a><!-- inner -->text</a></root>", "//a", false).unwrap(),
        "<a>text</a>"
    );
    assert_eq!(
        canonicalize_subset("<root><a><!-- inner -->text</a></root>", "//a", true).unwrap(),
        "<a><!-- inner -->text</a>"
    );
    // Simple inheritable xml:* attributes and xml:base fixup.
    assert_eq!(
        canonicalize_subset("<a xml:lang=\"en\"><b>t</b></a>", "//b", false).unwrap(),
        "<b xml:lang=\"en\">t</b>"
    );
    assert_eq!(
        canonicalize_subset(
            "<a xml:base=\"http://example.org/a/\"><c xml:base=\"b/\"><d>t</d></c></a>",
            "//d",
            false
        )
        .unwrap(),
        "<d xml:base=\"http://example.org/a/b/\">t</d>"
    );
    // REC-xml-c14n11 section 2.4: the fixed-up xml:base joins the
    // omitted ancestors' values with the element's own xml:base and
    // replaces it on the attribute axis (sorted with the attributes).
    assert_eq!(
        canonicalize_subset(
            "<a xml:base=\"http://example.org/\"><b xml:base=\"sub/x\">t</b></a>",
            "//b",
            false
        )
        .unwrap(),
        "<b xml:base=\"http://example.org/sub/x\">t</b>"
    );
    assert_eq!(
        canonicalize_subset(
            "<doc xml:base=\"http://example.org/a/\" xml:lang=\"en\">\
             <e6 xml:base=\"b/\" a=\"1\"><x/></e6></doc>",
            "//e6",
            false
        )
        .unwrap(),
        "<e6 a=\"1\" xml:base=\"http://example.org/a/b/\" xml:lang=\"en\">\
         <x></x></e6>"
    );
    // An apex xml:base with no omitted ancestor carrying one is an
    // ordinary attribute and stays unchanged.
    assert_eq!(
        canonicalize_subset(
            "<doc><e6 xml:base=\"/x/\" a=\"1\"><x/></e6></doc>",
            "//e6",
            false
        )
        .unwrap(),
        "<e6 a=\"1\" xml:base=\"/x/\"><x></x></e6>"
    );
}

#[test]
fn document_level_siblings_match_ruby_exclusive_processor() {
    // Ruby's ExclusiveC14n reference processor lays document-level
    // siblings under the root after the document element.
    let options = ExclusiveC14nOptions {
        with_comments: true,
        ..ExclusiveC14nOptions::default()
    };
    assert_eq!(
        canonicalize_exclusive_with("<!--a--><r><!-- in -->x</r><!--z-->", &options).unwrap(),
        "<r><!-- in -->x</r>\n<!--a-->\n\n<!--z-->\n"
    );
    assert_eq!(
        canonicalize_exclusive("<?p1 d?><r>x</r><?p2 e?>").unwrap(),
        "<r>x</r>\n<?p1 d?>\n\n<?p2 e?>\n"
    );
}
