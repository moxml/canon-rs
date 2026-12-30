//! HTML text-node coalescing parity with moxml 0.6.90+
//! (`HtmlInput.coalesce_document`): the WHATWG engine may emit
//! adjacent text nodes; moxml merges them per element into the
//! preceding node before the formatter normalizes whitespace, so a
//! run of adjacent whitespace text nodes renders as one space rather
//! than one space per node.

use canon_rs::{canonical_form, Format};

#[test]
fn adjacent_whitespace_text_nodes_coalesce_before_normalization() {
    // The engine emits the newline before `</body>` and the trailing
    // newline after `</body>` as two adjacent text nodes in the body.
    // Under moxml 0.6.89 each normalized to its own space
    // (`</div>  </body>`); 0.6.90 coalesces them first, yielding one
    // space.
    assert_eq!(
        canonical_form(Format::Html, "<html><body><div>x</div>\n</body>\n</html>").unwrap(),
        "<html><head></head><body><div>x</div> </body></html>"
    );
    // A multi-newline run likewise collapses to a single space.
    assert_eq!(
        canonical_form(
            Format::Html,
            "<html>\n<body>\n<div>x</div>\n\n</body>\n</html>"
        )
        .unwrap(),
        "<html><head></head><body> <div>x</div> </body></html>"
    );
}
