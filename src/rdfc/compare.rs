//! RDF dataset equivalence and structured statement-level diff over the
//! canonical N-Quads form.

use std::collections::BTreeMap;

use super::nquads::{Dataset, NQuads};
use super::{RdfcDiffResult, RdfcDifference, RdfcDifferenceKind};

/// Compares two canonicalized (relabeled) datasets statement by
/// statement, grouped by graph.
pub(super) fn diff_datasets(first: &Dataset, second: &Dataset) -> RdfcDiffResult {
    let first_statements = statements_by_line(first);
    let second_statements = statements_by_line(second);
    let mut differences = Vec::new();
    for (statement, graph) in &first_statements {
        if !second_statements.contains_key(statement) {
            differences.push(RdfcDifference {
                graph: graph.clone(),
                kind: RdfcDifferenceKind::MissingQuad,
                statement: statement.clone(),
                message: "quad present only in the first dataset".to_string(),
            });
        }
    }
    for (statement, graph) in &second_statements {
        if !first_statements.contains_key(statement) {
            differences.push(RdfcDifference {
                graph: graph.clone(),
                kind: RdfcDifferenceKind::ExtraQuad,
                statement: statement.clone(),
                message: "quad present only in the second dataset".to_string(),
            });
        }
    }
    differences.sort_by(|left, right| {
        left.graph
            .cmp(&right.graph)
            .then_with(|| left.statement.cmp(&right.statement))
            .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
    });
    RdfcDiffResult {
        equivalent: differences.is_empty(),
        differences,
    }
}

/// Maps each canonical statement (without the trailing newline) to its
/// graph label display: `""` for the default graph, otherwise the
/// canonical N-Quads term (`<iri>` or `_:c14nN`).
fn statements_by_line(dataset: &Dataset) -> BTreeMap<String, String> {
    let mut statements = BTreeMap::new();
    for quad in &dataset.quads {
        let mut line = NQuads::serialize_quad(quad);
        if line.ends_with('\n') {
            line.pop();
        }
        let graph = match &quad.graph {
            Some(graph) => NQuads::serialize_term(graph),
            None => String::new(),
        };
        statements.insert(line, graph);
    }
    statements
}
