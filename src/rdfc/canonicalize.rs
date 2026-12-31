//! The RDFC-1.0 canonicalization algorithm (W3C Recommendation,
//! 2024): canonical issuer, first-degree hashes, N-degree hash
//! refinement with permutation search and the dataset relabeling.

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::util::sha256_hex;

use super::nquads::{serialize_quad_with, Dataset, Quad, Term};
use super::{RdfcOptions, MAX_RECURSION_DEPTH};

/// An identifier issuer (RDFC-1.0 Section 4.5): maps existing blank node
/// identifiers to issued identifiers `<prefix><counter>`, in issuance
/// order.
#[derive(Debug, Clone)]
struct IdentifierIssuer {
    prefix: &'static str,
    issued: BTreeMap<String, String>,
    order: Vec<String>,
    counter: usize,
}

impl IdentifierIssuer {
    fn new(prefix: &'static str) -> Self {
        Self {
            prefix,
            issued: BTreeMap::new(),
            order: Vec::new(),
            counter: 0,
        }
    }

    fn get(&self, existing: &str) -> Option<&str> {
        self.issued.get(existing).map(String::as_str)
    }

    fn has(&self, existing: &str) -> bool {
        self.issued.contains_key(existing)
    }

    fn issue(&mut self, existing: &str) -> String {
        if let Some(identifier) = self.issued.get(existing) {
            return identifier.clone();
        }
        let identifier = format!("{}{}", self.prefix, self.counter);
        self.counter += 1;
        self.issued.insert(existing.to_string(), identifier.clone());
        self.order.push(existing.to_string());
        identifier
    }

    fn old_ids(&self) -> &[String] {
        &self.order
    }
}

struct Canonicalizer<'a> {
    quads: &'a [Quad],
    quads_by_blank: BTreeMap<String, Vec<usize>>,
    first_degree_hashes: BTreeMap<String, String>,
    canonical_issuer: IdentifierIssuer,
    remaining_deep_iterations: usize,
    max_deep_iterations: usize,
}

/// Result of canonicalizing a parsed dataset: the relabeled quads (with
/// canonical `c14n` labels) and the issued identifiers map.
pub(super) fn canonicalize_dataset(
    dataset: &Dataset,
    options: &RdfcOptions,
) -> Result<(Dataset, BTreeMap<String, String>)> {
    let mut quads_by_blank: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, quad) in dataset.quads.iter().enumerate() {
        for label in quad_blank_labels(quad) {
            quads_by_blank.entry(label).or_default().push(index);
        }
    }

    let mut state = Canonicalizer {
        quads: &dataset.quads,
        quads_by_blank,
        first_degree_hashes: BTreeMap::new(),
        canonical_issuer: IdentifierIssuer::new("c14n"),
        remaining_deep_iterations: 0,
        max_deep_iterations: 0,
    };

    // Steps 2-3: first-degree hash for every blank node.
    let labels: Vec<String> = state.quads_by_blank.keys().cloned().collect();
    for label in &labels {
        let hash = state.hash_first_degree_quads(label);
        state.first_degree_hashes.insert(label.clone(), hash);
    }
    let mut hash_to_blank_nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for label in &labels {
        let hash = state.first_degree_hashes[label].clone();
        hash_to_blank_nodes
            .entry(hash)
            .or_default()
            .push(label.clone());
    }

    // Step 4: unique first-degree hashes get canonical identifiers in
    // code point order of the hash; the rest are deferred to step 5.
    let mut non_unique: Vec<Vec<String>> = Vec::new();
    for id_list in hash_to_blank_nodes.values() {
        if id_list.len() > 1 {
            non_unique.push(id_list.clone());
        } else {
            state.canonical_issuer.issue(&id_list[0]);
        }
    }

    // Dataset poisoning defense: the default Hash N-Degree Quads budget
    // is the cube of the number of blank nodes sharing a first-degree
    // hash (the W3C test suite's "high" complexity tier, rdf-canonize's
    // maxWorkFactor = 3). It admits the computable poison graphs
    // test044-046 and refuses the poison clique test074.
    let non_unique_count: usize = non_unique.iter().map(Vec::len).sum();
    let default_budget = non_unique_count
        .saturating_mul(non_unique_count)
        .saturating_mul(non_unique_count);
    let max_deep_iterations = options.max_deep_iterations.unwrap_or(default_budget);
    state.max_deep_iterations = max_deep_iterations;
    state.remaining_deep_iterations = max_deep_iterations;

    // Step 5: N-degree refinement for each shared first-degree hash, in
    // code point order of the hash.
    for id_list in &non_unique {
        let mut hash_path_list: Vec<(String, IdentifierIssuer)> = Vec::new();
        for identifier in id_list {
            if state.canonical_issuer.has(identifier) {
                continue;
            }
            let mut temporary_issuer = IdentifierIssuer::new("b");
            temporary_issuer.issue(identifier);
            let result = state.hash_n_degree_quads(identifier, temporary_issuer, 0)?;
            hash_path_list.push(result);
        }
        hash_path_list.sort_by(|left, right| left.0.cmp(&right.0));
        for (_, temporary_issuer) in &hash_path_list {
            for existing in temporary_issuer.old_ids() {
                state.canonical_issuer.issue(existing);
            }
        }
    }

    // Step 6: relabel the dataset from the issued identifiers map.
    let issued: BTreeMap<String, String> = state.canonical_issuer.issued;
    let mut quads = Vec::with_capacity(dataset.quads.len());
    for quad in &dataset.quads {
        quads.push(relabel_quad(quad, &issued)?);
    }
    Ok((Dataset { quads }, issued))
}

impl Canonicalizer<'_> {
    /// Section 4.6 Hash First Degree Quads.
    fn hash_first_degree_quads(&self, reference: &str) -> String {
        let mut nquads: Vec<String> = self.quads_by_blank[reference]
            .iter()
            .map(|&index| {
                serialize_quad_with(&self.quads[index], &|label| {
                    if label == reference {
                        "a".to_string()
                    } else {
                        "z".to_string()
                    }
                })
            })
            .collect();
        nquads.sort();
        let mut joined = String::new();
        for nquad in &nquads {
            joined.push_str(nquad);
        }
        sha256_hex(joined.as_bytes())
    }

    /// Section 4.8 Hash N-Degree Quads.
    fn hash_n_degree_quads(
        &mut self,
        identifier: &str,
        mut issuer: IdentifierIssuer,
        depth: usize,
    ) -> Result<(String, IdentifierIssuer)> {
        if depth >= MAX_RECURSION_DEPTH {
            return Err(Error::SizeLimitExceeded {
                kind: "rdfc_depth".to_string(),
                actual: depth + 1,
                limit: MAX_RECURSION_DEPTH,
            });
        }
        if self.remaining_deep_iterations == 0 {
            return Err(Error::Rdfc(format!(
                "maximum Hash N-Degree Quads iterations exceeded ({})",
                self.max_deep_iterations
            )));
        }
        self.remaining_deep_iterations -= 1;

        // Step 3: related hashes for every blank node component of the
        // mention set that is not `identifier`.
        let mut hash_to_related: BTreeMap<String, Vec<String>> = BTreeMap::new();
        {
            let quad_indices = self.quads_by_blank[identifier].clone();
            for quad_index in quad_indices {
                let quad = &self.quads[quad_index];
                let components = [
                    ("s", Some(&quad.subject)),
                    ("o", Some(&quad.object)),
                    ("g", quad.graph.as_ref()),
                ];
                for (position, component) in components {
                    let Some(Term::BlankNode(related)) = component else {
                        continue;
                    };
                    if related == identifier {
                        continue;
                    }
                    let hash = hash_related_blank_node(
                        &self.canonical_issuer,
                        &self.first_degree_hashes,
                        related,
                        quad,
                        &issuer,
                        position,
                    );
                    hash_to_related
                        .entry(hash)
                        .or_default()
                        .push(related.clone());
                }
            }
        }

        // Steps 5-6: for each related hash, explore the permutations of
        // its blank node list and keep the shortest (then code point
        // least) gossip path.
        let mut data_to_hash = String::new();
        for (related_hash, blank_node_list) in hash_to_related {
            data_to_hash.push_str(&related_hash);
            let mut permutation = blank_node_list;
            permutation.sort();
            let mut chosen_path: Option<String> = None;
            let mut chosen_issuer: Option<IdentifierIssuer> = None;
            loop {
                let mut issuer_copy = issuer.clone();
                let mut path = String::new();
                let mut recursion_list: Vec<String> = Vec::new();
                let mut skip = false;

                for related in &permutation {
                    if let Some(canonical_identifier) = self.canonical_issuer.get(related) {
                        path.push_str("_:");
                        path.push_str(canonical_identifier);
                    } else {
                        if !issuer_copy.has(related) {
                            recursion_list.push(related.clone());
                        }
                        let issued = issuer_copy.issue(related);
                        path.push_str("_:");
                        path.push_str(&issued);
                    }
                    if let Some(chosen) = &chosen_path {
                        if path.as_str() > chosen.as_str() {
                            skip = true;
                            break;
                        }
                    }
                }

                if !skip {
                    for related in &recursion_list {
                        let (hash, updated_issuer) =
                            self.hash_n_degree_quads(related, issuer_copy.clone(), depth + 1)?;
                        let issued = issuer_copy.issue(related);
                        path.push_str("_:");
                        path.push_str(&issued);
                        path.push('<');
                        path.push_str(&hash);
                        path.push('>');
                        issuer_copy = updated_issuer;
                        if let Some(chosen) = &chosen_path {
                            if path.as_str() > chosen.as_str() {
                                skip = true;
                                break;
                            }
                        }
                    }
                }

                if !skip
                    && chosen_path
                        .as_ref()
                        .is_none_or(|chosen| path.as_str() < chosen.as_str())
                {
                    chosen_path = Some(path);
                    chosen_issuer = Some(issuer_copy);
                }

                if !next_permutation(&mut permutation) {
                    break;
                }
            }

            data_to_hash.push_str(
                chosen_path
                    .as_deref()
                    .expect("related blank node list is non-empty"),
            );
            issuer = chosen_issuer.expect("chosen issuer is set by the first permutation");
        }

        // Step 6: hash the data and return the updated issuer.
        Ok((sha256_hex(data_to_hash.as_bytes()), issuer))
    }
}

/// Section 4.7 Hash Related Blank Node.
fn hash_related_blank_node(
    canonical_issuer: &IdentifierIssuer,
    first_degree_hashes: &BTreeMap<String, String>,
    related: &str,
    quad: &Quad,
    issuer: &IdentifierIssuer,
    position: &str,
) -> String {
    let mut input = String::from(position);
    if position != "g" {
        input.push('<');
        input.push_str(&quad.predicate);
        input.push('>');
    }
    if let Some(identifier) = canonical_issuer.get(related) {
        input.push_str("_:");
        input.push_str(identifier);
    } else if let Some(identifier) = issuer.get(related) {
        input.push_str("_:");
        input.push_str(identifier);
    } else {
        input.push_str(&first_degree_hashes[related]);
    }
    sha256_hex(input.as_bytes())
}

/// Labels of the blank nodes in `quad` (subject, object, graph), unique
/// and in that order.
fn quad_blank_labels(quad: &Quad) -> Vec<String> {
    let mut labels: Vec<String> = Vec::new();
    let components = [Some(&quad.subject), Some(&quad.object), quad.graph.as_ref()];
    for component in components.into_iter().flatten() {
        if let Term::BlankNode(label) = component {
            if !labels.iter().any(|existing| existing == label) {
                labels.push(label.clone());
            }
        }
    }
    labels
}

/// Replaces every blank node label in `quad` with its issued canonical
/// identifier.
fn relabel_quad(quad: &Quad, issued: &BTreeMap<String, String>) -> Result<Quad> {
    fn relabel(term: &Term, issued: &BTreeMap<String, String>) -> Result<Term> {
        match term {
            Term::BlankNode(label) => issued
                .get(label)
                .map(|canonical| Term::BlankNode(canonical.clone()))
                .ok_or_else(|| {
                    Error::Rdfc(format!(
                        "internal error: no canonical identifier issued for blank node {label:?}"
                    ))
                }),
            other => Ok(other.clone()),
        }
    }
    Ok(Quad {
        subject: relabel(&quad.subject, issued)?,
        predicate: quad.predicate.clone(),
        object: relabel(&quad.object, issued)?,
        graph: quad
            .graph
            .as_ref()
            .map(|g| relabel(g, issued))
            .transpose()?,
    })
}

/// Advances `slice` to its next lexicographic permutation (of the
/// multiset), returning false after the last one. The initial slice must
/// be sorted ascending.
fn next_permutation<T: Ord>(slice: &mut [T]) -> bool {
    if slice.len() < 2 {
        return false;
    }
    let mut pivot = slice.len() - 1;
    while pivot > 0 && slice[pivot - 1] >= slice[pivot] {
        pivot -= 1;
    }
    if pivot == 0 {
        return false;
    }
    let mut swap = slice.len() - 1;
    while slice[swap] <= slice[pivot - 1] {
        swap -= 1;
    }
    slice.swap(pivot - 1, swap);
    slice[pivot..].reverse();
    true
}
