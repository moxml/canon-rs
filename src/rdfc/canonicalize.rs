//! The RDFC-1.0 canonicalization algorithm (W3C Recommendation,
//! 2024): canonical issuer, first-degree hashes, N-degree hash
//! refinement with permutation search and the dataset relabeling.

use std::collections::{BTreeMap, HashMap, HashSet};

use sha2::{Sha256, Sha384, Sha512};

use crate::error::{Error, Result};
use crate::util::hex_encode;

use super::nquads::{write_quad_masked, write_quad_relabeled, Dataset, Quad, Term};
use super::{RdfcDigest, RdfcOptions, MAX_RECURSION_DEPTH};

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

/// Blank node labels are interned to indexes in code point order once,
/// and the mention map, first-degree hashes and permutation lists all
/// operate on those indexes instead of cloning label strings into
/// `BTreeMap`/`Vec<String>` structures on every step.
struct Canonicalizer<'a> {
    quads: &'a [Quad],
    labels: Vec<&'a str>,
    label_ids: HashMap<&'a str, usize>,
    quads_by_blank: Vec<Vec<usize>>,
    first_degree_hashes: Vec<String>,
    canonical_issuer: IdentifierIssuer,
    remaining_deep_iterations: usize,
    max_deep_iterations: usize,
    digest: RdfcDigest,
}

/// Streams the sorted first-degree statement byte ranges into `D` and
/// returns the lowercase hex digest.
fn hash_ranges<D: sha2::Digest>(buffer: &str, ranges: &[(usize, usize)]) -> String {
    let bytes = buffer.as_bytes();
    let mut hasher = D::new();
    for &(start, end) in ranges {
        hasher.update(&bytes[start..end]);
    }
    hex_encode(&hasher.finalize())
}

/// Dispatches the first-degree hash over the sorted statement ranges to
/// the algorithm selected by `digest` (SHA-256 for the RDFC-1.0
/// Recommendation, SHA-384/SHA-512 for the post-quantum Data Integrity
/// cryptosuites).
fn hash_first_degree_ranges(digest: RdfcDigest, buffer: &str, ranges: &[(usize, usize)]) -> String {
    match digest {
        RdfcDigest::Sha256 => hash_ranges::<Sha256>(buffer, ranges),
        RdfcDigest::Sha384 => hash_ranges::<Sha384>(buffer, ranges),
        RdfcDigest::Sha512 => hash_ranges::<Sha512>(buffer, ranges),
    }
}

/// Runs the canonical labeling steps (RDFC-1.0 Sections 4.5-4.8) and
/// returns the issued identifiers map.
fn canonical_labels(dataset: &Dataset, options: &RdfcOptions) -> Result<BTreeMap<String, String>> {
    // Collect the unique blank node labels in code point order so the
    // interned ids reproduce the BTreeMap iteration order the algorithm
    // specifies (code point order of labels and first-degree hashes).
    let mut labels: Vec<&str> = Vec::new();
    {
        let mut seen: HashSet<&str> = HashSet::new();
        for quad in &dataset.quads {
            for term in [Some(&quad.subject), Some(&quad.object), quad.graph.as_ref()]
                .into_iter()
                .flatten()
            {
                if let Term::BlankNode(label) = term {
                    if seen.insert(label.as_str()) {
                        labels.push(label.as_str());
                    }
                }
            }
        }
    }
    labels.sort_unstable();
    let label_ids: HashMap<&str, usize> = labels
        .iter()
        .enumerate()
        .map(|(id, &label)| (label, id))
        .collect();

    // Step 1: blank node -> quads map (subject, object, graph order,
    // each quad listed once per blank node it mentions).
    let mut quads_by_blank: Vec<Vec<usize>> = vec![Vec::new(); labels.len()];
    for (quad_index, quad) in dataset.quads.iter().enumerate() {
        let mut ids = [0usize; 3];
        let mut count = 0usize;
        for term in [Some(&quad.subject), Some(&quad.object), quad.graph.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Term::BlankNode(label) = term {
                let id = label_ids[label.as_str()];
                if !ids[..count].contains(&id) {
                    ids[count] = id;
                    count += 1;
                }
            }
        }
        for &id in &ids[..count] {
            quads_by_blank[id].push(quad_index);
        }
    }

    // Steps 2-3: first-degree hash for every blank node, staging each
    // mention set's masked statements in one reusable buffer and
    // sorting byte ranges instead of allocating per-quad strings. The
    // hash algorithm follows `options.digest` (SHA-256 by default).
    let digest = options.digest;
    let mut first_degree_hashes: Vec<String> = Vec::with_capacity(labels.len());
    let mut hash_buffer = String::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (reference_id, &reference) in labels.iter().enumerate() {
        hash_buffer.clear();
        ranges.clear();
        for &quad_index in &quads_by_blank[reference_id] {
            let start = hash_buffer.len();
            write_quad_masked(&dataset.quads[quad_index], reference, &mut hash_buffer);
            ranges.push((start, hash_buffer.len()));
        }
        ranges.sort_unstable_by(|left, right| {
            hash_buffer[left.0..left.1].cmp(&hash_buffer[right.0..right.1])
        });
        first_degree_hashes.push(hash_first_degree_ranges(digest, &hash_buffer, &ranges));
    }

    let mut canonical_issuer = IdentifierIssuer::new("c14n");
    let mut non_unique: Vec<Vec<usize>> = Vec::new();
    {
        let mut hash_to_nodes: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (id, hash) in first_degree_hashes.iter().enumerate() {
            hash_to_nodes.entry(hash.as_str()).or_default().push(id);
        }
        // Step 4: unique first-degree hashes get canonical identifiers
        // in code point order of the hash; the rest are deferred.
        for (_, id_list) in hash_to_nodes {
            if id_list.len() > 1 {
                non_unique.push(id_list);
            } else {
                canonical_issuer.issue(labels[id_list[0]]);
            }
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

    let mut state = Canonicalizer {
        quads: &dataset.quads,
        labels,
        label_ids,
        quads_by_blank,
        first_degree_hashes,
        canonical_issuer,
        remaining_deep_iterations: max_deep_iterations,
        max_deep_iterations,
        digest,
    };

    // Step 5: N-degree refinement for each shared first-degree hash, in
    // code point order of the hash.
    for id_list in &non_unique {
        let mut hash_path_list: Vec<(String, IdentifierIssuer)> = Vec::new();
        for &id in id_list {
            let identifier = state.labels[id];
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

    Ok(state.canonical_issuer.issued)
}

/// Result of canonicalizing a parsed dataset: the relabeled quads (with
/// canonical `c14n` labels) and the issued identifiers map.
pub(super) fn canonicalize_dataset(
    dataset: &Dataset,
    options: &RdfcOptions,
) -> Result<(Dataset, BTreeMap<String, String>)> {
    let issued = canonical_labels(dataset, options)?;
    let mut quads = Vec::with_capacity(dataset.quads.len());
    for quad in &dataset.quads {
        quads.push(relabel_quad(quad, &issued)?);
    }
    Ok((Dataset { quads }, issued))
}

/// Result of canonicalizing a parsed dataset straight to its canonical
/// N-Quads text: relabeled statements are staged in one buffer and
/// ordered by byte range, so the intermediate relabeled `Dataset` and
/// per-statement `String`s are never allocated.
pub(super) fn canonicalize_document(
    dataset: &Dataset,
    options: &RdfcOptions,
) -> Result<(String, BTreeMap<String, String>)> {
    let issued = canonical_labels(dataset, options)?;
    let mut buffer = String::new();
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(dataset.quads.len());
    for quad in &dataset.quads {
        let start = buffer.len();
        write_quad_relabeled(quad, &issued, &mut buffer);
        ranges.push((start, buffer.len()));
    }
    ranges.sort_unstable_by(|left, right| buffer[left.0..left.1].cmp(&buffer[right.0..right.1]));
    let mut out = String::with_capacity(buffer.len());
    for (start, end) in ranges {
        out.push_str(&buffer[start..end]);
    }
    Ok((out, issued))
}

impl Canonicalizer<'_> {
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
        let identifier_id = self.label_ids[identifier];
        let mut hash_to_related: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &quad_index in &self.quads_by_blank[identifier_id] {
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
                let related_id = self.label_ids[related.as_str()];
                let hash = self.hash_related_blank_node(related_id, quad, &issuer, position);
                hash_to_related.entry(hash).or_default().push(related_id);
            }
        }

        // Steps 5-6: for each related hash, explore the permutations of
        // its blank node list and keep the shortest (then code point
        // least) gossip path.
        let mut data_to_hash = String::new();
        for (related_hash, blank_node_list) in hash_to_related {
            data_to_hash.push_str(&related_hash);
            let mut permutation = blank_node_list;
            permutation.sort_unstable();
            let mut chosen_path: Option<String> = None;
            let mut chosen_issuer: Option<IdentifierIssuer> = None;
            loop {
                let mut issuer_copy = issuer.clone();
                let mut path = String::new();
                let mut recursion_list: Vec<usize> = Vec::new();
                let mut skip = false;

                for &related_id in &permutation {
                    let related = self.labels[related_id];
                    if let Some(canonical_identifier) = self.canonical_issuer.get(related) {
                        path.push_str("_:");
                        path.push_str(canonical_identifier);
                    } else {
                        if !issuer_copy.has(related) {
                            recursion_list.push(related_id);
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
                    for &related_id in &recursion_list {
                        let related = self.labels[related_id];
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
        Ok((self.digest.hexdigest(data_to_hash.as_bytes()), issuer))
    }

    /// Section 4.7 Hash Related Blank Node.
    fn hash_related_blank_node(
        &self,
        related_id: usize,
        quad: &Quad,
        issuer: &IdentifierIssuer,
        position: &str,
    ) -> String {
        let related = self.labels[related_id];
        let mut input = String::from(position);
        if position != "g" {
            input.push('<');
            input.push_str(&quad.predicate);
            input.push('>');
        }
        if let Some(identifier) = self.canonical_issuer.get(related) {
            input.push_str("_:");
            input.push_str(identifier);
        } else if let Some(identifier) = issuer.get(related) {
            input.push_str("_:");
            input.push_str(identifier);
        } else {
            input.push_str(&self.first_degree_hashes[related_id]);
        }
        self.digest.hexdigest(input.as_bytes())
    }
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
