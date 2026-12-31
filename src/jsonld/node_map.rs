//! Node Map Generation (JSON-LD 1.1 Section 7.2), Generate Blank Node
//! Identifier (Section 7.4) and the Deserialize JSON-LD to RDF algorithm
//! (Section 8).

use std::collections::{BTreeMap, HashSet};

use crate::error::{Error, Result};
use crate::json::{JsonNumber, JsonValue};
use crate::rdfc::{Dataset, Literal, Quad, Term, RDF_LANGSTRING, XSD_STRING};

use super::context::Processor;
use super::iri;
use super::RdfDirection;

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const RDF_FIRST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#first";
const RDF_REST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#rest";
const RDF_NIL: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#nil";
const RDF_JSON: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON";
const RDF_VALUE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#value";
const RDF_LANGUAGE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#language";
const RDF_DIRECTION: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#direction";
const XSD_BOOLEAN: &str = "http://www.w3.org/2001/XMLSchema#boolean";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
const XSD_DOUBLE: &str = "http://www.w3.org/2001/XMLSchema#double";
const I18N_NAMESPACE: &str = "https://www.w3.org/ns/i18n#";

/// 10^21: JSON numbers with an absolute value at or above this are
/// serialized as doubles (JSON-LD 1.1 Section 8.2).
const DOUBLE_THRESHOLD: u128 = 1_000_000_000_000_000_000_000;

fn jsonld_error(message: impl Into<String>) -> Error {
    Error::JsonLd(message.into())
}

/// An object or datum held by a node in the node map.
#[derive(Debug, Clone, PartialEq)]
enum NodeValue {
    /// A node reference (`{"@id": id}`).
    NodeRef(String),
    /// A value object.
    Value(ValueObject),
    /// A list object.
    List {
        items: Vec<NodeValue>,
        index: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
struct ValueObject {
    value: JsonValue,
    datatype: Option<String>,
    language: Option<String>,
    direction: Option<String>,
    index: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct NodeRecord {
    types: Vec<String>,
    properties: BTreeMap<String, Vec<NodeValue>>,
    index: Option<String>,
}

/// graph name (`@default` or an IRI / blank node identifier) → subject
/// id → node record.
type NodeMap = BTreeMap<String, BTreeMap<String, NodeRecord>>;

/// The Generate Blank Node Identifier issuer (Section 7.4): relabels
/// input blank node identifiers to `_:b0`, `_:b1`, ... in first-seen
/// order and mints fresh labels for anonymous nodes, list cells and
/// compound-literal literals.
struct BlankNodeIssuer {
    issued: BTreeMap<String, String>,
    counter: usize,
}

impl BlankNodeIssuer {
    fn new() -> Self {
        BlankNodeIssuer {
            issued: BTreeMap::new(),
            counter: 0,
        }
    }

    fn issue(&mut self, identifier: Option<&str>) -> String {
        if let Some(identifier) = identifier {
            if let Some(existing) = self.issued.get(identifier) {
                return existing.clone();
            }
        }
        let new_identifier = format!("_:b{}", self.counter);
        self.counter += 1;
        if let Some(identifier) = identifier {
            self.issued
                .insert(identifier.to_string(), new_identifier.clone());
        }
        new_identifier
    }
}

fn blank_label(id: &str) -> String {
    id.strip_prefix("_:").unwrap_or(id).to_string()
}

fn entry_get<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn string_entry(entries: &[(String, JsonValue)], key: &str) -> Option<String> {
    entry_get(entries, key)
        .and_then(JsonValue::as_str)
        .map(str::to_string)
}

fn type_string_from_entry(entries: &[(String, JsonValue)]) -> Option<String> {
    match entry_get(entries, "@type")? {
        JsonValue::String(text) => Some(text.clone()),
        JsonValue::Array(items) if items.len() == 1 => items[0].as_str().map(str::to_string),
        _ => None,
    }
}

fn values_of(value: &JsonValue) -> Vec<&JsonValue> {
    match value {
        JsonValue::Array(items) => items.iter().collect(),
        other => vec![other],
    }
}

/// Active subject during node map generation: either a node id being
/// filled, or the referenced node of a reverse-property relationship.
#[derive(Clone)]
enum ActiveSubject {
    Node(String),
    ReverseRef(String),
}

fn push_unique_property(
    node_map: &mut NodeMap,
    graph: &str,
    subject: &str,
    property: &str,
    value: NodeValue,
) {
    let node = node_map
        .entry(graph.to_string())
        .or_default()
        .entry(subject.to_string())
        .or_default();
    let values = node.properties.entry(property.to_string()).or_default();
    if !values.contains(&value) {
        values.push(value);
    }
}

#[allow(clippy::too_many_arguments)]
fn append_node_value(
    node_map: &mut NodeMap,
    active_graph: &str,
    active_subject: Option<&ActiveSubject>,
    active_property: Option<&str>,
    list: Option<&mut Vec<NodeValue>>,
    value: NodeValue,
) {
    if let Some(list) = list {
        list.push(value);
        return;
    }
    if let (Some(ActiveSubject::Node(subject)), Some(property)) = (active_subject, active_property)
    {
        push_unique_property(node_map, active_graph, subject, property, value);
    }
}

/// Node Map Generation (JSON-LD 1.1 Section 7.2).
#[allow(clippy::too_many_arguments)]
fn generate_node_map(
    proc: &mut Processor,
    element: &JsonValue,
    node_map: &mut NodeMap,
    active_graph: &str,
    active_subject: Option<&ActiveSubject>,
    active_property: Option<&str>,
    mut list: Option<&mut Vec<NodeValue>>,
    issuer: &mut BlankNodeIssuer,
    depth: usize,
) -> Result<()> {
    if depth > proc.options.max_depth {
        return Err(Error::SizeLimitExceeded {
            kind: "jsonld_depth".to_string(),
            actual: depth,
            limit: proc.options.max_depth,
        });
    }
    match element {
        JsonValue::Array(items) => {
            for item in items {
                generate_node_map(
                    proc,
                    item,
                    node_map,
                    active_graph,
                    active_subject,
                    active_property,
                    list.as_deref_mut(),
                    issuer,
                    depth + 1,
                )?;
            }
            Ok(())
        }
        JsonValue::Object(entries) => generate_node_object(
            proc,
            entries,
            node_map,
            active_graph,
            active_subject,
            active_property,
            list,
            issuer,
            depth,
        ),
        _ => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn generate_node_object(
    proc: &mut Processor,
    entries: &[(String, JsonValue)],
    node_map: &mut NodeMap,
    active_graph: &str,
    active_subject: Option<&ActiveSubject>,
    active_property: Option<&str>,
    list: Option<&mut Vec<NodeValue>>,
    issuer: &mut BlankNodeIssuer,
    depth: usize,
) -> Result<()> {
    // Value object.
    if let Some(value_field) = entry_get(entries, "@value") {
        let value_object = ValueObject {
            value: value_field.clone(),
            datatype: type_string_from_entry(entries),
            language: string_entry(entries, "@language"),
            direction: string_entry(entries, "@direction"),
            index: string_entry(entries, "@index"),
        };
        append_node_value(
            node_map,
            active_graph,
            active_subject,
            active_property,
            list,
            NodeValue::Value(value_object),
        );
        return Ok(());
    }

    // List object.
    if let Some(list_value) = entry_get(entries, "@list") {
        let mut list_items: Vec<NodeValue> = Vec::new();
        generate_node_map(
            proc,
            list_value,
            node_map,
            active_graph,
            active_subject,
            active_property,
            Some(&mut list_items),
            issuer,
            depth + 1,
        )?;
        let node_value = NodeValue::List {
            items: list_items,
            index: string_entry(entries, "@index"),
        };
        append_node_value(
            node_map,
            active_graph,
            active_subject,
            active_property,
            list,
            node_value,
        );
        return Ok(());
    }

    // Node object: relabel blank node types, then the node id (the
    // order the specification prescribes).
    let mut types: Vec<String> = Vec::new();
    match entry_get(entries, "@type") {
        Some(JsonValue::String(text)) => types.push(text.clone()),
        Some(JsonValue::Array(items)) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    types.push(text.to_string());
                }
            }
        }
        _ => {}
    }
    let mut mapped_types: Vec<String> = Vec::new();
    for raw_type in types {
        let mapped = if iri::is_blank_node_id(&raw_type) {
            issuer.issue(Some(&raw_type))
        } else {
            raw_type
        };
        if !mapped_types.contains(&mapped) {
            mapped_types.push(mapped);
        }
    }

    let id = match entry_get(entries, "@id") {
        Some(JsonValue::String(raw_id)) => {
            if iri::is_blank_node_id(raw_id) {
                issuer.issue(Some(raw_id))
            } else {
                raw_id.to_string()
            }
        }
        // An @id that expanded to null is not well-formed; the marker
        // never passes term_for_id, so the node and references to it
        // are dropped by the toRDF well-formedness filter.
        Some(_) => "@null".to_string(),
        None => issuer.issue(None),
    };

    // Ensure the node record exists.
    node_map
        .entry(active_graph.to_string())
        .or_default()
        .entry(id.clone())
        .or_default();

    match active_subject {
        Some(ActiveSubject::ReverseRef(referenced_id)) => {
            if let Some(property) = active_property {
                push_unique_property(
                    node_map,
                    active_graph,
                    &id,
                    property,
                    NodeValue::NodeRef(referenced_id.clone()),
                );
            }
        }
        _ => {
            if let Some(property) = active_property {
                let reference = NodeValue::NodeRef(id.clone());
                if let Some(list) = list {
                    list.push(reference);
                } else if let Some(ActiveSubject::Node(subject_id)) = active_subject {
                    push_unique_property(node_map, active_graph, subject_id, property, reference);
                }
            }
        }
    }

    if !mapped_types.is_empty() {
        let node = node_map
            .entry(active_graph.to_string())
            .or_default()
            .entry(id.clone())
            .or_default();
        for mapped in mapped_types {
            if !node.types.contains(&mapped) {
                node.types.push(mapped);
            }
        }
    }

    if let Some(index) = string_entry(entries, "@index") {
        let node = node_map
            .entry(active_graph.to_string())
            .or_default()
            .entry(id.clone())
            .or_default();
        if let Some(existing) = &node.index {
            if existing != &index {
                return Err(jsonld_error(format!(
                    "conflicting indexes: node {id} has both {existing:?} and {index:?}"
                )));
            }
        }
        node.index = Some(index);
    }

    if let Some(JsonValue::Object(reverse_entries)) = entry_get(entries, "@reverse") {
        for (property, values) in reverse_entries {
            for value in values_of(values) {
                let reverse_subject = ActiveSubject::ReverseRef(id.clone());
                generate_node_map(
                    proc,
                    value,
                    node_map,
                    active_graph,
                    Some(&reverse_subject),
                    Some(property),
                    None,
                    issuer,
                    depth + 1,
                )?;
            }
        }
    }

    if let Some(graph_value) = entry_get(entries, "@graph") {
        generate_node_map(
            proc,
            graph_value,
            node_map,
            &id,
            None,
            None,
            None,
            issuer,
            depth + 1,
        )?;
    }

    if let Some(included) = entry_get(entries, "@included") {
        generate_node_map(
            proc,
            included,
            node_map,
            active_graph,
            None,
            None,
            None,
            issuer,
            depth + 1,
        )?;
    }

    let mut property_entries: Vec<(&String, &JsonValue)> = entries
        .iter()
        .map(|(key, value)| (key, value))
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "@id"
                    | "@type"
                    | "@value"
                    | "@language"
                    | "@direction"
                    | "@index"
                    | "@list"
                    | "@set"
                    | "@reverse"
                    | "@graph"
                    | "@included"
            )
        })
        .collect();
    property_entries.sort_by(|left, right| left.0.cmp(right.0));
    for (property, value) in property_entries {
        let property_name = if iri::is_blank_node_id(property) {
            issuer.issue(Some(property))
        } else {
            property.clone()
        };
        let subject = ActiveSubject::Node(id.clone());
        generate_node_map(
            proc,
            value,
            node_map,
            active_graph,
            Some(&subject),
            Some(&property_name),
            None,
            issuer,
            depth + 1,
        )?;
    }

    Ok(())
}

/// One triple generated by Object to RDF / List to RDF conversion; the
/// enclosing graph is applied by the caller.
struct Triple {
    subject: Term,
    predicate: String,
    object: Term,
}

struct ToRdfBuilder<'a, 'b> {
    proc: &'a mut Processor<'b>,
    dataset: Dataset,
    seen: HashSet<Quad>,
    issuer: BlankNodeIssuer,
}

impl ToRdfBuilder<'_, '_> {
    fn add_quad(
        &mut self,
        subject: Term,
        predicate: String,
        object: Term,
        graph: Option<Term>,
    ) -> Result<()> {
        let quad = Quad {
            subject,
            predicate,
            object,
            graph,
        };
        if self.seen.contains(&quad) {
            return Ok(());
        }
        if self.dataset.quads.len() >= self.proc.options.max_quads {
            return Err(Error::SizeLimitExceeded {
                kind: "jsonld_quads".to_string(),
                actual: self.dataset.quads.len() + 1,
                limit: self.proc.options.max_quads,
            });
        }
        self.seen.insert(quad.clone());
        self.dataset.quads.push(quad);
        Ok(())
    }

    fn term_for_id(id: &str) -> Option<Term> {
        if id.starts_with("_:") {
            if iri::is_well_formed_blank_node(id) {
                Some(Term::BlankNode(blank_label(id)))
            } else {
                None
            }
        } else if iri::is_well_formed_iri(id) {
            Some(Term::Iri(id.to_string()))
        } else {
            None
        }
    }

    fn convert(&mut self, node_map: &NodeMap) -> Result<()> {
        for (graph_name, graph) in node_map {
            let graph_term: Option<Term> = if graph_name == "@default" {
                None
            } else {
                match Self::term_for_id(graph_name) {
                    Some(term) => Some(term),
                    None => continue,
                }
            };
            for (subject_id, node) in graph {
                let Some(subject) = Self::term_for_id(subject_id) else {
                    continue;
                };
                for type_id in &node.types {
                    let Some(object) = Self::term_for_id(type_id) else {
                        continue;
                    };
                    self.add_quad(
                        subject.clone(),
                        RDF_TYPE.to_string(),
                        object,
                        graph_term.clone(),
                    )?;
                }
                for (property, values) in &node.properties {
                    if property.starts_with('@') {
                        continue;
                    }
                    // Generalised RDF (blank node predicates) is not
                    // produced: the JSON-LD 1.1 default drops them.
                    if iri::is_blank_node_id(property) {
                        continue;
                    }
                    if !iri::is_well_formed_iri(property) {
                        continue;
                    }
                    for item in values {
                        let mut list_triples: Vec<Triple> = Vec::new();
                        if let Some(object) = self.object_to_rdf(item, &mut list_triples)? {
                            self.add_quad(
                                subject.clone(),
                                property.clone(),
                                object,
                                graph_term.clone(),
                            )?;
                        }
                        for triple in list_triples {
                            self.add_quad(
                                triple.subject,
                                triple.predicate,
                                triple.object,
                                graph_term.clone(),
                            )?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Object to RDF Conversion (JSON-LD 1.1 Section 8.2).
    fn object_to_rdf(
        &mut self,
        item: &NodeValue,
        list_triples: &mut Vec<Triple>,
    ) -> Result<Option<Term>> {
        match item {
            NodeValue::NodeRef(id) => Ok(Self::term_for_id(id)),
            NodeValue::List { items, .. } => Ok(Some(self.list_to_rdf(items, list_triples)?)),
            NodeValue::Value(value) => self.value_object_to_rdf(value, list_triples),
        }
    }

    fn value_object_to_rdf(
        &mut self,
        value_object: &ValueObject,
        list_triples: &mut Vec<Triple>,
    ) -> Result<Option<Term>> {
        let mut datatype = value_object.datatype.clone();
        if let Some(dt) = &datatype {
            if dt != "@json" && !iri::is_well_formed_iri(dt) {
                return Ok(None);
            }
        }
        if let Some(language) = &value_object.language {
            if !iri::is_well_formed_language(language) {
                return Ok(None);
            }
        }

        let lexical = if datatype.as_deref() == Some("@json") {
            let canonical = crate::json::jcs::serialize(&value_object.value)
                .map_err(|error| jsonld_error(format!("invalid @json literal: {error}")))?;
            datatype = Some(RDF_JSON.to_string());
            canonical
        } else {
            match &value_object.value {
                JsonValue::Bool(flag) => {
                    if datatype.is_none() {
                        datatype = Some(XSD_BOOLEAN.to_string());
                    }
                    if *flag { "true" } else { "false" }.to_string()
                }
                JsonValue::Number(number) => {
                    let force_double = datatype.as_deref() == Some(XSD_DOUBLE);
                    let use_double = match number {
                        JsonNumber::Int(value) => value.unsigned_abs() >= DOUBLE_THRESHOLD,
                        JsonNumber::Float(value) => {
                            if !value.is_finite() {
                                return Err(jsonld_error(
                                    "invalid number: non-finite JSON numbers cannot be canonicalized",
                                ));
                            }
                            value.fract() != 0.0 || value.abs() >= 1e21
                        }
                    } || force_double;
                    if use_double {
                        let float = match number {
                            JsonNumber::Int(value) => *value as f64,
                            JsonNumber::Float(value) => *value,
                        };
                        if datatype.is_none() {
                            datatype = Some(XSD_DOUBLE.to_string());
                        }
                        canonical_double(float)
                    } else {
                        if datatype.is_none() {
                            datatype = Some(XSD_INTEGER.to_string());
                        }
                        match number {
                            JsonNumber::Int(value) => value.to_string(),
                            JsonNumber::Float(value) => (*value as i128).to_string(),
                        }
                    }
                }
                JsonValue::String(text) => {
                    if datatype.is_none() {
                        datatype = Some(if value_object.language.is_some() {
                            RDF_LANGSTRING.to_string()
                        } else {
                            XSD_STRING.to_string()
                        });
                    }
                    text.clone()
                }
                other => {
                    return Err(jsonld_error(format!(
                        "invalid value object: @value {other:?} cannot become an RDF literal"
                    )))
                }
            }
        };

        if let Some(direction) = value_object.direction.as_deref() {
            match self.proc.options.rdf_direction {
                RdfDirection::None => {}
                RdfDirection::I18nDatatype => {
                    let language = value_object
                        .language
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    return Ok(Some(Term::Literal(Literal {
                        lexical_form: lexical,
                        datatype: format!("{I18N_NAMESPACE}{language}_{direction}"),
                        language: None,
                    })));
                }
                RdfDirection::CompoundLiteral => {
                    let bnode_id = self.issuer.issue(None);
                    let label = blank_label(&bnode_id);
                    let subject = Term::BlankNode(label.clone());
                    list_triples.push(Triple {
                        subject: subject.clone(),
                        predicate: RDF_VALUE.to_string(),
                        object: Term::Literal(Literal {
                            lexical_form: lexical,
                            datatype: XSD_STRING.to_string(),
                            language: None,
                        }),
                    });
                    if let Some(language) = &value_object.language {
                        list_triples.push(Triple {
                            subject: subject.clone(),
                            predicate: RDF_LANGUAGE.to_string(),
                            object: Term::Literal(Literal {
                                lexical_form: language.to_ascii_lowercase(),
                                datatype: XSD_STRING.to_string(),
                                language: None,
                            }),
                        });
                    }
                    list_triples.push(Triple {
                        subject,
                        predicate: RDF_DIRECTION.to_string(),
                        object: Term::Literal(Literal {
                            lexical_form: direction.to_string(),
                            datatype: XSD_STRING.to_string(),
                            language: None,
                        }),
                    });
                    return Ok(Some(Term::BlankNode(label)));
                }
            }
        }

        let datatype = datatype.unwrap_or_else(|| XSD_STRING.to_string());
        let language = if datatype == RDF_LANGSTRING {
            value_object.language.clone()
        } else {
            None
        };
        Ok(Some(Term::Literal(Literal {
            lexical_form: lexical,
            datatype,
            language,
        })))
    }

    /// List to RDF Conversion (JSON-LD 1.1 Section 8.3).
    fn list_to_rdf(&mut self, items: &[NodeValue], list_triples: &mut Vec<Triple>) -> Result<Term> {
        if items.is_empty() {
            return Ok(Term::Iri(RDF_NIL.to_string()));
        }
        let bnodes: Vec<String> = (0..items.len())
            .map(|_| blank_label(&self.issuer.issue(None)))
            .collect();
        for (index, item) in items.iter().enumerate() {
            let mut embedded: Vec<Triple> = Vec::new();
            let object = self.object_to_rdf(item, &mut embedded)?;
            if let Some(object) = object {
                list_triples.push(Triple {
                    subject: Term::BlankNode(bnodes[index].clone()),
                    predicate: RDF_FIRST.to_string(),
                    object,
                });
            }
            let rest = if index + 1 < bnodes.len() {
                Term::BlankNode(bnodes[index + 1].clone())
            } else {
                Term::Iri(RDF_NIL.to_string())
            };
            list_triples.push(Triple {
                subject: Term::BlankNode(bnodes[index].clone()),
                predicate: RDF_REST.to_string(),
                object: rest,
            });
            list_triples.extend(embedded);
        }
        Ok(Term::BlankNode(bnodes[0].clone()))
    }
}

/// Canonical `xsd:double` lexical form (JSON-LD 1.1 Section 8.6):
/// `(value).toExponential(15).replace(/(\d)0*e\+?/, '$1E')`, with zero
/// serialized as `0.0E0`.
pub(crate) fn canonical_double(value: f64) -> String {
    if value == 0.0 {
        return "0.0E0".to_string();
    }
    if !value.is_finite() {
        return if value.is_nan() {
            "NaN".to_string()
        } else if value.is_sign_positive() {
            "INF".to_string()
        } else {
            "-INF".to_string()
        };
    }
    let formatted = format!("{value:.15e}");
    let (mantissa, exponent) = formatted
        .split_once('e')
        .unwrap_or((formatted.as_str(), "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let (sign, digits) = if let Some(rest) = mantissa.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", mantissa)
    };
    let (integer_part, fraction_part) = digits.split_once('.').unwrap_or((digits, "0"));
    let trimmed_fraction = fraction_part.trim_end_matches('0');
    let fraction = if trimmed_fraction.is_empty() {
        "0"
    } else {
        trimmed_fraction
    };
    format!("{sign}{integer_part}.{fraction}E{exponent}")
}

/// Converts an expanded JSON-LD document to an RDF dataset.
pub(crate) fn dataset_from_expanded(proc: &mut Processor, expanded: &JsonValue) -> Result<Dataset> {
    let mut node_map: NodeMap = BTreeMap::new();
    node_map.insert("@default".to_string(), BTreeMap::new());
    let mut issuer = BlankNodeIssuer::new();
    if matches!(expanded, JsonValue::Array(_) | JsonValue::Object(_)) {
        generate_node_map(
            proc,
            expanded,
            &mut node_map,
            "@default",
            None,
            None,
            None,
            &mut issuer,
            0,
        )?;
    }
    let mut builder = ToRdfBuilder {
        proc,
        dataset: Dataset::default(),
        seen: HashSet::new(),
        issuer,
    };
    builder.convert(&node_map)?;
    Ok(builder.dataset)
}
