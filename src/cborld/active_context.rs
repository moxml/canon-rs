//! The CBOR-LD active context: the term map in effect for an object,
//! together with type terms and the previous active context chain used
//! by the Revert Term Map Algorithm.
//!
//! This is the specification's simplified CBOR-LD context processing
//! (Active Context Processing algorithms), not the full JSON-LD 1.1
//! expansion context.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::error::Result;

use super::state::State;
use super::value::{self, Value};
use super::{codes, err};

/// A term definition: string-keyed properties (`@id`, `@type`,
/// `@context`, `protected`, `propagate`, ...).
pub(crate) type TermDef = BTreeMap<String, Value>;

/// A term map: term → definition.
pub(crate) type TermMap = BTreeMap<String, TermDef>;

/// Term-definition keys ignored when comparing definitions for the
/// protected-term redefinition check.
const IGNORED_DEFINITION_KEYS: [&str; 2] = ["protected", "propagate"];

pub(crate) fn term_def_from_value(value: &Value) -> Result<TermDef> {
    let Value::Map(entries) = value else {
        return Err(err(
            codes::ERR_INVALID_TERM_DEFINITION,
            format!(
                "term definition must be a map, got {}",
                value.type_name_ruby()
            ),
        ));
    };
    let mut definition = TermDef::new();
    for (key, item) in entries {
        let Value::Text(key) = key else {
            return Err(err(
                codes::ERR_INVALID_TERM_DEFINITION,
                format!(
                    "term definition keys must be strings, got {}",
                    key.type_name_ruby()
                ),
            ));
        };
        definition.insert(key.clone(), item.clone());
    }
    Ok(definition)
}

/// The CBOR-LD active context.
#[derive(Debug, Clone)]
pub(crate) struct ActiveContext {
    pub term_map: TermMap,
    pub previous: Option<Rc<ActiveContext>>,
    type_terms: Vec<String>,
}

impl ActiveContext {
    /// Initialize Active Context Algorithm.
    pub(crate) fn new(term_map: TermMap, previous: Option<Rc<ActiveContext>>) -> Self {
        let mut type_terms = vec!["@type".to_string()];
        for (term, definition) in &term_map {
            if definition.get("@id").and_then(|value| match value {
                Value::Text(text) => Some(text.as_str()),
                _ => None,
            }) == Some("@type")
            {
                type_terms.push(term.clone());
            }
        }
        ActiveContext {
            term_map,
            previous,
            type_terms,
        }
    }

    /// `@type` and every alias of `@type`.
    pub(crate) fn type_terms(&self) -> &[String] {
        &self.type_terms
    }

    fn child(&self, term_map: TermMap) -> ActiveContext {
        ActiveContext::new(term_map, Some(Rc::new(self.clone())))
    }

    /// Apply Embedded Contexts Algorithm.
    pub(crate) fn apply_embedded_contexts(
        &self,
        state: &mut State,
        input: &Value,
    ) -> Result<ActiveContext> {
        let term_map = update_term_map(
            state,
            &self.term_map,
            value::map_get(input, "@context"),
            false,
            false,
        )?;
        Ok(self.child(term_map))
    }

    /// Apply Property Scoped Contexts Algorithm.
    pub(crate) fn apply_property_scoped_contexts(
        &self,
        state: &mut State,
        term: &str,
    ) -> Result<ActiveContext> {
        let reverted = self.revert_term_map();
        let definition = self.term_map.get(term);
        let contexts = definition.and_then(|def| def.get("@context"));
        let term_map = update_term_map(state, &reverted, contexts, true, false)?;
        Ok(self.child(term_map))
    }

    /// Apply Type-Scoped Contexts Algorithm.
    pub(crate) fn apply_type_scoped_contexts(
        &self,
        state: &mut State,
        object_types: &[Value],
    ) -> Result<ActiveContext> {
        let mut sorted: Vec<String> = object_types
            .iter()
            .map(|value| match value {
                Value::Text(text) => text.clone(),
                other => other.ruby_to_s(),
            })
            .collect();
        sorted.sort();
        sorted.dedup();
        let mut term_map = self.term_map.clone();
        for type_name in sorted {
            let contexts = term_map
                .get(&type_name)
                .and_then(|definition| definition.get("@context"))
                .cloned();
            term_map = update_term_map(state, &term_map, contexts.as_ref(), false, true)?;
        }
        Ok(self.child(term_map))
    }

    /// Revert Term Map Algorithm: removes non-propagating terms,
    /// restoring the nearest propagating definition from the previous
    /// active context chain.
    pub(crate) fn revert_term_map(&self) -> TermMap {
        let mut new_term_map = TermMap::new();
        let mut non_propagating = Vec::new();
        for (term, definition) in &self.term_map {
            if definition.get("propagate") == Some(&Value::Bool(false)) {
                non_propagating.push(term.clone());
            } else {
                new_term_map.insert(term.clone(), definition.clone());
            }
        }
        for term in non_propagating {
            let mut context = self.previous.clone();
            let mut restored = None;
            while let Some(current) = context {
                let Some(definition) = current.term_map.get(&term) else {
                    break;
                };
                if definition.get("propagate") != Some(&Value::Bool(false)) {
                    restored = Some(definition.clone());
                    break;
                }
                context = current.previous.clone();
            }
            if let Some(definition) = restored {
                new_term_map.insert(term, definition);
            }
        }
        new_term_map
    }
}

/// Update Term Map Algorithm.
pub(crate) fn update_term_map(
    state: &mut State,
    active_term_map: &TermMap,
    contexts: Option<&Value>,
    property_scope: bool,
    type_scope: bool,
) -> Result<TermMap> {
    let Some(contexts) = contexts else {
        return Ok(active_term_map.clone());
    };
    if contexts.is_null() {
        return Ok(active_term_map.clone());
    }
    let items: Vec<Value> = match contexts {
        Value::Array(values) => values.clone(),
        other => vec![other.clone()],
    };
    let allow_protected_override = property_scope;
    let propagate_default = !type_scope;

    let mut active = active_term_map.clone();
    for context_identifier in &items {
        let entry = state.loader_mut().load(context_identifier)?;
        let context = entry.context;
        let propagate = propagate_for(&context, propagate_default)?;

        let mut new_term_map = TermMap::new();
        for (key, definition) in &entry.term_map {
            let mut new_value = definition.clone();
            new_value.insert("propagate".to_string(), Value::Bool(propagate));
            new_term_map.insert(key.clone(), new_value);
        }

        resolve_curies(&active, &context, &mut new_term_map)?;

        let active_entries: Vec<(String, TermDef)> = active
            .iter()
            .map(|(term, definition)| (term.clone(), definition.clone()))
            .collect();
        for (term, active_def) in active_entries {
            match new_term_map.get_mut(&term) {
                Some(definition) => {
                    if active_def.get("protected") != Some(&Value::Bool(true)) {
                        continue;
                    }
                    if !allow_protected_override && !definitions_identical(definition, &active_def)
                    {
                        return Err(err(
                            codes::ERR_PROTECTED_TERM_REDEFINITION,
                            format!("unexpected redefinition of protected term {term:?}"),
                        ));
                    }
                    let mut merged = active_def.clone();
                    if let Some(propagate_value) = definition.get("propagate") {
                        merged.insert("propagate".to_string(), propagate_value.clone());
                    }
                    *definition = merged;
                }
                None => {
                    let nulled = value::map_get(&context, &term)
                        .map(Value::is_null)
                        .unwrap_or(false);
                    if !nulled {
                        new_term_map.insert(term, active_def);
                    }
                }
            }
        }
        active = new_term_map;
    }
    Ok(active)
}

fn propagate_for(context: &Value, default: bool) -> Result<bool> {
    match value::map_get(context, "@propagate") {
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(err(
            codes::ERR_INVALID_CONTEXT,
            "context @propagate must be a boolean",
        )),
        None => Ok(default),
    }
}

/// Resolves CURIE-style `@id` and `@type` values in definitions against
/// the loaded context and the active term map.
fn resolve_curies(
    active_term_map: &TermMap,
    context: &Value,
    new_term_map: &mut TermMap,
) -> Result<()> {
    for (key, definition) in new_term_map.iter_mut() {
        if let Some(id_value) = definition.get("@id").cloned() {
            let resolved = resolve_curie(active_term_map, context, &id_value, &[]);
            let Value::Text(text) = resolved else {
                return Err(err(
                    codes::ERR_INVALID_TERM_DEFINITION,
                    format!(
                        "invalid JSON-LD term definition for {key:?}; the @id value could not be determined"
                    ),
                ));
            };
            definition.insert("@id".to_string(), Value::Text(text));
        } else {
            let resolved = resolve_curie(active_term_map, context, &Value::Text(key.clone()), &[]);
            if let Value::Text(text) = resolved {
                if text.contains(':') {
                    definition.insert("@id".to_string(), Value::Text(text));
                }
            }
        }
        if let Some(type_value) = definition.get("@type").cloned() {
            let resolved = resolve_curie(active_term_map, context, &type_value, &[]);
            let Value::Text(text) = resolved else {
                return Err(err(
                    codes::ERR_INVALID_TERM_DEFINITION,
                    format!(
                        "invalid JSON-LD term definition for {key:?}; the @type value could not be determined"
                    ),
                ));
            };
            definition.insert("@type".to_string(), Value::Text(text));
        }
    }
    Ok(())
}

fn resolve_curie(
    active_term_map: &TermMap,
    context: &Value,
    value: &Value,
    seen: &[String],
) -> Value {
    let Value::Text(text) = value else {
        return value.clone();
    };
    if !text.contains(':') || seen.iter().any(|entry| entry == text) {
        return value.clone();
    }
    let mut extended_seen = seen.to_vec();
    extended_seen.push(text.clone());
    let (prefix, suffix) = text.split_once(':').expect("contains ':'");
    let identifier = prefix_identifier(active_term_map, context, prefix);
    let Some(identifier) = identifier else {
        return value.clone();
    };
    let expanded = format!("{identifier}{suffix}");
    resolve_curie(
        active_term_map,
        context,
        &Value::Text(expanded),
        &extended_seen,
    )
}

fn prefix_identifier(active_term_map: &TermMap, context: &Value, prefix: &str) -> Option<String> {
    if let Some(prefix_def) = value::map_get(context, prefix) {
        if !prefix_def.is_null() {
            return match prefix_def {
                Value::Text(text) => Some(text.clone()),
                Value::Map(_) => value::map_get(prefix_def, "@id")
                    .filter(|id| !id.is_null())
                    .map(Value::ruby_to_s),
                _ => None,
            };
        }
    }
    active_term_map
        .get(prefix)
        .and_then(|definition| definition.get("@id"))
        .filter(|id| !id.is_null())
        .map(Value::ruby_to_s)
}

/// Compares two term definitions ignoring the top-level `protected` and
/// `propagate` flags.
fn definitions_identical(first: &TermDef, second: &TermDef) -> bool {
    let keys1: Vec<&String> = first
        .keys()
        .filter(|key| !IGNORED_DEFINITION_KEYS.contains(&key.as_str()))
        .collect();
    let keys2: Vec<&String> = second
        .keys()
        .filter(|key| !IGNORED_DEFINITION_KEYS.contains(&key.as_str()))
        .collect();
    if keys1 != keys2 {
        return false;
    }
    keys1.iter().all(|key| first[*key].ruby_eq(&second[*key]))
}
