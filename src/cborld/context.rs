//! Context loading and the term-codec map (Context Loading algorithms):
//! loads context definitions from the caller-supplied offline sources,
//! assigns term identifiers in Unicode code point order starting at
//! [`super::FIRST_TERM_ID`], and caches context entries by URL or
//! embedded context value.
//!
//! No network access is ever performed: a remote context URL resolves
//! only through the `contexts` map or an explicit resolver closure;
//! anything else is refused with `ERR_REMOTE_CONTEXT_REFUSED`.

use std::collections::{BTreeMap, HashMap};

use crate::error::{Error, Result};

use super::active_context::{term_def_from_value, TermDef, TermMap};
use super::value::{self, Value};
use super::{codes, err, keywords_map, Resolver, FIRST_TERM_ID, MAX_CONTEXT_DEPTH};

/// A cached context entry: the raw (or combined) context map and its
/// resolved term definitions.
#[derive(Debug, Clone)]
pub(crate) struct ContextEntry {
    pub context: Value,
    pub term_map: TermMap,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ContextKey {
    Url(String),
    Inline(String),
}

pub(crate) struct ContextLoader<'a> {
    contexts: Option<&'a BTreeMap<String, String>>,
    resolver: Option<Resolver<'a>>,
    context_map: HashMap<ContextKey, ContextEntry>,
    pub term_to_id: BTreeMap<String, u64>,
    pub id_to_term: BTreeMap<u64, String>,
    next_term_id: u64,
    loading: Vec<String>,
}

impl<'a> ContextLoader<'a> {
    pub(crate) fn new(
        contexts: Option<&'a BTreeMap<String, String>>,
        resolver: Option<Resolver<'a>>,
    ) -> Self {
        let keywords = keywords_map();
        let mut id_to_term = BTreeMap::new();
        for (term, id) in &keywords {
            id_to_term.insert(*id, term.clone());
        }
        ContextLoader {
            contexts,
            resolver,
            context_map: HashMap::new(),
            term_to_id: keywords,
            id_to_term,
            next_term_id: FIRST_TERM_ID,
            loading: Vec::new(),
        }
    }

    /// Load Context Algorithm: loads one context (URL, embedded map, or
    /// null) and returns its entry `{ context, term_map }`.
    pub(crate) fn load(&mut self, identifier: &Value) -> Result<ContextEntry> {
        match identifier {
            Value::Null => self.add_context(&Value::Map(Vec::new()), None),
            Value::Text(url) => {
                if let Some(entry) = self.context_map.get(&ContextKey::Url(url.clone())).cloned() {
                    return Ok(entry);
                }
                let url = url.clone();
                self.with_loading(&url, |this| {
                    let context = this.fetch_context_document(&url)?;
                    let entry = this.load_context_value(&context, Some(&url))?;
                    let key = ContextKey::Url(url.clone());
                    Ok(this
                        .context_map
                        .entry(key)
                        .or_insert_with(|| entry.clone())
                        .clone())
                })
            }
            Value::Map(_) => {
                let key = ContextKey::Inline(canonical_context_key(identifier));
                if let Some(entry) = self.context_map.get(&key).cloned() {
                    return Ok(entry);
                }
                let entry = self.add_context(identifier, None)?;
                Ok(self
                    .context_map
                    .entry(key)
                    .or_insert_with(|| entry.clone())
                    .clone())
            }
            other => Err(err(
                codes::ERR_INVALID_CONTEXT,
                format!("invalid context value {}", other.inspect_ruby()),
            )),
        }
    }

    fn with_loading<T>(
        &mut self,
        identifier: &str,
        body: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if self.loading.iter().any(|url| url == identifier) {
            return Err(err(
                codes::ERR_CONTEXT_CYCLE,
                format!("cyclic remote context reference: {identifier}"),
            ));
        }
        if self.loading.len() >= MAX_CONTEXT_DEPTH {
            return Err(Error::SizeLimitExceeded {
                kind: "cborld_context_depth".to_string(),
                actual: self.loading.len() + 1,
                limit: MAX_CONTEXT_DEPTH,
            });
        }
        self.loading.push(identifier.to_string());
        let result = body(self);
        self.loading.pop();
        result
    }

    fn fetch_context_document(&mut self, url: &str) -> Result<Value> {
        let source = match self.resolver {
            Some(resolver) => resolver(url),
            None => self
                .contexts
                .and_then(|contexts| contexts.get(url).cloned()),
        };
        let Some(source) = source else {
            return Err(err(
                codes::ERR_REMOTE_CONTEXT_REFUSED,
                format!(
                    "remote context refused: {url} is not registered in the static context loader and no explicit resolver supplied it (canon performs no network access)"
                ),
            ));
        };
        let document = crate::json::parse(&source).map_err(|error| {
            err(
                codes::ERR_INVALID_CONTEXT,
                format!("invalid remote context document at {url}: {error}"),
            )
        })?;
        let context = crate::jsonld::context_document(&document, &format!("remote context {url}"))
            .map_err(|error| match error {
                Error::JsonLd(message) => err(codes::ERR_INVALID_CONTEXT, message),
                other => err(codes::ERR_INVALID_CONTEXT, other.to_string()),
            })?;
        value::normalize_json_value(&context, "$")
            .map_err(|error| err(codes::ERR_INVALID_CONTEXT, error.to_string()))
    }

    /// Processes the `@context` value of a context document: a map or an
    /// array of maps/URLs.
    fn load_context_value(
        &mut self,
        context: &Value,
        context_url: Option<&str>,
    ) -> Result<ContextEntry> {
        match context {
            Value::Map(_) => self.add_context(context, context_url),
            Value::Array(items) => {
                let mut combined_term_map = TermMap::new();
                let mut combined_context = Value::Map(Vec::new());
                for item in items {
                    let entry = match item {
                        Value::Null => continue,
                        Value::Text(url) => self.load(&Value::Text(url.clone()))?,
                        Value::Map(_) => self.add_context(item, None)?,
                        other => {
                            return Err(err(
                                codes::ERR_INVALID_CONTEXT,
                                format!(
                                    "remote context {} contains an invalid context entry {}",
                                    context_url.unwrap_or("<inline>"),
                                    other.inspect_ruby()
                                ),
                            ));
                        }
                    };
                    for (term, definition) in entry.term_map {
                        combined_term_map.insert(term, definition);
                    }
                    combined_context = value::map_merge(&combined_context, &entry.context);
                }
                let entry = ContextEntry {
                    context: combined_context,
                    term_map: combined_term_map,
                };
                if let Some(url) = context_url {
                    self.context_map
                        .insert(ContextKey::Url(url.to_string()), entry.clone());
                }
                Ok(entry)
            }
            other => Err(err(
                codes::ERR_INVALID_CONTEXT,
                format!(
                    "remote context {} must contain a context map or array, got {}",
                    context_url.unwrap_or("<inline>"),
                    other.type_name_ruby()
                ),
            )),
        }
    }

    /// Add Context Algorithm.
    fn add_context(&mut self, context: &Value, context_url: Option<&str>) -> Result<ContextEntry> {
        if !matches!(context, Value::Map(_)) {
            return Err(err(
                codes::ERR_INVALID_CONTEXT,
                format!("context must be a map, got {}", context.type_name_ruby()),
            ));
        }
        let mut context = context.clone();
        if let Some(import) = value::map_get(&context, "@import") {
            let Value::Text(import_url) = import else {
                return Err(err(
                    codes::ERR_INVALID_CONTEXT,
                    format!(
                        "context @import must be a string, got {}",
                        import.type_name_ruby()
                    ),
                ));
            };
            let import_url = import_url.clone();
            let import_entry = match self.context_map.get(&ContextKey::Url(import_url.clone())) {
                Some(entry) => entry.clone(),
                None => self.load_import(&import_url)?,
            };
            context = value::map_merge(&import_entry.context, &context);
        }

        let keys = value::map_entries(&context);
        if keys.iter().any(|(key, _)| !matches!(key, Value::Text(_))) {
            return Err(err(
                codes::ERR_INVALID_CONTEXT,
                "context keys must be strings",
            ));
        }
        let is_protected = validate_protected_flag(&context)?;
        let mut sorted_terms: Vec<String> = keys
            .iter()
            .filter_map(|(key, _)| match key {
                Value::Text(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        sorted_terms.sort();

        let mut term_map = TermMap::new();
        for term in sorted_terms {
            if keywords_map().contains_key(&term) {
                continue;
            }
            let Some(definition) = value::map_get(&context, &term) else {
                continue;
            };
            if definition.is_null() {
                continue;
            }
            let mut new_definition: TermDef = match definition {
                Value::Text(text) => {
                    let mut def = TermDef::new();
                    def.insert("@id".to_string(), Value::Text(text.clone()));
                    def
                }
                Value::Map(_) => term_def_from_value(definition).map_err(|_| {
                    err(
                        codes::ERR_INVALID_TERM_DEFINITION,
                        format!(
                            "invalid JSON-LD term definition for {term:?}; it must be a string or an object"
                        ),
                    )
                })?,
                _ => {
                    return Err(err(
                        codes::ERR_INVALID_TERM_DEFINITION,
                        format!(
                            "invalid JSON-LD term definition for {term:?}; it must be a string or an object"
                        ),
                    ));
                }
            };
            new_definition.insert("protected".to_string(), Value::Bool(is_protected));
            term_map.insert(term.clone(), new_definition);

            if !self.term_to_id.contains_key(&term) {
                let term_id = self.next_term_id;
                self.next_term_id += 2;
                self.term_to_id.insert(term.clone(), term_id);
                self.id_to_term.insert(term_id, term);
            }
        }

        let entry = ContextEntry {
            context: context.clone(),
            term_map,
        };
        match context_url {
            Some(url) => {
                self.context_map
                    .insert(ContextKey::Url(url.to_string()), entry.clone());
            }
            None => {
                self.context_map.insert(
                    ContextKey::Inline(canonical_context_key(&context)),
                    entry.clone(),
                );
            }
        }
        Ok(entry)
    }

    fn load_import(&mut self, import_url: &str) -> Result<ContextEntry> {
        self.with_loading(import_url, |this| {
            let context = this.fetch_context_document(import_url)?;
            let entry = this.load_context_value(&context, Some(import_url))?;
            let key = ContextKey::Url(import_url.to_string());
            Ok(this
                .context_map
                .entry(key)
                .or_insert_with(|| entry.clone())
                .clone())
        })
    }
}

fn validate_protected_flag(context: &Value) -> Result<bool> {
    match value::map_get(context, "@protected") {
        None => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(err(
            codes::ERR_INVALID_CONTEXT,
            "context @protected must be a boolean",
        )),
    }
}

/// Canonical cache key for an embedded context map (Hash equality is
/// order-insensitive; sorted-key compact JSON gives the same key for
/// equal maps).
fn canonical_context_key(context: &Value) -> String {
    let value = crate::json::sort_keys(&context.to_json_value());
    crate::json::generate_compact(&value).unwrap_or_else(|_| context.inspect_ruby())
}
