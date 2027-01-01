//! JSON-LD 1.1 context processing (Section 4.1), Create Term Definition
//! (Section 4.2) and IRI Expansion (Section 5.2), with the static /
//! offline context loader, the context-depth hazard limit and the two
//! implemented JSON-LD 1.2 draft deltas (`@version: 1.2` and
//! `"@container": null`).

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::json::{JsonNumber, JsonValue};

use super::iri::{self, looks_like_keyword};
use super::{context_document, JsonLdOptions};

fn jsonld_error(message: impl Into<String>) -> Error {
    Error::JsonLd(message.into())
}

/// Per-document processing state: options, the context resolver and the
/// expansion node counter.
pub(crate) struct Processor<'a> {
    pub options: &'a JsonLdOptions,
    pub loader: &'a dyn Fn(&str) -> Option<String>,
    pub context_cache: BTreeMap<String, (JsonValue, String)>,
    pub nodes: usize,
}

impl<'a> Processor<'a> {
    pub fn new(options: &'a JsonLdOptions, loader: &'a dyn Fn(&str) -> Option<String>) -> Self {
        Processor {
            options,
            loader,
            context_cache: BTreeMap::new(),
            nodes: 0,
        }
    }

    /// Counts one visited JSON value against the node limit.
    pub fn visit_node(&mut self) -> Result<()> {
        self.nodes += 1;
        if self.nodes > self.options.max_nodes {
            return Err(Error::SizeLimitExceeded {
                kind: "jsonld_nodes".to_string(),
                actual: self.nodes,
                limit: self.options.max_nodes,
            });
        }
        Ok(())
    }
}

/// A term definition (JSON-LD 1.1 Section 4.2).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TermDefinition {
    /// The expanded IRI mapping: `None` is an explicit null mapping
    /// (`"term": null`); otherwise a keyword alias (`"@id"`, ...), an
    /// IRI, or a blank node identifier.
    pub iri: Option<String>,
    pub reverse: bool,
    pub type_mapping: Option<String>,
    pub language: Option<Option<String>>,
    pub direction: Option<Option<String>>,
    pub container: Vec<String>,
    pub index_mapping: Option<String>,
    pub prefix: bool,
    pub protected: bool,
    pub nest: Option<String>,
    pub local_context: Option<JsonValue>,
    pub base_url: Option<String>,
}

impl TermDefinition {
    fn same_definition(&self, other: &TermDefinition) -> bool {
        self.iri == other.iri
            && self.reverse == other.reverse
            && self.type_mapping == other.type_mapping
            && self.language == other.language
            && self.direction == other.direction
            && self.container == other.container
            && self.index_mapping == other.index_mapping
            && self.prefix == other.prefix
            && self.nest == other.nest
            && self.local_context == other.local_context
            && self.base_url == other.base_url
    }

    pub fn has_container(&self, keyword: &str) -> bool {
        self.container.iter().any(|item| item == keyword)
    }
}

/// The active context (JSON-LD 1.1 Section 4.1).
#[derive(Debug, Clone, Default)]
pub struct ActiveContext {
    pub base: Option<String>,
    pub original_base: Option<String>,
    pub vocab: Option<String>,
    pub language: Option<String>,
    pub direction: Option<String>,
    pub terms: BTreeMap<String, TermDefinition>,
    pub previous_context: Option<Box<ActiveContext>>,
}

impl ActiveContext {
    /// The initial active context for a document with the given base URL.
    pub fn initial(document_base: Option<&str>) -> Self {
        ActiveContext {
            base: document_base.map(str::to_string),
            original_base: document_base.map(str::to_string),
            ..ActiveContext::default()
        }
    }

    pub fn term(&self, name: &str) -> Option<&TermDefinition> {
        self.terms.get(name)
    }

    fn has_protected_terms(&self) -> bool {
        self.terms.values().any(|term| term.protected)
    }
}

/// Parameters shared by the context-processing recursion.
#[derive(Debug, Clone)]
pub(crate) struct ContextParams<'a> {
    pub base_url: Option<&'a str>,
    pub override_protected: bool,
    pub protected: bool,
    pub remote_contexts: Vec<String>,
}

/// Control flags threaded through a context-processing call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ContextControl {
    pub override_protected: bool,
    pub propagate: bool,
    pub validate_scoped_context: bool,
}

impl ContextControl {
    /// Standard call: default propagation/validation with protected terms
    /// enforced.
    pub fn standard() -> Self {
        Self {
            override_protected: false,
            propagate: true,
            validate_scoped_context: true,
        }
    }
}

/// Loads a remote context document through the static loader / explicit
/// resolver. No network access is ever attempted here.
fn load_remote_context(proc: &mut Processor, url: &str) -> Result<(JsonValue, String)> {
    if let Some((context, document_url)) = proc.context_cache.get(url) {
        return Ok((context.clone(), document_url.clone()));
    }
    let Some(text) = (proc.loader)(url) else {
        return Err(Error::JsonLdRemoteContext(format!(
            "remote context refused: {url} is not registered in the static context loader \
             and no explicit resolver supplied it (canon performs no network access)"
        )));
    };
    let document = crate::json::parse(&text).map_err(|error| {
        jsonld_error(format!("invalid remote context document at {url}: {error}"))
    })?;
    let context = context_document(&document, &format!("remote context {url}"))?;
    proc.context_cache
        .insert(url.to_string(), (context.clone(), url.to_string()));
    Ok((context, url.to_string()))
}

/// Resolves a context URL against a base URL.
fn resolve_context_url(url: &str, base_url: Option<&str>) -> String {
    match base_url {
        Some(base) => iri::resolve(base, url),
        None => url.to_string(),
    }
}

/// Context Processing Algorithm (JSON-LD 1.1 Section 4.1).
pub(crate) fn process_context(
    proc: &mut Processor,
    active: &ActiveContext,
    local_context: &JsonValue,
    base_url: Option<&str>,
    remote_contexts: &mut Vec<String>,
    control: ContextControl,
) -> Result<ActiveContext> {
    let ContextControl {
        override_protected,
        mut propagate,
        validate_scoped_context,
    } = control;
    let mut result = active.clone();

    if let JsonValue::Object(entries) = local_context {
        if let Some((_, value)) = entries.iter().find(|(key, _)| key == "@propagate") {
            match value {
                JsonValue::Bool(flag) => propagate = *flag,
                _ => return Err(jsonld_error("invalid @propagate value")),
            }
        }
    }
    if !propagate && result.previous_context.is_none() {
        result.previous_context = Some(Box::new(active.clone()));
    }

    let items: Vec<&JsonValue> = match local_context {
        JsonValue::Array(items) => items.iter().collect(),
        other => vec![other],
    };

    for context in items {
        match context {
            JsonValue::Null => {
                if !override_protected && result.has_protected_terms() {
                    return Err(jsonld_error(
                        "invalid context nullification: protected term definitions are active",
                    ));
                }
                let previous_result = if propagate {
                    None
                } else {
                    Some(result.clone())
                };
                let original_base = result.original_base.clone();
                result = ActiveContext {
                    base: original_base.clone(),
                    original_base,
                    ..ActiveContext::default()
                };
                if let Some(previous) = previous_result {
                    result.previous_context = Some(Box::new(previous));
                }
            }
            JsonValue::String(url) => {
                let resolved = resolve_context_url(url, base_url);
                if !iri::is_absolute_iri(&resolved) {
                    return Err(Error::JsonLdRemoteContext(format!(
                        "loading remote context failed: cannot resolve context URL {url:?} \
                         without a base URL"
                    )));
                }
                if !validate_scoped_context
                    && remote_contexts.iter().any(|existing| existing == &resolved)
                {
                    continue;
                }
                if remote_contexts.len() >= proc.options.max_context_depth {
                    return Err(Error::SizeLimitExceeded {
                        kind: "jsonld_context_depth".to_string(),
                        actual: remote_contexts.len() + 1,
                        limit: proc.options.max_context_depth,
                    });
                }
                remote_contexts.push(resolved.clone());
                let (loaded_context, document_url) = load_remote_context(proc, &resolved)?;
                let mut child_remote = remote_contexts.clone();
                result = process_context(
                    proc,
                    &result,
                    &loaded_context,
                    Some(&document_url),
                    &mut child_remote,
                    ContextControl {
                        override_protected: false,
                        propagate: true,
                        validate_scoped_context,
                    },
                )?;
            }
            JsonValue::Object(_) => {
                result = process_context_definition(
                    proc,
                    result,
                    context,
                    base_url,
                    remote_contexts,
                    override_protected,
                )?;
            }
            _ => return Err(jsonld_error("invalid local context")),
        }
    }

    Ok(result)
}

fn process_context_definition(
    proc: &mut Processor,
    mut result: ActiveContext,
    context: &JsonValue,
    base_url: Option<&str>,
    remote_contexts: &mut Vec<String>,
    override_protected: bool,
) -> Result<ActiveContext> {
    let JsonValue::Object(entries) = context else {
        return Err(jsonld_error("invalid local context"));
    };

    if let Some(version) = context.get("@version") {
        // JSON-LD 1.2 (Processing Algorithms and API draft, Context
        // Processing Algorithm step 5.3) accepts both 1.1 and 1.2; a
        // 1.1 processor accepts only 1.1. Values other than these are
        // rejected so a JSON-LD 1.0 processor stops processing.
        let is_supported = matches!(
            version,
            JsonValue::Number(JsonNumber::Float(value))
                if (*value - 1.1).abs() < 1e-12 || (*value - 1.2).abs() < 1e-12
        );
        if !is_supported {
            return Err(jsonld_error(
                "invalid @version value (JSON-LD 1.1/1.2 accept 1.1 or 1.2)",
            ));
        }
    }

    if let Some(import_value) = context.get("@import") {
        let JsonValue::String(import_url) = import_value else {
            return Err(jsonld_error("invalid @import value: must be a string"));
        };
        let resolved = resolve_context_url(import_url, base_url);
        if !iri::is_absolute_iri(&resolved) {
            return Err(Error::JsonLdRemoteContext(format!(
                "loading remote context failed: cannot resolve @import URL {import_url:?} \
                 without a base URL"
            )));
        }
        let (imported, _) = load_remote_context(proc, &resolved)?;
        let JsonValue::Object(import_entries) = imported else {
            return Err(jsonld_error(
                "invalid remote context: @import context must be an object",
            ));
        };
        if import_entries.iter().any(|(key, _)| key == "@import") {
            return Err(jsonld_error(
                "invalid context entry: @import context may not contain @import",
            ));
        }
        let mut merged: Vec<(String, JsonValue)> = import_entries;
        for (key, value) in entries {
            if key == "@import" {
                continue;
            }
            if let Some(existing) = merged
                .iter_mut()
                .find(|(existing_key, _)| existing_key == key)
            {
                existing.1 = value.clone();
            } else {
                merged.push((key.clone(), value.clone()));
            }
        }
        let merged = JsonValue::Object(merged);
        return process_context_definition(
            proc,
            result,
            &merged,
            base_url,
            remote_contexts,
            override_protected,
        );
    }

    if let Some(base_value) = context.get("@base") {
        if remote_contexts.is_empty() {
            match base_value {
                JsonValue::Null => result.base = None,
                JsonValue::String(value) => {
                    if iri::has_scheme(value) {
                        result.base = Some(value.clone());
                    } else if let Some(base) = &result.base {
                        result.base = Some(iri::resolve(base, value));
                    } else {
                        return Err(jsonld_error(format!(
                            "invalid base IRI: {value:?} is relative and no base IRI is set"
                        )));
                    }
                }
                _ => return Err(jsonld_error("invalid base IRI: must be a string or null")),
            }
        }
    }

    if let Some(vocab_value) = context.get("@vocab") {
        match vocab_value {
            JsonValue::Null => result.vocab = None,
            JsonValue::String(value) => {
                let params = ContextParams {
                    base_url,
                    override_protected,
                    protected: false,
                    remote_contexts: remote_contexts.clone(),
                };
                let expanded = expand_iri_ctx(proc, &mut result, value, true, true, None, &params)?;
                match expanded {
                    Some(expanded) if iri::is_absolute_iri(&expanded) => {
                        result.vocab = Some(expanded)
                    }
                    _ => {
                        return Err(jsonld_error(format!(
                            "invalid vocab mapping: {value:?} does not expand to an IRI"
                        )));
                    }
                }
            }
            _ => {
                return Err(jsonld_error(
                    "invalid vocab mapping: must be a string or null",
                ))
            }
        }
    }

    if let Some(language_value) = context.get("@language") {
        match language_value {
            JsonValue::Null => result.language = None,
            JsonValue::String(value) => result.language = Some(value.clone()),
            _ => {
                return Err(jsonld_error(
                    "invalid default language: must be a string or null",
                ))
            }
        }
    }

    if let Some(direction_value) = context.get("@direction") {
        match direction_value {
            JsonValue::Null => result.direction = None,
            JsonValue::String(value) if value == "ltr" || value == "rtl" => {
                result.direction = Some(value.clone())
            }
            _ => {
                return Err(jsonld_error(
                    "invalid base direction: must be \"ltr\", \"rtl\" or null",
                ))
            }
        }
    }

    let protected = match context.get("@protected") {
        Some(JsonValue::Bool(flag)) => *flag,
        Some(_) => return Err(jsonld_error("invalid @protected value: must be a boolean")),
        None => false,
    };

    let params = ContextParams {
        base_url,
        override_protected,
        protected,
        remote_contexts: remote_contexts.clone(),
    };

    let mut defined: BTreeMap<String, bool> = BTreeMap::new();
    let keys: Vec<String> = entries
        .iter()
        .map(|(key, _)| key.clone())
        .filter(|key| {
            !matches!(
                key.as_str(),
                "@base"
                    | "@direction"
                    | "@import"
                    | "@language"
                    | "@propagate"
                    | "@protected"
                    | "@version"
                    | "@vocab"
            )
        })
        .collect();
    for key in keys {
        create_term_definition(proc, &mut result, context, &key, &mut defined, &params)?;
    }

    Ok(result)
}

/// True when `term` contains a colon anywhere but the first or last
/// character, or a slash anywhere (the Create Term Definition
/// consistency check).
fn term_needs_consistency_check(term: &str) -> bool {
    if term.contains('/') {
        return true;
    }
    match term.find(':') {
        Some(index) => index > 0 && index + 1 < term.len(),
        None => false,
    }
}

fn ends_with_gen_delim(iri: &str) -> bool {
    iri.chars()
        .last()
        .is_some_and(|ch| matches!(ch, ':' | '/' | '?' | '#' | '[' | ']' | '@'))
}

/// Create Term Definition (JSON-LD 1.1 Section 4.2).
pub(crate) fn create_term_definition(
    proc: &mut Processor,
    active: &mut ActiveContext,
    local_context: &JsonValue,
    term: &str,
    defined: &mut BTreeMap<String, bool>,
    params: &ContextParams<'_>,
) -> Result<()> {
    match defined.get(term) {
        Some(true) => return Ok(()),
        Some(false) => return Err(jsonld_error(format!("cyclic IRI mapping: {term:?}"))),
        None => {}
    }
    if term.is_empty() {
        return Err(jsonld_error("invalid term definition: the empty term"));
    }
    defined.insert(term.to_string(), false);

    let value = local_context
        .get(term)
        .cloned()
        .ok_or_else(|| jsonld_error(format!("term definition missing for {term:?}")))?;

    // A keyword may only be redefined for the `@type` container case.
    if term == "@type" {
        let JsonValue::Object(entries) = &value else {
            return Err(jsonld_error(
                "keyword redefinition: @type may only carry @container/@protected",
            ));
        };
        if entries.is_empty() {
            return Err(jsonld_error(
                "keyword redefinition: @type definition must not be empty",
            ));
        }
        let mut container = Vec::new();
        let mut protected_flag = params.protected;
        for (key, entry) in entries {
            match key.as_str() {
                "@container" => {
                    if entry != &JsonValue::String("@set".to_string()) {
                        return Err(jsonld_error(
                            "keyword redefinition: @type may only use @container: @set",
                        ));
                    }
                    container = vec!["@set".to_string()];
                }
                "@protected" => match entry {
                    JsonValue::Bool(flag) => protected_flag = *flag,
                    _ => return Err(jsonld_error("invalid @protected value: must be a boolean")),
                },
                _ => {
                    return Err(jsonld_error(
                        "keyword redefinition: @type may only carry @container and @protected",
                    ))
                }
            }
        }
        let mut definition = TermDefinition {
            iri: Some("@type".to_string()),
            container,
            protected: protected_flag,
            ..TermDefinition::default()
        };
        if !params.override_protected {
            if let Some(previous) = active.terms.get(term) {
                if previous.protected {
                    if !definition.same_definition(previous) {
                        return Err(jsonld_error(
                            "protected term redefinition: \"@type\" is protected",
                        ));
                    }
                    definition = previous.clone();
                }
            }
        }
        active.terms.insert(term.to_string(), definition);
        defined.insert(term.to_string(), true);
        return Ok(());
    }

    if iri::is_keyword(term) {
        return Err(jsonld_error(format!(
            "keyword redefinition: {term:?} cannot be overridden"
        )));
    }
    if looks_like_keyword(term) {
        defined.insert(term.to_string(), true);
        return Ok(());
    }

    let previous_definition = active.terms.remove(term);

    let (value_object, simple_term) = match &value {
        JsonValue::Null => (vec![("@id".to_string(), JsonValue::Null)], false),
        JsonValue::String(text) => (
            vec![("@id".to_string(), JsonValue::String(text.clone()))],
            true,
        ),
        JsonValue::Object(entries) => (entries.clone(), false),
        _ => {
            return Err(jsonld_error(format!(
                "invalid term definition for {term:?}"
            )))
        }
    };
    let value_object = JsonValue::Object(value_object);

    let mut definition = TermDefinition {
        protected: params.protected,
        ..TermDefinition::default()
    };

    if let Some(flag) = value_object.get("@protected") {
        match flag {
            JsonValue::Bool(flag) => definition.protected = *flag,
            _ => return Err(jsonld_error("invalid @protected value: must be a boolean")),
        }
    }

    if let Some(type_value) = value_object.get("@type") {
        let Some(type_string) = type_value.as_str() else {
            return Err(jsonld_error("invalid type mapping: @type must be a string"));
        };
        let expanded = expand_iri_ctx(
            proc,
            active,
            type_string,
            false,
            true,
            Some((local_context, &mut *defined)),
            params,
        )?;
        let Some(expanded) = expanded else {
            return Err(jsonld_error(format!(
                "invalid type mapping: {type_string:?} expands to nothing"
            )));
        };
        let allowed_keyword = matches!(expanded.as_str(), "@id" | "@json" | "@none" | "@vocab");
        if !allowed_keyword && !iri::has_scheme(&expanded) {
            return Err(jsonld_error(format!(
                "invalid type mapping: {type_string:?} does not expand to an IRI"
            )));
        }
        definition.type_mapping = Some(expanded);
    }

    if let Some(reverse_value) = value_object.get("@reverse") {
        if value_object.get("@id").is_some() || value_object.get("@nest").is_some() {
            return Err(jsonld_error(
                "invalid reverse property: @reverse may not combine with @id or @nest",
            ));
        }
        let Some(reverse_string) = reverse_value.as_str() else {
            return Err(jsonld_error(
                "invalid IRI mapping: @reverse must be a string",
            ));
        };
        if looks_like_keyword(reverse_string) {
            defined.insert(term.to_string(), true);
            return Ok(());
        }
        let expanded = expand_iri_ctx(
            proc,
            active,
            reverse_string,
            false,
            true,
            Some((local_context, &mut *defined)),
            params,
        )?;
        let Some(expanded) = expanded else {
            return Err(jsonld_error(format!(
                "invalid IRI mapping: @reverse {reverse_string:?} expands to nothing"
            )));
        };
        if !iri::is_absolute_iri(&expanded) {
            return Err(jsonld_error(format!(
                "invalid IRI mapping: @reverse {reverse_string:?} does not expand to an IRI"
            )));
        }
        definition.iri = Some(expanded);
        if let Some(container) = value_object.get("@container") {
            match container {
                JsonValue::String(keyword) if keyword == "@set" || keyword == "@index" => {
                    definition.container = vec![keyword.clone()];
                }
                JsonValue::Null => {}
                _ => {
                    return Err(jsonld_error(
                        "invalid reverse property: @container must be @set, @index or null",
                    ))
                }
            }
        }
        definition.reverse = true;
        active.terms.insert(term.to_string(), definition);
        defined.insert(term.to_string(), true);
        return Ok(());
    }

    let explicit_id = value_object.get("@id");
    let explicit_id_differs = match explicit_id {
        Some(JsonValue::String(text)) => text != term,
        Some(_) => true,
        None => false,
    };

    if explicit_id_differs {
        let id_value = explicit_id.expect("explicit @id is present");
        if id_value == &JsonValue::Null {
            definition.iri = None;
        } else {
            let Some(id_string) = id_value.as_str() else {
                return Err(jsonld_error(
                    "invalid IRI mapping: @id must be a string or null",
                ));
            };
            if !iri::is_keyword(id_string) && looks_like_keyword(id_string) {
                defined.insert(term.to_string(), true);
                return Ok(());
            }
            let expanded = expand_iri_ctx(
                proc,
                active,
                id_string,
                false,
                true,
                Some((local_context, &mut *defined)),
                params,
            )?;
            let Some(expanded) = expanded else {
                return Err(jsonld_error(format!(
                    "invalid IRI mapping: @id {id_string:?} expands to nothing"
                )));
            };
            if iri::is_keyword(&expanded) {
                if expanded == "@context" {
                    return Err(jsonld_error(
                        "invalid keyword alias: @context cannot be aliased",
                    ));
                }
            } else if !iri::is_absolute_iri(&expanded) {
                return Err(jsonld_error(format!(
                    "invalid IRI mapping: {id_string:?} does not expand to an IRI"
                )));
            }
            definition.iri = Some(expanded);
        }

        if let Some(mapped) = definition.iri.clone() {
            if term_needs_consistency_check(term) {
                defined.insert(term.to_string(), true);
                let check = expand_iri_ctx(
                    proc,
                    active,
                    term,
                    false,
                    true,
                    Some((local_context, &mut *defined)),
                    params,
                )?;
                if check.as_deref() != Some(mapped.as_str()) {
                    return Err(jsonld_error(format!(
                        "invalid IRI mapping: term {term:?} conflicts with its @id mapping"
                    )));
                }
            }
            if !term.contains(':')
                && !term.contains('/')
                && simple_term
                && ((iri::has_scheme(&mapped) && ends_with_gen_delim(&mapped))
                    || iri::is_blank_node_id(&mapped))
            {
                definition.prefix = true;
            }
        }
    } else if let Some(colon) = term.find(':') {
        if colon > 0 {
            let prefix = &term[..colon];
            let suffix = &term[colon + 1..];
            if local_context.get(prefix).is_some() && defined.get(prefix) != Some(&true) {
                create_term_definition(proc, active, local_context, prefix, defined, params)?;
            }
            match active.terms.get(prefix).and_then(|def| def.iri.as_ref()) {
                Some(prefix_iri) => definition.iri = Some(format!("{prefix_iri}{suffix}")),
                None => definition.iri = Some(term.to_string()),
            }
        } else {
            definition.iri = derive_term_iri(proc, active, term, local_context, defined, params)?;
        }
    } else {
        definition.iri = derive_term_iri(proc, active, term, local_context, defined, params)?;
    }

    if let Some(container_value) = value_object.get("@container") {
        let container = validate_container(container_value)?;
        definition.container = container;
        if definition.has_container("@type") {
            match definition.type_mapping.as_deref() {
                None => definition.type_mapping = Some("@id".to_string()),
                Some("@id") | Some("@vocab") => {}
                Some(_) => {
                    return Err(jsonld_error(
                        "invalid type mapping: @type container requires @id or @vocab",
                    ))
                }
            }
        }
    }

    if let Some(index_value) = value_object.get("@index") {
        if !definition.has_container("@index") {
            return Err(jsonld_error(
                "invalid term definition: @index mapping requires an @index container",
            ));
        }
        let Some(index_string) = index_value.as_str() else {
            return Err(jsonld_error(
                "invalid term definition: @index mapping must be a string",
            ));
        };
        let expanded = expand_iri_ctx(
            proc,
            active,
            index_string,
            false,
            true,
            Some((local_context, &mut *defined)),
            params,
        )?;
        let is_iri = expanded.as_deref().is_some_and(iri::has_scheme);
        if !is_iri {
            return Err(jsonld_error(format!(
                "invalid term definition: @index {index_string:?} does not expand to an IRI"
            )));
        }
        definition.index_mapping = Some(index_string.to_string());
    }

    if let Some(scoped_context) = value_object.get("@context") {
        let mut scoped_remote = params.remote_contexts.clone();
        let scoped_result = process_context(
            proc,
            active,
            scoped_context,
            params.base_url,
            &mut scoped_remote,
            ContextControl {
                override_protected: true,
                propagate: true,
                validate_scoped_context: false,
            },
        );
        match scoped_result {
            Ok(_) => {}
            Err(error @ (Error::SizeLimitExceeded { .. } | Error::JsonLdRemoteContext(_))) => {
                return Err(error);
            }
            Err(error) => {
                return Err(jsonld_error(format!("invalid scoped context: {error}")));
            }
        }
        definition.local_context = Some(scoped_context.clone());
        definition.base_url = params.base_url.map(str::to_string);
    }

    if let Some(language_value) = value_object.get("@language") {
        if value_object.get("@type").is_none() {
            match language_value {
                JsonValue::Null => definition.language = Some(None),
                JsonValue::String(language) => definition.language = Some(Some(language.clone())),
                _ => {
                    return Err(jsonld_error(
                        "invalid language mapping: must be a string or null",
                    ))
                }
            }
        }
    }

    if let Some(direction_value) = value_object.get("@direction") {
        if value_object.get("@type").is_none() {
            match direction_value {
                JsonValue::Null => definition.direction = Some(None),
                JsonValue::String(direction) if direction == "ltr" || direction == "rtl" => {
                    definition.direction = Some(Some(direction.clone()));
                }
                _ => {
                    return Err(jsonld_error(
                        "invalid base direction: @direction must be \"ltr\", \"rtl\" or null",
                    ))
                }
            }
        }
    }

    if let Some(nest_value) = value_object.get("@nest") {
        let Some(nest_string) = nest_value.as_str() else {
            return Err(jsonld_error("invalid @nest value: must be a string"));
        };
        if iri::is_keyword(nest_string) && nest_string != "@nest" {
            return Err(jsonld_error(
                "invalid @nest value: must not be a keyword other than @nest",
            ));
        }
        definition.nest = Some(nest_string.to_string());
    }

    if let Some(prefix_value) = value_object.get("@prefix") {
        if term.contains(':') || term.contains('/') {
            return Err(jsonld_error(
                "invalid term definition: @prefix may not be used on terms containing ':' or '/'",
            ));
        }
        match prefix_value {
            JsonValue::Bool(flag) => definition.prefix = *flag,
            _ => return Err(jsonld_error("invalid @prefix value: must be a boolean")),
        }
        if definition.prefix && definition.iri.as_deref().is_some_and(iri::is_keyword) {
            return Err(jsonld_error(
                "invalid term definition: a prefix term may not map to a keyword",
            ));
        }
    }

    const ALLOWED_ENTRIES: [&str; 11] = [
        "@id",
        "@reverse",
        "@container",
        "@context",
        "@direction",
        "@index",
        "@language",
        "@nest",
        "@prefix",
        "@protected",
        "@type",
    ];
    if let JsonValue::Object(entries) = &value_object {
        for (key, _) in entries {
            if !ALLOWED_ENTRIES.contains(&key.as_str()) {
                return Err(jsonld_error(format!(
                    "invalid term definition: unsupported entry {key:?} for term {term:?}"
                )));
            }
        }
    }

    if !params.override_protected {
        if let Some(previous) = &previous_definition {
            if previous.protected {
                if !definition.same_definition(previous) {
                    return Err(jsonld_error(format!(
                        "protected term redefinition: {term:?} is protected"
                    )));
                }
                definition = previous.clone();
            }
        }
    }

    active.terms.insert(term.to_string(), definition);
    defined.insert(term.to_string(), true);
    Ok(())
}

/// Derives a term's IRI mapping when no explicit differing `@id` was
/// given (the slash, `@type`, and vocabulary branches of Create Term
/// Definition).
fn derive_term_iri(
    proc: &mut Processor,
    active: &mut ActiveContext,
    term: &str,
    local_context: &JsonValue,
    defined: &mut BTreeMap<String, bool>,
    params: &ContextParams<'_>,
) -> Result<Option<String>> {
    if term.contains('/') {
        let expanded = expand_iri_ctx(
            proc,
            active,
            term,
            true,
            true,
            Some((local_context, &mut *defined)),
            params,
        )?;
        return match expanded {
            Some(expanded) if iri::has_scheme(&expanded) => Ok(Some(expanded)),
            _ => Err(jsonld_error(format!(
                "invalid IRI mapping: relative IRI term {term:?} does not expand to an IRI"
            ))),
        };
    }
    if term == "@type" {
        return Ok(Some("@type".to_string()));
    }
    match active.vocab.clone() {
        Some(vocab) => Ok(Some(format!("{vocab}{term}"))),
        None => Err(jsonld_error(format!(
            "invalid IRI mapping: term {term:?} has no @vocab mapping"
        ))),
    }
}

/// Validates a `@container` value against the JSON-LD 1.1/1.2 grammar
/// and returns the container keywords.
///
/// A `null` value is equivalent to having no `@container` entry (the
/// JSON-LD 1.2 draft clarification from w3c/json-ld-api issue #750 /
/// PR #770, test `#t0135`).
fn validate_container(value: &JsonValue) -> Result<Vec<String>> {
    const ALLOWED: [&str; 7] = [
        "@graph",
        "@id",
        "@index",
        "@language",
        "@list",
        "@set",
        "@type",
    ];
    match value {
        JsonValue::Null => Ok(Vec::new()),
        JsonValue::String(keyword) => {
            if ALLOWED.contains(&keyword.as_str()) {
                Ok(vec![keyword.clone()])
            } else {
                Err(jsonld_error(format!(
                    "invalid container mapping: {keyword:?}"
                )))
            }
        }
        JsonValue::Array(items) => {
            let mut keywords = Vec::new();
            for item in items {
                let Some(keyword) = item.as_str() else {
                    return Err(jsonld_error("invalid container mapping: non-string entry"));
                };
                if !ALLOWED.contains(&keyword) {
                    return Err(jsonld_error(format!(
                        "invalid container mapping: {keyword:?}"
                    )));
                }
                if keywords.iter().any(|existing| existing == keyword) {
                    return Err(jsonld_error(format!(
                        "invalid container mapping: duplicate {keyword:?}"
                    )));
                }
                keywords.push(keyword.to_string());
            }
            if keywords.is_empty() {
                return Err(jsonld_error("invalid container mapping: empty array"));
            }
            if keywords.len() == 1 {
                return Ok(keywords);
            }
            let has = |keyword: &str| keywords.iter().any(|item| item == keyword);
            if has("@list") {
                return Err(jsonld_error(
                    "invalid container mapping: @list may not be combined",
                ));
            }
            if has("@graph") {
                let others_ok = keywords.iter().all(|keyword| {
                    matches!(keyword.as_str(), "@graph" | "@id" | "@index" | "@set")
                });
                let id_or_index = usize::from(has("@id")) + usize::from(has("@index"));
                if !others_ok || id_or_index > 1 || (id_or_index == 0 && !has("@set")) {
                    return Err(jsonld_error(
                        "invalid container mapping: @graph combines only with @id or @index, optionally @set",
                    ));
                }
            } else {
                if !has("@set") {
                    return Err(jsonld_error(
                        "invalid container mapping: combined containers require @set",
                    ));
                }
                let others_ok = keywords.iter().all(|keyword| {
                    matches!(
                        keyword.as_str(),
                        "@set" | "@index" | "@id" | "@type" | "@language"
                    )
                });
                if !others_ok {
                    return Err(jsonld_error(
                        "invalid container mapping: invalid combination",
                    ));
                }
            }
            Ok(keywords)
        }
        _ => Err(jsonld_error(
            "invalid container mapping: must be a string, array, or null",
        )),
    }
}

/// Pending term definitions consulted while expanding an IRI in context
/// processing: the local context and its defined-term map.
type PendingTerms<'a, 'b> = (&'a JsonValue, &'b mut BTreeMap<String, bool>);

/// IRI Expansion (JSON-LD 1.1 Section 5.2) during context processing:
/// creates pending term definitions in `local_context` before resolving.
pub(crate) fn expand_iri_ctx(
    proc: &mut Processor,
    active: &mut ActiveContext,
    value: &str,
    document_relative: bool,
    vocab: bool,
    pending: Option<PendingTerms<'_, '_>>,
    params: &ContextParams<'_>,
) -> Result<Option<String>> {
    if iri::is_keyword(value) {
        return Ok(Some(value.to_string()));
    }
    if looks_like_keyword(value) {
        return Ok(None);
    }
    if let Some((local, defined_map)) = pending {
        if local.get(value).is_some() && defined_map.get(value) != Some(&true) {
            create_term_definition(proc, active, local, value, defined_map, params)?;
        }
        if let Some(colon) = value.find(':') {
            if colon > 0 {
                let prefix = &value[..colon];
                let suffix = &value[colon + 1..];
                if prefix != "_"
                    && !suffix.starts_with("//")
                    && local.get(prefix).is_some()
                    && defined_map.get(prefix) != Some(&true)
                {
                    create_term_definition(proc, active, local, prefix, defined_map, params)?;
                }
            }
        }
        return Ok(expand_iri_pure(active, value, document_relative, vocab));
    }
    Ok(expand_iri_pure(active, value, document_relative, vocab))
}

/// IRI expansion against an active context without context-processing
/// side effects (the Expansion Algorithm's form).
pub(crate) fn expand_iri_pure(
    active: &ActiveContext,
    value: &str,
    document_relative: bool,
    vocab: bool,
) -> Option<String> {
    if iri::is_keyword(value) {
        return Some(value.to_string());
    }
    if looks_like_keyword(value) {
        return None;
    }
    if let Some(definition) = active.terms.get(value) {
        match &definition.iri {
            Some(mapped) if iri::is_keyword(mapped) => return Some(mapped.clone()),
            Some(mapped) if vocab => return Some(mapped.clone()),
            None if vocab => return None,
            _ => {}
        }
    }
    if let Some(colon) = value.find(':') {
        if colon > 0 {
            let prefix = &value[..colon];
            let suffix = &value[colon + 1..];
            if prefix == "_" || suffix.starts_with("//") {
                return Some(value.to_string());
            }
            if let Some(definition) = active.terms.get(prefix) {
                if definition.prefix {
                    if let Some(mapped) = &definition.iri {
                        return Some(format!("{mapped}{suffix}"));
                    }
                }
            }
            if iri::has_scheme(value) {
                return Some(value.to_string());
            }
        }
    }
    if vocab {
        if let Some(vocabulary) = &active.vocab {
            return Some(format!("{vocabulary}{value}"));
        }
    }
    if document_relative {
        return Some(iri::resolve_against(active.base.as_deref(), value));
    }
    Some(value.to_string())
}
