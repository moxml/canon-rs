//! The JSON-LD 1.1 Expansion Algorithm (Section 5.1) and Value
//! Expansion (Section 5.3).

use crate::error::{Error, Result};
use crate::json::JsonValue;
use crate::rdfc::Dataset;

use super::context::{
    expand_iri_pure, process_context, ActiveContext, ContextControl, Processor, TermDefinition,
};
use super::iri;

fn jsonld_error(message: impl Into<String>) -> Error {
    Error::JsonLd(message.into())
}

/// True when `value` is a value object (`@value` entry present).
pub(crate) fn is_value_object(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Object(entries) if entries.iter().any(|(key, _)| key == "@value"))
}

/// True when `value` is a list object (`@list` entry present).
pub(crate) fn is_list_object(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Object(entries) if entries.iter().any(|(key, _)| key == "@list"))
}

/// True when `value` is a node object (a map that is not a value, list
/// or set object).
pub(crate) fn is_node_object(value: &JsonValue) -> bool {
    match value {
        JsonValue::Object(entries) => !entries
            .iter()
            .any(|(key, _)| matches!(key.as_str(), "@value" | "@list" | "@set")),
        _ => false,
    }
}

/// True when `value` is a graph object: a map with `@graph` and
/// optionally `@id` / `@index` only.
pub(crate) fn is_graph_object(value: &JsonValue) -> bool {
    match value {
        JsonValue::Object(entries) => {
            entries.iter().any(|(key, _)| key == "@graph")
                && entries
                    .iter()
                    .all(|(key, _)| matches!(key.as_str(), "@graph" | "@id" | "@index"))
        }
        _ => false,
    }
}

fn entries_of(value: &JsonValue) -> &[(String, JsonValue)] {
    match value {
        JsonValue::Object(entries) => entries,
        _ => &[],
    }
}

fn entry_get<'a>(entries: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn entry_has(entries: &[(String, JsonValue)], key: &str) -> bool {
    entries.iter().any(|(k, _)| k == key)
}

fn set_entry(entries: &mut Vec<(String, JsonValue)>, key: &str, value: JsonValue) {
    if let Some(existing) = entries.iter_mut().find(|(k, _)| k == key) {
        existing.1 = value;
    } else {
        entries.push((key.to_string(), value));
    }
}

fn take_entry(entries: &mut Vec<(String, JsonValue)>, key: &str) -> Option<JsonValue> {
    let index = entries.iter().position(|(k, _)| k == key)?;
    Some(entries.remove(index).1)
}

fn into_array(value: JsonValue) -> Vec<JsonValue> {
    match value {
        JsonValue::Array(items) => items,
        other => vec![other],
    }
}

/// Adds `value` (an array's items, or the single value) to `property` in
/// an expanded object's entry list, creating an array when absent. The
/// Expansion Algorithm's "add value" with `as array` set.
fn add_property_value(entries: &mut Vec<(String, JsonValue)>, property: &str, value: JsonValue) {
    let items = into_array(value);
    if let Some(existing) = entries.iter_mut().find(|(k, _)| k == property) {
        match &mut existing.1 {
            JsonValue::Array(existing_items) => existing_items.extend(items),
            other => {
                let previous = std::mem::replace(other, JsonValue::Null);
                let mut merged = vec![previous];
                merged.extend(items);
                *other = JsonValue::Array(merged);
            }
        }
    } else {
        entries.push((property.to_string(), JsonValue::Array(items)));
    }
}

fn add_value_to_object(entries: &mut Vec<(String, JsonValue)>, property: &str, item: JsonValue) {
    if let Some(existing) = entries.iter_mut().find(|(k, _)| k == property) {
        if let JsonValue::Array(existing_items) = &mut existing.1 {
            existing_items.push(item);
        } else {
            let previous = std::mem::replace(&mut existing.1, JsonValue::Null);
            existing.1 = JsonValue::Array(vec![previous, item]);
        }
    } else {
        entries.push((property.to_string(), JsonValue::Array(vec![item])));
    }
}

fn ensure_reverse_map(result: &mut Vec<(String, JsonValue)>) -> &mut Vec<(String, JsonValue)> {
    if !entry_has(result, "@reverse") {
        result.push(("@reverse".to_string(), JsonValue::Object(Vec::new())));
    }
    let index = result
        .iter()
        .position(|(k, _)| k == "@reverse")
        .expect("@reverse entry exists");
    match &mut result[index].1 {
        JsonValue::Object(entries) => entries,
        other => {
            *other = JsonValue::Object(Vec::new());
            match other {
                JsonValue::Object(entries) => entries,
                _ => unreachable!("@reverse was just replaced with an object"),
            }
        }
    }
}

/// Expands a JSON-LD document to an RDF dataset, applying the hazard
/// limits.
pub(crate) fn expand_document(
    document: &JsonValue,
    options: &super::JsonLdOptions,
    loader: &dyn Fn(&str) -> Option<String>,
) -> Result<Dataset> {
    let mut proc = Processor::new(options, loader);
    let base_url = options.document_base.as_deref();
    let mut active = ActiveContext::initial(base_url);

    if let Some(expand_context_text) = &options.expand_context {
        let value = crate::json::parse(expand_context_text)
            .map_err(|error| jsonld_error(format!("invalid expandContext document: {error}")))?;
        let context_value = super::context_document(&value, "expandContext document")?;
        let mut remote = Vec::new();
        active = process_context(
            &mut proc,
            &active,
            &context_value,
            base_url,
            &mut remote,
            ContextControl::standard(),
        )?;
    }

    let expanded = expand_element(&mut proc, &active, None, document, base_url, 0, false)?
        .unwrap_or(JsonValue::Null);
    // A top-level object consisting of only @graph is not a node object:
    // the expansion API unwraps its @graph value.
    let expanded = match expanded {
        JsonValue::Object(entries) if entries.len() == 1 && entries[0].0 == "@graph" => entries
            .into_iter()
            .next()
            .map(|(_, value)| value)
            .unwrap_or(JsonValue::Null),
        other => other,
    };
    super::node_map::dataset_from_expanded(&mut proc, &expanded)
}

fn depth_check(proc: &Processor, depth: usize) -> Result<()> {
    if depth > proc.options.max_depth {
        return Err(Error::SizeLimitExceeded {
            kind: "jsonld_depth".to_string(),
            actual: depth,
            limit: proc.options.max_depth,
        });
    }
    Ok(())
}

/// The Expansion Algorithm (JSON-LD 1.1 Section 5.1).
#[allow(clippy::too_many_arguments)]
fn expand_element(
    proc: &mut Processor,
    active: &ActiveContext,
    active_property: Option<&str>,
    element: &JsonValue,
    base_url: Option<&str>,
    depth: usize,
    from_map: bool,
) -> Result<Option<JsonValue>> {
    proc.visit_node()?;
    depth_check(proc, depth)?;

    if element == &JsonValue::Null {
        return Ok(None);
    }

    // Step 3: property-scoped context of the active property.
    let property_scoped: Option<(JsonValue, Option<String>)> =
        active_property.and_then(|property| {
            active.term(property).and_then(|definition| {
                definition
                    .local_context
                    .as_ref()
                    .map(|local| (local.clone(), definition.base_url.clone()))
            })
        });

    match element {
        JsonValue::Null => Ok(None),
        JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::String(_) => {
            if active_property.is_none() || active_property == Some("@graph") {
                return Ok(None);
            }
            let scoped_owned: Option<ActiveContext> =
                if let Some((scoped, term_base)) = &property_scoped {
                    let mut remote = Vec::new();
                    Some(process_context(
                        proc,
                        active,
                        scoped,
                        term_base.as_deref().or(base_url),
                        &mut remote,
                        ContextControl {
                            override_protected: true,
                            ..ContextControl::standard()
                        },
                    )?)
                } else {
                    None
                };
            let active_ref = scoped_owned.as_ref().unwrap_or(active);
            expand_value(active_ref, active_property, element)
        }
        JsonValue::Array(items) => {
            let container_is_list = active_property
                .and_then(|property| active.term(property))
                .is_some_and(|definition| definition.has_container("@list"));
            let mut result: Vec<JsonValue> = Vec::new();
            for item in items {
                let expanded_item = expand_element(
                    proc,
                    active,
                    active_property,
                    item,
                    base_url,
                    depth + 1,
                    from_map,
                )?;
                let Some(expanded_item) = expanded_item else {
                    continue;
                };
                if container_is_list && matches!(expanded_item, JsonValue::Array(_)) {
                    result.push(JsonValue::Object(vec![(
                        "@list".to_string(),
                        expanded_item,
                    )]));
                    continue;
                }
                match expanded_item {
                    JsonValue::Array(inner) => result.extend(inner),
                    other => result.push(other),
                }
            }
            Ok(Some(JsonValue::Array(result)))
        }
        JsonValue::Object(_) => expand_object(
            proc,
            active,
            active_property,
            element,
            property_scoped,
            base_url,
            depth,
            from_map,
        ),
    }
}

/// The map (object) branch of the Expansion Algorithm.
#[allow(clippy::too_many_arguments)]
fn expand_object(
    proc: &mut Processor,
    active: &ActiveContext,
    active_property: Option<&str>,
    element: &JsonValue,
    property_scoped: Option<(JsonValue, Option<String>)>,
    base_url: Option<&str>,
    depth: usize,
    from_map: bool,
) -> Result<Option<JsonValue>> {
    let mut active_ctx = active.clone();

    // Non-propagated contexts revert to the previous context for new
    // node objects that are not map values, value objects, or bare node
    // references.
    if let Some(previous) = &active.previous_context {
        if !from_map
            && !has_expanding_key(&active_ctx, element, "@value")
            && !is_single_expanded_id(&active_ctx, element)
        {
            active_ctx = (**previous).clone();
        }
    }

    if let Some((scoped, term_base)) = &property_scoped {
        let mut remote = Vec::new();
        active_ctx = process_context(
            proc,
            &active_ctx,
            scoped,
            term_base.as_deref().or(base_url),
            &mut remote,
            ContextControl {
                override_protected: true,
                ..ContextControl::standard()
            },
        )?;
    }

    if let Some(context_value) = element.get("@context") {
        let mut remote = Vec::new();
        active_ctx = process_context(
            proc,
            &active_ctx,
            context_value,
            base_url,
            &mut remote,
            ContextControl::standard(),
        )?;
    }

    // Type-scoped contexts: applied in lexicographic order of the keys
    // expanding to @type and of the type terms.
    let type_scoped_context = active_ctx.clone();
    let type_keys: Vec<&String> = entries_of(element)
        .iter()
        .map(|(key, _)| key)
        .filter(|key| expand_iri_pure(&active_ctx, key, false, true).as_deref() == Some("@type"))
        .collect();
    let mut sorted_type_keys: Vec<&String> = type_keys;
    sorted_type_keys.sort();
    for key in sorted_type_keys {
        let Some(type_value) = element.get(key) else {
            continue;
        };
        let mut terms: Vec<String> = match type_value {
            JsonValue::String(text) => vec![text.clone()],
            JsonValue::Array(items) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        terms.sort();
        for term in terms {
            if let Some(definition) = type_scoped_context.term(&term) {
                if let Some(local) = &definition.local_context {
                    let scoped_base = definition
                        .base_url
                        .clone()
                        .or_else(|| base_url.map(str::to_string));
                    let mut remote = Vec::new();
                    active_ctx = process_context(
                        proc,
                        &active_ctx,
                        local,
                        scoped_base.as_deref(),
                        &mut remote,
                        ContextControl {
                            propagate: false,
                            ..ContextControl::standard()
                        },
                    )?;
                }
            }
        }
    }

    let input_type = compute_input_type(&active_ctx, element);

    let mut result: Vec<(String, JsonValue)> = Vec::new();
    process_object_entries(
        proc,
        &active_ctx,
        active_property,
        input_type.as_deref(),
        &type_scoped_context,
        base_url,
        depth,
        element,
        &mut result,
    )?;
    finalize_expanded_object(result, active_property)
}

/// Processes the entries of one object element of the Expansion
/// Algorithm (steps 13 and 14), recursing into `@nest` values.
#[allow(clippy::too_many_arguments)]
fn process_object_entries(
    proc: &mut Processor,
    active_ctx: &ActiveContext,
    active_property: Option<&str>,
    input_type: Option<&str>,
    type_scoped_context: &ActiveContext,
    base_url: Option<&str>,
    depth: usize,
    current: &JsonValue,
    result: &mut Vec<(String, JsonValue)>,
) -> Result<()> {
    let JsonValue::Object(current_entries) = current else {
        return Ok(());
    };
    let mut nest_keys: Vec<String> = Vec::new();
    for (key, value) in current_entries {
        if key == "@context" {
            continue;
        }
        let Some(expanded_property) = expand_iri_pure(active_ctx, key, false, true) else {
            continue;
        };
        if !iri::is_keyword(&expanded_property) && !expanded_property.contains(':') {
            continue;
        }
        if iri::is_keyword(&expanded_property) {
            if active_property == Some("@reverse") {
                return Err(jsonld_error(
                    "invalid reverse property map: keywords may not appear inside @reverse",
                ));
            }
            if !matches!(expanded_property.as_str(), "@included" | "@type")
                && entry_has(result, &expanded_property)
            {
                return Err(jsonld_error(format!(
                    "colliding keywords: {expanded_property}"
                )));
            }
            match expanded_property.as_str() {
                "@id" => {
                    let Some(id_string) = value.as_str() else {
                        return Err(jsonld_error("invalid @id value: must be a string"));
                    };
                    let expanded = expand_iri_pure(active_ctx, id_string, true, false);
                    set_entry(
                        result,
                        "@id",
                        match expanded {
                            Some(expanded) => JsonValue::String(expanded),
                            None => JsonValue::Null,
                        },
                    );
                }
                "@type" => {
                    expand_type_keyword(type_scoped_context, value, result)?;
                }
                "@graph" => {
                    let expanded = expand_element(
                        proc,
                        active_ctx,
                        Some("@graph"),
                        value,
                        base_url,
                        depth + 1,
                        false,
                    )?;
                    let expanded = match expanded {
                        None => JsonValue::Array(Vec::new()),
                        Some(JsonValue::Array(items)) => JsonValue::Array(items),
                        Some(item) => JsonValue::Array(vec![item]),
                    };
                    set_entry(result, "@graph", expanded);
                }
                "@included" => {
                    let expanded =
                        expand_element(proc, active_ctx, None, value, base_url, depth + 1, false)?;
                    let items = match expanded {
                        None => vec![JsonValue::Null],
                        Some(JsonValue::Array(items)) => items,
                        Some(item) => vec![item],
                    };
                    for item in &items {
                        if !is_node_object(item) {
                            return Err(jsonld_error(
                                "invalid @included value: must expand to node objects",
                            ));
                        }
                    }
                    if let Some(existing) = take_entry(result, "@included") {
                        let mut merged = into_array(existing);
                        merged.extend(items);
                        set_entry(result, "@included", JsonValue::Array(merged));
                    } else {
                        set_entry(result, "@included", JsonValue::Array(items));
                    }
                }
                "@value" => {
                    let expanded_value =
                        if input_type == Some("@json") {
                            value.clone()
                        } else {
                            match value {
                                JsonValue::Null
                                | JsonValue::Bool(_)
                                | JsonValue::Number(_)
                                | JsonValue::String(_) => value.clone(),
                                _ => return Err(jsonld_error(
                                    "invalid value object value: @value must be a scalar or null",
                                )),
                            }
                        };
                    set_entry(result, "@value", expanded_value);
                }
                "@language" => {
                    let Some(language) = value.as_str() else {
                        return Err(jsonld_error(
                            "invalid language-tagged string: @language must be a string",
                        ));
                    };
                    set_entry(result, "@language", JsonValue::String(language.to_string()));
                }
                "@direction" => {
                    let Some(direction) = value.as_str() else {
                        return Err(jsonld_error(
                            "invalid base direction: @direction must be \"ltr\" or \"rtl\"",
                        ));
                    };
                    if direction != "ltr" && direction != "rtl" {
                        return Err(jsonld_error(format!(
                            "invalid base direction: {direction:?}"
                        )));
                    }
                    set_entry(
                        result,
                        "@direction",
                        JsonValue::String(direction.to_string()),
                    );
                }
                "@index" => {
                    let Some(index) = value.as_str() else {
                        return Err(jsonld_error("invalid @index value: must be a string"));
                    };
                    set_entry(result, "@index", JsonValue::String(index.to_string()));
                }
                "@list" => {
                    if active_property.is_none() || active_property == Some("@graph") {
                        continue;
                    }
                    let expanded = expand_element(
                        proc,
                        active_ctx,
                        active_property,
                        value,
                        base_url,
                        depth + 1,
                        false,
                    )?;
                    let expanded = match expanded {
                        None => JsonValue::Array(Vec::new()),
                        Some(JsonValue::Array(items)) => JsonValue::Array(items),
                        Some(item) => JsonValue::Array(vec![item]),
                    };
                    set_entry(result, "@list", expanded);
                }
                "@set" => {
                    let expanded = expand_element(
                        proc,
                        active_ctx,
                        active_property,
                        value,
                        base_url,
                        depth + 1,
                        false,
                    )?;
                    if let Some(expanded) = expanded {
                        set_entry(result, "@set", expanded);
                    }
                }
                "@reverse" => {
                    if !matches!(value, JsonValue::Object(_)) {
                        return Err(jsonld_error("invalid @reverse value: must be an object"));
                    }
                    let expanded = expand_element(
                        proc,
                        active_ctx,
                        Some("@reverse"),
                        value,
                        base_url,
                        depth + 1,
                        false,
                    )?;
                    let Some(JsonValue::Object(expanded_entries)) = expanded else {
                        continue;
                    };
                    // Properties reversed twice become forward properties.
                    if let Some(double_reverse) = entry_get(&expanded_entries, "@reverse") {
                        for (property, items) in entries_of(double_reverse) {
                            for item in into_array(items.clone()) {
                                add_property_value(result, property, item);
                            }
                        }
                    }
                    let other_entries: Vec<(String, JsonValue)> = expanded_entries
                        .iter()
                        .filter(|(key, _)| key != "@reverse")
                        .cloned()
                        .collect();
                    if !other_entries.is_empty() {
                        let reverse_map = ensure_reverse_map(result);
                        for (property, items) in other_entries {
                            for item in into_array(items) {
                                if is_value_object(&item) || is_list_object(&item) {
                                    return Err(jsonld_error(
                                        "invalid reverse property value: @reverse values must be node objects",
                                    ));
                                }
                                add_value_to_object(reverse_map, &property, item);
                            }
                        }
                    }
                }
                "@nest" => {
                    nest_keys.push(key.clone());
                }
                _ => {}
            }
            continue;
        }

        // Non-keyword property.
        let definition = active_ctx.term(key);
        let container: Vec<String> = definition
            .map(|def| def.container.clone())
            .unwrap_or_default();
        let type_is_json = definition.and_then(|def| def.type_mapping.as_deref()) == Some("@json");
        let reverse_property = definition.is_some_and(|def| def.reverse);
        let container_has = |keyword: &str| container.iter().any(|item| item == keyword);

        let expanded_value: Option<JsonValue> = if type_is_json {
            Some(JsonValue::Object(vec![
                ("@value".to_string(), value.clone()),
                ("@type".to_string(), JsonValue::String("@json".to_string())),
            ]))
        } else if container_has("@language") && matches!(value, JsonValue::Object(_)) {
            Some(expand_language_map(active_ctx, definition, value)?)
        } else if container_has("@index") || container_has("@type") || container_has("@id") {
            if matches!(value, JsonValue::Object(_)) {
                Some(expand_index_map(
                    proc, active_ctx, key, &container, definition, value, base_url, depth,
                )?)
            } else {
                expand_element(
                    proc,
                    active_ctx,
                    Some(key),
                    value,
                    base_url,
                    depth + 1,
                    false,
                )?
            }
        } else {
            expand_element(
                proc,
                active_ctx,
                Some(key),
                value,
                base_url,
                depth + 1,
                false,
            )?
        };

        let Some(mut expanded_value) = expanded_value else {
            continue;
        };

        if container_has("@list") && !is_list_object(&expanded_value) {
            let items = into_array(expanded_value);
            expanded_value =
                JsonValue::Object(vec![("@list".to_string(), JsonValue::Array(items))]);
        }

        if container_has("@graph") && !container_has("@id") && !container_has("@index") {
            let items = into_array(expanded_value);
            let wrapped: Vec<JsonValue> = items
                .into_iter()
                .map(|item| {
                    let array = into_array(item);
                    JsonValue::Object(vec![("@graph".to_string(), JsonValue::Array(array))])
                })
                .collect();
            expanded_value = JsonValue::Array(wrapped);
        }

        if reverse_property {
            let reverse_map = ensure_reverse_map(result);
            for item in into_array(expanded_value) {
                if is_value_object(&item) || is_list_object(&item) {
                    return Err(jsonld_error(
                        "invalid reverse property value: reverse properties accept node objects only",
                    ));
                }
                add_value_to_object(reverse_map, &expanded_property, item);
            }
        } else {
            add_property_value(result, &expanded_property, expanded_value);
        }
    }

    for nesting_key in nest_keys {
        let Some(nested_raw) = current.get(&nesting_key) else {
            continue;
        };
        let definition = active_ctx.term(&nesting_key);
        let nested_context: Option<ActiveContext> = match definition {
            Some(definition) if definition.local_context.is_some() => {
                let mut remote = Vec::new();
                Some(process_context(
                    proc,
                    active_ctx,
                    definition.local_context.as_ref().expect("checked above"),
                    definition.base_url.as_deref().or(base_url),
                    &mut remote,
                    ContextControl {
                        override_protected: true,
                        ..ContextControl::standard()
                    },
                )?)
            }
            _ => None,
        };
        let nested_ctx = nested_context.as_ref().unwrap_or(active_ctx);
        for nested in into_array(nested_raw.clone()) {
            if !matches!(nested, JsonValue::Object(_)) {
                return Err(jsonld_error(
                    "invalid @nest value: nested value must be an object",
                ));
            }
            if has_expanding_key(nested_ctx, &nested, "@value") {
                return Err(jsonld_error(
                    "invalid @nest value: nested value may not contain @value",
                ));
            }
            depth_check(proc, depth + 1)?;
            process_object_entries(
                proc,
                nested_ctx,
                active_property,
                input_type,
                type_scoped_context,
                base_url,
                depth + 1,
                &nested,
                result,
            )?;
        }
    }
    Ok(())
}

/// Expands the `@type` keyword entry into `result`.
fn expand_type_keyword(
    active: &ActiveContext,
    value: &JsonValue,
    result: &mut Vec<(String, JsonValue)>,
) -> Result<()> {
    match value {
        JsonValue::String(text) => {
            if let Some(expanded) = expand_iri_pure(active, text, true, true) {
                if let Some(existing) = take_entry(result, "@type") {
                    let mut merged = into_array(existing);
                    merged.push(JsonValue::String(expanded));
                    set_entry(result, "@type", JsonValue::Array(merged));
                } else {
                    set_entry(result, "@type", JsonValue::String(expanded));
                }
            }
        }
        JsonValue::Array(items) => {
            let mut expanded_items = Vec::new();
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(jsonld_error(
                        "invalid type value: @type must be a string or an array of strings",
                    ));
                };
                if let Some(expanded) = expand_iri_pure(active, text, true, true) {
                    expanded_items.push(JsonValue::String(expanded));
                }
            }
            if let Some(existing) = take_entry(result, "@type") {
                let mut merged = into_array(existing);
                merged.extend(expanded_items);
                set_entry(result, "@type", JsonValue::Array(merged));
            } else {
                set_entry(result, "@type", JsonValue::Array(expanded_items));
            }
        }
        _ => {
            return Err(jsonld_error(
                "invalid type value: @type must be a string or an array of strings",
            ))
        }
    }
    Ok(())
}

/// True when `element` has a key expanding to `keyword`.
fn has_expanding_key(active: &ActiveContext, element: &JsonValue, keyword: &str) -> bool {
    entries_of(element)
        .iter()
        .any(|(key, _)| expand_iri_pure(active, key, false, true).as_deref() == Some(keyword))
}

/// True when `element` consists of a single entry expanding to `@id`.
fn is_single_expanded_id(active: &ActiveContext, element: &JsonValue) -> bool {
    let entries = entries_of(element);
    entries.len() == 1
        && expand_iri_pure(active, &entries[0].0, false, true).as_deref() == Some("@id")
}

/// Computes the expansion of the last value of the first entry in
/// `element` (ordered lexicographically by key) expanding to `@type`.
fn compute_input_type(active: &ActiveContext, element: &JsonValue) -> Option<String> {
    let mut matching: Vec<(&String, &JsonValue)> = entries_of(element)
        .iter()
        .map(|(key, value)| (key, value))
        .filter(|(key, _)| expand_iri_pure(active, key, false, true).as_deref() == Some("@type"))
        .collect();
    matching.sort_by(|left, right| left.0.cmp(right.0));
    let (_, value) = matching.first()?;
    let raw = match value {
        JsonValue::Array(items) => items.last()?,
        other => other,
    };
    let text = raw.as_str()?;
    expand_iri_pure(active, text, true, true)
}

/// Value Expansion (JSON-LD 1.1 Section 5.3).
fn expand_value(
    active: &ActiveContext,
    active_property: Option<&str>,
    value: &JsonValue,
) -> Result<Option<JsonValue>> {
    let definition = active_property.and_then(|property| active.term(property));

    if let Some(definition) = definition {
        if let Some(type_mapping) = definition.type_mapping.as_deref() {
            if type_mapping == "@id" || type_mapping == "@vocab" {
                if let Some(text) = value.as_str() {
                    let expanded = expand_iri_pure(active, text, true, type_mapping == "@vocab");
                    let Some(expanded) = expanded else {
                        return Ok(None);
                    };
                    return Ok(Some(JsonValue::Object(vec![(
                        "@id".to_string(),
                        JsonValue::String(expanded),
                    )])));
                }
            }
        }
    }

    let mut result: Vec<(String, JsonValue)> = vec![("@value".to_string(), value.clone())];
    let type_mapping = definition.and_then(|def| def.type_mapping.as_deref());
    match type_mapping {
        Some(mapping) if !matches!(mapping, "@id" | "@vocab" | "@none") => {
            result.push(("@type".to_string(), JsonValue::String(mapping.to_string())));
        }
        _ => {
            if matches!(value, JsonValue::String(_)) {
                let language: Option<String> =
                    match definition.and_then(|def| def.language.as_ref()) {
                        Some(mapping) => mapping.clone(),
                        None => active.language.clone(),
                    };
                let direction: Option<String> =
                    match definition.and_then(|def| def.direction.as_ref()) {
                        Some(mapping) => mapping.clone(),
                        None => active.direction.clone(),
                    };
                if let Some(language) = language {
                    result.push(("@language".to_string(), JsonValue::String(language)));
                }
                if let Some(direction) = direction {
                    result.push(("@direction".to_string(), JsonValue::String(direction)));
                }
            }
        }
    }
    Ok(Some(JsonValue::Object(result)))
}

/// Language map expansion (`@container: @language`).
fn expand_language_map(
    active: &ActiveContext,
    definition: Option<&TermDefinition>,
    value: &JsonValue,
) -> Result<JsonValue> {
    let mut direction = active.direction.clone();
    if let Some(definition) = definition {
        if let Some(mapping) = &definition.direction {
            direction = mapping.clone();
        }
    }
    let mut expanded: Vec<JsonValue> = Vec::new();
    for (language, language_value) in entries_of(value) {
        let items = match language_value {
            JsonValue::Array(items) => items.clone(),
            other => vec![other.clone()],
        };
        for item in items {
            if item == JsonValue::Null {
                continue;
            }
            let Some(text) = item.as_str() else {
                return Err(jsonld_error(
                    "invalid language map value: values must be strings or null",
                ));
            };
            let mut entry: Vec<(String, JsonValue)> =
                vec![("@value".to_string(), JsonValue::String(text.to_string()))];
            let is_none = language == "@none"
                || expand_iri_pure(active, language, false, true).as_deref() == Some("@none");
            if !is_none {
                entry.push(("@language".to_string(), JsonValue::String(language.clone())));
            }
            if let Some(direction) = &direction {
                entry.push((
                    "@direction".to_string(),
                    JsonValue::String(direction.clone()),
                ));
            }
            expanded.push(JsonValue::Object(entry));
        }
    }
    Ok(JsonValue::Array(expanded))
}

/// Index, id, and type map expansion (`@container` including `@index`,
/// `@type` or `@id`).
#[allow(clippy::too_many_arguments)]
fn expand_index_map(
    proc: &mut Processor,
    active: &ActiveContext,
    key: &str,
    container: &[String],
    definition: Option<&TermDefinition>,
    value: &JsonValue,
    base_url: Option<&str>,
    depth: usize,
) -> Result<JsonValue> {
    let container_has = |keyword: &str| container.iter().any(|item| item == keyword);
    let index_key = definition
        .and_then(|def| def.index_mapping.clone())
        .unwrap_or_else(|| "@index".to_string());
    let mut expanded: Vec<JsonValue> = Vec::new();

    for (index, index_value) in entries_of(value) {
        let base_for_scoped = if container_has("@id") || container_has("@type") {
            active
                .previous_context
                .as_ref()
                .map(|previous| (**previous).clone())
                .unwrap_or_else(|| active.clone())
        } else {
            active.clone()
        };
        let mut map_context = active.clone();
        if container_has("@type") {
            if let Some(index_definition) = base_for_scoped.term(index) {
                if let Some(local) = &index_definition.local_context {
                    let scoped_base = index_definition
                        .base_url
                        .clone()
                        .or_else(|| base_url.map(str::to_string));
                    let mut remote = Vec::new();
                    map_context = process_context(
                        proc,
                        &base_for_scoped,
                        local,
                        scoped_base.as_deref(),
                        &mut remote,
                        ContextControl::standard(),
                    )?;
                }
            }
        }

        let expanded_index = expand_iri_pure(&map_context, index, false, true);
        let index_items = match index_value {
            JsonValue::Array(items) => items.clone(),
            other => vec![other.clone()],
        };
        let expanded_items = expand_element(
            proc,
            &map_context,
            Some(key),
            &JsonValue::Array(index_items),
            base_url,
            depth + 1,
            true,
        )?;
        let Some(expanded_items) = expanded_items else {
            continue;
        };
        for item in into_array(expanded_items) {
            let mut item = item;
            if container_has("@graph") && !is_graph_object(&item) {
                let array = into_array(item);
                item = JsonValue::Object(vec![("@graph".to_string(), JsonValue::Array(array))]);
            }
            let index_is_none = expanded_index.as_deref() == Some("@none");
            if container_has("@index") && index_key != "@index" && !index_is_none {
                let re_expanded =
                    expand_value(active, Some(&index_key), &JsonValue::String(index.clone()))?
                        .ok_or_else(|| {
                            jsonld_error(format!(
                                "invalid term definition: @index {index_key:?} expands to nothing"
                            ))
                        })?;
                let expanded_index_key = expand_iri_pure(active, &index_key, false, true)
                    .ok_or_else(|| {
                        jsonld_error(format!(
                            "invalid term definition: @index {index_key:?} does not expand to an IRI"
                        ))
                    })?;
                let JsonValue::Object(entries) = &mut item else {
                    return Err(jsonld_error(
                        "invalid value object: property-valued index requires a node object",
                    ));
                };
                if entry_has(entries, "@value") {
                    return Err(jsonld_error(
                        "invalid value object: property-valued index cannot add properties to a value object",
                    ));
                }
                let mut values = vec![re_expanded];
                if let Some(existing) = take_entry(entries, &expanded_index_key) {
                    values.extend(into_array(existing));
                }
                set_entry(entries, &expanded_index_key, JsonValue::Array(values));
            } else if container_has("@index")
                && !index_is_none
                && !matches!(&item, JsonValue::Object(entries) if entry_has(entries, "@index"))
            {
                if let JsonValue::Object(entries) = &mut item {
                    entries.push(("@index".to_string(), JsonValue::String(index.clone())));
                }
            } else if container_has("@id")
                && !index_is_none
                && !matches!(&item, JsonValue::Object(entries) if entry_has(entries, "@id"))
            {
                if let JsonValue::Object(entries) = &mut item {
                    if let Some(expanded_id) = expand_iri_pure(active, index, true, false) {
                        entries.push(("@id".to_string(), JsonValue::String(expanded_id)));
                    }
                }
            } else if container_has("@type") && !index_is_none {
                if let Some(expanded_index) = &expanded_index {
                    if let JsonValue::Object(entries) = &mut item {
                        let mut types = vec![JsonValue::String(expanded_index.clone())];
                        if let Some(existing) = take_entry(entries, "@type") {
                            types.extend(into_array(existing));
                        }
                        entries.push(("@type".to_string(), JsonValue::Array(types)));
                    }
                }
            }
            expanded.push(item);
        }
    }

    Ok(JsonValue::Array(expanded))
}

/// The final expansion result checks for value, set, list and
/// free-floating objects.
fn finalize_expanded_object(
    mut result: Vec<(String, JsonValue)>,
    active_property: Option<&str>,
) -> Result<Option<JsonValue>> {
    if entry_has(&result, "@value") {
        for (key, _) in &result {
            if !matches!(
                key.as_str(),
                "@direction" | "@index" | "@language" | "@type" | "@value"
            ) {
                return Err(jsonld_error(format!(
                    "invalid value object: unexpected entry {key:?}"
                )));
            }
        }
        if entry_has(&result, "@type")
            && (entry_has(&result, "@language") || entry_has(&result, "@direction"))
        {
            return Err(jsonld_error(
                "invalid value object: @type may not combine with @language or @direction",
            ));
        }
        let type_is_json = is_json_type_entry(&result);
        if !type_is_json {
            let value = entry_get(&result, "@value").cloned();
            let empty_or_null = match &value {
                Some(JsonValue::Null) => true,
                Some(JsonValue::Array(items)) => items.is_empty(),
                _ => false,
            };
            if empty_or_null {
                return Ok(None);
            }
            if entry_has(&result, "@language") && !matches!(value, Some(JsonValue::String(_))) {
                return Err(jsonld_error(
                    "invalid language-tagged value: only strings may carry @language",
                ));
            }
            if let Some(type_value) = entry_get(&result, "@type") {
                let valid = match type_value {
                    JsonValue::String(text) => text == "@json" || iri::is_well_formed_iri(text),
                    _ => false,
                };
                if !valid {
                    return Err(jsonld_error(format!(
                        "invalid typed value: @type must expand to an IRI, got {type_value:?}"
                    )));
                }
            }
        }
    } else if entry_has(&result, "@set") || entry_has(&result, "@list") {
        let other_keys: Vec<&String> = result
            .iter()
            .map(|(key, _)| key)
            .filter(|key| !matches!(key.as_str(), "@set" | "@list" | "@index"))
            .collect();
        if !other_keys.is_empty() || (entry_has(&result, "@set") && entry_has(&result, "@list")) {
            return Err(jsonld_error(
                "invalid set or list object: only @index may accompany @set or @list",
            ));
        }
        if let Some(set_value) = take_entry(&mut result, "@set") {
            result = match set_value {
                JsonValue::Object(entries) => entries,
                other => return Ok(Some(other)),
            };
        }
    }

    if entry_has(&result, "@language") && result.len() == 1 {
        return Ok(None);
    }

    if active_property.is_none() || active_property == Some("@graph") {
        if result.is_empty()
            || (result.len() == 1 && matches!(result[0].0.as_str(), "@value" | "@list"))
        {
            return Ok(None);
        }
        if result.len() == 1 && result[0].0 == "@id" {
            return Ok(None);
        }
    }

    Ok(Some(JsonValue::Object(result)))
}

/// True when a value object's `@type` entry is `@json` (string form or
/// a single-element array).
fn is_json_type_entry(result: &[(String, JsonValue)]) -> bool {
    match entry_get(result, "@type") {
        Some(JsonValue::String(text)) => text == "@json",
        Some(JsonValue::Array(items)) => items.len() == 1 && items[0].as_str() == Some("@json"),
        _ => false,
    }
}
