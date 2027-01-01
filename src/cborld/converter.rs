//! The generic conversion algorithms: Convert Document, General
//! Conversion and Convert Value, with the "compression" (JSON-LD →
//! CBOR-LD) and "decompression" (CBOR-LD → JSON-LD) strategies.

use std::collections::BTreeMap;

use crate::error::Result;
use crate::json::JsonValue;

use super::active_context::ActiveContext;
use super::codecs::{self, CodecId};
use super::context::ContextLoader;
use super::registry::{Registry, RegistryEntry, TableKey, TypeTables};
use super::state::{State, Strategy, TermInfo};
use super::value::{self, Value};
use super::value_codec;
use super::{
    codes, default_codecs, err, CborldOptions, Resolver, DEFAULT_REGISTRY_ENTRY_ID, MAX_DEPTH,
};

// -- public entry paths ----------------------------------------------------

pub(crate) fn encode_document<'a>(
    document: &str,
    options: &'a CborldOptions,
    resolver: Option<Resolver<'a>>,
) -> Result<Vec<u8>> {
    let normalized = value::normalize_document(document)?;
    let entry = resolve_encode_entry(options)?;
    let mut state = build_state(&entry, &options.type_tables)?;
    if compression_strategy(&state) {
        state.strategy = Strategy::Compression;
        initialize_conversion(&mut state, options, resolver);
        let output = convert_document(&mut state, &normalized)?;
        value::encode_payload(entry.id, &output)
    } else {
        value::encode_payload(entry.id, &normalized)
    }
}

pub(crate) fn decode_document<'a>(
    payload: &[u8],
    options: &'a CborldOptions,
    resolver: Option<Resolver<'a>>,
) -> Result<Value> {
    let (payload_id, document) = value::parse_payload(payload)?;
    let entry = resolve_decode_entry(payload_id, options)?;
    let mut state = build_state(&entry, &options.type_tables)?;
    if !matches!(document, Value::Map(_) | Value::Array(_)) {
        return Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            format!(
                "CBOR-LD payload document must be a map or an array, got {}",
                document.type_name_ruby()
            ),
        ));
    }
    let output = if compression_strategy(&state) {
        state.strategy = Strategy::Decompression;
        initialize_conversion(&mut state, options, resolver);
        convert_document(&mut state, &document)?
    } else {
        document
    };
    value::validate_document(&output)?;
    Ok(output)
}

pub(crate) fn decode_document_json_value<'a>(
    payload: &[u8],
    options: &'a CborldOptions,
    resolver: Option<Resolver<'a>>,
) -> Result<JsonValue> {
    let output = decode_document(payload, options, resolver)?;
    Ok(output.to_json_value())
}

pub(crate) fn decode_document_json_text<'a>(
    payload: &[u8],
    options: &'a CborldOptions,
    resolver: Option<Resolver<'a>>,
) -> Result<String> {
    let output = decode_document(payload, options, resolver)?;
    output.to_json_compact()
}

// -- registry resolution and state -----------------------------------------

fn resolve_encode_entry(options: &CborldOptions) -> Result<RegistryEntry> {
    if let Some(entry) = &options.registry_entry {
        if let Some(expected) = options.registry_entry_id {
            if entry.id != expected {
                return Err(err(
                    codes::ERR_REGISTRY_ENTRY_MISMATCH,
                    format!(
                        "registry entry ID {} does not match registry_entry_id {expected}",
                        entry.id
                    ),
                ));
            }
        }
        return Ok(entry.clone());
    }
    let id = options
        .registry_entry_id
        .unwrap_or(DEFAULT_REGISTRY_ENTRY_ID);
    registry_for(options).fetch(id).cloned()
}

fn resolve_decode_entry(payload_id: u64, options: &CborldOptions) -> Result<RegistryEntry> {
    if let Some(expected) = options.registry_entry_id {
        if expected != payload_id {
            return Err(err(
                codes::ERR_REGISTRY_ENTRY_MISMATCH,
                format!(
                    "payload names registry entry {payload_id} but registry_entry_id {expected} was supplied"
                ),
            ));
        }
    }
    if let Some(entry) = &options.registry_entry {
        if entry.id != payload_id {
            return Err(err(
                codes::ERR_REGISTRY_ENTRY_MISMATCH,
                format!(
                    "payload names registry entry {payload_id} but the supplied registry entry has ID {}",
                    entry.id
                ),
            ));
        }
        return Ok(entry.clone());
    }
    registry_for(options).fetch(payload_id).cloned()
}

fn registry_for(options: &CborldOptions) -> &Registry {
    options
        .registry
        .as_ref()
        .unwrap_or_else(|| super::published_registry())
}

fn build_state<'a>(entry: &RegistryEntry, overrides: &TypeTables) -> Result<State<'a>> {
    let tables = entry.resolve_type_tables(overrides)?;
    let mut reverse = BTreeMap::new();
    for (type_name, table) in &tables {
        let mut inverse: BTreeMap<u64, TableKey> = BTreeMap::new();
        for (key, code) in table {
            if inverse.insert(*code, key.clone()).is_some() {
                return Err(err(
                    codes::ERR_INVALID_REGISTRY_ENTRY,
                    format!(
                        "registry type table {type_name:?} maps two values to the same code {code}"
                    ),
                ));
            }
        }
        reverse.insert(type_name.clone(), inverse);
    }

    let mut state = State::new(tables, reverse);
    let (semantic, codecs_map) = match &entry.processing_model {
        None => (true, default_codecs()),
        Some(model) => (
            model.semantic_compression.unwrap_or(true),
            model.codecs.clone().unwrap_or_default(),
        ),
    };
    state.semantic_compression = semantic;
    for (type_name, identifier) in codecs_map {
        let Some(codec) = CodecId::from_identifier(&identifier) else {
            return Err(err(
                codes::ERR_UNSUPPORTED_CODEC,
                format!("unsupported CBOR-LD codec {identifier:?} for type {type_name:?}"),
            ));
        };
        state.encoders.insert(type_name.clone(), codec);
        state.decoders.insert(type_name, codec);
    }
    Ok(state)
}

fn compression_strategy(state: &State) -> bool {
    state.semantic_compression
        || !state.encoders.is_empty()
        || state.type_table.values().any(|table| !table.is_empty())
}

fn initialize_conversion<'a>(
    state: &mut State<'a>,
    options: &'a CborldOptions,
    resolver: Option<Resolver<'a>>,
) {
    let loader = ContextLoader::new(Some(&options.contexts), resolver);
    state.set_context_loader(loader);
    state.initial_active_context = ActiveContext::new(BTreeMap::new(), None);
}

// -- Convert Document / General Conversion / Convert Value ------------------

fn check_depth(depth: usize) -> Result<()> {
    if depth < MAX_DEPTH {
        return Ok(());
    }
    Err(crate::error::Error::SizeLimitExceeded {
        kind: "cborld_depth".to_string(),
        actual: depth + 1,
        limit: MAX_DEPTH,
    })
}

fn convert_document(state: &mut State, input_documents: &Value) -> Result<Value> {
    let is_array = matches!(input_documents, Value::Array(_));
    let inputs: Vec<&Value> = match input_documents {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    let initial = state.initial_active_context.clone();
    let mut outputs = Vec::with_capacity(inputs.len());
    for input in inputs {
        if !matches!(input, Value::Map(_)) {
            return Err(err(
                codes::ERR_INVALID_PAYLOAD_STRUCTURE,
                format!(
                    "CBOR-LD document entries must be maps, got {}",
                    input.type_name_ruby()
                ),
            ));
        }
        let mut output = Value::Map(Vec::new());
        general_conversion(state, input, &mut output, &initial, 0)?;
        outputs.push(output);
    }
    Ok(if is_array {
        Value::Array(outputs)
    } else {
        outputs.into_iter().next().expect("single document")
    })
}

fn general_conversion(
    state: &mut State,
    input: &Value,
    output: &mut Value,
    active_context: &ActiveContext,
    depth: usize,
) -> Result<()> {
    check_depth(depth)?;

    let active_context = match state.strategy {
        Strategy::Compression => {
            compression_convert_contexts(state, active_context, input, output)?
        }
        Strategy::Decompression => {
            decompression_convert_contexts(state, active_context, input, output)?
        }
    };

    let object_types = match state.strategy {
        Strategy::Compression => compression_object_types(&active_context, input),
        Strategy::Decompression => decompression_object_types(state, &active_context, input)?,
    };
    let active_context = active_context.apply_type_scoped_contexts(state, &object_types)?;

    let term_entries: Vec<(TermInfo, &Value)> = match state.strategy {
        Strategy::Compression => compression_input_entries(state, &active_context, input),
        Strategy::Decompression => decompression_input_entries(state, &active_context, input)?,
    };

    for (term_info, value) in term_entries {
        let term_type = term_type_of(&term_info);
        let value_active_context =
            active_context.apply_property_scoped_contexts(state, &term_info.term)?;
        let plural = term_info.plural;
        let values: Vec<&Value> = if plural {
            match value {
                Value::Array(items) => items.iter().collect(),
                other => {
                    return Err(err(
                        codes::ERR_INVALID_PAYLOAD_STRUCTURE,
                        format!(
                            "CBOR-LD plural term {} value must be an array, got {}",
                            term_info.term,
                            other.type_name_ruby()
                        ),
                    ));
                }
            }
        } else {
            vec![value]
        };
        let mut outputs = Vec::with_capacity(values.len());
        for item in values {
            outputs.push(convert_value(
                state,
                item,
                &value_active_context,
                &term_info,
                term_type.as_deref(),
                depth + 1,
            )?);
        }
        let output_value = if plural {
            Value::Array(outputs)
        } else {
            outputs.pop().expect("single value")
        };
        let key = if state.strategy == Strategy::Compression {
            term_info.term_id.clone()
        } else {
            Value::Text(term_info.term.clone())
        };
        value::map_set(output, key, output_value);
    }
    Ok(())
}

fn term_type_of(term_info: &TermInfo) -> Option<String> {
    match term_info.definition.get("@type") {
        Some(Value::Text(text)) => Some(text.clone()),
        _ => None,
    }
}

fn convert_value(
    state: &mut State,
    value: &Value,
    active_context: &ActiveContext,
    term_info: &TermInfo,
    term_type: Option<&str>,
    depth: usize,
) -> Result<Value> {
    if value.is_null() {
        return Ok(Value::Null);
    }

    let output = match state.strategy {
        Strategy::Compression => compression_convert_value(state, term_info, term_type, value)?,
        Strategy::Decompression => decompression_convert_value(state, term_info, term_type, value)?,
    };
    if let Some(output) = output {
        return Ok(output);
    }

    if let Value::Array(items) = value {
        check_depth(depth)?;
        let mut result = Vec::with_capacity(items.len());
        for item in items {
            result.push(convert_value(
                state,
                item,
                active_context,
                term_info,
                term_type,
                depth + 1,
            )?);
        }
        return Ok(Value::Array(result));
    }

    match value {
        Value::Map(_) => {
            let mut converted = Value::Map(Vec::new());
            general_conversion(state, value, &mut converted, active_context, depth)?;
            Ok(converted)
        }
        other => Err(err(
            codes::ERR_INVALID_PAYLOAD_STRUCTURE,
            format!(
                "CBOR-LD value must be a map, array or scalar, got {}",
                other.type_name_ruby()
            ),
        )),
    }
}

// -- compression strategy algorithms ---------------------------------------

fn compression_convert_contexts(
    state: &mut State,
    active_context: &ActiveContext,
    input: &Value,
    output: &mut Value,
) -> Result<ActiveContext> {
    let active_context = active_context.apply_embedded_contexts(state, input)?;
    let Some(context) = value::map_get(input, "@context") else {
        return Ok(active_context);
    };
    let is_array = matches!(context, Value::Array(_));
    let contexts: Vec<&Value> = match context {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    let mut encoded = Vec::with_capacity(contexts.len());
    for context_value in contexts {
        match codecs::context_encode(&state.type_table, context_value) {
            Some(code) => encoded.push(Value::Integer(i128::from(code))),
            None => encoded.push(context_value.clone()),
        }
    }
    let id = if !state.semantic_compression {
        Value::Text("@context".to_string())
    } else if is_array {
        Value::Integer(1)
    } else {
        Value::Integer(0)
    };
    let encoded_value = if is_array {
        Value::Array(encoded)
    } else {
        encoded.into_iter().next().expect("single context")
    };
    value::map_set(output, id, encoded_value);
    Ok(active_context)
}

fn compression_object_types(active_context: &ActiveContext, input: &Value) -> Vec<Value> {
    let mut types = Vec::new();
    for term in active_context.type_terms() {
        if let Some(value) = value::map_get(input, term) {
            match value {
                Value::Array(items) => types.extend(items.iter().cloned()),
                other => types.push(other.clone()),
            }
        }
    }
    types
}

fn compression_input_entries<'i>(
    state: &State,
    active_context: &ActiveContext,
    input: &'i Value,
) -> Vec<(TermInfo, &'i Value)> {
    let entries = value::map_entries(input);
    let mut keys: Vec<String> = entries
        .iter()
        .filter_map(|(key, _)| match key {
            Value::Text(text) => Some(text.clone()),
            _ => None,
        })
        .collect();
    keys.sort();
    let mut result = Vec::with_capacity(keys.len());
    for key in keys {
        if key == "@context" {
            continue;
        }
        let Some(value) = value::map_get(input, &key) else {
            continue;
        };
        let plural = matches!(value, Value::Array(_));
        let term_id = if !state.semantic_compression {
            Value::Text(key.clone())
        } else {
            match state.loader().term_to_id.get(&key) {
                None => Value::Text(key.clone()),
                Some(id) if plural => Value::Integer(i128::from(*id + 1)),
                Some(id) => Value::Integer(i128::from(*id)),
            }
        };
        let definition = active_context
            .term_map
            .get(&key)
            .cloned()
            .unwrap_or_default();
        result.push((
            TermInfo {
                term: key,
                definition,
                term_id,
                plural,
            },
            value,
        ));
    }
    result
}

fn compression_convert_value(
    state: &State,
    term_info: &TermInfo,
    term_type: Option<&str>,
    value: &Value,
) -> Result<Option<Value>> {
    if matches!(value, Value::Map(_) | Value::Array(_)) {
        return Ok(None);
    }
    Ok(Some(value_codec::encode_value(
        state, term_info, term_type, value,
    )?))
}

// -- decompression strategy algorithms -------------------------------------

fn decompression_convert_contexts(
    state: &mut State,
    active_context: &ActiveContext,
    input: &Value,
    output: &mut Value,
) -> Result<ActiveContext> {
    let reverse_context_table = state
        .reverse_type_table
        .get("context")
        .cloned()
        .unwrap_or_default();

    if !state.semantic_compression {
        if let Some(encoded) = value::map_get(input, "@context") {
            let decoded = match encoded {
                Value::Array(items) => {
                    let mut values = Vec::with_capacity(items.len());
                    for item in items {
                        values.push(codecs::context_decode(&reverse_context_table, item)?);
                    }
                    Value::Array(values)
                }
                other => codecs::context_decode(&reverse_context_table, other)?,
            };
            value::map_set(output, Value::Text("@context".to_string()), decoded);
        }
    }

    if state.semantic_compression {
        let context_term_id = Value::Integer(0);
        let plural_id = Value::Integer(1);
        let has_singular = value::map_contains_key(input, &context_term_id);
        let has_plural = value::map_contains_key(input, &plural_id);
        if has_singular && has_plural {
            return Err(err(
                codes::ERR_INVALID_ENCODED_CONTEXT,
                "both singular and plural @context term identifiers are present in the CBOR-LD input",
            ));
        }
        if has_singular {
            let encoded = value::map_get_value(input, &context_term_id)
                .expect("present")
                .clone();
            let decoded = codecs::context_decode(&reverse_context_table, &encoded)?;
            value::map_set(output, Value::Text("@context".to_string()), decoded);
        } else if has_plural {
            let encoded = value::map_get_value(input, &plural_id)
                .expect("present")
                .clone();
            let Value::Array(items) = encoded else {
                return Err(err(
                    codes::ERR_INVALID_ENCODED_CONTEXT,
                    "encoded plural @context value must be an array",
                ));
            };
            let mut decoded = Vec::with_capacity(items.len());
            for item in &items {
                decoded.push(codecs::context_decode(&reverse_context_table, item)?);
            }
            value::map_set(
                output,
                Value::Text("@context".to_string()),
                Value::Array(decoded),
            );
        }
    }

    active_context.apply_embedded_contexts(state, output)
}

fn decompression_object_types(
    state: &State,
    active_context: &ActiveContext,
    input: &Value,
) -> Result<Vec<Value>> {
    let mut types = Vec::new();
    for term in active_context.type_terms() {
        let term_id = if !state.semantic_compression {
            Value::Text(term.clone())
        } else {
            match state.loader().term_to_id.get(term) {
                Some(id) => Value::Integer(i128::from(*id)),
                None => Value::Text(term.clone()),
            }
        };
        let value = if let Some(found) = value::map_get_value(input, &term_id) {
            found.clone()
        } else if let Value::Integer(id) = &term_id {
            match value::map_get_value(input, &Value::Integer(id + 1)) {
                Some(found) => found.clone(),
                None => continue,
            }
        } else {
            continue;
        };
        let definition = active_context
            .term_map
            .get(term)
            .cloned()
            .unwrap_or_default();
        let term_info = TermInfo {
            term: term.clone(),
            definition,
            term_id,
            plural: false,
        };
        let values: Vec<&Value> = match &value {
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        for item in values {
            let decoded =
                value_codec::create_value_decoder(state, &term_info, item, Some("@vocab"))?;
            types.push(decoded.unwrap_or_else(|| item.clone()));
        }
    }
    Ok(types)
}

fn decompression_input_entries<'i>(
    state: &State,
    active_context: &ActiveContext,
    input: &'i Value,
) -> Result<Vec<(TermInfo, &'i Value)>> {
    let entries = value::map_entries(input);
    let mut result = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let term: String;
        let plural: bool;
        if !state.semantic_compression {
            if key.ruby_eq(&Value::Text("@context".to_string())) {
                continue;
            }
            let Value::Text(text) = key else {
                return Err(err(
                    codes::ERR_UNKNOWN_CBORLD_TERM_ID,
                    format!(
                        "uncompressed CBOR-LD term key must be a string, got {}",
                        key.inspect_ruby()
                    ),
                ));
            };
            term = text.clone();
            plural = matches!(value, Value::Array(_));
        } else if key.ruby_eq(&Value::Integer(0)) || key.ruby_eq(&Value::Integer(1)) {
            continue;
        } else if let Value::Text(text) = key {
            term = text.clone();
            plural = false;
        } else {
            if !value_codec::integer_value(key) {
                return Err(err(
                    codes::ERR_UNKNOWN_CBORLD_TERM_ID,
                    format!(
                        "CBOR-LD term identifier must be an integer or string, got {}",
                        key.inspect_ruby()
                    ),
                ));
            }
            let id = value_codec::to_i128(key).expect("integer value");
            plural = id % 2 != 0;
            let base = if plural { id - 1 } else { id };
            let found = if (0..=i128::from(u64::MAX)).contains(&base) {
                state.loader().id_to_term.get(&(base as u64))
            } else {
                None
            };
            match found {
                Some(found) => term = found.clone(),
                None => {
                    return Err(err(
                        codes::ERR_UNKNOWN_CBORLD_TERM_ID,
                        format!("unknown CBOR-LD term identifier {}", key.ruby_to_s()),
                    ));
                }
            }
        }
        let definition = active_context
            .term_map
            .get(&term)
            .cloned()
            .unwrap_or_default();
        result.push((
            TermInfo {
                term,
                definition,
                term_id: key.clone(),
                plural,
            },
            value,
        ));
    }
    result.sort_by(|left, right| left.0.term.cmp(&right.0.term));
    Ok(result)
}

fn decompression_convert_value(
    state: &State,
    term_info: &TermInfo,
    term_type: Option<&str>,
    value: &Value,
) -> Result<Option<Value>> {
    if matches!(value, Value::Map(_)) {
        return Ok(None);
    }
    value_codec::create_value_decoder(state, term_info, value, term_type)
}
