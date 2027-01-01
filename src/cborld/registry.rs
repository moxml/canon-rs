//! CBOR-LD Registry Entries and the bundled published registry.
//!
//! A [`RegistryEntry`] is a normalized CBOR-LD Registry Entry: the
//! processing model and the registry dictionaries (`typeTables`)
//! selected by a payload's Registry Entry ID. Both shapes found in the
//! wild are accepted:
//!
//! * the specification's shape: `typeTables` mapping a type table type
//!   to `{ value => integer }`, and `processingModel` mapping
//!   `semanticCompression` (boolean) and `codecs` (`{ type => codec
//!   identifier }`);
//! * the published registry YAML shape: `mode` (`"default"`) and
//!   `compressionTable`, an array of `{ "type" => ..., "table" =>
//!   { integer => value } }` entries (the inverse direction).
//!
//! The published "Uncompressed CBOR-LD" entry (ID 0, `mode: default`,
//! no tables) normalizes to a processing model without semantic
//! compression or codecs, matching its registry description and the
//! reference implementation's treatment of ID 0; every other
//! `mode: default` entry uses the specification's default processing
//! model (absent `processingModel`).
//!
//! [`Registry::default`] is the bundled snapshot of the published
//! CBOR-LD Registry (`json-ld/cborld-registry` commit
//! `c7ece75bae6ef40c23e19ce111b5c51f3cf38950`, 2026-07-30). Canon never
//! fetches registry entries from the network.

use std::collections::BTreeMap;

use crate::error::Result;
use crate::json::JsonValue;

use super::value::{self, Value};
use super::{codes, err};

/// A registry dictionary key (a JSON scalar value from the `typeTables`
/// direction `{ value => code }`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TableKey {
    /// JSON string table value.
    String(String),
    /// JSON integer table value.
    Integer(i128),
    /// JSON floating-point table value (stored as canonical bits so
    /// `-0.0` and `0.0` share one key and the type is totally ordered).
    Float(u64),
    /// JSON boolean table value.
    Bool(bool),
}

impl TableKey {
    /// A string table key.
    #[must_use]
    pub fn text(value: impl Into<String>) -> Self {
        TableKey::String(value.into())
    }

    /// An integer table key.
    #[must_use]
    pub fn integer(value: i128) -> Self {
        TableKey::Integer(value)
    }

    /// A floating-point table key.
    #[must_use]
    pub fn float(value: f64) -> Self {
        TableKey::Float(canonical_float_bits(value))
    }

    /// A boolean table key.
    #[must_use]
    pub fn boolean(value: bool) -> Self {
        TableKey::Bool(value)
    }

    pub(crate) fn from_value(value: &Value, field: &str) -> Result<Self> {
        match value {
            Value::Text(text) => Ok(TableKey::String(text.clone())),
            Value::Integer(number) => Ok(TableKey::Integer(*number)),
            Value::Float(number) => Ok(TableKey::Float(canonical_float_bits(*number))),
            Value::Bool(flag) => Ok(TableKey::Bool(*flag)),
            other => Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "{field} keys must be JSON scalar values, got {}",
                    other.type_name_ruby()
                ),
            )),
        }
    }

    pub(crate) fn to_value(&self) -> Value {
        match self {
            TableKey::String(text) => Value::Text(text.clone()),
            TableKey::Integer(number) => Value::Integer(*number),
            TableKey::Float(bits) => Value::Float(f64::from_bits(*bits)),
            TableKey::Bool(flag) => Value::Bool(*flag),
        }
    }
}

impl From<&str> for TableKey {
    fn from(value: &str) -> Self {
        TableKey::String(value.to_string())
    }
}

impl From<String> for TableKey {
    fn from(value: String) -> Self {
        TableKey::String(value)
    }
}

impl From<i64> for TableKey {
    fn from(value: i64) -> Self {
        TableKey::Integer(i128::from(value))
    }
}

impl From<u64> for TableKey {
    fn from(value: u64) -> Self {
        TableKey::Integer(i128::from(value))
    }
}

impl From<i128> for TableKey {
    fn from(value: i128) -> Self {
        TableKey::Integer(value)
    }
}

impl From<bool> for TableKey {
    fn from(value: bool) -> Self {
        TableKey::Bool(value)
    }
}

impl From<f64> for TableKey {
    fn from(value: f64) -> Self {
        TableKey::float(value)
    }
}

fn canonical_float_bits(value: f64) -> u64 {
    if value.is_nan() {
        f64::NAN.to_bits()
    } else if value == 0.0 {
        0.0f64.to_bits()
    } else {
        value.to_bits()
    }
}

/// Registry dictionaries keyed by table type: `type => (value => code)`.
pub type TypeTables = BTreeMap<String, BTreeMap<TableKey, u64>>;

/// A normalized CBOR-LD processing model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessingModel {
    /// `semanticCompression` (`None` behaves as `true`).
    pub semantic_compression: Option<bool>,
    /// `codecs`: JSON-LD type → codec identifier (`None` behaves as an
    /// empty map when a processing model is present).
    pub codecs: Option<BTreeMap<String, String>>,
}

/// A normalized CBOR-LD Registry Entry.
#[derive(Debug, Clone)]
pub struct RegistryEntry {
    /// The registry entry ID (unsigned 64-bit integer).
    pub id: u64,
    /// The use case description (registry `domain` / `useCase`).
    pub domain: Option<String>,
    /// The registry contact metadata (a string or array of strings).
    pub contact: Option<JsonValue>,
    /// Whether the entry is provisional.
    pub provisional: bool,
    /// Type tables: table type → `(value => code)`.
    pub type_tables: TypeTables,
    /// Inverted type tables: table type → `(code => value)`.
    pub reverse_type_tables: BTreeMap<String, BTreeMap<u64, TableKey>>,
    /// The normalized processing model, or `None` when the entry relies
    /// on the specification's default processing model.
    pub processing_model: Option<ProcessingModel>,
    /// Type-table types the entry marks `callerProvidedTable`.
    pub caller_provided_types: Vec<String>,
}

impl RegistryEntry {
    /// A minimal entry with `id`, no type tables and the default
    /// processing model.
    #[must_use]
    pub fn new(id: u64) -> Self {
        RegistryEntry {
            id,
            domain: None,
            contact: None,
            provisional: false,
            type_tables: TypeTables::new(),
            reverse_type_tables: BTreeMap::new(),
            processing_model: None,
            caller_provided_types: Vec::new(),
        }
    }

    /// Sets the use-case description.
    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Sets the provisional flag.
    #[must_use]
    pub fn with_provisional(mut self, provisional: bool) -> Self {
        self.provisional = provisional;
        self
    }

    /// Sets the processing model.
    #[must_use]
    pub fn with_processing_model(mut self, model: ProcessingModel) -> Self {
        self.processing_model = Some(model);
        self
    }

    /// Sets the entry's type table for `type_name`, recomputing the
    /// reverse table.
    #[must_use]
    pub fn with_type_table(
        mut self,
        type_name: impl Into<String>,
        table: BTreeMap<TableKey, u64>,
    ) -> Self {
        self.type_tables.insert(type_name.into(), table);
        self.reverse_type_tables = build_reverse(&self.type_tables);
        self
    }

    /// Marks `type_name` as a `callerProvidedTable` type.
    #[must_use]
    pub fn with_caller_provided_table(mut self, type_name: impl Into<String>) -> Self {
        self.caller_provided_types.push(type_name.into());
        self
    }

    /// Parses a registry entry JSON object (specification or published
    /// shape) that carries its own `id` / `registryEntryId` /
    /// `registry_entry_id`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::CborLd`] with `ERR_INVALID_REGISTRY_ENTRY`
    /// for malformed entries.
    pub fn from_json(text: &str) -> Result<Self> {
        Self::from_json_with_optional_id(text, None, true)
    }

    /// As [`Self::from_json`] with a default ID used when the JSON
    /// object carries none.
    ///
    /// # Errors
    ///
    /// As [`Self::from_json`].
    pub fn from_json_with_id(text: &str, default_id: u64) -> Result<Self> {
        Self::from_json_with_optional_id(text, Some(default_id), false)
    }

    fn from_json_with_optional_id(
        text: &str,
        default_id: Option<u64>,
        require_id: bool,
    ) -> Result<Self> {
        let parsed = crate::json::parse(text).map_err(|error| {
            err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!("invalid registry entry JSON: {error}"),
            )
        })?;
        let value = value::normalize_json_value(&parsed, "$").map_err(|error| {
            err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!("invalid registry entry: {error}"),
            )
        })?;
        Self::from_value(&value, default_id, require_id)
    }

    /// Normalizes a registry entry from the internal representation.
    pub(crate) fn from_value(
        value: &Value,
        default_id: Option<u64>,
        require_id: bool,
    ) -> Result<Self> {
        if !matches!(value, Value::Map(_)) {
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "registry entry must be a Hash, got {}",
                    value.type_name_ruby()
                ),
            ));
        }
        let entry_id = match extract_entry_id(value) {
            Some(raw) => Some(parse_entry_id(raw)?),
            None => default_id,
        };
        let Some(id) = entry_id else {
            if require_id {
                return Err(err(
                    codes::ERR_INVALID_REGISTRY_ENTRY,
                    "registry entry has no id and no registry_entry_id was given",
                ));
            }
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                "registry entry has no id",
            ));
        };
        Self::from_map_with_id(value, id)
    }

    fn from_map_with_id(fields: &Value, id: u64) -> Result<Self> {
        let domain = map_text_field(fields, &["domain", "useCase", "use_case"]);
        let contact = value::map_get(fields, "contact").map(Value::to_json_value);
        let provisional = matches!(
            value::map_get(fields, "provisional"),
            Some(Value::Bool(true))
        );
        let (type_tables, caller_provided_types) = extract_type_tables(fields)?;
        let reverse_type_tables = build_reverse(&type_tables);
        let processing_model = normalize_processing(
            fields,
            id,
            type_tables.is_empty() && caller_provided_types.is_empty(),
        )?;
        Ok(RegistryEntry {
            id,
            domain,
            contact,
            provisional,
            type_tables,
            reverse_type_tables,
            processing_model,
            caller_provided_types,
        })
    }

    /// The type tables for this entry with caller-provided overrides
    /// merged in (`callerProvidedTable`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::CborLd`] with `ERR_MISSING_TYPE_TABLE`
    /// when a `callerProvidedTable` was not supplied.
    pub fn resolve_type_tables(&self, overrides: &TypeTables) -> Result<TypeTables> {
        let missing: Vec<&str> = self
            .caller_provided_types
            .iter()
            .filter(|type_name| !overrides.contains_key(*type_name))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(err(
                codes::ERR_MISSING_TYPE_TABLE,
                format!(
                    "registry entry {} requires caller-provided type tables for {}",
                    self.id,
                    missing.join(", ")
                ),
            ));
        }
        if overrides.is_empty() {
            return Ok(self.type_tables.clone());
        }
        let mut merged = self.type_tables.clone();
        for (type_name, table) in overrides {
            match merged.get_mut(type_name) {
                Some(existing) => {
                    for (key, code) in table {
                        existing.insert(key.clone(), *code);
                    }
                }
                None => {
                    merged.insert(type_name.clone(), table.clone());
                }
            }
        }
        Ok(merged)
    }
}

fn map_text_field(fields: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = value::map_get(fields, key) {
            if !value.is_null() {
                return Some(match value {
                    Value::Text(text) => text.clone(),
                    other => other.ruby_to_s(),
                });
            }
        }
    }
    None
}

fn extract_entry_id(value: &Value) -> Option<&Value> {
    for key in ["id", "registryEntryId", "registry_entry_id"] {
        if let Some(found) = value::map_get(value, key) {
            if !found.is_null() {
                return Some(found);
            }
        }
    }
    None
}

fn parse_entry_id(value: &Value) -> Result<u64> {
    match value {
        Value::Integer(id) if *id >= 0 && *id <= u64::MAX as i128 => Ok(*id as u64),
        Value::Integer(id) if *id >= 0 => Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!("registry entry ID must be an unsigned 64-bit integer, got {id}"),
        )),
        other => Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!(
                "registry entry ID must be a non-negative integer, got {}",
                other.inspect_ruby()
            ),
        )),
    }
}

fn build_reverse(tables: &TypeTables) -> BTreeMap<String, BTreeMap<u64, TableKey>> {
    let mut reverse = BTreeMap::new();
    for (type_name, table) in tables {
        let mut inverse = BTreeMap::new();
        for (key, code) in table {
            inverse.insert(*code, key.clone());
        }
        reverse.insert(type_name.clone(), inverse);
    }
    reverse
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Invert {
    Auto,
    CodeToValue,
    ValueToCode,
}

fn extract_type_tables(fields: &Value) -> Result<(TypeTables, Vec<String>)> {
    let raw = match value::map_get(fields, "typeTables") {
        Some(raw) => raw,
        None => match value::map_get(fields, "compressionTable") {
            Some(raw) => raw,
            None => return Ok((TypeTables::new(), Vec::new())),
        },
    };
    if raw.is_null() {
        return Ok((TypeTables::new(), Vec::new()));
    }
    let mut caller_provided = Vec::new();
    let mut tables = TypeTables::new();
    match raw {
        Value::Map(entries) => {
            for (type_key, table) in entries {
                let type_name = type_key.ruby_to_s();
                if matches!(table, Value::Text(text) if text == "callerProvidedTable") {
                    caller_provided.push(type_name);
                    continue;
                }
                let field = format!("typeTables[{type_name}]");
                tables.insert(type_name, normalize_table(table, &field, Invert::Auto)?);
            }
        }
        Value::Array(entries) => {
            let array_style = value::map_get(fields, "compressionTable").is_some();
            for entry in entries {
                let Value::Map(_) = entry else {
                    return Err(err(
                        codes::ERR_INVALID_REGISTRY_ENTRY,
                        format!(
                            "typeTables entry must be a Hash, got {}",
                            entry.type_name_ruby()
                        ),
                    ));
                };
                let type_name = value::map_get(entry, "type")
                    .map(Value::ruby_to_s)
                    .unwrap_or_default();
                let table = value::map_get(entry, "table").unwrap_or(&Value::Null);
                if matches!(table, Value::Text(text) if text == "callerProvidedTable") {
                    caller_provided.push(type_name);
                    continue;
                }
                let field = format!("typeTables[{type_name}]");
                let invert = if array_style {
                    Invert::CodeToValue
                } else {
                    Invert::Auto
                };
                tables.insert(type_name, normalize_table(table, &field, invert)?);
            }
        }
        other => {
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "typeTables must be a map or array, got {}",
                    other.type_name_ruby()
                ),
            ));
        }
    }
    Ok((tables, caller_provided))
}

fn normalize_processing(
    fields: &Value,
    id: u64,
    no_tables: bool,
) -> Result<Option<ProcessingModel>> {
    if let Some(raw) = value::map_get(fields, "processingModel") {
        if !raw.is_null() {
            return Ok(Some(normalize_processing_model(raw)?));
        }
    }
    if let Some(mode) = value::map_get(fields, "mode") {
        return normalize_mode(mode, id, no_tables);
    }
    Ok(None)
}

fn normalize_mode(mode: &Value, id: u64, no_tables: bool) -> Result<Option<ProcessingModel>> {
    let text = mode.ruby_to_s();
    match text.as_str() {
        "default" => {
            if id == 0 && no_tables {
                Ok(Some(ProcessingModel {
                    semantic_compression: Some(false),
                    codecs: Some(BTreeMap::new()),
                }))
            } else {
                Ok(None)
            }
        }
        "none" | "no-compression" | "uncompressed" => Ok(Some(ProcessingModel {
            semantic_compression: Some(false),
            codecs: Some(BTreeMap::new()),
        })),
        _ => Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!("unknown registry entry mode {}", mode.inspect_ruby()),
        )),
    }
}

fn normalize_processing_model(raw: &Value) -> Result<ProcessingModel> {
    if !matches!(raw, Value::Map(_)) {
        return Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!(
                "processingModel must be a map, got {}",
                raw.type_name_ruby()
            ),
        ));
    }
    let mut model = ProcessingModel::default();
    if let Some(semantic) = value::map_get(raw, "semanticCompression") {
        match semantic {
            Value::Bool(flag) => model.semantic_compression = Some(*flag),
            _ => {
                return Err(err(
                    codes::ERR_INVALID_REGISTRY_ENTRY,
                    "processingModel semanticCompression must be a boolean",
                ));
            }
        }
    }
    if let Some(codecs) = value::map_get(raw, "codecs") {
        let Value::Map(entries) = codecs else {
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "processingModel codecs must be a map, got {}",
                    codecs.type_name_ruby()
                ),
            ));
        };
        let mut map = BTreeMap::new();
        for (type_key, identifier) in entries {
            map.insert(type_key.ruby_to_s(), identifier.ruby_to_s());
        }
        model.codecs = Some(map);
    }
    Ok(model)
}

/// Normalizes caller-provided type tables (the specification's
/// `typeTables` shape `{ type => { value => code } }`).
pub(crate) fn normalize_overrides(overrides: &Value) -> Result<TypeTables> {
    let Value::Map(entries) = overrides else {
        return Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!(
                "type_tables must be a Hash, got {}",
                overrides.type_name_ruby()
            ),
        ));
    };
    let mut result = TypeTables::new();
    for (type_key, table) in entries {
        let type_name = type_key.ruby_to_s();
        let field = format!("type_tables[{type_name}]");
        result.insert(type_name, normalize_table(table, &field, Invert::Auto)?);
    }
    Ok(result)
}

/// Normalizes a registry dictionary hash to `{ value => integer }`.
fn normalize_table(table: &Value, field: &str, invert: Invert) -> Result<BTreeMap<TableKey, u64>> {
    let Value::Map(entries) = table else {
        return Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!("{field} must be a map, got {}", table.type_name_ruby()),
        ));
    };
    if entries.is_empty() {
        return Ok(BTreeMap::new());
    }
    let direction = match invert {
        Invert::Auto => {
            let all_integer_codes = entries.iter().all(|(_, item)| {
                matches!(item, Value::Integer(number) if *number >= 0 && *number <= u64::MAX as i128)
            });
            if all_integer_codes {
                Invert::ValueToCode
            } else {
                Invert::CodeToValue
            }
        }
        other => other,
    };
    let result = match direction {
        Invert::CodeToValue => invert_code_to_value(entries, field)?,
        _ => build_value_to_code(entries, field)?,
    };
    let mut seen_codes: BTreeMap<u64, &TableKey> = BTreeMap::new();
    for (key, code) in &result {
        if let Some(previous) = seen_codes.insert(*code, key) {
            let _ = previous;
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!("{field} maps two values to the same code {code}"),
            ));
        }
    }
    Ok(result)
}

fn invert_code_to_value(
    entries: &[(Value, Value)],
    field: &str,
) -> Result<BTreeMap<TableKey, u64>> {
    let mut result: BTreeMap<TableKey, u64> = BTreeMap::new();
    let mut seen_values: BTreeMap<TableKey, String> = BTreeMap::new();
    for (raw_code, raw_value) in entries {
        let code = integer_code(raw_code, field)?;
        let key = TableKey::from_value(raw_value, field)?;
        if let Some(previous) = seen_values.get(&key) {
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "{field} maps code {} and {} to the same value",
                    raw_code.inspect_ruby(),
                    previous
                ),
            ));
        }
        seen_values.insert(key.clone(), raw_code.inspect_ruby());
        result.insert(key, code);
    }
    Ok(result)
}

fn build_value_to_code(entries: &[(Value, Value)], field: &str) -> Result<BTreeMap<TableKey, u64>> {
    let mut result: BTreeMap<TableKey, u64> = BTreeMap::new();
    for (raw_value, raw_code) in entries {
        let key = TableKey::from_value(raw_value, field)?;
        let code = match raw_code {
            Value::Integer(number) if *number >= 0 && *number <= u64::MAX as i128 => *number as u64,
            other => {
                return Err(err(
                    codes::ERR_INVALID_REGISTRY_ENTRY,
                    format!(
                        "{field} value for {} must be a non-negative integer code, got {}",
                        key.to_value().inspect_ruby(),
                        other.inspect_ruby()
                    ),
                ));
            }
        };
        if result.contains_key(&key) {
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "{field} repeats the value {}",
                    key.to_value().inspect_ruby()
                ),
            ));
        }
        result.insert(key, code);
    }
    Ok(result)
}

fn integer_code(raw_code: &Value, field: &str) -> Result<u64> {
    match raw_code {
        Value::Integer(number) if *number >= 0 && *number <= u64::MAX as i128 => Ok(*number as u64),
        Value::Text(text) => {
            if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
                if let Ok(parsed) = text.parse::<u64>() {
                    return Ok(parsed);
                }
            }
            Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "{field} code must be a non-negative integer, got {}",
                    raw_code.inspect_ruby()
                ),
            ))
        }
        other => Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!(
                "{field} code must be a non-negative integer, got {}",
                other.inspect_ruby()
            ),
        )),
    }
}

/// An offline registry of CBOR-LD Registry Entries keyed by ID.
///
/// [`Registry::default`] is the bundled snapshot of the published
/// CBOR-LD Registry. Callers may pass their own [`Registry`] through
/// [`super::CborldOptions::registry`]; canon never fetches registry
/// entries over the network.
#[derive(Debug, Clone)]
pub struct Registry {
    entries: BTreeMap<u64, RegistryEntry>,
}

impl Registry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Registry {
            entries: BTreeMap::new(),
        }
    }

    /// A registry from the given entries (later entries with the same
    /// ID replace earlier ones).
    #[must_use]
    pub fn from_entries(entries: impl IntoIterator<Item = RegistryEntry>) -> Self {
        let mut registry = Registry::new();
        for entry in entries {
            registry.entries.insert(entry.id, entry);
        }
        registry
    }

    /// The bundled published CBOR-LD Registry snapshot.
    #[must_use]
    pub fn published() -> Self {
        super::published_registry().clone()
    }

    /// Looks up an entry, refusing an unknown ID with
    /// `ERR_UNKNOWN_REGISTRY_ENTRY`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::CborLd`] when `id` is not registered.
    pub fn fetch(&self, id: u64) -> Result<&RegistryEntry> {
        self.entries.get(&id).ok_or_else(|| {
            err(
                codes::ERR_UNKNOWN_REGISTRY_ENTRY,
                format!("unknown CBOR-LD registry entry ID {id}"),
            )
        })
    }

    /// Looks up an entry by ID.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<&RegistryEntry> {
        self.entries.get(&id)
    }

    /// Whether `id` is registered.
    #[must_use]
    pub fn contains(&self, id: u64) -> bool {
        self.entries.contains_key(&id)
    }

    /// Registered IDs in ascending order.
    #[must_use]
    pub fn ids(&self) -> Vec<u64> {
        self.entries.keys().copied().collect()
    }

    /// Inserts an entry (keyed by its ID).
    pub fn insert(&mut self, entry: RegistryEntry) {
        self.entries.insert(entry.id, entry);
    }

    /// Builds a registry from an options-JSON `registry` object mapping
    /// registry entry ID strings to entry objects.
    pub(crate) fn from_value(value: &Value) -> Result<Self> {
        let Value::Map(entries) = value else {
            return Err(err(
                codes::ERR_INVALID_REGISTRY_ENTRY,
                format!(
                    "registry must be a map keyed by registry entry ID, got {}",
                    value.type_name_ruby()
                ),
            ));
        };
        let mut registry = Registry::new();
        for (raw_id, entry_value) in entries {
            let id = parse_registry_map_id(raw_id)?;
            let entry = RegistryEntry::from_value(entry_value, Some(id), false)?;
            registry.entries.insert(entry.id, entry);
        }
        Ok(registry)
    }

    pub(crate) fn build_published() -> Self {
        Registry::from_entries(PUBLISHED_ENTRIES.to_vec())
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::published()
    }
}

fn parse_registry_map_id(value: &Value) -> Result<u64> {
    match value {
        Value::Integer(id) if *id >= 0 && *id <= u64::MAX as i128 => Ok(*id as u64),
        Value::Text(text) if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => {
            text.parse::<u64>().map_err(|_| {
                err(
                    codes::ERR_INVALID_REGISTRY_ENTRY,
                    format!("registry entry ID must be a non-negative integer, got {text:?}"),
                )
            })
        }
        other => Err(err(
            codes::ERR_INVALID_REGISTRY_ENTRY,
            format!(
                "registry entry ID must be a non-negative integer, got {}",
                other.inspect_ruby()
            ),
        )),
    }
}

enum Contact {
    Text(&'static str),
    List(&'static [&'static str]),
}

fn published_entry(
    id: u64,
    domain: &str,
    contact: Contact,
    provisional: bool,
    tables: &[(&str, &[(u64, &str)])],
) -> RegistryEntry {
    let mut type_tables = TypeTables::new();
    for (type_name, rows) in tables {
        let mut table = BTreeMap::new();
        for (code, value) in *rows {
            table.insert(TableKey::String((*value).to_string()), *code);
        }
        type_tables.insert((*type_name).to_string(), table);
    }
    let reverse_type_tables = build_reverse(&type_tables);
    let processing_model = if id == 0 && type_tables.is_empty() {
        Some(ProcessingModel {
            semantic_compression: Some(false),
            codecs: Some(BTreeMap::new()),
        })
    } else {
        None
    };
    let contact = match contact {
        Contact::Text(text) => JsonValue::String(text.to_string()),
        Contact::List(items) => JsonValue::Array(
            items
                .iter()
                .map(|item| JsonValue::String((*item).to_string()))
                .collect(),
        ),
    };
    RegistryEntry {
        id,
        domain: Some(domain.to_string()),
        contact: Some(contact),
        provisional,
        type_tables,
        reverse_type_tables,
        processing_model,
        caller_provided_types: Vec::new(),
    }
}

fn published_entries() -> Vec<RegistryEntry> {
    vec![
        published_entry(
            0,
            "Uncompressed CBOR-LD",
            Contact::Text("W3C JSON-LD Working Group"),
            false,
            &[],
        ),
        published_entry(
            1,
            "Compressed CBOR-LD",
            Contact::Text("W3C JSON-LD Working Group"),
            false,
            &[],
        ),
        published_entry(
            100,
            "Verifiable Credential Barcodes Examples",
            Contact::Text("W3C Verifiable Credentials Working Group"),
            true,
            &[
                ("context", &[(32768, "https://www.w3.org/ns/credentials/v2"), (32769, "https://w3id.org/vc-barcodes/v1"), (32770, "https://w3id.org/utopia/v2")]),
                ("https://w3id.org/security#cryptosuiteString", &[(1, "ecdsa-rdfc-2019"), (2, "ecdsa-sd-2023"), (3, "eddsa-rdfc-2022"), (4, "ecdsa-xi-2023")]),
            ],
        ),
        published_entry(
            10001,
            "Provisional California DMV Test Credentials",
            Contact::List(&["wes-smith", "msporny", "dlongley", "davidlehn"]),
            true,
            &[
                ("context", &[(1, "https://www.w3.org/ns/credentials/v2"), (2, "https://w3id.org/vc-barcodes/v1"), (3, "https://w3id.org/vc-dpp/v1rc1"), (4, "https://w3id.org/vdl/v1")]),
                ("https://w3id.org/security#cryptosuiteString", &[(1, "ecdsa-rdfc-2019")]),
                ("url", &[(1, "did:key:zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee"), (2, "did:key:zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee#zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee"), (3, "https://dmv.ca.gov/statuses/12345/status-lists")]),
            ],
        ),
        published_entry(
            10002,
            "Provisional First Responder Credentials",
            Contact::List(&["wes-smith", "msporny", "dlongley", "davidlehn"]),
            true,
            &[
                ("context", &[(1, "https://www.w3.org/ns/credentials/v2"), (2, "https://w3id.org/vc-barcodes/v1"), (3, "https://w3id.org/first-responder/sap/v1rc1"), (4, "https://w3id.org/first-responder/v1"), (5, "https://w3id.org/first-responder/v2rc1")]),
                ("https://w3id.org/security#cryptosuiteString", &[(1, "ecdsa-rdfc-2019")]),
                ("url", &[(1, "did:key:zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee"), (2, "did:key:zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee#zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee"), (3, "https://dmv.ca.gov/statuses/12345/status-lists")]),
            ],
        ),
        published_entry(
            10003,
            "California Instant Identity credentials",
            Contact::List(&["wes-smith", "msporny", "dlongley", "davidlehn"]),
            true,
            &[
                ("context", &[(1, "https://www.w3.org/ns/credentials/v2"), (2, "https://w3id.org/vdl/v1"), (3, "https://w3id.org/vdl/aamva/v1")]),
                ("https://w3id.org/security#cryptosuiteString", &[(1, "ecdsa-rdfc-2019")]),
            ],
        ),
        published_entry(
            31000000,
            "California DMV Physical Identification Documents",
            Contact::List(&["wes-smith", "msporny", "dlongley", "davidlehn"]),
            true,
            &[
                ("context", &[(1, "https://www.w3.org/ns/credentials/v2"), (2, "https://w3id.org/vc-barcodes/v1")]),
                ("https://w3id.org/security#cryptosuiteString", &[(1, "ecdsa-xi-2023")]),
                ("url", &[(1, "did:web:credentials.dmv.ca.gov"), (2, "https://api.credentials.dmv.ca.gov/status/dlid/1/status-lists"), (3, "https://api.credentials.dmv.ca.gov/status/dlid/2/status-lists"), (4, "https://api.credentials.dmv.ca.gov/status/dlid/3/status-lists"), (5, "did:web:credentials.dmv.ca.gov#vm-vcb-1"), (6, "did:web:credentials.dmv.ca.gov#vm-vcb-2"), (7, "did:web:credentials.dmv.ca.gov#vm-vcb-3"), (8, "did:web:credentials.dmv.ca.gov#vm-vcb-4"), (9, "did:web:credentials.dmv.ca.gov#vm-vcb-5"), (10, "did:web:credentials.dmv.ca.gov#vm-vcb-6"), (11, "did:web:credentials.dmv.ca.gov#vm-vcb-7"), (12, "did:web:credentials.dmv.ca.gov#vm-vcb-8"), (13, "did:web:credentials.dmv.ca.gov#vm-vcb-9"), (14, "did:web:credentials.dmv.ca.gov#vm-vcb-10"), (15, "did:web:credentials.dmv.ca.gov#vm-vcb-11"), (16, "did:web:credentials.dmv.ca.gov#vm-vcb-12"), (17, "did:web:credentials.dmv.ca.gov#vm-vcb-13"), (18, "did:web:credentials.dmv.ca.gov#vm-vcb-14"), (19, "did:web:credentials.dmv.ca.gov#vm-vcb-15"), (20, "did:web:uat-credentials.dmv.ca.gov"), (21, "https://api.uat-credentials.dmv.ca.gov/status/dlid/1/status-lists"), (22, "did:web:uat-credentials.dmv.ca.gov#vm-vcb-1"), (23, "did:web:uat-credentials.dmv.ca.gov#vm-vcb-2"), (24, "did:web:uat-credentials.dmv.ca.gov#vm-vcb-3"), (25, "did:web:uat-credentials.dmv.ca.gov#vm-vcb-4"), (26, "did:web:uat-credentials.dmv.ca.gov#vm-vcb-5"), (27, "https://api.uat-credentials.dmv.ca.gov/status/dlid/2/status-lists"), (28, "https://api.uat-credentials.dmv.ca.gov/status/dlid/3/status-lists")]),
            ],
        ),
        published_entry(
            31000001,
            "California DMV Disabled Person Parking Placards",
            Contact::List(&["wes-smith", "msporny", "dlongley", "davidlehn"]),
            true,
            &[
                ("context", &[(1, "https://www.w3.org/ns/credentials/v2"), (2, "https://w3id.org/vc-barcodes/v1"), (3, "https://w3id.org/vc-dpp/v1rc1")]),
                ("https://w3id.org/security#cryptosuiteString", &[(1, "ecdsa-rdfc-2019")]),
                ("url", &[(1, "did:web:credentials.dmv.ca.gov"), (2, "https://api.credentials.dmv.ca.gov/status/dpp-placard/1/status-lists"), (3, "https://api.credentials.dmv.ca.gov/status/dpp-placard/2/status-lists"), (4, "https://api.credentials.dmv.ca.gov/status/dpp-placard/3/status-lists"), (5, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-1"), (6, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-2"), (7, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-3"), (8, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-4"), (9, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-5"), (10, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-6"), (11, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-7"), (12, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-8"), (13, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-9"), (14, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-10"), (15, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-11"), (16, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-12"), (17, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-13"), (18, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-14"), (19, "did:web:credentials.dmv.ca.gov#vm-dpp-placard-15"), (20, "did:web:uat-credentials.dmv.ca.gov"), (21, "https://api.uat-credentials.dmv.ca.gov/status/dpp-placard/1/status-lists"), (22, "did:web:uat-credentials.dmv.ca.gov#vm-dpp-placard-1"), (23, "did:web:uat-credentials.dmv.ca.gov#vm-dpp-placard-2"), (24, "did:web:uat-credentials.dmv.ca.gov#vm-dpp-placard-3"), (25, "did:web:uat-credentials.dmv.ca.gov#vm-dpp-placard-4"), (26, "did:web:uat-credentials.dmv.ca.gov#vm-dpp-placard-5"), (27, "https://api.uat-credentials.dmv.ca.gov/status/dpp-placard/2/status-lists"), (28, "https://api.uat-credentials.dmv.ca.gov/status/dpp-placard/3/status-lists")]),
            ],
        ),
        published_entry(
            32000000,
            "Utopia Demo Verifiable Credentials",
            Contact::List(&["wes-smith", "msporny", "dlongley", "davidlehn"]),
            true,
            &[
                ("context", &[(1, "https://www.w3.org/ns/credentials/v2"), (2, "https://w3id.org/vc-barcodes/v1"), (3, "https://w3id.org/vdl/v1"), (4, "https://w3id.org/vdl/aamva/v1")]),
                ("https://w3id.org/security#cryptosuiteString", &[(1, "ecdsa-xi-2023"), (2, "ecdsa-rdfc-2019")]),
                ("url", &[(1, "https://dmv.utopia.example/statuses/12345/status-lists"), (2, "did:key:zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee"), (3, "did:key:zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee#zDnaeW9VZZs7NH1ykvS5EMFmdodu2wj4dPcrV3DzTAadrXJee")]),
            ],
        ),
    ]
}

static PUBLISHED_ENTRIES: std::sync::LazyLock<Vec<RegistryEntry>> =
    std::sync::LazyLock::new(published_entries);
