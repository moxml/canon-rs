//! The JSON/YAML/TOML data model the RFC 6902/7396 patch layer
//! operates on.
//!
//! One value type covers the tree formats: JSON and TOML tables are
//! mappings whose keys are strings, YAML mappings may carry any scalar
//! key (`1`, `:sym`, `true`, ...). `Int` and `Float` stay distinct —
//! the YAML and TOML lanes never round-trip through JSON, so `1` and
//! `1.0` remain a difference. TOML date-times ride as their canonical
//! TOML spelling in [`PatchValue::Datetime`].

use crate::error::Result;
use crate::json::{JsonNumber, JsonValue};
use crate::util::ruby_float_to_s;

/// A value in the patch layer's data model.
#[derive(Debug, Clone, PartialEq)]
pub enum PatchValue {
    /// `null` / `~`.
    Null,
    /// Boolean.
    Bool(bool),
    /// Integer.
    Int(i128),
    /// Floating-point number.
    Float(f64),
    /// String.
    String(String),
    /// YAML date scalar (`YYYY-MM-DD`).
    Date(String),
    /// YAML symbol scalar (`:name`).
    Symbol(String),
    /// TOML date-time value, carried as its canonical TOML spelling.
    Datetime(String),
    /// Array / YAML sequence.
    Sequence(Vec<PatchValue>),
    /// Object / YAML mapping (ordered key-value pairs).
    Mapping(Vec<(PatchValue, PatchValue)>),
}

impl PatchValue {
    /// True when the value is a mapping.
    #[must_use]
    pub fn is_mapping(&self) -> bool {
        matches!(self, PatchValue::Mapping(_))
    }

    /// True when the value is a sequence.
    #[must_use]
    pub fn is_sequence(&self) -> bool {
        matches!(self, PatchValue::Sequence(_))
    }

    /// Ruby `to_s` rendering (the pointer-token spelling of a
    /// non-string YAML key, matching `YamlValue::ruby_to_s`).
    #[must_use]
    pub fn ruby_to_s(&self) -> String {
        match self {
            PatchValue::Null => String::new(),
            PatchValue::Bool(value) => value.to_string(),
            PatchValue::Int(value) => value.to_string(),
            PatchValue::Float(value) => ruby_float_to_s(*value),
            PatchValue::String(text) | PatchValue::Date(text) => text.clone(),
            PatchValue::Symbol(name) => name.clone(),
            PatchValue::Datetime(text) => text.clone(),
            PatchValue::Sequence(items) => {
                let parts: Vec<String> = items.iter().map(PatchValue::inspect_ruby).collect();
                format!("[{}]", parts.join(", "))
            }
            PatchValue::Mapping(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("{}=>{}", k.inspect_ruby(), v.inspect_ruby()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }

    /// Ruby `inspect` rendering for composite values (used in error
    /// messages and collision reports).
    #[must_use]
    pub fn inspect_ruby(&self) -> String {
        match self {
            PatchValue::Null => "nil".to_string(),
            PatchValue::Bool(value) => value.to_string(),
            PatchValue::Int(value) => value.to_string(),
            PatchValue::Float(value) => ruby_float_to_s(*value),
            PatchValue::String(text) | PatchValue::Date(text) => format!("{text:?}"),
            PatchValue::Symbol(name) => format!(":{name}"),
            PatchValue::Datetime(text) => format!("{text:?}"),
            PatchValue::Sequence(items) => {
                let parts: Vec<String> = items.iter().map(PatchValue::inspect_ruby).collect();
                format!("[{}]", parts.join(", "))
            }
            PatchValue::Mapping(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("{}=>{}", k.inspect_ruby(), v.inspect_ruby()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }

    /// The RFC 6901 pointer token spelling of a mapping key: a string
    /// key is addressed exactly, any other scalar key by its `to_s`
    /// spelling.
    #[must_use]
    pub(crate) fn key_token(&self) -> String {
        match self {
            PatchValue::String(text) => text.clone(),
            other => other.ruby_to_s(),
        }
    }

    /// Converts a parsed JSON value into the patch model.
    #[must_use]
    pub fn from_json(value: &JsonValue) -> PatchValue {
        match value {
            JsonValue::Null => PatchValue::Null,
            JsonValue::Bool(flag) => PatchValue::Bool(*flag),
            JsonValue::Number(JsonNumber::Int(number)) => PatchValue::Int(*number),
            JsonValue::Number(JsonNumber::Float(number)) => PatchValue::Float(*number),
            JsonValue::String(text) => PatchValue::String(text.clone()),
            JsonValue::Array(items) => {
                PatchValue::Sequence(items.iter().map(PatchValue::from_json).collect())
            }
            JsonValue::Object(entries) => PatchValue::Mapping(
                entries
                    .iter()
                    .map(|(key, item)| {
                        (PatchValue::String(key.clone()), PatchValue::from_json(item))
                    })
                    .collect(),
            ),
        }
    }

    /// The JSON value shape of this value (Ruby `JSON.generate`
    /// conversion: YAML scalars stringify, mapping keys use their
    /// pointer-token spelling).
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        match self {
            PatchValue::Null => JsonValue::Null,
            PatchValue::Bool(flag) => JsonValue::Bool(*flag),
            PatchValue::Int(number) => JsonValue::Number(JsonNumber::Int(*number)),
            PatchValue::Float(number) => JsonValue::Number(JsonNumber::Float(*number)),
            PatchValue::String(text)
            | PatchValue::Date(text)
            | PatchValue::Symbol(text)
            | PatchValue::Datetime(text) => JsonValue::String(text.clone()),
            PatchValue::Sequence(items) => {
                JsonValue::Array(items.iter().map(PatchValue::to_json_value).collect())
            }
            PatchValue::Mapping(entries) => JsonValue::Object(
                entries
                    .iter()
                    .map(|(key, item)| (key.key_token(), item.to_json_value()))
                    .collect(),
            ),
        }
    }

    /// Compact JSON text of this value (Ruby `JSON.generate` shape;
    /// object key order preserved).
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::JsonNumberOutOfRange`] for non-finite
    /// floats.
    pub fn to_json(&self) -> Result<String> {
        crate::json::generate_compact(&self.to_json_value())
    }

    /// Pretty JSON text of this value (Ruby `JSON.pretty_generate`
    /// shape; object key order preserved).
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::JsonNumberOutOfRange`] for non-finite
    /// floats.
    pub fn to_json_pretty(&self) -> Result<String> {
        crate::json::generate_pretty(&self.to_json_value())
    }

    /// Converts a parsed TOML value into the patch model.
    #[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
    #[must_use]
    pub fn from_toml(value: &crate::toml::TomlValue) -> PatchValue {
        use crate::toml::TomlValue;
        match value {
            TomlValue::String(text) => PatchValue::String(text.clone()),
            TomlValue::Integer(number) => PatchValue::Int(i128::from(*number)),
            TomlValue::Float(number) => PatchValue::Float(*number),
            TomlValue::Boolean(flag) => PatchValue::Bool(*flag),
            TomlValue::Datetime(datetime) => PatchValue::Datetime(datetime.to_string()),
            TomlValue::Array(items) => {
                PatchValue::Sequence(items.iter().map(PatchValue::from_toml).collect())
            }
            TomlValue::Table(entries) => PatchValue::Mapping(
                entries
                    .iter()
                    .map(|(key, item)| {
                        (PatchValue::String(key.clone()), PatchValue::from_toml(item))
                    })
                    .collect(),
            ),
        }
    }

    /// Converts a parsed YAML value into the patch model.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn from_yaml(value: &crate::yaml::YamlValue) -> PatchValue {
        use crate::yaml::YamlValue;
        match value {
            YamlValue::Null => PatchValue::Null,
            YamlValue::Bool(flag) => PatchValue::Bool(*flag),
            YamlValue::Int(number) => PatchValue::Int(*number),
            YamlValue::Float(number) => PatchValue::Float(*number),
            YamlValue::String(text) => PatchValue::String(text.clone()),
            YamlValue::Date(text) => PatchValue::Date(text.clone()),
            YamlValue::Symbol(name) => PatchValue::Symbol(name.clone()),
            YamlValue::Sequence(items) => {
                PatchValue::Sequence(items.iter().map(PatchValue::from_yaml).collect())
            }
            YamlValue::Mapping(entries) => PatchValue::Mapping(
                entries
                    .iter()
                    .map(|(key, item)| (PatchValue::from_yaml(key), PatchValue::from_yaml(item)))
                    .collect(),
            ),
        }
    }

    /// The YAML value shape of this value.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn to_yaml_value(&self) -> crate::yaml::YamlValue {
        use crate::yaml::YamlValue;
        match self {
            PatchValue::Null => YamlValue::Null,
            PatchValue::Bool(flag) => YamlValue::Bool(*flag),
            PatchValue::Int(number) => YamlValue::Int(*number),
            PatchValue::Float(number) => YamlValue::Float(*number),
            PatchValue::String(text) => YamlValue::String(text.clone()),
            PatchValue::Date(text) => YamlValue::Date(text.clone()),
            PatchValue::Symbol(name) => YamlValue::Symbol(name.clone()),
            PatchValue::Datetime(text) => YamlValue::String(text.clone()),
            PatchValue::Sequence(items) => {
                YamlValue::Sequence(items.iter().map(PatchValue::to_yaml_value).collect())
            }
            PatchValue::Mapping(entries) => YamlValue::Mapping(
                entries
                    .iter()
                    .map(|(key, item)| (key.to_yaml_value(), item.to_yaml_value()))
                    .collect(),
            ),
        }
    }

    /// The value's canonical bytes in the JSON format (sorted keys,
    /// Ruby `JSON.generate` scalars) — the equality relation the patch
    /// layer shares with the JSON formatter.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::JsonNumberOutOfRange`] for non-finite
    /// floats.
    pub(crate) fn canonical_key_json(&self) -> Result<String> {
        let value = self.to_json_value();
        let sorted = crate::json::sort_keys(&value);
        crate::json::generate_compact(&sorted)
    }

    /// The value's canonical bytes in the YAML format (key-sorted
    /// canonical YAML), matching `Canon::Patch.canonical_key` on the
    /// `:yaml` lane.
    ///
    /// # Errors
    ///
    /// Returns the no-YAML-in-wasm refusal on wasm32; YAML emission is
    /// infallible otherwise.
    pub(crate) fn canonical_key_yaml(&self) -> Result<String> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Ok(crate::yaml::canonical_dump(&self.to_yaml_value()))
        }
        #[cfg(target_arch = "wasm32")]
        {
            Err(crate::yaml_unavailable_in_wasm())
        }
    }

    /// The value's canonical bytes in the TOML format (the canonical
    /// TOML value spelling: sorted inline tables, canonical scalars),
    /// matching `Canon::Toml` on the `:toml` lane.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::PatchUnrepresentable`] for a null value
    /// or a non-string table key, and the no-TOML-in-this-wasm-build
    /// refusal on wasm32 without the `wasm` feature.
    pub(crate) fn canonical_key_toml(&self) -> Result<String> {
        #[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
        {
            crate::toml::patch_value_text(self)
        }
        #[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
        {
            Err(crate::toml_unavailable_in_wasm())
        }
    }

    /// Canonical TOML document form (the TOML patch lane's renderer:
    /// the root must be a table).
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::PatchUnrepresentable`] when the value
    /// cannot be a TOML document (a non-table root, a non-string table
    /// key, a null value or an out-of-range integer), and the
    /// no-TOML-in-this-wasm-build refusal on wasm32 without the `wasm`
    /// feature.
    pub(crate) fn render_toml(&self) -> Result<String> {
        #[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
        {
            crate::toml::render_patch_value(self)
        }
        #[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
        {
            Err(crate::toml_unavailable_in_wasm())
        }
    }

    /// Canonical JSON document form (Ruby `JsonFormatter.format`:
    /// key-sorted pretty JSON).
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::JsonNumberOutOfRange`] for non-finite
    /// floats.
    pub(crate) fn render_json(&self) -> Result<String> {
        crate::json::format_value(&self.to_json_value())
    }

    /// Canonical YAML document form (Ruby `YamlFormatter.format`).
    ///
    /// # Errors
    ///
    /// Returns the no-YAML-in-wasm refusal on wasm32.
    pub(crate) fn render_yaml(&self) -> Result<String> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Ok(crate::yaml::canonical_dump(&self.to_yaml_value()))
        }
        #[cfg(target_arch = "wasm32")]
        {
            Err(crate::yaml_unavailable_in_wasm())
        }
    }
}

impl From<&JsonValue> for PatchValue {
    fn from(value: &JsonValue) -> Self {
        PatchValue::from_json(value)
    }
}
