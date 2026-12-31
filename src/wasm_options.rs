//! Decoding of the JSON comparison-options object shared by the
//! wasm-bindgen face (`src/wasmface.rs`) and the Rust tests.
//!
//! The wasm exports `diff_options` and `equivalent_options` take their
//! options as JSON text; this module is the single decoder from that
//! document into the core [`CompareOptions`] (a match profile plus
//! optional per-dimension [`CustomMatchOptions`]). It is compiled for
//! the wasm bundle and for the crate's host unit tests, so the decoder
//! is testable without a wasm runtime.
//!
//! # Options JSON schema
//!
//! ```json
//! {
//!   "profile": "default",
//!   "match": {
//!     "text_content": "normalize",
//!     "attribute_values": "normalize",
//!     "attribute_order": "ignore",
//!     "element_position": "ignore",
//!     "comments": "ignore",
//!     "namespace_prefix": "ignore",
//!     "canonicalize_first": false,
//!     "key_order": "strict"
//!   }
//! }
//! ```
//!
//! * `profile` — optional match profile name: `default`, `strict`,
//!   `rendered`, `spec_friendly`, `content_only`, `html4` or `html5`
//!   (default `default`).
//! * `match` — optional object of per-dimension overrides (Ruby Canon's
//!   `match:` hash), applied over the preset profile's defaults for the
//!   compared format. XML and HTML share the XML dimensions
//!   (`text_content`, `attribute_values`, `attribute_order`,
//!   `element_position`, `comments`, `namespace_prefix`,
//!   `canonicalize_first`); JSON and YAML take `key_order`. HTML starts
//!   from the HTML profile defaults (normalized text, ignored attribute
//!   order, element position and comments).
//!
//! Unknown options, match keys that do not apply to the compared format,
//! and invalid values are refused with a message naming the option.

use serde_json::{Map, Value};

use crate::compare::{
    AttributeOrder, AttributeValues, CommentsBehavior, CustomMatchOptions, ElementPosition,
    JsonMatchOptions, KeyOrderBehavior, NamespacePrefix, Profile, TextBehavior, TomlMatchOptions,
    XmlMatchOptions, YamlMatchOptions,
};
use crate::{CompareOptions, Format};

/// Parses a match profile name (the Ruby Canon profile vocabulary).
pub(crate) fn profile_from_name(name: &str) -> Result<Profile, String> {
    match name {
        "default" => Ok(Profile::Default),
        "strict" => Ok(Profile::Strict),
        "rendered" => Ok(Profile::Rendered),
        "spec_friendly" => Ok(Profile::SpecFriendly),
        "content_only" => Ok(Profile::ContentOnly),
        "html4" => Ok(Profile::Html4),
        "html5" => Ok(Profile::Html5),
        other => Err(format!(
            "unknown profile '{other}' (expected default, strict, rendered, spec_friendly, content_only, html4 or html5)"
        )),
    }
}

/// Decodes a comparison options JSON document for `format` into the
/// core [`CompareOptions`].
pub(crate) fn options_from_json(
    format: Format,
    options_json: &str,
) -> Result<CompareOptions, String> {
    let value: Value = serde_json::from_str(options_json)
        .map_err(|error| format!("invalid diff options JSON: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err("diff options must be a JSON object".to_string());
    };
    for key in object.keys() {
        if !matches!(key.as_str(), "profile" | "match") {
            return Err(format!(
                "unknown diff option '{key}' (expected profile or match)"
            ));
        }
    }
    let mut options = CompareOptions::default();
    if let Some(profile) = object.get("profile") {
        let Some(name) = profile.as_str() else {
            return Err("diff option 'profile' must be a string".to_string());
        };
        options.profile = profile_from_name(name)?;
    }
    if let Some(match_value) = object.get("match") {
        let Some(match_object) = match_value.as_object() else {
            return Err("diff option 'match' must be a JSON object".to_string());
        };
        options.custom = Some(custom_match_options(format, options.profile, match_object)?);
    }
    Ok(options)
}

fn custom_match_options(
    format: Format,
    profile: Profile,
    overrides: &Map<String, Value>,
) -> Result<CustomMatchOptions, String> {
    match format {
        Format::Xml => {
            let mut xml = XmlMatchOptions::from_profile(profile);
            apply_xml_overrides(&mut xml, overrides, "xml")?;
            Ok(CustomMatchOptions::Xml(xml))
        }
        Format::Html | Format::Html4 | Format::Html5 => {
            let mut xml = crate::html::match_options(profile);
            apply_xml_overrides(&mut xml, overrides, format.as_str())?;
            Ok(CustomMatchOptions::Xml(xml))
        }
        Format::Json => {
            let mut json =
                JsonMatchOptions::from_profile(profile).map_err(|error| error.to_string())?;
            for (key, value) in overrides {
                match key.as_str() {
                    "key_order" => json.key_order = key_order_option(value)?,
                    other => {
                        return Err(format!(
                            "unknown match option '{other}' for json (expected key_order)"
                        ));
                    }
                }
            }
            Ok(CustomMatchOptions::Json(json))
        }
        Format::Yaml => {
            let mut yaml =
                YamlMatchOptions::from_profile(profile).map_err(|error| error.to_string())?;
            for (key, value) in overrides {
                match key.as_str() {
                    "key_order" => yaml.key_order = key_order_option(value)?,
                    other => {
                        return Err(format!(
                            "unknown match option '{other}' for yaml (expected key_order)"
                        ));
                    }
                }
            }
            Ok(CustomMatchOptions::Yaml(yaml))
        }
        Format::Toml => {
            let mut toml =
                TomlMatchOptions::from_profile(profile).map_err(|error| error.to_string())?;
            for (key, value) in overrides {
                match key.as_str() {
                    "key_order" => toml.key_order = key_order_option(value)?,
                    other => {
                        return Err(format!(
                            "unknown match option '{other}' for toml (expected key_order)"
                        ));
                    }
                }
            }
            Ok(CustomMatchOptions::Toml(toml))
        }
        Format::String => Err("the string format has no match options".to_string()),
    }
}

fn apply_xml_overrides(
    xml: &mut XmlMatchOptions,
    overrides: &Map<String, Value>,
    format: &str,
) -> Result<(), String> {
    for (key, value) in overrides {
        match key.as_str() {
            "text_content" => {
                xml.text_content = match string_option(key, value)? {
                    "strict" => TextBehavior::Strict,
                    "normalize" => TextBehavior::Normalize,
                    other => return Err(invalid_option_value(key, other, "strict or normalize")),
                };
            }
            "attribute_values" => {
                xml.attribute_values = match string_option(key, value)? {
                    "strict" => AttributeValues::Strict,
                    "normalize" => AttributeValues::Normalize,
                    other => return Err(invalid_option_value(key, other, "strict or normalize")),
                };
            }
            "attribute_order" => {
                xml.attribute_order = match string_option(key, value)? {
                    "strict" => AttributeOrder::Strict,
                    "ignore" => AttributeOrder::Ignore,
                    other => return Err(invalid_option_value(key, other, "strict or ignore")),
                };
            }
            "element_position" => {
                xml.element_position = match string_option(key, value)? {
                    "strict" => ElementPosition::Strict,
                    "ignore" => ElementPosition::Ignore,
                    other => return Err(invalid_option_value(key, other, "strict or ignore")),
                };
            }
            "comments" => {
                xml.comments = match string_option(key, value)? {
                    "strict" => CommentsBehavior::Strict,
                    "ignore" => CommentsBehavior::Ignore,
                    other => return Err(invalid_option_value(key, other, "strict or ignore")),
                };
            }
            "namespace_prefix" => {
                xml.namespace_prefix = match string_option(key, value)? {
                    "significant" => NamespacePrefix::Significant,
                    "ignore" => NamespacePrefix::Ignore,
                    other => return Err(invalid_option_value(key, other, "significant or ignore")),
                };
            }
            "canonicalize_first" => {
                xml.canonicalize_first = value
                    .as_bool()
                    .ok_or_else(|| format!("match option '{key}' must be a boolean"))?;
            }
            other => {
                return Err(format!(
                    "unknown match option '{other}' for {format} (expected attribute_order, attribute_values, canonicalize_first, comments, element_position, namespace_prefix or text_content)"
                ));
            }
        }
    }
    Ok(())
}

fn key_order_option(value: &Value) -> Result<KeyOrderBehavior, String> {
    match string_option("key_order", value)? {
        "strict" => Ok(KeyOrderBehavior::Strict),
        "ignore" => Ok(KeyOrderBehavior::Ignore),
        other => Err(invalid_option_value("key_order", other, "strict or ignore")),
    }
}

fn string_option<'a>(key: &str, value: &'a Value) -> Result<&'a str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("match option '{key}' must be a string"))
}

fn invalid_option_value(key: &str, value: &str, expected: &str) -> String {
    format!("invalid value '{value}' for match option '{key}' (expected {expected})")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xml_match(options: CompareOptions) -> XmlMatchOptions {
        match options.custom {
            Some(CustomMatchOptions::Xml(xml)) => xml,
            other => panic!("expected XML match options, got {other:?}"),
        }
    }

    #[test]
    fn empty_object_is_the_default_options() {
        assert_eq!(
            options_from_json(Format::Xml, "{}").expect("empty options parse"),
            CompareOptions::default()
        );
    }

    #[test]
    fn profile_only_sets_the_profile() {
        let options = options_from_json(Format::Json, r#"{"profile":"strict"}"#).expect("parse");
        assert_eq!(options.profile, Profile::Strict);
        assert!(options.custom.is_none());
    }

    #[test]
    fn profile_names_match_the_core_vocabulary() {
        for (name, profile) in [
            ("default", Profile::Default),
            ("strict", Profile::Strict),
            ("rendered", Profile::Rendered),
            ("spec_friendly", Profile::SpecFriendly),
            ("content_only", Profile::ContentOnly),
            ("html4", Profile::Html4),
            ("html5", Profile::Html5),
        ] {
            assert_eq!(profile_from_name(name), Ok(profile));
        }
        let error = profile_from_name("nope").expect_err("unknown profile refused");
        assert_eq!(
            error,
            "unknown profile 'nope' (expected default, strict, rendered, spec_friendly, content_only, html4 or html5)"
        );
    }

    #[test]
    fn xml_match_overrides_map_to_the_core_options() {
        let options = options_from_json(
            Format::Xml,
            r##"{
                "profile": "strict",
                "match": {
                    "text_content": "normalize",
                    "attribute_values": "normalize",
                    "attribute_order": "ignore",
                    "element_position": "ignore",
                    "comments": "ignore",
                    "namespace_prefix": "ignore",
                    "canonicalize_first": true
                }
            }"##,
        )
        .expect("options parse");
        assert_eq!(options.profile, Profile::Strict);
        let xml = xml_match(options);
        assert_eq!(xml.text_content, TextBehavior::Normalize);
        assert_eq!(xml.attribute_values, AttributeValues::Normalize);
        assert_eq!(xml.attribute_order, AttributeOrder::Ignore);
        assert_eq!(xml.element_position, ElementPosition::Ignore);
        assert_eq!(xml.comments, CommentsBehavior::Ignore);
        assert_eq!(xml.namespace_prefix, NamespacePrefix::Ignore);
        assert!(xml.canonicalize_first);
    }

    #[test]
    fn xml_match_overrides_start_from_the_profile_defaults() {
        let options = options_from_json(
            Format::Xml,
            r#"{"profile":"strict","match":{"comments":"ignore"}}"#,
        )
        .expect("options parse");
        let xml = xml_match(options);
        // Strict defaults stay in force; only comments changes.
        assert_eq!(xml.text_content, TextBehavior::Strict);
        assert_eq!(xml.attribute_values, AttributeValues::Strict);
        assert_eq!(xml.attribute_order, AttributeOrder::Strict);
        assert_eq!(xml.element_position, ElementPosition::Strict);
        assert_eq!(xml.comments, CommentsBehavior::Ignore);
        assert_eq!(xml.namespace_prefix, NamespacePrefix::Significant);
        assert!(!xml.canonicalize_first);
    }

    #[test]
    fn html_match_overrides_start_from_the_html_defaults() {
        let options = options_from_json(
            Format::Html,
            r#"{"match":{"attribute_values":"normalize"}}"#,
        )
        .expect("options parse");
        let xml = xml_match(options);
        // HTML defaults: normalized text, ignored attribute order and
        // element position, ignored comments (not the XML defaults).
        assert_eq!(xml.text_content, TextBehavior::Normalize);
        assert_eq!(xml.attribute_values, AttributeValues::Normalize);
        assert_eq!(xml.attribute_order, AttributeOrder::Ignore);
        assert_eq!(xml.element_position, ElementPosition::Ignore);
        assert_eq!(xml.comments, CommentsBehavior::Ignore);
        assert_eq!(xml.namespace_prefix, NamespacePrefix::Significant);
        assert!(!xml.canonicalize_first);
    }

    #[test]
    fn json_match_maps_key_order() {
        let options =
            options_from_json(Format::Json, r#"{"match":{"key_order":"strict"}}"#).expect("parse");
        assert_eq!(
            options.custom,
            Some(CustomMatchOptions::Json(JsonMatchOptions {
                key_order: KeyOrderBehavior::Strict,
            }))
        );
    }

    #[test]
    fn yaml_match_maps_key_order() {
        let options =
            options_from_json(Format::Yaml, r#"{"match":{"key_order":"strict"}}"#).expect("parse");
        assert_eq!(
            options.custom,
            Some(CustomMatchOptions::Yaml(YamlMatchOptions {
                key_order: KeyOrderBehavior::Strict,
            }))
        );
    }

    #[test]
    fn invalid_options_are_refused_with_clear_messages() {
        let cases: &[(Format, &str, &str)] = &[
            (
                Format::Json,
                "{",
                "invalid diff options JSON: EOF while parsing an object at line 1 column 1",
            ),
            (Format::Json, "[]", "diff options must be a JSON object"),
            (
                Format::Json,
                r#"{"profile":1}"#,
                "diff option 'profile' must be a string",
            ),
            (
                Format::Json,
                r#"{"profile":"nope"}"#,
                "unknown profile 'nope' (expected default, strict, rendered, spec_friendly, content_only, html4 or html5)",
            ),
            (
                Format::Json,
                r#"{"match":[]}"#,
                "diff option 'match' must be a JSON object",
            ),
            (
                Format::Json,
                r#"{"unknown":true}"#,
                "unknown diff option 'unknown' (expected profile or match)",
            ),
            (
                Format::Xml,
                r#"{"match":{"bogus":"ignore"}}"#,
                "unknown match option 'bogus' for xml (expected attribute_order, attribute_values, canonicalize_first, comments, element_position, namespace_prefix or text_content)",
            ),
            (
                Format::Json,
                r#"{"match":{"comments":"ignore"}}"#,
                "unknown match option 'comments' for json (expected key_order)",
            ),
            (
                Format::Xml,
                r#"{"match":{"key_order":"strict"}}"#,
                "unknown match option 'key_order' for xml (expected attribute_order, attribute_values, canonicalize_first, comments, element_position, namespace_prefix or text_content)",
            ),
            (
                Format::Xml,
                r#"{"match":{"comments":true}}"#,
                "match option 'comments' must be a string",
            ),
            (
                Format::Xml,
                r#"{"match":{"comments":"normalize"}}"#,
                "invalid value 'normalize' for match option 'comments' (expected strict or ignore)",
            ),
            (
                Format::Xml,
                r#"{"match":{"text_content":"ignore"}}"#,
                "invalid value 'ignore' for match option 'text_content' (expected strict or normalize)",
            ),
            (
                Format::Xml,
                r#"{"match":{"attribute_values":"ignore"}}"#,
                "invalid value 'ignore' for match option 'attribute_values' (expected strict or normalize)",
            ),
            (
                Format::Xml,
                r#"{"match":{"attribute_order":"normalize"}}"#,
                "invalid value 'normalize' for match option 'attribute_order' (expected strict or ignore)",
            ),
            (
                Format::Xml,
                r#"{"match":{"element_position":"normalize"}}"#,
                "invalid value 'normalize' for match option 'element_position' (expected strict or ignore)",
            ),
            (
                Format::Xml,
                r#"{"match":{"namespace_prefix":"strict"}}"#,
                "invalid value 'strict' for match option 'namespace_prefix' (expected significant or ignore)",
            ),
            (
                Format::Xml,
                r#"{"match":{"canonicalize_first":"yes"}}"#,
                "match option 'canonicalize_first' must be a boolean",
            ),
            (
                Format::Json,
                r#"{"match":{"key_order":"normalize"}}"#,
                "invalid value 'normalize' for match option 'key_order' (expected strict or ignore)",
            ),
            (
                Format::Json,
                r#"{"profile":"rendered","match":{"key_order":"strict"}}"#,
                "unsupported match profile for json: rendered",
            ),
            (
                Format::Yaml,
                r#"{"profile":"html5","match":{"key_order":"strict"}}"#,
                "unsupported match profile for yaml: html5",
            ),
            (
                Format::String,
                r#"{"match":{}}"#,
                "the string format has no match options",
            ),
        ];
        for (format, options_json, expected) in cases {
            let error = options_from_json(*format, options_json)
                .expect_err(&format!("must refuse {options_json}"));
            assert_eq!(&error, expected, "format {format}, options {options_json}");
        }
    }

    #[test]
    fn xml_comments_ignore_runs_through_the_core() {
        let first = "<root><!-- a --><x/></root>";
        let second = "<root><!-- b --><x/></root>";
        let default = CompareOptions::default();
        assert!(
            !crate::equivalent_with_options(Format::Xml, first, second, &default)
                .expect("default diff runs")
        );
        let options =
            options_from_json(Format::Xml, r#"{"match":{"comments":"ignore"}}"#).expect("parse");
        assert!(
            crate::equivalent_with_options(Format::Xml, first, second, &options)
                .expect("comments-ignored diff runs")
        );
    }

    #[test]
    fn xml_attribute_order_strict_runs_through_the_core() {
        let first = r#"<r a="1" b="2"/>"#;
        let second = r#"<r b="2" a="1"/>"#;
        let default = CompareOptions::default();
        assert!(
            crate::equivalent_with_options(Format::Xml, first, second, &default)
                .expect("default diff runs")
        );
        let options = options_from_json(Format::Xml, r#"{"match":{"attribute_order":"strict"}}"#)
            .expect("parse");
        let result =
            crate::diff_with_options(Format::Xml, first, second, &options).expect("diff runs");
        assert!(!result.equivalent);
        assert!(result
            .differences
            .iter()
            .any(|difference| difference.dimension == crate::Dimension::AttributeOrder));
    }

    #[test]
    fn xml_text_content_normalize_runs_through_the_core() {
        let first = "<r>alpha   beta</r>";
        let second = "<r>alpha beta</r>";
        let default = CompareOptions::default();
        assert!(
            !crate::equivalent_with_options(Format::Xml, first, second, &default)
                .expect("default diff runs")
        );
        let options = options_from_json(Format::Xml, r#"{"match":{"text_content":"normalize"}}"#)
            .expect("parse");
        assert!(
            crate::equivalent_with_options(Format::Xml, first, second, &options)
                .expect("normalized diff runs")
        );
    }

    #[test]
    fn xml_attribute_values_normalize_runs_through_the_core() {
        let first = r#"<r a="alpha   beta"/>"#;
        let second = r#"<r a="alpha beta"/>"#;
        let default = CompareOptions::default();
        assert!(
            !crate::equivalent_with_options(Format::Xml, first, second, &default)
                .expect("default diff runs")
        );
        let options =
            options_from_json(Format::Xml, r#"{"match":{"attribute_values":"normalize"}}"#)
                .expect("parse");
        assert!(
            crate::equivalent_with_options(Format::Xml, first, second, &options)
                .expect("normalized diff runs")
        );
    }

    #[test]
    fn xml_element_position_ignore_runs_through_the_core() {
        let first = "<r><a/><b/></r>";
        let second = "<r><b/><a/></r>";
        let default = CompareOptions::default();
        assert!(
            !crate::equivalent_with_options(Format::Xml, first, second, &default)
                .expect("default diff runs")
        );
        let options = options_from_json(Format::Xml, r#"{"match":{"element_position":"ignore"}}"#)
            .expect("parse");
        assert!(
            crate::equivalent_with_options(Format::Xml, first, second, &options)
                .expect("position-ignored diff runs")
        );
    }

    #[test]
    fn xml_namespace_prefix_ignore_runs_through_the_core() {
        let first = r#"<a:r xmlns:a="urn:x"><a:c/></a:r>"#;
        let second = r#"<b:r xmlns:b="urn:x"><b:c/></b:r>"#;
        let default = CompareOptions::default();
        assert!(
            !crate::equivalent_with_options(Format::Xml, first, second, &default)
                .expect("default diff runs")
        );
        let options = options_from_json(Format::Xml, r#"{"match":{"namespace_prefix":"ignore"}}"#)
            .expect("parse");
        assert!(
            crate::equivalent_with_options(Format::Xml, first, second, &options)
                .expect("prefix-ignored diff runs")
        );
    }

    #[test]
    fn xml_canonicalize_first_runs_through_the_core() {
        let first = "<r><!-- c --><a/></r>";
        let second = "<r><a/></r>";
        let default = CompareOptions::default();
        assert!(
            !crate::equivalent_with_options(Format::Xml, first, second, &default)
                .expect("default diff runs")
        );
        let options = options_from_json(Format::Xml, r#"{"match":{"canonicalize_first":true}}"#)
            .expect("parse");
        assert!(
            crate::equivalent_with_options(Format::Xml, first, second, &options)
                .expect("canonicalized diff runs")
        );
    }

    #[test]
    fn json_key_order_strict_runs_through_the_core() {
        let first = r#"{"a":1,"b":2}"#;
        let second = r#"{"b":2,"a":1}"#;
        let default = CompareOptions::default();
        assert!(
            crate::equivalent_with_options(Format::Json, first, second, &default)
                .expect("default diff runs")
        );
        let options = options_from_json(
            Format::Json,
            r#"{"profile":"strict","match":{"key_order":"strict"}}"#,
        )
        .expect("parse");
        let result =
            crate::diff_with_options(Format::Json, first, second, &options).expect("diff runs");
        assert!(!result.equivalent);
        assert_eq!(result.profile, Profile::Strict);
        assert!(result
            .differences
            .iter()
            .any(|difference| difference.dimension == crate::Dimension::KeyOrder));
    }

    #[test]
    fn html_match_uses_html_defaults_through_the_core() {
        let first = "<p>alpha   beta</p>";
        let second = "<p>alpha beta</p>";
        // HTML profile defaults normalize text; the XML defaults do not.
        let xml_default = CompareOptions::default();
        assert!(
            !crate::equivalent_with_options(Format::Xml, first, second, &xml_default)
                .expect("xml default diff runs")
        );
        let html_options =
            options_from_json(Format::Html, r#"{"match":{"comments":"ignore"}}"#).expect("parse");
        assert!(
            crate::equivalent_with_options(Format::Html, first, second, &html_options)
                .expect("html match diff runs")
        );
    }
}
