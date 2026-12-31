//! TOML comparison oracle and structured value-tree diff matching the
//! JSON and YAML comparators (`DiffCode` / `Dimension` vocabulary,
//! Ruby Canon path shapes).

use crate::compare::{
    DiffCode, DiffValue, Difference, Dimension, KeyOrderBehavior, Profile, TomlMatchOptions,
};
use crate::error::Result;
use crate::toml::{parse, TomlDatetimeKind, TomlValue};

/// Outcome of comparing two TOML value trees.
#[derive(Debug, Clone, PartialEq)]
pub struct TomlComparison {
    /// Structured differences (each carries its canon diff code).
    pub differences: Vec<Difference>,
    /// True when no normative difference exists.
    pub equivalent: bool,
}

/// Compares two TOML documents under the given profile.
///
/// # Errors
///
/// Returns parse errors when either document is malformed, and
/// [`crate::Error::UnsupportedProfile`] for profiles TOML does not
/// define (`Rendered`, `Html4`, `Html5`).
pub fn compare_with(first: &str, second: &str, profile: Profile) -> Result<TomlComparison> {
    compare_with_options(first, second, &TomlMatchOptions::from_profile(profile)?)
}

/// Compares two TOML documents under explicit per-dimension match
/// options.
///
/// # Errors
///
/// Returns parse errors when either document is malformed.
pub fn compare_with_options(
    first: &str,
    second: &str,
    options: &TomlMatchOptions,
) -> Result<TomlComparison> {
    let strict_key_order = options.key_order == KeyOrderBehavior::Strict;
    let a = parse(first)?;
    let b = parse(second)?;
    Ok(compare(&a, &b, strict_key_order))
}

/// Compares two parsed TOML value trees.
#[must_use]
pub fn compare(first: &TomlValue, second: &TomlValue, strict_key_order: bool) -> TomlComparison {
    let mut differences = Vec::new();
    let equivalent = compare_values(first, second, "", strict_key_order, &mut differences);
    TomlComparison {
        differences,
        equivalent,
    }
}

fn float_equal(left: f64, right: f64) -> bool {
    left == right || (left.is_nan() && right.is_nan())
}

/// Value equality over the data model: tables unordered with exact
/// string keys, arrays positional, integers and floats distinct types,
/// all NaNs equal, `-0.0` equal to `0.0`, date-times structural.
fn ruby_eq(a: &TomlValue, b: &TomlValue) -> bool {
    match (a, b) {
        (TomlValue::String(x), TomlValue::String(y)) => x == y,
        (TomlValue::Integer(x), TomlValue::Integer(y)) => x == y,
        (TomlValue::Float(x), TomlValue::Float(y)) => float_equal(*x, *y),
        (TomlValue::Boolean(x), TomlValue::Boolean(y)) => x == y,
        (TomlValue::Datetime(x), TomlValue::Datetime(y)) => x == y,
        (TomlValue::Array(x), TomlValue::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(m, n)| ruby_eq(m, n))
        }
        (TomlValue::Table(x), TomlValue::Table(y)) => {
            x.len() == y.len()
                && x.iter().all(|(key, value)| {
                    y.iter()
                        .find(|(other_key, _)| other_key == key)
                        .is_some_and(|(_, other_value)| ruby_eq(value, other_value))
                })
        }
        _ => false,
    }
}

/// Value equality plus identical table key order at this level.
fn deep_equal(a: &TomlValue, b: &TomlValue) -> bool {
    if !ruby_eq(a, b) {
        return false;
    }
    match (a, b) {
        (TomlValue::Table(x), TomlValue::Table(y)) => x
            .iter()
            .map(|(key, _)| key)
            .eq(y.iter().map(|(key, _)| key)),
        _ => true,
    }
}

fn type_name(value: &TomlValue) -> &'static str {
    match value {
        TomlValue::Table(_) => "table",
        TomlValue::Array(_) => "array",
        TomlValue::String(_) => "string",
        TomlValue::Integer(_) => "integer",
        TomlValue::Float(_) => "float",
        TomlValue::Boolean(_) => "boolean",
        TomlValue::Datetime(datetime) => match datetime.kind {
            TomlDatetimeKind::Offset => "offset datetime",
            TomlDatetimeKind::LocalDateTime => "local datetime",
            TomlDatetimeKind::Date => "date",
            TomlDatetimeKind::LocalTime => "time",
        },
    }
}

fn same_type(a: &TomlValue, b: &TomlValue) -> bool {
    type_name(a) == type_name(b)
}

fn push_diff(
    differences: &mut Vec<Difference>,
    path: String,
    code: DiffCode,
    reason: String,
    value_a: Option<&TomlValue>,
    value_b: Option<&TomlValue>,
) {
    differences.push(Difference {
        path,
        dimension: if code == DiffCode::UnequalHashKeyOrder {
            Dimension::KeyOrder
        } else {
            Dimension::Value
        },
        code,
        reason,
        value_a: value_a.map(DiffValue::from_toml),
        value_b: value_b.map(DiffValue::from_toml),
        normative: true,
    });
}

fn child_path(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

fn table_entries(value: &TomlValue) -> &[(String, TomlValue)] {
    match value {
        TomlValue::Table(entries) => entries,
        _ => &[],
    }
}

fn compare_tables(
    a: &TomlValue,
    b: &TomlValue,
    path: &str,
    strict_key_order: bool,
    differences: &mut Vec<Difference>,
) -> bool {
    let entries_a = table_entries(a);
    let entries_b = table_entries(b);
    let mut keys1: Vec<&str> = entries_a.iter().map(|(key, _)| key.as_str()).collect();
    let mut keys2: Vec<&str> = entries_b.iter().map(|(key, _)| key.as_str()).collect();

    if !strict_key_order {
        keys1.sort_unstable();
        keys2.sort_unstable();
    } else if keys1 != keys2 {
        let mut sorted1 = keys1.clone();
        let mut sorted2 = keys2.clone();
        sorted1.sort_unstable();
        sorted2.sort_unstable();
        if sorted1 == sorted2 {
            let order_path = if path.is_empty() {
                "(key order)".to_string()
            } else {
                format!("{path}.(key order)")
            };
            let keys_diff_a = TomlValue::Array(
                keys1
                    .iter()
                    .map(|key| TomlValue::String((*key).to_string()))
                    .collect(),
            );
            let keys_diff_b = TomlValue::Array(
                keys2
                    .iter()
                    .map(|key| TomlValue::String((*key).to_string()))
                    .collect(),
            );
            push_diff(
                differences,
                order_path,
                DiffCode::UnequalHashKeyOrder,
                format!(
                    "hash key order differs: {} vs {}",
                    keys1.join(","),
                    keys2.join(",")
                ),
                Some(&keys_diff_a),
                Some(&keys_diff_b),
            );
            return false;
        }
    }

    let missing_in_second: Vec<&str> = keys1
        .iter()
        .copied()
        .filter(|key| !keys2.contains(key))
        .collect();
    let missing_in_first: Vec<&str> = keys2
        .iter()
        .copied()
        .filter(|key| !keys1.contains(key))
        .collect();

    for key in &missing_in_second {
        let key_path = child_path(path, key);
        let value_a = entries_a
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value);
        push_diff(
            differences,
            key_path,
            DiffCode::MissingHashKey,
            format!("missing hash key: {key}"),
            value_a,
            None,
        );
    }
    for key in &missing_in_first {
        let key_path = child_path(path, key);
        let value_b = entries_b
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value);
        push_diff(
            differences,
            key_path,
            DiffCode::MissingHashKey,
            format!("missing hash key: {key}"),
            None,
            value_b,
        );
    }

    let has_missing = !missing_in_second.is_empty() || !missing_in_first.is_empty();
    let common_keys: Vec<&str> = keys1
        .iter()
        .copied()
        .filter(|key| keys2.contains(key))
        .collect();

    let mut all_equivalent = true;
    for key in common_keys {
        let value1 = entries_a
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
            .expect("common key exists in first table");
        let value2 = entries_b
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
            .expect("common key exists in second table");
        if deep_equal(value1, value2) {
            continue;
        }
        let key_path = child_path(path, key);
        if !compare_values(value1, value2, &key_path, strict_key_order, differences) {
            all_equivalent = false;
        }
    }
    if has_missing {
        false
    } else {
        all_equivalent
    }
}

fn compare_values(
    a: &TomlValue,
    b: &TomlValue,
    path: &str,
    strict_key_order: bool,
    differences: &mut Vec<Difference>,
) -> bool {
    if !same_type(a, b) {
        push_diff(
            differences,
            path.to_string(),
            DiffCode::UnequalTypes,
            format!("types differ: {} vs {}", type_name(a), type_name(b)),
            Some(a),
            Some(b),
        );
        return false;
    }
    match (a, b) {
        (TomlValue::Table(_), TomlValue::Table(_)) => {
            compare_tables(a, b, path, strict_key_order, differences)
        }
        (TomlValue::Array(x), TomlValue::Array(y)) => {
            if x.len() != y.len() {
                push_diff(
                    differences,
                    path.to_string(),
                    DiffCode::UnequalArrayLengths,
                    format!("array lengths differ: {} vs {}", x.len(), y.len()),
                    Some(a),
                    Some(b),
                );
                return false;
            }
            let mut all_equivalent = true;
            for (index, (left, right)) in x.iter().zip(y).enumerate() {
                if deep_equal(left, right) {
                    continue;
                }
                let element_path = format!("{path}[{index}]");
                if !compare_values(left, right, &element_path, strict_key_order, differences) {
                    all_equivalent = false;
                }
            }
            all_equivalent
        }
        (TomlValue::Float(x), TomlValue::Float(y)) => {
            if float_equal(*x, *y) {
                true
            } else {
                push_diff(
                    differences,
                    path.to_string(),
                    DiffCode::UnequalPrimitives,
                    format!(
                        "primitives differ: {} vs {}",
                        crate::toml::value_text(a),
                        crate::toml::value_text(b)
                    ),
                    Some(a),
                    Some(b),
                );
                false
            }
        }
        _ => {
            if deep_equal(a, b) {
                true
            } else {
                push_diff(
                    differences,
                    path.to_string(),
                    DiffCode::UnequalPrimitives,
                    format!(
                        "primitives differ: {} vs {}",
                        crate::toml::value_text(a),
                        crate::toml::value_text(b)
                    ),
                    Some(a),
                    Some(b),
                );
                false
            }
        }
    }
}
