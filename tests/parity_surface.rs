//! Cross-runtime API parity contract gate (moxml/canon#455).
//!
//! Every operation the shared manifest marks `shipped` for Rust must
//! exist on the canon-rs public surface, and the wasm-bindgen and C ABI
//! export lists must match the manifest exactly. The option vocabulary
//! (match profiles, match dimensions, semantic diff options) is parsed
//! from the source and compared with the manifest.
//!
//! The manifest is vendored at `tests/fixtures/parity_matrix.json`; the
//! canonical copy lives in moxml/canon `docs/_references/parity-matrix.json`.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = root().join(relative);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn manifest() -> Value {
    let text = read("tests/fixtures/parity_matrix.json");
    serde_json::from_str(&text).expect("parity_matrix.json must be valid JSON")
}

/// `pub fn NAME` declarations at module scope (column 0).
fn pub_fns(source: &str) -> Vec<String> {
    source
        .lines()
        .filter_map(|line| line.strip_prefix("pub fn "))
        .filter_map(|rest| rest.split('(').next())
        .map(|name| name.trim().to_string())
        .collect()
}

/// Names re-exported by `pub use` statements in a source file.
fn pub_uses(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut statement: Option<String> = None;
    for line in source.lines() {
        let trimmed = line.trim();
        if statement.is_some() {
            let complete = {
                let buffer = statement.as_mut().expect("statement buffer");
                buffer.push(' ');
                buffer.push_str(trimmed);
                trimmed.ends_with(';')
            };
            if complete {
                if let Some(buffer) = statement.take() {
                    collect_use_names(&buffer, &mut names);
                }
            }
            continue;
        }
        if line.starts_with("pub use ") {
            if line.trim_end().ends_with(';') {
                collect_use_names(line, &mut names);
            } else {
                statement = Some(line.to_string());
            }
        }
    }
    names
}

fn collect_use_names(statement: &str, names: &mut Vec<String>) {
    let body = statement
        .trim()
        .strip_prefix("pub use ")
        .unwrap_or(statement)
        .trim_end_matches(';')
        .trim();
    let items = if let Some(start) = body.find('{') {
        let end = body.rfind('}').unwrap_or(body.len());
        body[start + 1..end].to_string()
    } else {
        body.to_string()
    };
    for item in items.split(',') {
        let item = item.trim();
        if item.is_empty() || item == "self" {
            continue;
        }
        let name = item.rsplit("::").next().unwrap_or(item).trim();
        if !name.is_empty() {
            names.push(name.to_string());
        }
    }
}

fn module_source(module_path: &[&str]) -> Option<String> {
    let joined = module_path.join("/");
    let flat = root().join("src").join(format!("{joined}.rs"));
    if flat.is_file() {
        return Some(fs::read_to_string(flat).expect("module file is readable"));
    }
    let nested = root()
        .join("src")
        .join(module_path.join("/"))
        .join("mod.rs");
    if nested.is_file() {
        return Some(fs::read_to_string(nested).expect("module file is readable"));
    }
    None
}

/// Resolves a manifest symbol: crate root item, or `module::item` path.
fn symbol_exists(symbol: &str) -> bool {
    let parts: Vec<&str> = symbol.split("::").collect();
    let lib = read("src/lib.rs");
    if parts.len() == 1 {
        return pub_fns(&lib).iter().any(|name| name == symbol)
            || pub_uses(&lib).iter().any(|name| name == symbol);
    }
    let module_path = &parts[..parts.len() - 1];
    let item = parts[parts.len() - 1];
    if !lib.contains(&format!("pub mod {};", module_path[0])) {
        return false;
    }
    for (index, segment) in module_path.iter().enumerate().skip(1) {
        let parent = &module_path[..index];
        let Some(parent_source) = module_source(parent) else {
            return false;
        };
        if !parent_source.contains(&format!("pub mod {segment};")) {
            return false;
        }
    }
    let Some(source) = module_source(module_path) else {
        return false;
    };
    pub_fns(&source).iter().any(|name| name == item)
        || pub_uses(&source).iter().any(|name| name == item)
}

/// `#[wasm_bindgen]` top-level `pub fn` and `pub struct` exports.
fn wasm_exports(source: &str) -> Vec<String> {
    let mut exports = Vec::new();
    let mut pending = false;
    for line in source.lines() {
        if line == "#[wasm_bindgen]" {
            pending = true;
            continue;
        }
        if pending {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }
            if let Some(rest) = line.strip_prefix("pub fn ") {
                if let Some(name) = rest.split('(').next() {
                    exports.push(name.trim().to_string());
                }
            } else if let Some(rest) = line.strip_prefix("pub struct ") {
                if let Some(name) = rest
                    .split(|c: char| c.is_whitespace() || c == '{' || c == '<')
                    .next()
                {
                    exports.push(name.trim().to_string());
                }
            }
            pending = false;
        }
    }
    exports
}

/// C ABI functions declared with `CANON_API` in `canon-c/include/canon.h`.
fn c_abi_exports(header: &str) -> Vec<String> {
    let mut functions = Vec::new();
    for line in header.lines() {
        if !line.contains("CANON_API") {
            continue;
        }
        let mut rest = line;
        while let Some(index) = rest.find("canon_") {
            let candidate = &rest[index..];
            if let Some(paren) = candidate.find('(') {
                let name = &candidate[..paren];
                if name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                {
                    functions.push(name.to_string());
                }
            }
            rest = &candidate["canon_".len()..];
        }
    }
    functions
}

/// Field names of a `pub struct Name { ... }` in a source file.
fn struct_fields(source: &str, name: &str) -> Vec<String> {
    let header = format!("pub struct {name} {{");
    let start = source
        .find(&header)
        .unwrap_or_else(|| panic!("struct {name} not found"));
    let mut fields = Vec::new();
    for line in source[start + header.len()..].lines() {
        if line.trim() == "}" {
            break;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub ") {
            if let Some(field) = rest.split(':').next() {
                let field = field.trim();
                if !field.is_empty() {
                    fields.push(field.to_string());
                }
            }
        }
    }
    fields
}

fn sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

fn manifest_strings(value: &Value) -> Vec<String> {
    sorted(
        value
            .as_array()
            .expect("expected an array")
            .iter()
            .map(|item| item.as_str().expect("expected a string").to_string())
            .collect(),
    )
}

fn assert_same(label: &str, expected: &[String], actual: &[String]) {
    let expected: BTreeSet<&String> = expected.iter().collect();
    let actual: BTreeSet<&String> = actual.iter().collect();
    let missing: Vec<&&String> = expected.difference(&actual).collect();
    let extra: Vec<&&String> = actual.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{label} drifted from the parity manifest: missing from source {missing:?}, not in manifest {extra:?}"
    );
}

#[test]
fn shipped_operations_expose_their_rust_symbols() {
    let manifest = manifest();
    let operations = manifest["operations"].as_array().expect("operations array");
    let mut checked = 0;
    for operation in operations {
        let id = operation["id"].as_str().expect("operation id");
        let entry = &operation["runtimes"]["rust"];
        if entry.is_null() || entry["status"] != "shipped" {
            continue;
        }
        let symbols = entry["symbols"].as_array().cloned().unwrap_or_default();
        for symbol in symbols {
            let symbol = symbol.as_str().expect("symbol string");
            if symbol.starts_with("wasm:") || symbol.starts_with("c_abi:") {
                continue;
            }
            assert!(
                symbol_exists(symbol),
                "{id}: Rust symbol `{symbol}` marked shipped is missing from canon-rs"
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no shipped Rust symbols were checked");
}

#[test]
fn wasm_face_exports_match_the_manifest_exactly() {
    let manifest = manifest();
    let operation = manifest["operations"]
        .as_array()
        .expect("operations")
        .iter()
        .find(|operation| operation["id"] == "wasm")
        .expect("wasm operation");
    let expected: Vec<String> = manifest_strings(&operation["runtimes"]["rust"]["symbols"])
        .into_iter()
        .map(|symbol| {
            symbol
                .strip_prefix("wasm:")
                .unwrap_or_else(|| panic!("wasm symbol {symbol} lacks the wasm: prefix"))
                .to_string()
        })
        .collect();
    let actual = sorted(wasm_exports(&read("src/wasmface.rs")));
    assert_same("wasm exports", &expected, &actual);
}

#[test]
fn c_abi_exports_match_the_manifest_exactly() {
    let manifest = manifest();
    let operation = manifest["operations"]
        .as_array()
        .expect("operations")
        .iter()
        .find(|operation| operation["id"] == "c_abi")
        .expect("c_abi operation");
    let expected: Vec<String> = manifest_strings(&operation["runtimes"]["rust"]["symbols"])
        .into_iter()
        .map(|symbol| {
            symbol
                .strip_prefix("c_abi:")
                .unwrap_or_else(|| panic!("C ABI symbol {symbol} lacks the c_abi: prefix"))
                .to_string()
        })
        .collect();
    let actual = sorted(c_abi_exports(&read("canon-c/include/canon.h")));
    assert_same("C ABI exports", &expected, &actual);
}

#[test]
fn match_profiles_match_the_manifest() {
    let manifest = manifest();
    let option = manifest["options"]
        .as_array()
        .expect("options")
        .iter()
        .find(|option| option["id"] == "match_profiles")
        .expect("match_profiles option");
    let expected = manifest_strings(&option["runtimes"]["rust"]["values"]);
    let compare = read("src/compare.rs");
    let actual: Vec<String> = compare
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with("Profile::") && trimmed.contains("=> \"") {
                let start = trimmed.find('"')? + 1;
                let rest = &trimmed[start..];
                rest.find('"').map(|end| rest[..end].to_string())
            } else {
                None
            }
        })
        .collect();
    assert_same("match profiles", &expected, &sorted(actual));
}

#[test]
fn match_dimensions_match_the_manifest() {
    let manifest = manifest();
    let option = manifest["options"]
        .as_array()
        .expect("options")
        .iter()
        .find(|option| option["id"] == "match_dimensions")
        .expect("match_dimensions option");
    let expected = manifest_strings(&option["runtimes"]["rust"]["values"]);
    let compare = read("src/compare.rs");
    let mut actual = Vec::new();
    for name in ["XmlMatchOptions", "JsonMatchOptions", "YamlMatchOptions"] {
        actual.extend(struct_fields(&compare, name));
    }
    assert_same("match dimensions", &expected, &sorted(actual));
}

#[test]
fn semantic_options_match_the_manifest() {
    let manifest = manifest();
    let option = manifest["options"]
        .as_array()
        .expect("options")
        .iter()
        .find(|option| option["id"] == "semantic_options")
        .expect("semantic_options option");
    let expected = manifest_strings(&option["runtimes"]["rust"]["values"]);
    let actual = sorted(struct_fields(
        &read("src/semantic/mod.rs"),
        "SemanticDiffOptions",
    ));
    assert_same("semantic options", &expected, &actual);
}
