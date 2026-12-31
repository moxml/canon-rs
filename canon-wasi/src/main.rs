//! canon-wasi — the canon contract as a WASI command (wasm32-wasip1).
//!
//! A thin command-line face over canon-rs for sandboxed and edge
//! invocation: canonical forms, canonical SHA-256 digests, equivalence and
//! structured diff over XML, JSON and HTML (YAML is unavailable in every
//! wasm32 build of canon-rs; the command refuses it with the library's
//! message).
//!
//! Documents are read from a file path (a WASI preopen) or from stdin
//! (`-` or an omitted argument); results are written to stdout. The diff
//! JSON is the same shape as the C ABI (`canon-c`) and wasm bundle
//! (`src/wasmface.rs`) expose.

use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use canon_rs::{
    canonical_digest, canonical_form_with, diff_with_profile, equivalent_with_profile,
    CanonicalizeOptions, ComparisonResult, DiffValue, Format, Profile, VERSION as CANON_VERSION,
};

const USAGE: &str = "\
canon-wasi — canonicalization, canonical digests, equivalence and diff
(the canon contract as a WASI command, wasm32-wasip1)

USAGE:
  canon-wasi canonicalize [--with-comments] <format> [file]
  canon-wasi digest <format> [file]
  canon-wasi equivalent [--profile <name>] <format> <first> <second>
  canon-wasi diff [--profile <name>] <format> <first> <second>
  canon-wasi version | --version
  canon-wasi help | --help

INPUTS:
  A document argument is a file path (WASI preopen) or `-` for stdin;
  canonicalize and digest read stdin when the file is omitted.

FORMATS:
  xml, json, html, html4, html5 (string compares only; yaml is refused in
  the wasm32 build)

PROFILES:
  default, strict, rendered, spec_friendly, content_only, html4, html5

EXIT STATUS:
  0   success (equivalent: the documents are equivalent)
  1   equivalent: the documents are not equivalent
  2   usage error, unreadable input or a canon refusal (message on stderr)

OUTPUT:
  canonicalize writes the canonical form; digest writes the lowercase
  SHA-256 hex digest and a newline; equivalent writes `true` or `false`;
  diff writes the comparison result as JSON text.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(message) => {
            let _ = writeln!(io::stderr(), "canon-wasi: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(command) = args.first() else {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    let rest = &args[1..];
    match command.as_str() {
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        "version" | "--version" | "-V" => {
            println!("canon-wasi {} (canon-rs {CANON_VERSION})", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        "canonicalize" => canonicalize(rest),
        "digest" => digest(rest),
        "equivalent" => equivalent(rest),
        "diff" => diff(rest),
        other => Err(format!(
            "unknown command '{other}' (expected canonicalize, digest, equivalent, diff, version or help)"
        )),
    }
}

fn canonicalize(args: &[String]) -> Result<ExitCode, String> {
    let mut with_comments = false;
    let mut positional = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--with-comments" => with_comments = true,
            other if other.starts_with("--") => {
                return Err(format!("unknown option '{other}' for canonicalize"));
            }
            other => positional.push(other),
        }
    }
    let format = parse_format(positional.first().copied())?;
    if positional.len() > 2 {
        return Err("canonicalize takes a format and at most one input".to_string());
    }
    let content = read_input(positional.get(1).copied())?;
    let options = CanonicalizeOptions { with_comments };
    let form = canonical_form_with(format, &content, &options).map_err(|e| e.to_string())?;
    write_stdout(form.as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

fn digest(args: &[String]) -> Result<ExitCode, String> {
    let mut positional = Vec::new();
    for arg in args {
        if arg.starts_with("--") {
            return Err(format!("unknown option '{arg}' for digest"));
        }
        positional.push(arg.as_str());
    }
    let format = parse_format(positional.first().copied())?;
    if positional.len() > 2 {
        return Err("digest takes a format and at most one input".to_string());
    }
    let content = read_input(positional.get(1).copied())?;
    let hex = canonical_digest(format, &content).map_err(|e| e.to_string())?;
    write_stdout(format!("{hex}\n").as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

fn equivalent(args: &[String]) -> Result<ExitCode, String> {
    let (profile, positional) = parse_compare_args(args, "equivalent")?;
    let format = parse_format(positional.first().copied())?;
    if positional.len() != 3 {
        return Err("equivalent takes a format and two inputs".to_string());
    }
    let first = read_input(positional.get(1).copied())?;
    let second = read_input(positional.get(2).copied())?;
    let equivalent =
        equivalent_with_profile(format, &first, &second, profile).map_err(|e| e.to_string())?;
    write_stdout(if equivalent { b"true\n" } else { b"false\n" })?;
    Ok(if equivalent {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn diff(args: &[String]) -> Result<ExitCode, String> {
    let (profile, positional) = parse_compare_args(args, "diff")?;
    let format = parse_format(positional.first().copied())?;
    if positional.len() != 3 {
        return Err("diff takes a format and two inputs".to_string());
    }
    let first = read_input(positional.get(1).copied())?;
    let second = read_input(positional.get(2).copied())?;
    let result = diff_with_profile(format, &first, &second, profile).map_err(|e| e.to_string())?;
    write_stdout(format!("{}\n", comparison_json(&result)).as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

/// Parses `[--profile <name>] <format> <first> <second>` for the
/// comparison commands.
fn parse_compare_args<'a>(
    args: &'a [String],
    command: &str,
) -> Result<(Profile, Vec<&'a str>), String> {
    let mut profile = Profile::Default;
    let mut positional = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--profile" => {
                let name = iter
                    .next()
                    .ok_or_else(|| "--profile needs a name".to_string())?;
                profile = parse_profile(name)?;
            }
            other if other.starts_with("--profile=") => {
                profile = parse_profile(&other["--profile=".len()..])?;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option '{other}' for {command}"));
            }
            other => positional.push(other),
        }
    }
    if positional.len() >= 3 && positional[1] == "-" && positional[2] == "-" {
        return Err("cannot read stdin twice (pass at most one '-' input)".to_string());
    }
    Ok((profile, positional))
}

fn parse_format(name: Option<&str>) -> Result<Format, String> {
    let name = name.ok_or_else(|| "missing format (xml, json, html, html4, html5)".to_string())?;
    name.parse::<Format>().map_err(|e| e.to_string())
}

fn parse_profile(name: &str) -> Result<Profile, String> {
    match name {
        "" | "default" => Ok(Profile::Default),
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

/// Reads a document argument: a file path (WASI preopen), or stdin for
/// `-` / an omitted argument.
fn read_input(arg: Option<&str>) -> Result<String, String> {
    match arg {
        None | Some("-") => {
            let mut bytes = Vec::new();
            io::stdin()
                .read_to_end(&mut bytes)
                .map_err(|e| format!("reading stdin: {e}"))?;
            decode_utf8(bytes, "stdin")
        }
        Some(path) => {
            let bytes = fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
            decode_utf8(bytes, path)
        }
    }
}

fn decode_utf8(bytes: Vec<u8>, name: &str) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| format!("{name} is not valid UTF-8"))
}

fn write_stdout(bytes: &[u8]) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("writing stdout: {e}"))
}

// -- JSON rendering (mirrors canon-c's comparison_json and the wasm face
//    so every binding exposes the same diff JSON shape) ----------------------

fn diff_value_json(value: &DiffValue) -> serde_json::Value {
    use serde_json::Value;
    match value {
        DiffValue::Null => Value::Null,
        DiffValue::Bool(flag) => Value::Bool(*flag),
        DiffValue::Int(number) => serde_json::Number::from_i128(*number)
            .map_or_else(|| Value::String(number.to_string()), Value::Number),
        DiffValue::Float(number) => {
            serde_json::Number::from_f64(*number).map_or(Value::Null, Value::Number)
        }
        DiffValue::String(text) => Value::String(text.clone()),
        DiffValue::Sequence(items) => Value::Array(items.iter().map(diff_value_json).collect()),
        DiffValue::Mapping(entries) => Value::Object(
            entries
                .iter()
                .map(|(key, item)| {
                    let key = match key {
                        DiffValue::String(text) => text.clone(),
                        other => diff_value_json(other).to_string(),
                    };
                    (key, diff_value_json(item))
                })
                .collect(),
        ),
    }
}

/// The comparison result as JSON text (object keys sorted). Entries are
/// inserted in lexicographic key order so the output is identical whether
/// serde_json's map is sorted (`BTreeMap`) or insertion-ordered
/// (`preserve_order`, enabled by canon-rs on wasm32).
fn comparison_json(result: &ComparisonResult) -> String {
    use serde_json::{Map, Value};
    let differences: Vec<Value> = result
        .differences
        .iter()
        .map(|difference| {
            let mut entry = Map::new();
            entry.insert(
                "code".into(),
                Value::String(difference.code.as_str().into()),
            );
            entry.insert(
                "dimension".into(),
                Value::String(difference.dimension.as_str().into()),
            );
            entry.insert("normative".into(), Value::Bool(difference.normative));
            entry.insert("path".into(), Value::String(difference.path.clone()));
            entry.insert("reason".into(), Value::String(difference.reason.clone()));
            entry.insert(
                "value_a".into(),
                difference
                    .value_a
                    .as_ref()
                    .map_or(Value::Null, diff_value_json),
            );
            entry.insert(
                "value_b".into(),
                difference
                    .value_b
                    .as_ref()
                    .map_or(Value::Null, diff_value_json),
            );
            Value::Object(entry)
        })
        .collect();
    let mut root = Map::new();
    root.insert("differences".into(), Value::Array(differences));
    root.insert("equivalent".into(), Value::Bool(result.equivalent));
    root.insert(
        "format".into(),
        Value::String(result.format.as_str().into()),
    );
    root.insert(
        "profile".into(),
        Value::String(result.profile.as_str().into()),
    );
    root.insert(
        "profile_definition".into(),
        result
            .profile_definition
            .as_ref()
            .map_or(Value::Null, |name| Value::String(name.clone())),
    );
    root.insert("summary".into(), Value::String(result.summary()));
    Value::Object(root).to_string()
}
