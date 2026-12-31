//! IRI helpers for JSON-LD expansion: keyword classification, RFC 3986
//! reference resolution (Section 5.2, the basic algorithm JSON-LD
//! prescribes) and the RFC 3987 / Turtle well-formedness checks the
//! Deserialize JSON-LD to RDF algorithm applies before emitting quad
//! terms.

/// The JSON-LD 1.1 keywords.
const KEYWORDS: [&str; 23] = [
    "@base",
    "@container",
    "@context",
    "@direction",
    "@graph",
    "@id",
    "@import",
    "@included",
    "@index",
    "@json",
    "@language",
    "@list",
    "@nest",
    "@none",
    "@prefix",
    "@propagate",
    "@protected",
    "@reverse",
    "@set",
    "@type",
    "@value",
    "@version",
    "@vocab",
];

/// True when `value` is a JSON-LD 1.1 keyword.
pub fn is_keyword(value: &str) -> bool {
    KEYWORDS.contains(&value)
}

/// True when `value` has the form of a keyword: `@` followed by one or
/// more ASCII letters (the `"@" 1*ALPHA` ABNF rule). Such values are
/// ignored by IRI expansion (a processor may warn).
pub fn looks_like_keyword(value: &str) -> bool {
    match value.strip_prefix('@') {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_alphabetic()),
        None => false,
    }
}

/// True when `value` is a blank node identifier (`_:` prefix).
pub fn is_blank_node_id(value: &str) -> bool {
    value.starts_with("_:") && value.len() > 2
}

/// True when `value` begins with a valid RFC 3986 scheme followed by
/// `:` (i.e. it has the form of an absolute IRI; blank node
/// identifiers are not absolute IRIs).
pub fn has_scheme(value: &str) -> bool {
    let Some(colon) = value.find(':') else {
        return false;
    };
    let scheme = &value[..colon];
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// True when `value` is an absolute IRI or a blank node identifier.
pub fn is_absolute_iri(value: &str) -> bool {
    has_scheme(value) || is_blank_node_id(value)
}

/// Characters allowed in an IRI outside percent-encoding: `iunreserved`
/// ASCII (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), `gen-delims`
/// (`":" / "/" / "?" / "#" / "[" / "]" / "@"`) and `sub-delims`
/// (`"!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="`)
/// plus the `%` escape introducer.
fn is_iri_ascii(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
        )
}

/// Non-ASCII code points admitted by the RFC 3987 `ucschar` / `iprivate`
/// productions (noncharacters and controls excluded).
fn is_iri_unicode(ch: char) -> bool {
    let code = ch as u32;
    if code < 0xA0 || (0xD800..=0xDFFF).contains(&code) {
        return false;
    }
    !matches!(code, 0xFDD0..=0xFDEF | 0xFFFE | 0xFFFF)
}

/// True when `value` matches the RFC 3987 IRI production closely enough
/// for the JSON-LD toRDF well-formedness filter: an absolute IRI whose
/// characters are all valid (`%` must introduce a two-hex-digit escape).
pub fn is_well_formed_iri(value: &str) -> bool {
    if !has_scheme(value) {
        return false;
    }
    if value.matches('#').count() > 1 {
        return false;
    }
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        if byte < 0x80 {
            if !is_iri_ascii(byte) {
                return false;
            }
            index += 1;
            continue;
        }
        // Multi-byte UTF-8 sequence.
        let rest = &value[index..];
        let Some(ch) = rest.chars().next() else {
            return false;
        };
        if !is_iri_unicode(ch) {
            return false;
        }
        index += ch.len_utf8();
    }
    true
}

/// True when `value` is a well-formed blank node identifier (the Turtle
/// `BLANK_NODE_LABEL` production's conservative shape: `_:` followed by
/// a label that starts with a letter, digit or underscore and excludes
/// spaces and control characters). Generated labels (`_:bN`) always
/// satisfy this.
pub fn is_well_formed_blank_node(value: &str) -> bool {
    let Some(label) = value.strip_prefix("_:") else {
        return false;
    };
    let mut chars = label.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let valid_first = first.is_ascii_alphanumeric() || first == '_';
    valid_first
        && chars
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') || !ch.is_ascii())
}

/// True when `value` is a well-formed language tag per the conservative
/// reading of BCP 47 section 2.2.9 used by the toRDF well-formedness
/// filter: one or more `-`-separated subtags of 1..=8 ASCII alphanumeric
/// characters whose first subtag is alphabetic.
pub fn is_well_formed_language(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut subtags = value.split('-');
    let Some(primary) = subtags.next() else {
        return false;
    };
    if primary.is_empty()
        || primary.len() > 8
        || !primary.bytes().all(|byte| byte.is_ascii_alphabetic())
    {
        return false;
    }
    subtags.all(|subtag| {
        !subtag.is_empty()
            && subtag.len() <= 8
            && subtag.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

struct Reference<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

/// Splits an IRI reference into its RFC 3986 components (Appendix B).
fn split_reference(value: &str) -> Reference<'_> {
    let mut rest = value;

    let mut scheme = None;
    if let Some(colon) = rest.find(':') {
        let candidate = &rest[..colon];
        let mut bytes = candidate.bytes();
        let valid_scheme = bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
        if valid_scheme {
            scheme = Some(candidate);
            rest = &rest[colon + 1..];
        }
    }

    let mut authority = None;
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        authority = Some(&after[..end]);
        rest = &after[end..];
    }

    let mut fragment = None;
    if let Some(hash) = rest.find('#') {
        fragment = Some(&rest[hash + 1..]);
        rest = &rest[..hash];
    }

    let mut query = None;
    if let Some(question) = rest.find('?') {
        query = Some(&rest[question + 1..]);
        rest = &rest[..question];
    }

    Reference {
        scheme,
        authority,
        path: rest,
        query,
        fragment,
    }
}

/// Removes `.` and `..` segments per RFC 3986 Section 5.2.4.
pub fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_string();
    let mut output = String::with_capacity(path.len());

    fn pop_last_segment(output: &mut String) {
        match output.rfind('/') {
            Some(index) => output.truncate(index),
            None => output.clear(),
        }
    }

    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest.to_string();
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest.to_string();
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = format!("/{rest}");
        } else if input == "/." {
            input = "/".to_string();
        } else if let Some(rest) = input.strip_prefix("/../") {
            input = format!("/{rest}");
            pop_last_segment(&mut output);
        } else if input == "/.." {
            input = "/".to_string();
            pop_last_segment(&mut output);
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..]
                .find('/')
                .map_or(input.len(), |index| index + start);
            output.push_str(&input[..end]);
            input = input[end..].to_string();
        }
    }

    output
}

/// Resolves `reference` against `base` per RFC 3986 Section 5.2 (the
/// basic algorithm; no syntax- or scheme-based normalization).
pub fn resolve(base: &str, reference: &str) -> String {
    let r = split_reference(reference);
    let base_ref = split_reference(base);

    let scheme;
    let authority;
    let path;
    let query;

    if let Some(r_scheme) = r.scheme {
        scheme = Some(r_scheme.to_string());
        authority = r.authority.map(str::to_string);
        path = remove_dot_segments(r.path);
        query = r.query.map(str::to_string);
    } else if r.authority.is_some() {
        scheme = base_ref.scheme.map(str::to_string);
        authority = r.authority.map(str::to_string);
        path = remove_dot_segments(r.path);
        query = r.query.map(str::to_string);
    } else if r.path.is_empty() {
        scheme = base_ref.scheme.map(str::to_string);
        authority = base_ref.authority.map(str::to_string);
        path = base_ref.path.to_string();
        query = r.query.or(base_ref.query).map(str::to_string);
    } else {
        scheme = base_ref.scheme.map(str::to_string);
        authority = base_ref.authority.map(str::to_string);
        let merged = if r.path.starts_with('/') {
            r.path.to_string()
        } else if base_ref.authority.is_some() && base_ref.path.is_empty() {
            format!("/{}", r.path)
        } else {
            match base_ref.path.rfind('/') {
                Some(index) => format!("{}{}", &base_ref.path[..=index], r.path),
                None => r.path.to_string(),
            }
        };
        path = remove_dot_segments(&merged);
        query = r.query.map(str::to_string);
    }

    let mut out = String::new();
    if let Some(scheme) = scheme {
        out.push_str(&scheme);
        out.push(':');
    }
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(&authority);
    }
    out.push_str(&path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(&query);
    }
    if let Some(fragment) = r.fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// Resolves a document-relative IRI reference against an optional base;
/// a missing base leaves a relative reference unchanged.
pub fn resolve_against(base: Option<&str>, reference: &str) -> String {
    match base {
        Some(base) => resolve(base, reference),
        None => reference.to_string(),
    }
}
