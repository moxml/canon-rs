# canon-rs

``canon-rs` is the Rust runtime of the [canon](https://github.com/moxml/canon)
contract: canonical forms, canonical SHA-256 digests, and
canonical-equivalence comparison with structured differences for XML, JSON,
YAML, TOML, and HTML, plus the semantic tree diff (INSERT / DELETE / UPDATE /
MOVE operations) — byte-identical to the Ruby `canon` gem — RFC 8949
Section 4.2.1 deterministic CBOR (canonical bytes, digest, equivalence and
diff), W3C RDF Dataset Canonicalization 1.0 (RDFC-1.0) canonical
N-Quads, digest, equivalence and diff for N-Quads datasets, JSON-LD 1.1
expansion to an RDF dataset with RDFC-1.0 canonicalization (offline static
context loader, hazard limits, JSON-LD 1.2 draft compatibility
tracking), CBOR-LD 1.0 encode/decode (W3C CBOR-LD 1.0 Working Draft:
semantic compression, registry dictionaries, URL/XSD/multibase codecs,
offline contexts), plus
multi-document stream canonicalization for YAML multi-document streams
and JSON Lines, plus the agent-payload canonicalization helpers
(`canon_rs::agent_payload`: strict RFC 8785 JCS preimages and digests,
RFC 7638 JWK thumbprints, RFC 7515 JWS signing inputs and deterministic
CBOR claim digests for A2A, MCP/VERNOT, SCITT, x402 and C2PA payloads).
It is a standalone
crate (package `canon-rs`, library `canon_rs`, MSRV 1.85). The per-language
bindings live in their own repositories: [canon](https://github.com/moxml/canon)
(Ruby), [canon-py](https://github.com/moxml/canon-py) (Python, PyPI) and
[canon-ts](https://github.com/moxml/canon-ts) (TypeScript and WASM). The
stable C ABI (`libcanon`) lives in [`canon-c/`](canon-c/README.md).

## API

```rust
use canon_rs::{
    canonical_bytes, canonical_digest, canonical_form, canonical_form_with,
    canonicalize_io, digest_io,
    diff, diff_with_profile, equivalent, equivalent_with_profile,
    ruby_canonical_digest, ruby_canonical_form,
    CanonicalizeOptions, CompareOptions, Format, Profile,
};

// Canonical forms
let xml = canonical_form(Format::Xml, "<r b=\"2\" a=\"1\"/>")?;
assert_eq!(xml, "<r a=\"1\" b=\"2\"></r>");
let xml_comments = canonical_form_with(
    Format::Xml,
    "<r><!-- c --><a/></r>",
    &CanonicalizeOptions::with_comments(),
)?;
assert_eq!(xml_comments, "<r><!-- c --><a></a></r>");

// JSON: RFC 8785 JCS
let json = canonical_form(Format::Json, r#"{ "b": 2, "a": 1 }"#)?;
assert_eq!(json, r#"{"a":1,"b":2}"#);
assert_eq!(canon_rs::jcs_canonicalize(r#"{ "a": 1 }"#)?, r#"{"a":1}"#);

// YAML: Ruby Canon::Formatters::YamlFormatter semantics
let yaml = canonical_form(Format::Yaml, "z: 3\na: 1\n")?;
assert_eq!(yaml, "---\na: 1\nz: 3\n");

// Digests: lowercase SHA-256 hex over the canonical form
let digest = canonical_digest(Format::Xml, "<root/>")?;
let bytes = canonical_bytes(Format::Yaml, "a: 1\n")?;

// Equivalence and structured difference
let eq = equivalent(Format::Xml, "<r><a/></r>", "<r><a></a></r>")?;
let result = diff_with_profile(
    Format::Json,
    r#"{"outer":{"inner":1}}"#,
    r#"{"outer":{"inner":2}}"#,
    Profile::SpecFriendly,
)?;
assert!(!result.is_equivalent());
for difference in result.normative_differences() {
    println!("{} {:?}: {}", difference.path, difference.code, difference.reason);
}
```

### Engines

canon-rs dogfoods the same native engine tier as the Ruby `canon` gem:

* **XML** — `leptris` crate: parsing (`leptris::Document`), inclusive
  C14N 1.1 canonicalization (`leptris::c14n_canonicalize_with_comments`,
  the engine the Ruby gem's default C14N lane rides), exclusive C14N
  (`leptris::c14n_canonicalize_ex`) and exclusive node-set selection
  (`leptris::c14n_canonicalize_nodeset`). The DOM comparator
  reads the leptris document model (element/attribute namespace URIs,
  mixed children, document-level comments/PIs).
* **YAML** — `yeptris` crate for parsing: the yeptris DOM supplies node
  kinds, scalar styles, tags, anchors and aliases; canon-rs applies
  Psych-compatible YAML 1.1 scalar resolution and merge-key (`<<`)
  handling over the raw scalar spans. Canonical YAML *emission* stays on
  canon-rs's Psych-byte-compatible emitter: the yeptris emitter targets
  YAML 1.2 core style, which diverges from Psych's `YAML.dump` bytes
  (e.g. `"08"` double-quoted vs Psych's `'08'`, `--- null` vs `--- `,
  `1e15` vs `1e15`/`1000000000000000.0` float spellings), and canon's
  canonical YAML contract is Psych bytes.
* **JSON** — canon-rs's own RFC 8785 / OSTERA TS 1000 v1.0 JCS parser/serializer.
  The `yeptris::json` value parser is not used for JCS: RFC 8785 requires
  exact number-token preservation, duplicate-key refusal, and
  lone-surrogate refusal, which a generic value model discards. The dual
  conformance vectors (shared byte-for-byte with the Ruby gem) live in
  `tests/fixtures/jcs_vectors/vectors.json` and run in `tests/jcs_vectors.rs`.
* **TOML** — `teptris` crate (libteptris, the TOML 1.1 parser/emitter —
  the same engine the Ruby gem `teptris` binds for `Canon::Toml`):
  parsing into `TomlValue` and the TOML 1.1 permissive grammar. Canonical
  TOML emission, comparison and the canonical digest are canon-rs's own,
  shared byte-for-byte with Ruby `Canon::Toml`.
* **HTML** — the `leptris` crate's HTML engine lane
  (`Document::parse_html`, WHATWG HTML5 parsing — the same default as the
  Ruby gem's `Html::DataModel.engine_html_parse`, implied `<head>` and
  `<body>` included; `Document::parse_html4` remains available for
  documents whose HTML4 shape must be kept). The formatter mirrors
  `Canon::Formatters::HtmlFormatterBase` (attribute sort, whitespace
  normalization with pre/code/textarea/script/style preserved,
  serialization, block-element spacing); adjacent text nodes the engine
  emits are coalesced after the parse, mirroring moxml 0.6.90's
  `HtmlInput.coalesce_document` (WHATWG DOM character insertion keeps
  one Text node per element); XHTML input under `Format::Html`
  takes the XML parse + XML serialization branch (the XML declaration is
  emitted only when the input carried one, and a leading whitespace/BOM
  run ahead of the declaration is trimmed for the strict parse; no such
  branch under `Html4`/`Html5`, matching Ruby). HTML comparison runs the
  XML DOM comparator with HTML defaults and HTML whitespace-sensitivity.

### Format support and Ruby parity

| Format | `canonical_form` | `canonical_digest` | Notes |
| --- | --- | --- | --- |
| `Xml` | Inclusive C14N 1.1 via the `leptris` crate (`with_comments` toggle) | SHA-256 of the C14N form — matches `Canon.digest_xml` | Whitespace-only runs drop only as indentation between elements (canon's own port of Ruby `WhitespacePolicy.prune_ignorable_blanks`: a blank run survives as an element's only child, after a text sibling, or when the element's first kept child is text (libxml2 areBlanks), and `xml:space="preserve"` suspends the drop until `xml:space="default"`). CDATA is escaped as text and its whitespace is literal. Relative namespace URIs are refused with `Error::XmlRelativeNamespaceUri`. |
| `Json` | RFC 8785 / OSTERA TS 1000 v1.0 JCS matching `Canon::Json::JCS` | SHA-256 of the JCS form | UTF-16 code-unit key sort, ECMAScript `Number::toString` serialization (nearest/ties-to-even at 16/17 digits), RFC 8785 §3.2.2.2 escapes, `-0.0` → `0`, duplicate-key / lone-surrogate / `> 2^53` integer / non-finite refusals. |
| `Yaml` | Deterministic key-sorted YAML matching `Canon::Formatters::YamlFormatter` | SHA-256 of the YAML form — matches `Canon.digest_yaml` | Parsed on the `yeptris` DOM; see "Engines" and "Matched YAML subset" below. |
| `Toml` | Canon's deterministic canonical TOML 1.1 form matching Ruby `Canon::Toml` | SHA-256 of the canonical TOML — matches `Canon.toml_canonical_digest` | Parsed on the `teptris` engine; key-sorted `[table]` / `[[array-of-tables]]` sections, normalized surface forms, canonical scalars; see "TOML 1.1 canonical form" below. |
| `String` | — (comparison-only format, matching Ruby Canon's `:string`) | — | Equivalence is exact string equality; `canonical_form` returns `Error::UnsupportedFormat`. |
| `Html` / `Html4` / `Html5` | `Canon::Formatters::HtmlFormatter` semantics on the `leptris` HTML engine (XHTML input under `Html` follows the XML branch) | SHA-256 of the HTML form | Attribute sort, whitespace normalization (whitespace-sensitive: `pre`/`code`/`textarea`/`script`/`style`), block-element spacing. |

CBOR is a binary format and has no `Format` variant: its deterministic
encoding (`cbor_canonical_form`), digest (`cbor_canonical_digest`),
equivalence (`cbor_equivalent`) and diff (`cbor_diff`) are byte-slice
functions on the `canon_rs::cbor` module — see "Deterministic CBOR"
below.

N-Quads is a text format outside the XML/JSON/YAML/HTML `Format` surface
and also has no `Format` variant: RDFC-1.0 canonicalization
(`rdfc_canonicalize`), digest (`rdfc_canonical_digest`), dataset
equivalence (`rdfc_equivalent`) and diff (`rdfc_diff`) are functions on
the `canon_rs::rdfc` module — see "RDF Dataset Canonicalization 1.0
(RDFC-1.0)" below.

JSON-LD 1.1 documents enter the same RDFC-1.0 lane through the
`canon_rs::jsonld` module and three crate-root functions —
`jsonld_canonical_rdf`, `jsonld_canonical_digest`, `jsonld_equivalent` —
see "JSON-LD 1.1 expansion and CBOR-LD 1.0 readiness" below. CBOR-LD 1.0
is a binary format with no `Format` variant: its encode/decode surface is
the `canon_rs::cborld` module and three crate-root functions —
`cborld_encode`, `cborld_decode`, `cborld_decode_json`.

`ruby_canonical_form(format, content)` / `ruby_canonical_digest(format, content)`
expose exact `Canon.format` / `Canon.digest` parity for the three
formatter formats (XML, JSON, YAML).
Note that Ruby's JSON formatter (`JSON.pretty_generate` over key-sorted data)
is distinct from RFC 8785 JCS, so for `Format::Json`,
`canonical_digest(Format::Json, doc)` is the SHA-256 of the JCS form, while
`ruby_canonical_digest(Format::Json, doc)` is the SHA-256 of Ruby's formatted
form (the W5.3 digest stability pin). For XML and YAML both functions agree.

### Streaming (canonical digest and writer)

The streaming lane computes the canonical form and its SHA-256 digest
while the document is read in bounded-size chunks (64 KiB reads), never
holding the document as a whole:

```rust
use canon_rs::{canonicalize_io, digest_io, Format};
use std::fs::File;

// Digest a reader without loading the document:
let digest = digest_io(File::open("doc.xml")?, Format::Xml)?; // == canonical_digest(Format::Xml, whole)

// Stream the canonical bytes into a writer:
let mut out = File::create("doc.c14n.xml")?;
canonicalize_io(File::open("doc.xml")?, &mut out, Format::Xml)?; // == canonical_form(Format::Xml, whole)

// Or drive the chunked state machines directly (the wasm / bindings shape):
let mut stream = canon_rs::DigestStream::new(Format::Json)?;
stream.update(br#"{"b":"#)?;
stream.update(br#"1,"a":2}"#)?;
let digest = stream.finish()?;

let mut stream = canon_rs::CanonicalStream::new(Format::Xml)?;
let mut out = Vec::new();
out.extend(stream.update(b"<r b=\"2\" a=\"1\">")?);
out.extend(stream.finish()?);
assert_eq!(out, b"<r a=\"1\" b=\"2\"></r>");
```

`digest_io(reader, format)` returns the same lowercase SHA-256 hex digest
as `canonical_digest(format, whole)` and `canonicalize_io(reader, writer,
format)` produces the same bytes as `canonical_form(format, whole)`;
`canonicalize_io_with(..., &options)` carries
`CanonicalizeOptions::with_comments()` for XML. `DigestStream` and
`CanonicalStream` are the chunk-fed state machines the I/O helpers are
built on: `new(format)` (plus `CanonicalStream::new_with(format,
&options)`), `update(chunk)` returning the canonical bytes that chunk
completed (empty when none), and `finish()` returning the trailing bytes
/ the digest. After a refusal every later `update` repeats the error and
`finish` returns the original error.

| Format | Streaming lane | Memory | Parity notes |
| --- | --- | --- | --- |
| `Xml` | leptris chunked SAX recorder → inclusive C14N writer (namespace rendering, attribute sort, per-element blank-run classification, `xml:space`, escaping — the in-memory lane's rules) | constant: parser depth + one chunk's events | byte-identical on the conformance corpus outside one ledgered SAX-seam case: `y="&#9;"` arrives expanded as a literal tab and normalizes to a space, where the in-memory parse keeps the reference and C14N re-escapes `&#x9;` (`tab-in-attribute` in `tests/streaming.rs`) |
| `Json` | chunked RFC 8259 tokenizer emitting RFC 8785 JCS (`canonical_form(Format::Json)`) | bounded by the largest object (arrays and scalars stream) | identical bytes and refusals (duplicate keys, lone surrogates, non-finite numbers, `> 2^53` integers, trailing content); the streaming tokenizer enforces the engine's `MAX_DEPTH = 1000` nesting guard (Ruby `Canon::Digest::JsonStream::MAX_DEPTH`) while the in-memory recursive parser has no explicit guard |
| `Yaml` | yeptris chunked event recorder → canon's canonical YAML emitter (key sort, anchors/aliases, merges); top-level sequence items stream, first document only | bounded by one document (the engine steps document-at-a-time) | identical bytes on the conformance corpus |
| `Html` / `Html4` / `Html5` | no streaming lane: the input is read whole and the in-memory canonical form is produced at finish (Ruby `Canon::Digest.digest_io`'s fallback) | whole document | identical |
| `Toml` | no streaming lane: the teptris engine parses a whole document, so the input is read whole and the in-memory canonical form is produced at finish | whole document | identical |
| `String` | refused (`Error::UnsupportedFormat`) | — | — |

The streaming JSON writer emits canon-rs's canonical JSON form (RFC 8785
JCS), the form `canonical_form(Format::Json)` / `canonical_digest(Format::Json)`
produce. Ruby's `Canon::Digest.digest_io(:json)` hashes Ruby's sorted
pretty formatter instead (`ruby_canonical_digest` — the `ruby` lane), so
the identity corpus pins JSON streaming rows in the `jcs` lane.

`scripts/cross_runtime_identity.rb` re-derives the `streaming_digests`
corpus section (`tests/fixtures/conformance.json`) with the released Ruby
canon gem's `Canon::Digest.digest_io` (the `jcs` lane for JSON through
`Canon::Json::JCS.canonicalize`), so a green identity run pins Ruby's
streaming digest to canon-rs's for the XML, YAML and HTML rows.
`tests/streaming_memory.rs` proves the memory bounds: hashing an 8 MiB and
a 32 MiB generated XML document peaks at the same ~0.4 MiB above baseline
(a 2 MiB document's in-memory canonicalization peaks above 2.5 MiB).

#### Wasm face (TypeScript)

The bundle exports the state machines as classes (the chunked feed the
TypeScript bindings use — `Uint8Array` chunks cross the boundary one at
a time):

| Export | Shape |
| --- | --- |
| `DigestStream` | `new DigestStream(format)`, `update(chunk: Uint8Array): void`, `finish(): string` (lowercase SHA-256 hex) |
| `CanonicalStream` | `new CanonicalStream(format)` or `CanonicalStream.with_comments(format)`, `update(chunk: Uint8Array): Uint8Array` (canonical bytes the chunk completed), `finish(): Uint8Array` (the remainder) |
| `cbor_canonical_form(input: Uint8Array): Uint8Array` | RFC 8949 Section 4.2.1 deterministic CBOR encoding |
| `cbor_canonical_digest(input: Uint8Array): string` | SHA-256 hex of the canonical CBOR bytes |
| `cbor_equivalent(first: Uint8Array, second: Uint8Array): boolean` | CBOR data-model equivalence |
| `cbor_diff(first: Uint8Array, second: Uint8Array): string` | CBOR diff as JSON text (`equivalent`, `differences`) |
| `rdfc_canonicalize(input: string): string` | W3C RDFC-1.0 canonical N-Quads |
| `rdfc_canonical_digest(input: string): string` | SHA-256 hex of the canonical N-Quads |
| `rdfc_equivalent(first: string, second: string): boolean` | RDF dataset isomorphism (canonical-form equality) |
| `rdfc_diff(first: string, second: string): string` | Dataset diff as JSON text (`equivalent`, `differences`) |
| `jsonld_canonical_rdf(input: string): string` | JSON-LD 1.1 expansion to RDF, RDFC-1.0 canonical N-Quads (default options; remote contexts refused) |
| `jsonld_canonical_digest(input: string): string` | SHA-256 hex of the canonical N-Quads |
| `jsonld_equivalent(first: string, second: string): boolean` | JSON-LD dataset isomorphism (canonical-form equality) |
| `cborld_encode(document: string, optionsJson: string): Uint8Array` | CBOR-LD 1.0 encode (options JSON: registry entry, offline contexts, type tables; empty = defaults) |
| `cborld_decode(payload: Uint8Array, optionsJson: string): string` | CBOR-LD 1.0 decode to compact JSON-LD text |

YAML is refused in the bundle (`DigestStream` / `CanonicalStream` with
`"yaml"` throw the same `yaml is not available in the wasm bundle` JS
error as every YAML surface); TOML streams through the bundle like the
in-memory lane (the document is buffered until finish); `"string"` is
refused like `canonical_form`.
`finish` consumes the stream: calling `update` or `finish` afterwards
throws a JS error.

The multi-document stream exports are listed under "Multi-document
streams" below (`jsonl_*` work in the bundle; `yaml_multidoc_*` refuse
like every YAML surface).

#### Binding contract (Python)

canon-py wraps the same state machines: `digest_io(file_like, format)`
reads `file_like.read(chunk_size)` in a loop (default 64 KiB, the Ruby
`DEFAULT_CHUNK_SIZE`) through `DigestStream` and returns the lowercase
SHA-256 hex digest; `canonicalize_io(src_file_like, dst_file_like,
format)` writes each chunk's completed bytes and the finish remainder to
`dst` and returns `None`; `digest_file(path, format)` and
`canonicalize_file(src_path, dst_path, format)` are the file-path
wrappers. The contract matches Ruby's `Canon::Digest.digest_io` /
`digest_file` for XML, YAML and HTML; for JSON the streamed bytes are
canon-rs's JCS form (`canonical_digest(Format::Json)`), as above.
Bindings should surface `Error::Io` for reader/writer failures and keep
the typed refusals (relative namespace URI, duplicate key, …) verbatim.

### Multi-document streams (YAML multi-document and JSON Lines)

The `multidoc` module (and the crate-root functions re-exported from it,
moxml/canon#447 / moxml/canon-rs#42) canonicalizes stream containers whose
documents are existing formats: YAML multi-document streams (`---`
separated) and JSON Lines / NDJSON. Every document or record is
canonicalized by the single-document canonicalizer
(`canonical_form(Format::Yaml, …)` / RFC 8785 JCS); the stream canonical
form is the deterministic framing of those canonical documents.

```rust
use canon_rs::{
    jsonl_canonical_digest, jsonl_canonical_form, jsonl_equivalent, jsonl_equivalent_with,
    yaml_multidoc_canonical_form, yaml_multidoc_digests, yaml_multidoc_equivalent,
    JsonlOptions,
};

// YAML multi-document stream: each document canonicalized, concatenated.
let yaml = yaml_multidoc_canonical_form("b: 2\na: 1\n---\nc: 3\n")?;
assert_eq!(yaml, "---\na: 1\nb: 2\n---\nc: 3\n");
let digests = yaml_multidoc_digests("b: 2\na: 1\n---\nc: 3\n")?; // per-document SHA-256
assert_eq!(digests.len(), 2);
assert!(yaml_multidoc_equivalent("a: 1\n---\nb: 2\n", "a: 1\n---\nb: 2\n")?);
assert!(!yaml_multidoc_equivalent("a: 1\n", "a: 1\n---\n")?); // count-aware

// JSON Lines: one JCS canonical JSON per line, each terminated with \n.
let jsonl = jsonl_canonical_form("{\"b\":1,\"a\":2}\n[2, 1]\n")?;
assert_eq!(jsonl, "{\"a\":2,\"b\":1}\n[2,1]\n");
// One-record digest equals the single-document JSON canonical digest.
assert_eq!(
    jsonl_canonical_digest("{\"b\":1,\"a\":2}\n")?,
    canon_rs::canonical_digest(canon_rs::Format::Json, "{\"b\":1,\"a\":2}")?
);
// Order-sensitive by default; sorted-set dataset mode ignores order.
assert!(!jsonl_equivalent("1\n2\n", "2\n1\n")?);
assert!(jsonl_equivalent_with("1\n2\n", "2\n1\n", &JsonlOptions::sorted())?);
# Ok::<(), canon_rs::Error>(())
```

**YAML multi-document streams** (`yaml_multidoc_*`):

* Document boundaries follow Ruby `Psych.parse_stream`: a document-less
  stream (empty, whitespace-only, or comments only) is **zero**
  documents; a bare `---` is one null document (`--- \n`); a trailing
  `---` opens one more null document; `...` document-end markers are
  input syntax only and never appear in the output.
* The canonical stream is the concatenation of each document's
  single-document canonical form (which already starts with `---` and
  ends with `\n`), so a one-document stream is byte-identical to
  `canonical_form(Format::Yaml, input)` and a document-less stream is
  `""`. Re-canonicalizing the output reproduces it.
* `yaml_multidoc_canonical_digest` is the SHA-256 hex of the canonical
  stream bytes; `yaml_multidoc_digests` returns the SHA-256 hex of each
  document's canonical form in stream order (for one document, equal to
  `canonical_digest(Format::Yaml, input)`).
* `yaml_multidoc_equivalent` is **document-count-aware**: true when both
  streams have the same number of documents and each corresponding
  document has the same canonical form. Two documents are never
  equivalent to one, even if the text matches.
* `yaml_multidoc_canonicalize_io(reader, writer)` and
  `yaml_multidoc_digest_io(reader)` run the yeptris chunked event
  recorder in multi-document mode (document-at-a-time: memory bounded by
  one document plus one input chunk), producing the same bytes/digest as
  the in-memory functions.

**JSON Lines / NDJSON** (`jsonl_*`):

* Each line is one RFC 8259 JSON text, canonicalized with RFC 8785 JCS.
  Records are separated by `\n`; `\r\n` is accepted and normalized to
  `\n`; a trailing `\n` terminates the last record rather than opening an
  empty one. A blank (or whitespace-only) line is not a record and is
  refused with `Error::JsonlParse` carrying the 1-based `line`.
* The canonical form is one canonical JSON value per line, each
  terminated with `\n` (`""` for zero records).
* The canonical digest is the SHA-256 hex of the canonical records
  joined by `\n` **without** the final line terminator. A one-record
  stream therefore has the same digest as
  `canonical_digest(Format::Json, record)`, and the digest does not
  depend on whether the input ends with a newline. Zero records hash the
  empty input. `jsonl_digests` returns the per-record SHA-256 hex
  digests (of each canonical record, no newline) in canonical order.
* Order-sensitive by default: record order is significant for the
  canonical form, digest and equivalence. `JsonlOptions::sorted()` (the
  `sorted` argument of the `_with` functions and the wasm/C entry points)
  selects the sorted-set dataset mode: canonical records are sorted
  bytewise before emission/hashing/comparison, so reordered streams are
  equivalent. Duplicate records are preserved (a sorted multiset).
* `jsonl_canonicalize_io[_with](reader, writer, options)` and
  `jsonl_digest_io[_with](reader, options)` read one record at a time:
  order-sensitive mode is bounded by the longest record; sorted mode
  buffers all canonical records to sort them.
* A malformed record is refused with `Error::JsonlParse { line, message }`
  (the underlying JCS refusal message, e.g. duplicate key, `> 2^53`
  integer, lone surrogate, trailing characters, non-UTF-8 bytes).

**Hazard limits** (`canon_rs::multidoc`): `MAX_DOCUMENTS` (1,000,000)
YAML documents (`Error::SizeLimitExceeded` kind `"multidoc_documents"`),
`MAX_RECORDS` (1,000,000) JSON Lines records (`"jsonl_lines"`), and
`MAX_RECORD_BYTES` (64 MiB) per JSON Lines record in the streaming
reader (`"jsonl_record_bytes"`).

**Wasm exports** (snake_case): `yaml_multidoc_canonical_form`,
`yaml_multidoc_canonical_digest`, `yaml_multidoc_digests`,
`yaml_multidoc_equivalent` (all refuse in the bundle, which has no YAML
engine), and `jsonl_canonical_form(input, sorted)`,
`jsonl_canonical_digest(input, sorted)`, `jsonl_digests(input)`,
`jsonl_equivalent(first, second, sorted)`.

**C ABI exports**: `canon_yaml_multidoc_canonical_form`,
`canon_yaml_multidoc_canonical_digest`, `canon_yaml_multidoc_digests`
(JSON array of strings), `canon_yaml_multidoc_equivalent`,
`canon_jsonl_canonical_form(input, len, sorted)`,
`canon_jsonl_canonical_digest(input, len, sorted)`, `canon_jsonl_digests`
(JSON array of strings), `canon_jsonl_equivalent(..., sorted, out)`.

**Cross-runtime identity**: the Ruby gem (moxml/canon#447) adds the
shared `tests/fixtures/conformance.json` multi-document rows; canon-rs
pins the same rules in `tests/multidoc.rs`. The canonical stream rules
above (YAML concatenation, JSONL `\n`-terminated form, and the
newline-free digest) are the parity contract.

### Exclusive C14N and subset canonicalization

`canonicalize_exclusive` / `canonicalize_exclusive_with` implement W3C
Exclusive XML Canonicalization (REC xml-exc-c14n), the Rust port of
`Canon::Xml::ExclusiveC14n.canonicalize`:

```rust
use canon_rs::{canonicalize_exclusive, canonicalize_exclusive_with, ExclusiveC14nOptions};

// Whole document: only visibly utilized namespaces render.
assert_eq!(
    canonicalize_exclusive(r#"<r xmlns:a="urn:a" xmlns:b="urn:b"><a:x/></r>"#)?,
    r#"<r><a:x xmlns:a="urn:a"></a:x></r>"#
);

// InclusiveNamespaces PrefixList (`#default`, bare prefixes, trailing
// `:` spelling) and node-set selection:
let mut options = ExclusiveC14nOptions::default();
options.inclusive_ns_prefixes = vec!["#default".to_string()];
options.xpath = Some(
    r#"<XPath xmlns:x="urn:x">(//. | //@* | //namespace::*)[ancestor-or-self::x:b]</XPath>"#
        .to_string(),
);
let subset = canonicalize_exclusive_with(
    r#"<root xmlns:x="urn:x" xmlns="urn:d"><x:b><x:c/></x:b></root>"#,
    &options,
)?;
```

`canonicalize_subset(xml, xpath, with_comments)` implements C14N 1.1
node-set canonicalization (`Canon::Xml::C14n.canonicalize_subset`): the
XPath path selector (`//b`, `/root/b`, `//item[1]`, `//item[@a='v']`,
`/*`, unions `|`, `.` / `..` / `@attr` steps), the `NodeSetMarker`
marking law (matched nodes and descendants; the root always rides;
an unmatched selection canonicalizes the whole document), simple
inheritable `xml:lang` / `xml:space` attributes, and `xml:base` fixup.

The selection idiom `(//. | //@* | //namespace::*)[predicate]` accepts
`ancestor-or-self::` name tests and the closed predicate grammar of the
W3C Exc-C14N suite (`and`/`or`/`not()`, `self::`/`parent::`/
`ancestor-or-self::`/`namespace::`/`child::` axes, `name()`,
`namespace-uri()`, `string()`, `count()`, `string-length()`,
`position()`, `mod`, unions and comparisons). Refusals match Ruby:
relative namespace URIs raise `Error::XmlRelativeNamespaceUri`;
predicate parse errors and unsupported functions raise `Error::C14n`.

Whole-document exclusive C14N runs on the leptris engine
(`c14n_canonicalize_ex`), and subtree-shaped node sets (element axis
nodes traveling with their element) run on `c14n_canonicalize_nodeset`
with a filter over the marked node set. Selective node sets the
engine's constrained node-set implementation does not express
(namespace-only or attribute-only selections, partial namespace sets —
REC xml-exc-c14n §3.1), the inclusive subset lane (the engine has no
inclusive node-set form), and Ruby's document-level sibling ordering
render through canon-rs's Ruby-parity C14N processor; every row is
pinned byte-for-byte against the Ruby gem in `xml_excl_c14n` and
`xml_c14n_subset` sections of `tests/fixtures/conformance.json`.

### Comparison profiles

`equivalent` / `equivalent_with_profile` / `equivalent_with_options` use the
format's default profile. `diff` / `diff_with_profile` /
`equivalent_with_diff` return a `ComparisonResult` carrying `equivalent` and a
`Vec<Difference>` (`path`, `dimension`, `code`, `reason`, `value_a`, `value_b`,
`normative`).

| `Profile` | XML | JSON / YAML |
| --- | --- | --- |
| `Default` | Ruby XML defaults: strict text/attributes/comments/order, attribute order ignored | Ruby JSON/YAML defaults: key order ignored, exact value equality |
| `Strict` | As default plus attribute order significant | Key order significant |
| `Rendered` | Text normalized, structural whitespace normalized, comments ignored, prefix spelling significant | Rejected with `Error::UnsupportedProfile` |
| `SpecFriendly` | Text/attribute values normalized, structural whitespace and element position ignored, comments and prefix spelling ignored | Key order ignored, exact text |
| `ContentOnly` | Canonicalizes both inputs (C14N) before parsing; otherwise like `SpecFriendly` | Key order ignored, exact text |
| `Html4` | HTML4 profile: normalized attribute values, strict attribute order, element position ignored, comments ignored (HTML; XML maps the same dimension set) | Rejected with `Error::UnsupportedProfile` |
| `Html5` | HTML5 profile: strict attribute values and order, element position ignored, comments ignored (HTML; XML maps the same dimension set) | Rejected with `Error::UnsupportedProfile` |

HTML comparison uses HTML defaults (normalized text and structural
whitespace, attribute order and element position ignored, comments
ignored) with whitespace preserved inside `pre`/`code`/`textarea`/
`script`/`style` subtrees.

XML comparison mirrors Ruby Canon's DOM comparator: in-scope namespace maps are
compared (prefix spellings under `:significant`, declared URI sets under
ignore), attributes compare by expanded `{uri}local` name, whitespace-only text
nodes are excluded (unless `xml:space="preserve"` with strict text content),
element matching uses identity attributes (`id`, `ref`, `name`, `key`,
`class`), then name+namespace positions, then `class`, and `xml:space` is
respected. JSON/YAML compare value trees with Ruby `RubyObjectComparator`
semantics and emit the same difference paths/codes (`missing_hash_key`,
`unequal_hash_key_order`, `unequal_array_lengths`, `unequal_primitives`, …).

### Custom match options and profile definitions

`diff_with_match_options` / `equivalent_with_match_options` take explicit
per-dimension options instead of a preset profile (Ruby Canon's `match:`
hash):

```rust
use canon_rs::{
    equivalent_with_match_options, CommentsBehavior, CustomMatchOptions, Format,
    Profile, XmlMatchOptions,
};

let mut xml = XmlMatchOptions::from_profile(Profile::Default);
xml.comments = CommentsBehavior::Ignore;
let options = CustomMatchOptions::Xml(xml);
assert!(equivalent_with_match_options(
    Format::Xml,
    "<root><!-- a --><x/></root>",
    "<root><!-- b --><x/></root>",
    &options,
)?);
```

`XmlMatchOptions` exposes the XML dimensions (`text_content`,
`attribute_values`, `attribute_order`, `element_position`, `comments`,
`namespace_prefix`, `canonicalize_first`) and `JsonMatchOptions` /
`YamlMatchOptions` expose `key_order`. A named custom profile is a
`ProfileDefinition::new(name, options)`; its `diff` / `equivalent` methods run
the comparison and set `ComparisonResult.profile_definition` to the name. The
wasm face exposes the same options through `diff_options` /
`equivalent_options` (the JSON object carries `profile` and `match`; see
"Wasm bundle").

### Semantic tree diff

`semantic_diff` / `semantic_diff_with_options` implement Ruby canon's second
comparison algorithm (`Canon::TreeDiff`, `diff_algorithm: :semantic`): a
near-linear signature/anchor matcher producing INSERT / DELETE / UPDATE /
MOVE operations and their DiffNodes.

```rust
use canon_rs::{
    semantic_diff, semantic_diff_json, semantic_diff_with_options, Format,
    OperationType, SemanticDiffOptions,
};

let result = semantic_diff(
    Format::Xml,
    "<root><child>old</child></root>",
    "<root><child>new</child></root>",
)?;
assert!(!result.equivalent);
assert_eq!(result.operations[0].kind, OperationType::Update);
assert_eq!(result.differences[0].dimension, "text_content");
assert_eq!(
    result.differences[0].path.as_deref(),
    Some("/root[0]/child[0]/child/text()[0]")
);

// JSON text (the Ruby semantic result shape)
let json = semantic_diff_json(Format::Json, r#"{"a":1}"#, r#"{"a":2}"#)?;

// Keyed matching, hash-identity moves and rename detection (options)
let options = SemanticDiffOptions::default()
    .with_match_by(Format::Xml, "@id")
    .with_move_matching(true)
    .with_rename_detection(true);
let keyed = semantic_diff_with_options(Format::Xml, a, b, &options)?;
```

`SemanticDiffResult` carries:

* `equivalent` — no normative difference;
* `differences` — Ruby `DiffNode` surface: `path` (`PathBuilder` shape),
  `dimension`, `reason`, `normative`, `serialized_before`,
  `serialized_after`, `attributes_before`, `attributes_after`;
* `operations` — the Ruby `Operation` metadata for `insert`, `delete`,
  `update`, `move`, `merge`, `split`, `upgrade`, `downgrade`
  (`SemanticOperation`, `SemanticChanges`, `SemanticNode`);
* `statistics` — Ruby `tree_diff_statistics` keys (`tree1_nodes`,
  `tree2_nodes`, `hash_matches`, `similarity_matches`,
  `propagation_matches`, `total_matches`, `match_ratio_tree1`,
  `match_ratio_tree2`, `phases_executed`) plus canon-rs's extra phase
  counters (`keyed_matches`, `lcs_matches`, `move_matches`,
  `rename_matches`);
* `matches` — the matching pair list (`a`, `b`, `a_label`, `b_label`,
  `TreeNode#xpath` paths).

`SemanticDiffResult::to_json` / `semantic_diff_json` emit
`format`, `algorithm` (`"semantic"`), `profile`, `profile_definition`,
`equivalent`, `summary`, `differences`, `operations`, `statistics`,
`matches`, and `matcher` (the extra phase counters) as compact JSON.

#### Algorithm

The matcher is near-linear rather than a port of the quadratic
three-phase matcher:

1. **Exact anchors (Merkle)** — bottom-up subtree hashes under Ruby's
   `subtrees_match?` equality (label, normalized text equivalence,
   attribute key sequence, ordered children) plus interned path
   signatures. Anchors are indexed by `(signature, subtree hash)` and
   paired at the nearest sibling position (`O(n log n)`); ancestor
   propagation matches parents of exact matches.
2. **Keyed alignment (`match_by`)** — XML/HTML children align by an
   identity attribute (`@id`, `@xml:id`, `@name`, `@key`); JSON/YAML
   mapping entries and array objects align by field path (`id`,
   `metadata.name`). Unmatched keyed children are single
   inserts/deletes; keyed reorders are the elements outside the longest
   increasing subsequence of sibling positions, reported as moves.
3. **Similarity matching** — content-set Jaccard pairing within loose
   signature groups strictly above `similarity_threshold`. Small groups
   run Ruby's scan; large groups use an inverted-index probe (exact:
   any candidate above the threshold shares at least one probed token),
   keeping the phase near-linear where Ruby's group scan is quadratic.
4. **Anchor child alignment (LCS)** — unmatched children of matched
   parents align on subtree-hash anchors via patience-style longest
   increasing subsequence.
5. **Structural propagation** — Ruby's bottom-up parent matching and
   top-down unique-label child matching.
6. **Opt-in move / rename matching** — `move_matching` pairs unmatched
   subtrees with identical hashes across different parents (descendants
   follow their moved parent); `rename_detection` pairs unmatched
   same-parent children with different labels above
   `rename_threshold`.

`hash_matching`, `similarity_matching` and `propagation` switch their
phases off; `max_node_count` (default `100_000`, `0` = unlimited)
mirrors `TreeDiffIntegrator`'s node-count guard and returns
`Error::SizeLimitExceeded`.

#### Ruby parity ledger

The `semantic_diff` corpus section of
`tests/fixtures/conformance.json` is generated from Ruby canon 0.3.149
and re-derived by `scripts/cross_runtime_identity.rb` (operation
streams, DiffNode fields, matching pairs and Ruby statistics). The
deliberate differences:

* `match_by`, `move_matching` and `rename_detection` are canon-rs
  extensions (moxml/canon#443/#450). Ruby 0.3.149 has no keyed matching
  and reports moves and renames as delete+insert; the options default
  to off so the default lane reproduces Ruby's output.
* `hash_matching` / `similarity_matching` / `propagation` actually
  disable their phases in canon-rs. In Ruby 0.3.149 the integrator
  passes `hash_matching:` keys that `UniversalMatcher` ignores, so the
  phases always run.
* `OperationConverterHelpers::PostProcessor.detect_attribute_order_diffs`
  is inert on Ruby's Moxml/Canon engine (it accepts only Nokogiri
  backend nodes); canon-rs has no Nokogiri nodes and does not
  reclassify attribute-order insert/delete pairs.
* Merge/split operation conversion keeps Ruby's `OperationConverter`
  lookup keys (`operation[:nodes]`, `operation[:result]`,
  `operation[:node]`, `operation[:results]`), so converted merge/split
  DiffNodes carry null nodes and the zero-count reason ("merged 0
  nodes" / "split into 0 nodes"); the operation records themselves
  carry the source/target nodes.
* Statistics keep the Ruby keys and semantics; canon-rs's extra phase
  counters are reported separately (`matcher` in JSON). `phases_executed`
  lists only phases canon-rs actually ran.
* HTML semantic diff parses with the full-document WHATWG parser and
  takes `<body>` content as the synthetic `root` (Ruby parses an HTML
  fragment); body-content fragments agree.

#### Binding contract (Python / TypeScript)

Rust is the single implementation: bindings wrap the core, never
re-implement. The wasm face exports:

* `semantic_diff(format, first, second, profile)` — JSON text of the
  semantic result (`format`: `xml`, `json`, `html`, `html4`, `html5`;
  `yaml` is refused in the wasm bundle like every YAML surface);
* `semantic_diff_options(format, first, second, options_json)` — the
  same with a JSON options object: `profile`, `similarity_threshold`,
  `hash_matching`, `similarity_matching`, `propagation`, `match_by`,
  `rename_detection`, `rename_threshold`, `move_matching`,
  `max_node_count`, and `match` (per-dimension XML overrides mirroring
  the corpus rows, e.g. `{"comments":"ignore"}`);
* `semantic_equivalent(format, first, second, profile)` — boolean.

`scripts/wasm-smoke.mjs` drives every `semantic_diff` corpus row through
the bundle. The Python binding mirrors the contract with
`semantic_diff(format, first, second, *, profile="default",
similarity_threshold=0.95, hash_matching=True, similarity_matching=True,
propagation=True, match_by=None, rename_detection=False,
rename_threshold=0.9, move_matching=False)` returning a
`SemanticDiffResult` (`equivalent`, `summary`, `differences`,
`operations`, `statistics`, `matches`, `to_dict()`); the TypeScript
binding mirrors the wasm exports as typed `SemanticDiffResult` /
`SemanticOperation` / `SemanticDifference` / `SemanticStatistics` /
`SemanticMatch` objects with the same JSON field names as
`semantic_diff` (snake_case on the wire, camelCase optional in the TS
wrapper).

### Patch formats

`canon_rs::patch` mirrors Ruby `Canon::Patch`: the standard IETF/W3C patch
formats over canon's canonical data model.

```rust
use canon_rs::patch::{self, GeneratedPatch, PatchOperation, PatchValue};
use canon_rs::Format;

// RFC 6902 JSON Patch (JSON, YAML and TOML)
let patch = patch::generate(r#"{"a":1,"b":2}"#, r#"{"a":1,"b":3}"#, Format::Json)?;
let GeneratedPatch::Operations(ops) = patch else { unreachable!() };
assert_eq!(
    patch::serialize(&ops, false)?,
    r#"[{"op":"replace","path":"/b","value":3}]"#
);
let out = patch::apply(r#"{"a":1,"b":2}"#, r#"[{"op":"replace","path":"/b","value":3}]"#, Format::Json)?;
assert_eq!(out, "{\n  \"a\": 1,\n  \"b\": 3\n}");

// RFC 7396 JSON Merge Patch: apply and diff generation
let merged = patch::merge_patch(r#"{"a":1,"b":2}"#, r#"{"b":null}"#, Format::Json)?;
let merge_diff = patch::merge_generate(r#"{"a":1,"b":2}"#, r#"{"a":1,"c":3}"#, Format::Json)?;

// RFC 5261 XML Patch: <diff> generation and application
let diff = patch::xml::generate("<doc><a>1</a></doc>", "<doc><a>2</a></doc>")?;
assert_eq!(diff, "<diff>\n  <replace sel=\"doc/a/text()[1]\">2</replace>\n</diff>");
let patched = patch::xml::apply("<doc><a>1</a></doc>", &diff)?;
```

`generate` returns [`GeneratedPatch::Operations`] for JSON/YAML/TOML (an
`Array` of `add`/`remove`/`replace`/`move` operations; a re-ordering is
one `move`; values are carried as data and compared by the format's
canonical equality — `1` vs `1.0` is a difference on all three lanes, and
the YAML and TOML lanes never round-trip through JSON) and
[`GeneratedPatch::Xml`] for XML. TOML operations are JSON documents, so a
TOML date-time cannot be carried in one: a patch that would have to emit
a date-time is refused with `Error::PatchUnrepresentable`, while
untouched date-times survive a patch unchanged. `apply` / `apply_ops` / `apply_data` accept the RFC 6902 operation
set (`add`, `remove`, `replace`, `move`, `copy`, `test`, including the
`/-` append token) and return the canonical form of the patched document:
Ruby's sorted pretty JSON, canonical YAML, or C14N 1.1 XML with comments.
`load_ops` / `serialize` parse and emit RFC 6902 JSON Patch text.

XML selectors are RFC 5261 child steps rooted at the document root —
element steps with positional predicates (`a[2]`), `@attr`, `text()[n]`,
`comment()[n]`, `processing-instruction('t')` — with namespace prefixes
declared on `<diff>` and matched by URI. Added and replacement content is
self-contained (inherited namespace declarations are declared on the
fragment root); neighbouring text nodes combine as RFC 5261 §4.3.5
requires.

Errors are typed and carry Ruby's taxonomy: [`Error::PatchError`] names
the failing operation (`message`, plus the operation in JSON spelling when
one is known), [`Error::PatchUnrepresentable`] covers RFC 7396 null
targets and YAML mappings whose keys share a pointer spelling,
[`Error::UnsupportedPatchFormat`] refuses formats without a patch layer,
and the RFC 5261 errors name the selector that matched nothing or more
than one node, an undefined namespace prefix, a node-type mismatch, or an
attempt to remove the document root.

### Structural three-way merge

`canon_rs::merge` (re-exported as the function `canon_rs::merge(...)`)
combines two divergent edits of a common base at the data-model level
(moxml/canon#442, moxml/canon-rs#41, moxml/canon#478). JSON, YAML and
TOML are merged over the canonical data model — RFC 6901 JSON Pointers
and canon's canonical equality per format — so reformatting, key
reordering and other canonical-equivalent differences are never
conflicts. XML and HTML are merged over the element/attribute/text tree
model (the RFC 5261 patch model) with XPath/selector conflict paths —
see below.

```rust
use canon_rs::merge::{self, ConflictReason, MergeOptions};
use canon_rs::Format;

let result = merge::merge(
    Format::Json,
    r#"{"a":1,"b":{"c":2,"d":3}}"#,
    r#"{"a":1,"b":{"c":9,"d":3}}"#,
    r#"{"a":1,"b":{"c":2,"d":4}}"#,
)?;
assert!(result.clean);
assert_eq!(result.merged, r#"{"a":1,"b":{"c":9,"d":4}}"#);

let result = merge::merge(Format::Json, r#"{"a":1}"#, r#"{"a":2}"#, r#"{"a":3}"#)?;
assert!(!result.clean);
assert_eq!(result.conflicts[0].path, "/a");
assert_eq!(result.conflicts[0].reason, ConflictReason::Value);
assert_eq!(result.merged, r#"{"a":2}"#);

// XML: identity-keyed elements, attribute-map merging, selector paths.
let result = merge::merge(
    Format::Xml,
    r#"<doc><item xml:id="a" status="old">1</item><item xml:id="b">2</item></doc>"#,
    r#"<doc><item xml:id="a" status="new">1</item><item xml:id="b">2</item></doc>"#,
    r#"<doc><item xml:id="a" status="old">1</item><item xml:id="b">20</item></doc>"#,
)?;
assert!(result.clean);
assert_eq!(
    result.merged,
    r#"<doc><item status="new" xml:id="a">1</item><item xml:id="b">20</item></doc>"#
);
```

`merge(format, base, ours, theirs)` returns
`MergeResult { merged, conflicts, clean }`. `merged` is always in the
format's canonical form (`canonical_form`): RFC 8785 JCS for JSON,
canonical key-sorted YAML for YAML, C14N 1.1 with comments for XML,
the HTML canonical form for HTML.

Per RFC 6901 pointer (JSON/YAML), values compare by the format's
canonical equality:

* **Identical edits merge once** — ours and theirs agree, including
  identical additions and deletions.
* **One-sided changes apply** — a side that changed a value wins; a
  deletion on one side is accepted when the other side left the value at
  base.
* **Mappings recurse key by key** — non-overlapping key edits compose.
* **Arrays** align by longest common subsequence between base and each
  side and express each side's edits as hunks over base positions.
  Non-overlapping hunks compose (insertions at different positions,
  deletions of distinct elements, edits of different elements).
  Overlapping hunks that produce the same result merge cleanly. An
  overlapping region whose base, ours and theirs results all have the
  same length recurses element-wise, so two sides editing different
  fields of the same record merge cleanly. Inserting strictly inside a
  range the other side replaced, deleting an element the other side
  modified, or inserting different values at the same position conflict.
  Past `ARRAY_MERGE_CELL_BUDGET` (4,000,000 base × side cells) the array
  is treated as one whole-array region: a single-sided whole-array change
  applies, differing whole-array changes conflict.
* **Conflicts** are typed `Conflict { path, base, ours, theirs, reason }`:
  `base`/`ours`/`theirs` are `Option<PatchValue>` (`None` for an absent
  key or deletion) and `reason` is a `ConflictReason` — `Value` (both
  sides changed the pointer differently), `AddAdd` (both added the same
  key with different values), `ModifyDelete` (one side modified, the
  other deleted), or `SequenceOverlap` (overlapping sequence edits; the
  values are the conflicting base/ours/theirs slices).

Conflict resolution policy: a conflicted merge still emits a
deterministic best-effort document — **ours wins at every conflict** (the
`ours` value, including an `ours` deletion, is kept) and every
non-conflicting `theirs` change is applied. Conflicts are ordered by
ascending path (RFC 6901 pointer order for JSON/YAML, selector-path order
for XML/HTML). Detection is symmetric: swapping `ours` and `theirs`
yields the same conflict paths and reasons with the values swapped (and,
when clean, the same merged bytes). Conflicts inside a sequence element
carry the aligned element's position in the base sequence as their index
token; sequence-region conflicts address the sequence itself.

#### XML and HTML merge

The XML/HTML lane runs over the element tree of the RFC 5261 patch model
(moxml/canon-rs#41):

* **Inputs are canonicalized first** — C14N 1.1 with comments for XML,
  the HTML canonical form for HTML — so reformatting, attribute order,
  CDATA/text spelling and entity spelling differences are never changes;
  equality compares expanded names (`{namespace-uri}local`), so
  namespace prefix spelling never conflicts either.
* **Attributes** merge as a map keyed by expanded name: identical edits
  merge once, one-sided edits apply, both sides adding the same
  attribute differently is an `add_add` conflict, modifying while the
  other deletes is `modify_delete`, and other differing changes are a
  `value` conflict.
* **Element children** align by an identity attribute — `xml:id` for
  XML, `id` for HTML, or a caller-supplied attribute through
  `MergeOptions::identity_attribute` (`merge::merge_with_options`) — with
  positional/canonical-subtree alignment for unkeyed nodes (including
  text, comments and processing instructions) and keyed moves. Keyed
  elements merge element-by-element (`add_add` for the same identity
  added by both sides, `modify_delete` for modified-vs-deleted);
  overlapping unkeyed edits with equal lengths recurse positionally, and
  any other overlap is a `sequence_overlap` conflict carrying the
  conflicting base/ours/theirs slices.
* **Conflict paths** use the RFC 5261 selector shape rooted at the
  document: `doc/item[2]/@status`, `doc/a/text()[1]`,
  `doc/comment()[1]`, `processing-instruction('t')[1]`; an element added
  by both sides carries an explicit positional predicate
  (`doc/item[3]`). Conflict values are strings (attribute values, text
  content, serialized nodes) or sequences of them for slice conflicts.
* **Output** is C14N 1.1 with comments for XML (the same product
  `patch::xml::apply` returns — comments and processing instructions
  survive) and the HTML canonical form for HTML (`Format::Html` keeps the
  XHTML lane for XHTML inputs).

```rust
use canon_rs::merge::{self, ConflictReason, MergeOptions};
use canon_rs::Format;

let result = merge::merge(
    Format::Xml,
    r#"<doc><item xml:id="a">1</item><item xml:id="b">2</item></doc>"#,
    r#"<doc><item xml:id="b">2</item><item xml:id="a">1</item></doc>"#,
    r#"<doc><item xml:id="a">10</item><item xml:id="b">2</item></doc>"#,
)?;
assert!(result.clean);
assert_eq!(
    result.merged,
    r#"<doc><item xml:id="b">2</item><item xml:id="a">10</item></doc>"#
);

// A caller-supplied identity attribute.
let options = MergeOptions::with_identity_attribute("id");
let result = merge::merge_with_options(
    Format::Xml,
    r#"<doc><item id="a"/></doc>"#,
    r#"<doc><item id="a" x="1"/></doc>"#,
    r#"<doc><item id="a" x="2"/></doc>"#,
    &options,
)?;
assert!(!result.clean);
assert_eq!(result.conflicts[0].path, "doc/item/@x");
assert_eq!(result.conflicts[0].reason, ConflictReason::AddAdd);
assert_eq!(result.merged, r#"<doc><item id="a" x="1"></item></doc>"#);
```

Refusals: `Format::String` returns `Error::UnsupportedMergeFormat`
(XML and HTML merge; JSON and YAML merge). YAML mappings whose keys share
a pointer spelling return `Error::PatchUnrepresentable` as in the patch
layer. Keyed array alignment for JSON/YAML arrays and conflict-marker
rendering stay follow-ups for the Ruby wrapper.

### Deterministic CBOR (RFC 8949 Section 4.2.1)

CBOR is a binary format, so it is exposed through byte-slice functions
instead of the `&str`-based `Format` surface (`Format` has no `Cbor`
variant; callers pass `&[u8]`):

```rust
use canon_rs::{
    cbor::{self, CborValue},
    cbor_canonical_digest, cbor_canonical_form, cbor_diff, cbor_equivalent,
};

// RFC 8949 Appendix A: {_ "Fun": true, "Amt": -2} (indefinite length,
// unsorted keys) normalizes to the sorted definite-length map.
let input = [0xbf, 0x63, 0x46, 0x75, 0x6e, 0xf5, 0x63, 0x41, 0x6d, 0x74, 0x21, 0xff];
let canonical = cbor_canonical_form(&input)?;
assert_eq!(canonical, [0xa2, 0x63, 0x41, 0x6d, 0x74, 0x21, 0x63, 0x46, 0x75, 0x6e, 0xf5]);

// SHA-256 hex of the canonical bytes.
let digest = cbor_canonical_digest(&input)?;
assert_eq!(digest.len(), 64);

// Equivalence over the decoded data model.
assert!(cbor_equivalent(&input, &canonical)?);

// Structured diff: path, kind, message, value_a, value_b.
let diff = cbor_diff(&[0x01], &[0xf9, 0x3c, 0x00])?; // 1 vs 1.0
assert!(!diff.equivalent);
assert_eq!(diff.differences[0].path, "");

// Parse / deterministic validation / encode.
let value = cbor::parse(&input)?;
assert_eq!(cbor::encode_deterministic(&value)?, canonical);
assert!(cbor::parse_strict(&canonical).is_ok());
assert!(cbor::parse_strict(&input).is_err()); // indefinite-length / unsorted
```

Surface: `cbor::canonical_form` (alias `cbor_canonical_form`),
`cbor::canonical_digest` (`cbor_canonical_digest`), `cbor::equivalent`
(`cbor_equivalent`), `cbor::diff` (`cbor_diff`), `cbor::parse`,
`cbor::parse_strict` and `cbor::encode_deterministic`; the value model is
`cbor::CborValue` and the diff types are `cbor::CborDiffResult`,
`cbor::CborDifference` and `cbor::CborDifferenceKind` (all re-exported at
the crate root). The wasm face exports `cbor_canonical_form`,
`cbor_canonical_digest`, `cbor_equivalent` and `cbor_diff` (JSON text);
the C ABI exports `canon_cbor_canonical_form`, `canon_cbor_canonical_digest`,
`canon_cbor_equivalent` and `canon_cbor_diff`.

**Rules** (RFC 8949 Section 4.2.1, core deterministic encoding):

* **Preferred serialization** — arguments for integers, lengths in major
  types 2 through 5, and tags use the shortest form: `0..=23` in the
  initial byte, then `uint8` / `uint16` / `uint32` / `uint64` only when
  the value does not fit the shorter form.
* **Definite lengths only** — `parse` accepts any well-formed CBOR,
  including indefinite lengths (chunked strings are validated chunk by
  chunk as UTF-8), and `canonical_form` re-encodes it with definite
  lengths (a chunked string becomes one definite-length string; an
  indefinite-length array or map is emitted with its item count).
  `parse_strict` refuses indefinite-length input with
  `Error::CborNotDeterministic`.
* **Map key order** — keys are sorted in the bytewise lexicographic
  order of their deterministic encodings (not length-first): for example
  `100` (`0x1864`) sorts before `-1` (`0x20`). Duplicate keys (identical
  deterministic key bytes, including `0x01` vs `0x1801` and any two NaN
  encodings) are refused with `Error::CborDuplicateKey`.
* **Floating-point** — the shortest of binary16, binary32 and binary64
  that preserves the value bit-for-bit: `0.0` is `0xf9 0000`, `-0.0` is
  `0xf9 8000` (distinct values), infinities are half-precision, every
  NaN is the canonical half-precision quiet NaN `0xf9 7e00`, and values
  such as `1.5` are `0xf9 3e00` while `1.1` needs binary64.
* **Simple values** — `0..=19` in the initial byte (`0xe0..`),
  `false`/`true`/`null`/`undefined` as `0xf4..0xf7`, `32..=255` as
  `0xf8 <byte>`; the reserved range `24..=31` is refused with
  `Error::CborParse`.
* **Text strings** must be valid UTF-8; invalid UTF-8 is refused with
  `Error::CborParse`.
* **Tags** are preserved (tag numbers with the shortest argument
  encoding; deterministic encoding considerations apply to the tagged
  content as well).
* **Hazard limits** — nesting deeper than `cbor::MAX_DEPTH` (128) or
  more than `cbor::MAX_NODES` (1,000,000) data items returns
  `Error::SizeLimitExceeded` with `kind` `"cbor_depth"` /
  `"cbor_nodes"`.

**Equivalence and diff** are defined over the decoded data model: maps
compare key-order-insensitively by canonical key encoding, all NaNs are
equal, `-0.0` and `+0.0` are distinct, integers and floating-point
numbers are different types (so `1` and `1.0` are not equivalent), tags
must match, and arrays are ordered. Two documents are equivalent exactly
when their canonical bytes are identical, so `cbor_equivalent` agrees
with `cbor_canonical_form`. `cbor_diff` walks the common structure and
reports `missing_node` (present only in the first), `extra_node` (present
only in the second), `type_mismatch` and `value_mismatch` with a path
(`""` at the root, `/0` for an array index, `/key` for a text key with
RFC 6901 escaping, `/<diagnostic>` for any other key type).

**Idempotence**: `canonical_form(canonical_form(x)) == canonical_form(x)`
for every valid CBOR `x`; the canonical bytes are accepted by
`parse_strict` and reproduced byte-for-byte by `encode_deterministic`.

Test vectors in `tests/cbor.rs` are transcribed from RFC 8949 Appendix A
(Table 6). The cross-runtime identity corpus carries a `cbor_canonical`
section re-derived from the released Ruby canon gem
(`scripts/cross_runtime_identity.rb`): JSON has no byte strings, so each
row encodes its CBOR bytes explicitly as lowercase hex — `input_hex`,
`canonical_hex`, and `digest` (the SHA-256 hex of the canonical bytes).
Rows cover Appendix A fixed points (integers, text and byte strings,
arrays, maps, floats including `-0.0` and NaN), RFC 8949 Section 4.2.1
map-key ordering boundary cases, a tag, the canonical `f97e00` NaN,
indefinite-length and non-preferred encodings that normalize, and a
non-preferred integer (`1817` -> `17`). `tests/conformance.rs` asserts
the Rust surface against every row.

### Agent-payload canonicalization (JCS, JWS and deterministic CBOR)

`canon_rs::agent_payload` bundles the signing preimages agent-interop
protocols require (moxml/canon#480): strict RFC 8785 JCS preimages and
digests, RFC 7638 SHA-256 JWK thumbprints, RFC 7515 Section 5.1 JWS signing
inputs and RFC 8949 Section 4.2.1 deterministic CBOR digests (wrapping the
`canon_rs::cbor` surface):

```rust
use canon_rs::agent_payload;

let preimage = agent_payload::jcs_preimage(r#"{"url":"https://a.example","name":"A"}"#)?;
assert_eq!(preimage, r#"{"name":"A","url":"https://a.example"}"#);
let digest = agent_payload::digest(r#"{"url":"https://a.example","name":"A"}"#)?;

// Non-I-JSON input is refused: non-finite numbers, lone surrogates,
// duplicate keys, invalid UTF-8 and integers beyond 2^53.
assert!(agent_payload::jcs_preimage_bytes(b"{\"k\":\"\xff\"}").is_err());

let signing_input = agent_payload::jws_signing_input(
    r#"{"alg":"ES256","typ":"JOSE"}"#,
    r#"{"b":1,"a":2}"#,
)?;
assert_eq!(signing_input, "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpPU0UifQ.eyJhIjoyLCJiIjoxfQ");

let thumbprint = agent_payload::jwk_thumbprint(rsa_jwk_json)?;
let cbor_digest = agent_payload::cbor_digest(&claim_bytes)?;
```

Surface: `jcs_preimage`, `jcs_preimage_bytes`, `digest`,
`cbor_canonical_form`, `cbor_digest`, `jws_signing_input`,
`jws_signing_input_bytes`, `jwk_thumbprint`, `jwk_thumbprint_preimage` and
`base64url` (RFC 7515 §2, no padding). The shared conformance corpus is
`tests/fixtures/agent_payload/vectors.json` (byte-identical to the Ruby
canon gem's `spec/fixtures/agent_payload/vectors.json`; see `PROVENANCE.md`
beside it): RFC 8785 vectors and refusals, RFC 7638 thumbprints, synthetic
A2A/VERNOT/x402/SCITT payloads, JWS signing inputs and COSE/C2PA-style
deterministic CBOR claims. `tests/agent_payload.rs` drives every vector;
the Ruby recipes live in canon's
`docs/_references/agent-payload-canonicalization.adoc`.

### Signing preimages (COSE, SCITT, C2PA, Data Integrity, JWS/A2A/PQ)

Three modules add signing preimage and signature-structure helpers with a
pluggable crypto backend (moxml/canon-rs#64, #65, #66). canon owns the
preimage bytes and header validation; cryptography and key management
stay behind the `canon_rs::signing::Backend` trait:

* `canon_rs::signing` — `SignatureAlgorithm` (Ed25519, ECDSA
  `ES256`/`ES384`/`ES512`, `RS256`/`RS384`/`RS512`, `PS256`/`PS384`/`PS512`,
  ML-DSA-44/65/87, SLH-DSA-128/192/256) with COSE and JWS identifier
  mappings, the `Backend` trait (`sign`, `verify`, `public_key`), and
  `TestBackend` — a non-cryptographic deterministic backend for structural
  conformance tests and the wasm/C ABI create/verify round-trips. Its
  "signatures" are a keyed SHA-512 expansion over the algorithm, derived
  key and data; it detects tampering but provides **no security**. Plug a
  real cryptographic backend (software library, HSM, remote signer) for
  production signatures.
* `canon_rs::cose` — COSE_Sign1 (RFC 9052) over RFC 8949 §4.2.1
  deterministic CBOR: `Sig_structure` construction, protected/unprotected
  header validation, `kid` handling, detached payloads, external AAD and
  verification; `cose::c2pa` computes deterministic C2PA 2.2 §10.1 claim
  CBOR, the claim SHA-256 digest and the detached `COSE_Sign1_Tagged`
  `Sig_structure`, and signs/verifies claims; `cose::scitt` builds and
  verifies RFC 9942/9943 Signed Statements and Transparent Statements
  (receipts in the unprotected `receipts` label 394), RFC 9162
  inclusion/consistency proof content (`[tree_size, index, [hash, ...]]`),
  receipt headers and `Sig_structure`s.
* `canon_rs::data_integrity` — W3C Data Integrity 1.1 proof preimages for
  `eddsa-jcs-2022`, `eddsa-rdfc-2022`, the ML-DSA suites
  (`mldsa44/65/87-jcs-2024`, `mldsa44/65/87-rdfc-2024`) and the SLH-DSA
  suites (`slhdsa128/192/256-jcs-2024`, `slhdsa128/192/256-rdfc-2024`):
  canonical proof configuration, transformed document, `hashData`
  preimage, `create_proof` / `verify_proof`, `did:key` Multikey
  decoding and XML Schema `dateTime` validation. The RDFC-1.0
  canonicalizer accepts a digest parameter (`rdfc::RdfcOptions { digest:
  RdfcDigest::Sha384 }` for the SHA-384 suites; SHA-512 likewise).
* `canon_rs::agent_payload` extensions — `jws` (RFC 7515 compact and
  detached signing input over JCS headers and JSON payloads or raw
  octets, protected header base64url encode/decode, sign/verify),
  `agent_card` (A2A Agent Card canonical payload and `AgentCardSignature`
  sign/verify), `signed_receipt` (A2A `signed-receipts/v1` `content_id`,
  signature preimage, sign and verify with `VALID` / `INVALID` /
  `UNVERIFIABLE_KEY` results and `did:web` key resolution), and
  `pq_delegation` (draft-durga-pquip-pqc-agentic-delegation-02 hybrid
  Ed25519 + ML-DSA-65 envelope preimage `PQ-AGENTIC-DELEGATION-V1\0 ||
  JCS(envelope minus signatures)`, composite `shake256:` key identifier,
  sign and five-state verification). `agent_payload::sha3::shake256` is a
  pure-Rust FIPS 202 SHAKE256 (Keccak-f[1600]) used for the composite kid.

```rust
use canon_rs::cose::sign1;

// COSE WG EdDSA vector: ["Signature1", protected, h'', payload].
let preimage = sign1::sig_structure(
    b"This is the content.",
    &[0xa2, 0x01, 0x27, 0x03, 0x00],
    b"",
)?;
let hex: String = preimage.iter().map(|byte| format!("{byte:02x}")).collect();
assert_eq!(
    hex,
    "846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e"
);
```

Wasm exports: `cose_sig_structure`, `cose_protected_header_encode`,
`cose_sign1_create`, `cose_sign1_verify`, `cose_sign1_verify_detached`,
`c2pa_claim_cbor`, `c2pa_claim_digest`, `c2pa_sig_structure`,
`c2pa_sign_claim`, `c2pa_verify_claim`, `scitt_inclusion_proof_content`,
`scitt_consistency_proof_content`,
`scitt_signed_statement_sig_structure`, `scitt_signed_statement`,
`scitt_verify_signed_statement`, `scitt_verify_signed_statement_detached`,
`scitt_inclusion_receipt_sig_structure`,
`scitt_consistency_receipt_sig_structure`, `scitt_inclusion_receipt`,
`scitt_consistency_receipt`, `scitt_verify_receipt`,
`scitt_verify_receipt_detached`, `data_integrity_proof_configuration`,
`data_integrity_transformed_document`, `data_integrity_hash_data`,
`data_integrity_hash_data_hex`, `data_integrity_create_proof`,
`data_integrity_verify_proof`, `jws_encode_protected_header`,
`jws_decode_protected_header`, `jws_signing_input`,
`jws_signing_input_bytes`, `jws_sign`, `jws_sign_bytes`, `jws_verify`,
`jws_verify_bytes`, `agent_card_canonical_payload`, `agent_card_sign`,
`agent_card_verify`, `signed_receipt_content_id`,
`signed_receipt_signature_preimage`, `signed_receipt_sign`,
`signed_receipt_verify`, `pq_delegation_canonical_bytes`,
`pq_delegation_preimage`, `pq_delegation_preimage_hex`,
`pq_delegation_composite_kid`, `pq_delegation_sign`,
`pq_delegation_verify`. The C ABI exposes the same functions under the
`canon_` prefix (`canon_cose_*`, `canon_c2pa_*`, `canon_scitt_*`,
`canon_data_integrity_*`, `canon_jws_*`, `canon_agent_card_*`,
`canon_signed_receipt_*`, `canon_pq_delegation_*`).

Tests and interop fixtures: `tests/cose.rs` (COSE WG EdDSA/ES256 vectors,
RFC 8152 Appendix C, SCITT/C2PA independent vectors, RFC 9162 proofs,
tamper rejection), `tests/data_integrity.rs` (W3C eddsa-jcs/rdfc vectors,
six quantum JCS/RDFC vectors including the SHA-384 RDFC-1.0 test075
vector, all 14 suite preimages and multikey decoding),
`tests/agent_payload_signing.rs` (JWS shared vectors, A2A signed-receipt
17 core + 4 interop vectors, the published seal vector, all 12 PQ
delegation draft vectors) and `tests/rdfc.rs` (digest
parameterization). Fixtures are copied from the Ruby canon gem
(`tests/fixtures/cose`, `tests/fixtures/data_integrity`,
`tests/fixtures/agent_payload/a2a`, `tests/fixtures/agent_payload/durga`;
see the `PROVENANCE.md` files beside them).

### RDF Dataset Canonicalization 1.0 (RDFC-1.0)

[RDF Dataset Canonicalization 1.0](https://www.w3.org/TR/rdf-canon/)
(W3C Recommendation, 2024; formerly URDNA2015) defines a canonical form
for RDF datasets: N-Quads with deterministically relabeled blank nodes
(`_:c14n0`, `_:c14n1`, ...), sorted into code point order. N-Quads has no
`Format` variant; the surface is the `canon_rs::rdfc` module and four
crate-root functions:

```rust
use canon_rs::rdfc::{self, Dataset, NQuads, RdfcOptions};
use canon_rs::{
    rdfc_canonical_digest, rdfc_canonicalize, rdfc_diff, rdfc_equivalent,
};

// W3C RDFC-1.0 Recommendation, Section 4.4.2 Example 2 (unique hashes):
// _:e0 and _:e1 have distinct first-degree hashes, so e0 -> c14n0 and
// e1 -> c14n1.
let input = "\
<http://example.com/#p> <http://example.com/#q> _:e0 .
<http://example.com/#p> <http://example.com/#r> _:e1 .
_:e0 <http://example.com/#s> <http://example.com/#u> .
_:e1 <http://example.com/#t> <http://example.com/#u> .
";
let canonical = rdfc_canonicalize(input)?;
assert_eq!(
    canonical,
    "\
<http://example.com/#p> <http://example.com/#q> _:c14n0 .
<http://example.com/#p> <http://example.com/#r> _:c14n1 .
_:c14n0 <http://example.com/#s> <http://example.com/#u> .
_:c14n1 <http://example.com/#t> <http://example.com/#u> .
"
);

// SHA-256 hex of the canonical N-Quads bytes.
let digest = rdfc_canonical_digest(input)?;
assert_eq!(digest.len(), 64);

// Dataset isomorphism: blank node labels are arbitrary.
let renamed = "\
_:x <http://example.com/#s> <http://example.com/#u> .
_:y <http://example.com/#t> <http://example.com/#u> .
<http://example.com/#p> <http://example.com/#r> _:y .
<http://example.com/#p> <http://example.com/#q> _:x .
";
assert!(rdfc_equivalent(input, renamed)?);
assert_eq!(rdfc_canonicalize(renamed)?, canonical);

// Structured diff by graph/statement over the canonical datasets.
let diff = rdfc_diff("<urn:s> <urn:p> \"a\" .\n", "<urn:s> <urn:p> \"b\" .\n")?;
assert!(!diff.equivalent);
assert_eq!(diff.differences[0].kind.as_str(), "missing_quad");
assert_eq!(diff.differences[0].statement, "<urn:s> <urn:p> \"a\" .");

// Issued identifiers map (input label -> canonical label).
let result = rdfc::canonicalize_with_identifiers(input, &RdfcOptions::default())?;
assert_eq!(result.issued_identifiers.get("e0").map(String::as_str), Some("c14n0"));

// Strict parser / dataset types.
let dataset: Dataset = NQuads::parse(input)?;
assert_eq!(dataset.len(), 4);
```

Surface: `rdfc::canonicalize` (alias `rdfc_canonicalize`),
`rdfc::canonicalize_with`, `rdfc::canonicalize_with_identifiers`,
`rdfc::canonical_digest` (`rdfc_canonical_digest`), `rdfc::equivalent`
(`rdfc_equivalent`), `rdfc::diff` (`rdfc_diff`), `rdfc::NQuads`,
`rdfc::Dataset`, `rdfc::Quad`, `rdfc::Term`, `rdfc::Literal`,
`rdfc::RdfcOptions`, `rdfc::RdfcCanonicalization`,
`rdfc::RdfcDiffResult`, `rdfc::RdfcDifference` and
`rdfc::RdfcDifferenceKind` (the options and diff types are re-exported at
the crate root). The wasm face exports `rdfc_canonicalize`,
`rdfc_canonical_digest`, `rdfc_equivalent` and `rdfc_diff` (JSON text);
the C ABI exports `canon_rdfc_canonicalize`, `canon_rdfc_canonical_digest`,
`canon_rdfc_equivalent` and `canon_rdfc_diff`.

**Algorithm** (RDFC-1.0 Section 4, SHA-256):

* **Canonicalization state** — the blank node to quads map (each blank
  node's mention set) and the canonical issuer (prefix `c14n`).
* **First-degree hashes** (Section 4.6) — each mention set is serialized
  in canonical N-Quads form with the reference node replaced by `_:a` and
  every other blank node by `_:z`, sorted into code point order,
  concatenated and hashed.
* **Unique first-degree hashes** — blank nodes with a unique hash receive
  canonical identifiers in code point order of the hash.
* **N-degree refinement** (Section 4.8) — for each shared first-degree
  hash, related hashes (Section 4.7: position, predicate and the
  canonical, temporary or first-degree identifier) group the related
  blank nodes; every permutation of each related group is explored with
  a temporary issuer (prefix `b`), recursing into newly reached nodes,
  keeping the shortest then code point least gossip path. Results are
  sorted by N-degree hash and their temporary issuers are composed into
  the canonical issuer.
* **Serialization** (Section 5, Appendix A) — relabel the dataset,
  serialize each quad in canonical N-Quads form (`ECHAR` for
  `BS HT LF FF CR " \`, uppercase `UCHAR` for `U+0000..=U+0007`,
  `U+000B`, `U+000E..=U+001F`, `U+007F`, `U+FFFE`/`U+FFFF`; native
  characters elsewhere; `xsd:string` datatype omitted; `IRIREF`
  forbidden characters as `UCHAR`), sort the statements into code point
  order and concatenate (each ends with ` .\n`).

**Strict N-Quads parser**: IRIs (`<...>`, absolute scheme required),
literals with `ECHAR`/`UCHAR` escapes and optional `@langtag` (datatype
`rdf:langString`) or `^^<datatype>` (default `xsd:string`), blank node
labels per the Turtle `BLANK_NODE_LABEL` productions, optional graph
label, `#` comments, `LF`/`CR`/`CRLF` line endings, one statement per
line. Identical quads are deduplicated (RDF datasets are sets; a plain
literal and an explicit `xsd:string` literal are the same term, as are
escaped and native spellings). Malformed input returns
`Error::NQuadsParse` with a line and column.

**Scope**: literal lexical forms are preserved exactly (RDF 1.1 literal
term equality is lexical, so `"01"^^xsd:integer` and `"1"^^xsd:integer`
are distinct); IRIs and datatypes are untouched; language tags are
preserved as written (RDFC-1.0 leaves `xx-YY` vs `xx-yy` case folding to
the user community). Out of scope: alternative hash algorithms (the W3C
`test075` is marked `SHA384` and is skipped), generalized RDF and
RDF-star triple terms. JSON-LD 1.1 expansion to an RDF dataset is the
[`jsonld`](#jsonld-11-expansion-and-cbor-ld-10-readiness) module.

**Equivalence and diff**: two datasets are equivalent exactly when their
canonical N-Quads are identical, so `rdfc_equivalent` agrees with
`rdfc_canonicalize`. `rdfc_diff` compares the canonical datasets
statement by statement and reports `missing_quad` (only in the first) and
`extra_quad` (only in the second) with `graph` (`""` for the default
graph, otherwise the canonical graph term), `statement` (the canonical
N-Quads statement without the trailing newline) and `message`, sorted by
`(graph, statement)`.

**Hazard limits**: more than `rdfc::MAX_QUADS` (1,000,000) distinct quads
→ `Error::SizeLimitExceeded` (`kind: "rdfc_quads"`); Hash N-Degree Quads
recursion deeper than `rdfc::MAX_RECURSION_DEPTH` (512) →
`Error::SizeLimitExceeded` (`kind: "rdfc_depth"`); the number of Hash
N-Degree Quads calls is capped (dataset poisoning defense, Section 7.1)
at the cube of the number of blank nodes sharing a first-degree hash by
default (`RdfcOptions::max_deep_iterations`, the W3C suite's "high"
complexity tier, rdf-canonize's `maxWorkFactor = 3`) → `Error::Rdfc`.
The W3C poison-clique negative test is refused; all 63 SHA-256 eval
tests, 20 issued-identifiers-map tests and the spec examples pass.

**Idempotence**: `canonicalize(canonicalize(x)) == canonicalize(x)` for
every valid N-Quads document `x`, and `equivalent(a, b)` implies
`canonicalize(a) == canonicalize(b)`.

Test vectors: `tests/rdfc.rs` drives the vendored W3C RDFC-1.0 test suite
in `tests/fixtures/rdfc10/` (upstream `w3c/rdf-canon` commit
`5ffaaa13c0e19a2a2f9e60d0ecd9efaf3edab633`, see `PROVENANCE.txt` and
`LICENCE.md`), plus the informative examples of the specification. The
cross-runtime identity corpus carries an `rdfc_canonical` section
re-derived from the released Ruby canon gem
(`scripts/cross_runtime_identity.rb`): rows carry UTF-8 N-Quads `input`,
canonical N-Quads `canonical` and the SHA-256 hex `digest` of the
canonical bytes, drawn from the vendored W3C suite (blank-node
relabeling, diamond, double circle, N-degree, `@list`, named graphs,
sorted output, duplicate removal) plus canonical-N-Quads literal and
IRI escaping examples. The W3C poison-clique negative test (`test074`)
is an `error: true` row both runtimes must refuse. `tests/conformance.rs`
asserts the Rust surface against every row.

### TOML 1.1 canonical form

TOML is the configuration format of the Rust/Python/JS ecosystems and a
genuine canonicalization problem: the same data has many surface forms —
dotted keys vs `[table]` headers, inline tables vs standard tables,
literal vs basic strings, integer/float lexical forms. `Format::Toml`
parses TOML 1.1 through the `teptris` crate (the same engine the Ruby
`teptris` gem binds for `Canon::Toml`) and emits canon's deterministic
canonical TOML form (the full specification is
`docs/_references/toml-canonical-form.adoc` in the Ruby canon
repository):

* every table's keys sort in Unicode code point order;
* table-valued members are `[dotted.path]` sections (an empty table
  included); non-empty arrays whose every element is a table are
  `[[array-of-tables]]` sections; every other member is a `key = value`
  line; tables inside arrays and inline tables are written inline
  (`{k = v}`, keys sorted);
* sections are separated by one blank line; the document ends with
  exactly one newline; the empty document is the empty string;
* keys are bare when they match `[A-Za-z0-9_-]+`, otherwise basic
  strings;
* strings are basic strings with canonical escapes (`\b \t \n \f \r \"
  \\`, other C0 controls and U+007F as uppercase `\uXXXX`);
* integers are decimal; floats use ECMAScript `Number::toString` (the
  RFC 8785 JCS rule) with `.0` appended when the spelling has no
  fraction or exponent; `nan`, `inf`, `-inf` for non-finite values;
  `-0.0` normalizes to `0.0`;
* date-times use uppercase `T`, always-present seconds, fractional
  seconds trimmed of trailing zeros and `Z` for a zero offset.

Comments and source formatting are discarded, and the canonical form uses
only TOML 1.0-compatible syntax, so it is portable to every TOML 1.0
parser (TOML 1.1 `\e`/`\xNN` escapes, optional seconds and
newline/trailing-comma inline tables all normalize). Two documents are
equivalent exactly when their canonical forms are equal: tables compare
key-order-insensitively, arrays positionally, integers and floats are
different types, all NaNs are equal, and date-times compare by kind and
fields (`Z` equals `+00:00`; an instant written in two different offsets
is two different values). `diff` reports the generic canon diff codes
(`missing_hash_key`, `unequal_hash_key_order` under the strict profile,
`unequal_types`, `unequal_primitives`, `unequal_array_lengths`) over
data-model paths (`outer.inner`, `items[1]`, `(key order)`).

```rust
use canon_rs::{canonical_form, toml_diff, toml_equivalent, Format};

let input = "b = 2\na = 1\n[t]\ny = 'v'\nx = 0x10\n";
let canonical = canonical_form(Format::Toml, input)?;
assert_eq!(canonical, "a = 1\nb = 2\n\n[t]\nx = 16\ny = \"v\"\n");

// Surface forms of the same data compare equivalent.
assert!(toml_equivalent("a = {b = 1}\n", "[a]\nb = 1\n")?);

// Structured diff over the data model.
let result = toml_diff("a = 1\n", "a = \"one\"\n")?;
assert_eq!(result.differences[0].path, "a");
assert_eq!(result.differences[0].code, canon_rs::DiffCode::UnequalTypes);
```

Surface: `Format::Toml` (canonical form, digest, `equivalent`, `diff`,
streaming digest, `patch`, `merge`, semantic tree diff) and the
`canon_rs::toml` module (`parse`, `canonical_form`, `value_text`,
`TomlValue`, `TomlDatetime`) plus the crate-root `parse_toml`,
`toml_canonical_form`, `toml_canonical_digest`, `toml_equivalent` and
`toml_diff` shorthands. Hazard limits: nesting beyond
`toml::MAX_DEPTH` (512, the engine's parse limit) is refused with
`SizeLimitExceeded` (`toml_depth`), and documents past
`toml::MAX_NODES` (1,000,000) values with `toml_nodes`. The wasm bundle
carries the TOML engine through teptris 0.4.14's freestanding `wasm`
feature (compiled into the module beside leptris/wasm). The wasm32-wasip1
build (`canon-wasi`, no `wasm` feature) links no TOML engine and refuses
`Format::Toml` with `Error::UnsupportedFormat`. The TOML lane has no
incremental streaming parser: `digest_io` / `canonicalize_io` buffer the
document and canonicalize at finish (as HTML).
### JSON-LD 1.1 expansion and CBOR-LD 1.0 readiness

The `canon_rs::jsonld` module expands JSON-LD 1.1 documents to an RDF
dataset and canonicalizes the result under RDFC-1.0. JSON-LD has no
`Format` variant; the surface is the `canon_rs::jsonld` module and three
crate-root functions:

```rust
use std::collections::BTreeMap;
use canon_rs::jsonld::{self, cbor_ld, JsonLdOptions, RdfDirection};
use canon_rs::{jsonld_canonical_digest, jsonld_canonical_rdf, jsonld_equivalent};

let doc = r#"{
    "@context": {"ex": "http://example.org/"},
    "@id": "http://example.org/a",
    "ex:name": "Alice"
}"#;

// RDFC-1.0 canonical N-Quads of the expanded dataset.
let canonical = jsonld_canonical_rdf(doc)?;
assert_eq!(
    canonical,
    "<http://example.org/a> <http://example.org/name> \"Alice\" .\n"
);

// SHA-256 hex of the canonical N-Quads bytes.
let digest = jsonld_canonical_digest(doc)?;
assert_eq!(
    digest,
    "25004c257c0e7f52a66392c785deafc1d8e8826dfda0cc3796df1bce05b6cf00"
);

// Dataset equivalence: blank node labels and property order do not matter.
let reordered = r#"{"@id":"http://example.org/a","@context":{"ex":"http://example.org/"},"ex:name":"Alice"}"#;
assert!(jsonld_equivalent(doc, reordered)?);

// The expanded dataset of quads.
let dataset = jsonld::expand(doc)?;
assert_eq!(dataset.quads.len(), 1);

// Offline static context loader (no network access by default).
let remote = r#"{"@context":"https://example.org/ctx.jsonld","@id":"http://example.org/a","name":"Alice"}"#;
let mut contexts = BTreeMap::new();
contexts.insert(
    "https://example.org/ctx.jsonld".to_string(),
    r#"{"@context":{"name":"http://example.org/name"}}"#.to_string(),
);
let options = JsonLdOptions { contexts, ..JsonLdOptions::default() };
let canonical = jsonld::canonical_rdf_with(remote, &options)?;
assert!(jsonld::canonical_rdf(remote).is_err()); // refused: no loader

// Direction output modes.
let directed = r#"{"http://example.org/label":{"@value":"no language","@direction":"rtl"}}"#;
let options = JsonLdOptions {
    rdf_direction: RdfDirection::I18nDatatype,
    ..JsonLdOptions::default()
};
assert!(jsonld::canonical_rdf_with(directed, &options)?.contains("i18n#_rtl"));

// CBOR-LD 1.0 hooks delegate to canon_rs::cborld (published registry).
assert!(cbor_ld::available());
let payload = cbor_ld::encode("{\"a\":1}")?;
assert_eq!(cbor_ld::decode(&payload)?, "{\"a\":1}");
```

Surface: `jsonld::expand` / `expand_with` / `expand_with_loader` (the
`rdfc::Dataset`), `jsonld::canonical_rdf` / `canonical_rdf_with` /
`canonical_rdf_with_loader`, `jsonld::canonical_digest` / `canonical_digest_with`
/ `canonical_digest_with_loader`, `jsonld::equivalent` / `equivalent_with` /
`equivalent_with_loader`, `jsonld::JsonLdOptions`, `jsonld::RdfDirection`,
`jsonld::MAX_DEPTH`, `jsonld::MAX_NODES`, `jsonld::MAX_QUADS`,
`jsonld::MAX_CONTEXT_DEPTH` and `jsonld::cbor_ld` (`SPEC_STATUS`,
`available`, `decode`, `encode`). The wasm face exports
`jsonld_canonical_rdf`, `jsonld_canonical_digest` and `jsonld_equivalent`;
the C ABI exports `canon_jsonld_canonical_rdf`,
`canon_jsonld_canonical_digest` and `canon_jsonld_equivalent`. The
CBOR-LD 1.0 surface (`canon_rs::cborld`) is described below.

**Supported surface** — W3C JSON-LD 1.1 Processing Algorithms and API
Expansion Algorithm (Section 5.1) and Deserialize JSON-LD to RDF
Algorithm (Section 8.1): `@context` processing (`@base`, `@vocab`,
`@language`, `@direction`, `@version`, `@import`, `@propagate`,
`@protected`); term definitions (`@id`, `@type` including `@json`/`@id`/
`@vocab`/`@none`, `@reverse`, `@container` with `@list`/`@set`/`@index`/
`@language`/`@id`/`@type`/`@graph` and legal combinations, `@index`
property-valued indexes, `@language`, `@direction`, `@nest`, `@prefix`,
scoped contexts); `@id`/`@type`/`@value`/`@graph`/`@list`/`@set`/
`@reverse`/`@included`/`@nest`; top-level `@graph` unwrapping; named
graphs; list-to-RDF (`rdf:first`/`rdf:rest`/`rdf:nil`); native values in
canonical XSD lexical form (Section 8.6: `1.0` -> `"1"^^xsd:integer`,
`5.3` -> `"5.3E0"^^xsd:double`, `1e21` -> `"1.0E21"^^xsd:double`, zero
`0.0E0`); `@json` literals in RFC 8785 JCS canonical form;
`i18n-datatype` and `compound-literal` `@direction` output; the toRDF
well-formedness filter; deterministic blank node labels (`_:b0`,
`_:b1`, ... then RDFC-1.0 `_:c14n0`, `_:c14n1`, ...).

**Offline context loader** — remote contexts (`@context` URL strings and
`@import`) are never fetched over the network. They are resolved against
the document base URL and looked up in `JsonLdOptions::contexts` (URL ->
context document JSON text with a top-level `@context`); a miss returns
`Error::JsonLdRemoteContext` ("remote context refused"). An explicit
resolver closure can be supplied through the `*_with_loader` functions.

**Hazard limits** — `jsonld::MAX_DEPTH` (128, `kind: "jsonld_depth"`),
`jsonld::MAX_NODES` (1,000,000, `kind: "jsonld_nodes"`),
`jsonld::MAX_QUADS` (1,000,000, `kind: "jsonld_quads"`) and
`jsonld::MAX_CONTEXT_DEPTH` (16 remote-context chaining depth, the
specification's context-overflow guard, `kind: "jsonld_context_depth"`),
each configurable per call on `JsonLdOptions`.

**CBOR-LD 1.0** — `canon_rs::cborld` implements the W3C CBOR-LD 1.0
Working Draft (Editor's Draft 2026-12-29, `w3c/cbor-ld`
`df52dbaa5ff8be0c5d76c2caad139fded1be0397`), the Rust port of Ruby
`Canon::Cborld` (moxml/canon#528):

```rust
use canon_rs::cborld::{self, CborldOptions, RegistryEntry};

let options = CborldOptions::default()
    .with_registry_entry_id(1) // published "Compressed CBOR-LD" entry
    .with_context(
        "https://example.org/ctx",
        r#"{"@context":{"name":"http://schema.org/name"}}"#,
    );
let doc = r#"{"@context":"https://example.org/ctx","name":"Alice"}"#;
let payload = cborld::encode(doc, &options)?;
assert_eq!(&payload[..5], &[0xd9, 0xcb, 0x1d, 0x82, 0x01]); // tag 51997 + [id, doc]
let json = cborld::decode_json(&payload, &options)?;
assert!(json.contains("Alice"));
```

A payload is CBOR tag 51997 (`0xCB1D`) whose content is
`[registry_entry_id, document]`, encoded in RFC 8949 Section 4.2.1
deterministic CBOR; the decoder accepts any well-formed CBOR with that
tag. The default processing model enables semantic compression
(context-derived term identifiers) and the `url` (http/https,
`urn:uuid:`, `data:`, base58btc `did:key:`/`did:v1:nym:`), `xsd-date`,
`xsd-date-time` and `multibase` (`z`/`u`/`M`) codecs; registry
dictionaries compress context URLs, URLs, typed values and `none`-typed
values, with codes written as big-endian bytes. The published registry
snapshot (entries 0, 1, 100, 10001-10003, 31000000, 31000001, 32000000)
is bundled in `cborld::Registry::default()`; callers may supply their own
`RegistryEntry` / `Registry` or `CborldOptions::type_tables`
(`callerProvidedTable`). `cborld_encode` / `cborld_decode` /
`cborld_decode_json` are the crate-root aliases; the wasm face exports
`cborld_encode` and `cborld_decode` (the options JSON object carries
`registry_entry`, `registry_entry_id`, `registry`, `contexts` and
`type_tables`); the C ABI exports `canon_cborld_encode` and
`canon_cborld_decode`.

**CBOR-LD offline contexts and limits** — remote contexts (`@context`
URLs and `@import`) resolve only through `CborldOptions::contexts` (URL ->
context document JSON text with a top-level `@context`) or an explicit
resolver closure (`encode_with_loader` / `decode_with_loader`); a miss is
refused with `Error::CborLd` (`ERR_REMOTE_CONTEXT_REFUSED`). No network
access happens. Hazards: CBOR `MAX_DEPTH` (128) / `MAX_NODES` (1,000,000),
conversion depth (`cborld_depth`), and remote-context chaining
(`MAX_CONTEXT_DEPTH`, 16, `cborld_context_depth`). Errors are
`Error::CborLd { code, message }` with the specification/`Canon::Cborld`
codes (`ERR_NON_CBOR_LD_TAG`, `ERR_INVALID_PAYLOAD_STRUCTURE`,
`ERR_UNKNOWN_REGISTRY_ENTRY`, `ERR_UNSUPPORTED_CODEC`, ...). Vectors:
`tests/cborld.rs` drives all eight strategy combinations of the
specification's ticket example byte-for-byte plus the published registry
YAML snapshot (`tests/fixtures/cborld/`, provenance in `PROVENANCE.md`).
The `jsonld::cbor_ld` hooks (`available`, `encode`, `decode`) delegate to
`cborld` with default options; a decoded JSON-LD document enters
`jsonld::canonical_rdf` unchanged.

**Out of scope** — the JSON-LD 1.0 processing mode (`processingMode:
json-ld-1.0`), framing, generalized RDF (blank node predicates are
dropped, the 1.1 default), network document loading, compaction and
flattening.

Test vectors: `tests/jsonld.rs` drives the vendored W3C JSON-LD 1.1
`toRdf` suite subset in `tests/fixtures/jsonld/` (upstream
`w3c/json-ld-api` commit `fd4f7eb41f679fb73a54923143c473c3a1d06093`, 78
tests, `PROVENANCE.md` and `LICENSE.md` alongside), the `@json` example
of the specification, fixed SHA-256 digests of canonical N-Quads strings,
and the loader, limit and refusal contracts. The optional
`tests/jsonld_w3c.rs` full-suite runner (`CANON_JSONLD_W3C_TESTS=<tests
dir>`) passes all 433 in-scope W3C `toRdf` evaluation tests (340
positive, 93 negative; 35 excluded as syntax-only, JSON-LD 1.0
processing mode or generalized RDF).

**JSON-LD 1.2 draft tracking** — the W3C JSON-LD 1.2 drafts (targeted
Q4 2027, backward compatible with 1.1) are tracked against the open
`w3c/json-ld-api` draft test PRs (moxml/canon-rs#68). The vendored
delta subset in `tests/fixtures/jsonld12/` (8 `toRdf` rows, provenance
and ledger in `PROVENANCE.md`) is driven by `tests/jsonld12.rs`:

* 4 rows pass: `#t0135` (the 1.2 clarification that `"@container":
  null` is equivalent to no container mapping, implemented in context
  processing), plus the 1.1 erratum rows `#tc039`, `#tc040` (PR #720)
  and `#tpr44` (PR #721), which pass as shipped.
* 4 rows are ledgered: `#t0200`-`#t0203` (`graph_container_array`,
  open draft PR #585). canon aggregates a plain-literal/IRI array in a
  `@graph` container into blank-node graph objects (two blank-node
  reference quads, `<ex:outer> <ex:p> _:c14n0 .` and `_:c14n1`) where
  the draft expects the values dropped (empty N-Quads). The test pins
  that exact divergence and fails on a stale ledger entry, matching
  the canon Ruby and conformance-corpus ledger.
* Context processing also accepts `"@version": 1.2` (JSON-LD 1.2 draft
  API Context Processing step 5.3), producing results identical to the
  equivalent 1.1 context; `"@version": 1.0` remains refused, so the
  1.1 negative row `#tep03` stays green. The 1.1 suite is unchanged
  (78 pinned rows, 433 in the full optional suite).

The optional `tests/jsonld12_w3c.rs` full-suite runner
(`CANON_JSONLD12_W3C_TESTS=<tests dir>`) applies the same ledger to a
W3C JSON-LD test-suite checkout with the draft rows merged: W3C `main`
`fd4f7eb41f679fb73a54923143c473c3a1d06093` plus the eight draft rows
reports 437 pass, 4 ledgered, 35 skipped, 0 failures.

## Matched YAML subset

Parsing follows Psych/YAML 1.1 plain-scalar resolution for the supported data
model:

* null (`~`, `null`, empty), booleans (`true`/`false`, `yes`/`no`, `on`/`off`
  case variants), integers (decimal, `0x` hex, leading-zero octal, underscores,
  sexagesimal `1:20` / `1:20:30`), floats (including `.inf`, `-.inf`, `.nan`;
  exponent forms require an explicit sign like Psych), strings, ISO dates
  (`YYYY-MM-DD`), and symbols (`:name`).
* Block and flow mappings/sequences, anchors and aliases, merge keys (`<<`,
  single mapping or sequence of mappings; explicit keys win, earlier merge
  sources win), duplicate keys (last value wins, matching Ruby `Hash`), and
  comments.
* Canonical key ordering matches Ruby's `sort_by { [key.class.name, key.to_s] }`
  with class names `NilClass`, `TrueClass`, `FalseClass`, `Integer`, `Float`,
  `String`, `Date`, `Symbol`, `Array`, `Hash`, serialized through `to_s`.
* Emitted YAML matches Psych's `YAML.dump` bytes for the pinned conformance
  corpus: `---` header, 2-space mapping indentation, sequences not indented
  under mapping keys, `- ` sequence items, flow `{}` / `[]` for empty
  collections, Psych's plain/single/double quoting choices and block scalars
  (`|`, `|-`, `|+`).

### Guarantees and refusals

* Canonical XML, JSON, and YAML bytes/digests are deterministic and pinned
  against Ruby Canon's specs/fixtures (`tests/fixtures/conformance.json`).
* Equivalent documents under the canonical form yield identical digests.
* JSON refusals: malformed JSON, duplicate object keys, lone surrogates,
  integers with `|n| > 2^53` under JCS, non-finite numbers, integers outside
  the crate's `i128` range.
* XML refusals: malformed XML, relative namespace URIs, and canonicalization
  refusals (e.g. invalid comment/PI content).
* YAML refusals (explicit, typed): malformed YAML, unsupported tags, and
  timestamp (`Date`/`Time`) scalars. `Date`-only scalars are supported; `Time`
  scalars such as `2020-01-02T03:04:05Z` return `Error::YamlUnsupported`.
* YAML non-idempotence quirk: a nil mapping key dumps as Psych's `! ''`
  spelling and reloads as the empty string key, so re-canonicalizing that
  exact output differs (matching Psych's own behavior). A whitespace-only
  CDATA run emits as literal text on the first canonicalization pass and,
  when it precedes an element child, is dropped on a second pass because
  the blank-run rule classifies the emitted text as indentation — also
  matching Ruby Canon.

## Known limitations

* The crate ships one binding of its own — the wasm-bindgen face (`wasm`
  feature, below) that [moxml/canon-ts](https://github.com/moxml/canon-ts)
  pins as its bundle. The Ruby gem
  ([moxml/canon](https://github.com/moxml/canon)) is the contract; the
  Python wheels ([moxml/canon-py](https://github.com/moxml/canon-py))
  bind this crate through the `vendored` feature.
* The wasm bundle carries no YAML: the yeptris engine only builds for
  the browser through Emscripten's libc, which collides with leptris's
  freestanding wasm libc shim at link time, so every YAML surface in
  the bundle refuses explicitly (`yaml is not available in the wasm
  bundle`) instead of degrading. TOML is carried in the bundle through
  teptris 0.4.14's freestanding `wasm` feature (target-gated to
  wasm32-unknown-unknown). The wasm32-wasip1 build (`canon-wasi`)
  carries neither and refuses YAML and TOML the same way. Native and
  Python builds carry both.
* TOML has no incremental streaming parser: `digest_io` / `canonicalize_io`
  for `Format::Toml` buffer the document and canonicalize at finish (as
  HTML does).
* HTML comparison parses each document as a full engine document
  (`Document::parse_html`), while the Ruby comparator's fragment lane
  drops comments that follow ignored `html`/`body` start tags
  (moxml#389); trailing document-level comments can therefore differ
  from the Ruby gem's fragment quirk.
* Structural three-way merge covers JSON, YAML and TOML. XML
  (element/selector merge on the RFC 5261 patch model) and HTML are
  follow-ups
  (moxml/canon#442) and currently return
  `Error::UnsupportedMergeFormat`. Arrays align by LCS/position; keyed
  array alignment by identity key is a follow-up.
* Streaming YAML is bounded by one document, not constant: the yeptris
  chunked event recorder steps document-at-a-time (its pending buffer
  holds the current document until the closing `---` / `...` marker), so
  multi-document streams free per document but a single document is held
  by the engine. XML and JSON are constant-bound and largest-object-bound
  respectively.
* Streaming XML carries one ledgered SAX-seam approximation (character
  references in attribute values arrive expanded, so `&#9;`/`&#10;`
  normalize to a space); streaming JSON enforces the engine's
  `MAX_DEPTH = 1000` nesting guard that the in-memory recursive parser
  does not impose. No other conformance-corpus row diverges
  (`tests/streaming.rs`).

### Wasm bundle

The `wasm` feature (`src/wasmface.rs`) exposes the contract as a
wasm-bindgen module for `wasm32-unknown-unknown`, with the leptris engine
compiled into the module by its freestanding wasm build:

```bash
wasm-pack build --target web --out-dir pkg -- --features wasm
node scripts/wasm-smoke.mjs     # every corpus row through the bundle
```

Exports: `version`, `canonical_form(format, content, with_comments)`,
`canonical_bytes`, `canonical_digest`, `ruby_canonical_form`,
`ruby_canonical_digest`, `jcs_canonicalize`,
`xml_excl_c14n(xml, with_comments, inclusive_ns_prefixes, xpath)`,
`xml_c14n_subset(xml, xpath, with_comments)`,
`equivalent(format, first, second, profile)`,
`equivalent_options(format, first, second, options_json)`,
`diff(format, first, second, profile)`,
`diff_options(format, first, second, options_json)` — `diff` and
`diff_options` return the `ComparisonResult` as JSON text (`format`, `profile`,
`profile_definition`, `equivalent`, `summary`, `differences` with
`path`/`dimension`/`code`/`reason`/`value_a`/`value_b`/`normative`).
The `_options` variants take a JSON options object: `profile` (optional
match profile name, default `default`) and `match` (optional
per-dimension overrides applied over the preset profile's defaults for
the compared format, matching Ruby Canon's `match:` hash): XML/HTML
`text_content` (`strict`/`normalize`), `attribute_values`
(`strict`/`normalize`), `attribute_order` (`strict`/`ignore`),
`element_position` (`strict`/`ignore`), `comments` (`strict`/`ignore`),
`namespace_prefix` (`significant`/`ignore`) and `canonicalize_first`
(boolean); JSON `key_order` (`strict`/`ignore`; YAML is refused in the
bundle like every YAML surface). For example
`{"profile":"default","match":{"comments":"ignore"}}` ignores comment
nodes in an XML comparison, and `{"match":{"key_order":"strict"}}`
makes JSON mapping key order significant. HTML starts from the HTML
profile defaults (normalized text, ignored attribute order, element
position and comments). Unknown options, match keys that do not apply
to the compared format, and invalid values are refused with a JS error
naming the option.
The semantic tree diff surface is exposed as
`semantic_diff(format, first, second, profile)`,
`semantic_diff_options(format, first, second, options_json)` and
`semantic_equivalent(format, first, second, profile)` — the first two
return the semantic result JSON described under "Semantic tree diff"
(see "Binding contract").
The patch surface is exposed as `patch_generate(format, from, to)`,
`patch_apply(format, document, patch)`, `merge_patch(format, target,
patch)` and `merge_generate(format, from, to)`.
The structural merge surface is exposed as
`merge(format, base, ours, theirs)` — JSON only in the bundle (YAML is
refused like every YAML surface); it returns JSON text with `merged`,
`clean`, and `conflicts` (each `path`, `reason`, `base`, `ours`,
`theirs`, with absent values as `null`).
The streaming face is exposed as the `DigestStream` and `CanonicalStream`
classes (`update` / `finish` chunked feed; see "Streaming" above).
The multi-document stream face is exposed as `jsonl_canonical_form(input,
sorted)`, `jsonl_canonical_digest(input, sorted)`, `jsonl_digests(input)`,
`jsonl_equivalent(first, second, sorted)` and the
`yaml_multidoc_canonical_form` / `yaml_multidoc_canonical_digest` /
`yaml_multidoc_digests` / `yaml_multidoc_equivalent` functions (refused
in the bundle: no YAML engine).
The signing-preimage surface (COSE, C2PA, SCITT, Data Integrity, JWS, A2A
exports above; see "Signing preimages") is exposed in the same module.
Refusals surface as JS errors carrying the typed error's message; the
bundle ships without YAML and TOML (see Known limitations).
`wasm-release.yml` attaches `canon-wasm-<version>.tgz` to every GitHub
release — the artifact [moxml/canon-ts](https://github.com/moxml/canon-ts)
pins.

### C ABI (`libcanon`)

The `canon-c/` crate is the stable C ABI over canon-rs for C, Go (cgo),
Java (JNI/Panama), .NET, PHP and other C-ABI consumers. It builds the
shared library (`libcanon.so` / `libcanon.dylib` / `canon.dll`), the
static library (`libcanon.a` / `canon.lib`) and an rlib from the
repository's own core crate, with the committed header
[`canon-c/include/canon.h`](canon-c/include/canon.h).

```bash
canon-c/tests/c/run.sh        # builds canon-c (--features vendored), compiles and runs the C smoke test
cargo test --manifest-path canon-c/Cargo.toml --features vendored
```

The ABI is versioned independently of the crate: `CANON_ABI_VERSION`
(currently 1) in the header and `canon_abi_version()` at runtime;
`canon_version()` returns the wrapped canon-rs version. Every
data-producing call returns an opaque `canon_result *` read with
`canon_result_status` / `canon_result_data` / `canon_result_len` and
released with `canon_result_free`; failures set a thread-local message
returned by `canon_last_error()` (freed with `canon_string_free()`); no
panic crosses the ABI (internal panics surface as `CANON_ERROR_PANIC`).

Exports: `canon_canonical_form`, `canon_canonical_bytes`,
`canon_canonical_digest`, `canon_ruby_canonical_form`,
`canon_ruby_canonical_digest`, `canon_jcs_canonicalize`,
`canon_cbor_canonical_form`, `canon_cbor_canonical_digest`,
`canon_cbor_equivalent`, `canon_cbor_diff` (JSON text),
`canon_rdfc_canonicalize`, `canon_rdfc_canonical_digest`,
`canon_rdfc_equivalent`, `canon_rdfc_diff` (JSON text),
`canon_yaml_multidoc_canonical_form`,
`canon_yaml_multidoc_canonical_digest`, `canon_yaml_multidoc_digests`
(JSON array text), `canon_yaml_multidoc_equivalent`,
`canon_jsonl_canonical_form`, `canon_jsonl_canonical_digest`,
`canon_jsonl_digests` (JSON array text), `canon_jsonl_equivalent`,
`canon_equivalent`, `canon_diff` (JSON text), `canon_merge` (JSON text:
`merged`, `clean`, `conflicts`), `canon_patch_generate`,
`canon_patch_apply`, `canon_merge_patch` and `canon_merge_generate`, plus the signing-preimage surface (`canon_cose_*`, `canon_c2pa_*`, `canon_scitt_*`, `canon_data_integrity_*`, `canon_jws_*`, `canon_agent_card_*`, `canon_signed_receipt_*`, `canon_pq_delegation_*`; see the signing section above and `canon-c/README.md`) — the same surface and JSON result shapes as the wasm bundle (the semantic tree diff is not yet exposed through the C ABI).

`.github/workflows/c-abi.yml` builds canon-c and runs the C smoke test
(`canon-c/tests/c/smoke.c`, linked against the shared library) on Linux,
macOS and Windows, runs the Go cgo smoke test (`canon-c/tests/go`) on
Linux, and on a published release attaches
`canon-c-<version>-<target>.tar.gz` (Linux/macOS: `canon.h`, shared and
static libraries) or `.zip` (Windows: `canon.h`, `canon.dll`,
`canon.dll.lib`, `canon.lib`) to the GitHub release. See
[`canon-c/README.md`](canon-c/README.md) for the consumer guide, linking
examples and the full API reference.

First-party Java and .NET bindings over the same C ABI live in
[`bindings/java`](bindings/java/README.md) (Foreign Function & Memory API,
JDK 22+, `org.moxml.canon`) and [`bindings/dotnet`](bindings/dotnet/README.md)
(P/Invoke, `Moxml.Canon` NuGet layout). Both cover the full `canon_*` surface
with typed error mapping and owned result handles, and
`.github/workflows/java-binding.yml` / `.github/workflows/dotnet-binding.yml`
run their smoke tests on Linux x86_64, macOS aarch64 and Windows x86_64
against the released canon-c archives (see [`bindings/README.md`](bindings/README.md)).

### WASI command (`canon-wasi`)

[`canon-wasi/`](canon-wasi/README.md) packages the contract as a
`wasm32-wasip1` command for sandboxed and edge invocation: `canon-wasi
canonicalize|digest|equivalent|diff <format> ...` over stdin or WASI
preopens (XML, JSON and HTML; YAML is refused in every wasm32 build).
The leptris engine compiles from its bundled C sources with wasi-sdk's
clang (`--features vendored`), and `build.sh` supplies the empty `libm.a`
placeholder WASI needs for leptris's `-lm` link directive:

```bash
WASI_SDK=/path/to/wasi-sdk-35.0-<host> canon-wasi/build.sh
wasmtime run --dir=. canon-wasi/target/wasm32-wasip1/release/canon-wasi.wasm canonicalize xml doc.xml
canon-wasi/tests/smoke.sh canon-wasi/target/wasm32-wasip1/release/canon-wasi.wasm
```

`.github/workflows/wasi.yml` builds the command, runs the smoke test
under wasmtime (same corpus goldens as the C smoke test), and attaches
`canon-wasi-<version>.wasm` to every GitHub release.

## Conformance report

The crate ships a `moxml-conformance-adapter/1` adapter binary,
`canon-conformance-adapter` (`src/bin/canon-conformance-adapter.rs`),
wrapping the canon-rs public API. It speaks newline-delimited JSON-RPC
2.0 (`initialize`, `execute`, `shutdown`) on stdin/stdout and declares
only the capabilities the runtime actually holds — operations, formats,
specs, the streaming digest lane, XPath node-set selection and the
enforced hazard classes. Cases that require an unimplemented capability
(such as `format/package`, `profile/spec-bytes` or
`hazard/stream-buffer`) are therefore reported as capability skips
rather than false passes or failures.

The corpus is pinned at the same ref as the other corpus inputs
(`CONFORMANCE_REF=e4b9895e5ff141adb0cdfefe66f39f139f126d13`, corpus
0.1.0, digest
`sha256:f3a1dbb5c13f1cb419d6fc6b17554cd36a6c1a3fcaf7fea17f920615bb5add1b`,
947 cases). `scripts/fetch-conformance-corpus.sh` downloads the pinned
tarball into the gitignored `vendor/conformance/`, validates it with
the corpus runner and keeps it only when the corpus digest matches the
pin.

```bash
bash scripts/fetch-conformance-corpus.sh
cargo build --release --features vendored --bin canon-conformance-adapter
python3 vendor/conformance/tools/conformance_runner.py \
  --corpus vendor/conformance run \
  --adapter "./target/release/canon-conformance-adapter" \
  --corpus-commit "$GITHUB_SHA" \
  --out conformance-report.json
python3 vendor/conformance/tools/verify_report.py conformance-report.json \
  --corpus vendor/conformance
```

`.github/workflows/conformance-report.yml` runs the pinned-corpus report
on every push to `main`, pull request and `workflow_dispatch` and
uploads `conformance-report.json` as the `conformance-report` artifact.
`release.yml` runs the same report job and gates publishing on it
(`publish` `needs: conformance-report`): the crate is not published
(including `dry_run` dispatches) unless the report verifies with zero
failed cases.

## Development

Three build lanes, all exercised by
[CI](https://github.com/moxml/canon-rs/blob/main/.github/workflows/ci.yml).
Fetch the corpus-derived fixture views and the generated parity matrix
first (`scripts/fetch-conformance-views.sh` and
`scripts/fetch-parity-matrix.sh`; the views are gitignored and rendered
from the pinned moxml/conformance corpus):

```bash
bash scripts/fetch-parity-matrix.sh
bash scripts/fetch-conformance-views.sh

# 1. Engines linked dynamically — build libleptris, libyeptris and
#    libteptris first and point LEPTRIS_LIB_PATH / YEPTRIS_LIB_PATH /
#    TEPTRIS_LIB_PATH at the shared libraries (on macOS also export
#    DYLD_LIBRARY_PATH for the test binaries).
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# 2. Vendored engines — `--features vendored` compiles the engines from
#    their bundled sources with nothing but a C compiler (the build the
#    canon-py wheels use).
cargo test --features vendored

# 3. Wasm bundle — the `wasm` feature for wasm32-unknown-unknown (the
#    artifact canon-ts pins).
wasm-pack build --target web --out-dir pkg -- --features wasm
node scripts/wasm-smoke.mjs
```

The `cross-runtime` job installs the released Ruby canon gem and has it
re-derive the shared conformance corpus
(`scripts/cross_runtime_identity.rb`), so a green CI run pins
Rust == Ruby == corpus. The Ruby repository runs the same script against
ITS main, so a canonical-form change on either side lands as a red run,
never as a silent divergence.

Releases go through `release.yml`: a GitHub Release tagged `v<X.Y.Z>`
publishes the crate to crates.io through Trusted Publishing (the
`Cargo.toml` version must match the tag); a dispatch with `dry_run`
exercises the exchange and the package without uploading.

Tests are self-contained (no Ruby runtime required): `tests/fixtures/`
holds the implementation fixtures (`json/`, `yaml/`, the `*_PROVENANCE`
documents) plus the corpus-derived views fetched at the pinned
moxml/conformance ref by `scripts/fetch-conformance-views.sh`
(`conformance.json`, `html_conformance.json`, `c14n/`,
`jcs_vectors/vectors.json`, `agent_payload/vectors.json`, `rdfc10/`,
`jsonld/`; all gitignored). The `conformance.json` ledger covers XML
C14N vectors, JSON JCS vectors and refusals, YAML canonical forms, digest
stability pins, equivalence outcomes across profiles, structured diff
outcomes, structured diff outcomes, the Ruby-derived `semantic_diff`
corpus (operation streams, DiffNodes, matches and statistics), the
deterministic CBOR (`cbor_canonical`, hex-encoded bytes), RDFC-1.0
(`rdfc_canonical`) and canonical TOML (`toml_canonical`) identity
sections, and the
RFC 6902/7396/5261 patch corpus (`patch_generate`, `patch_apply`,
`merge_apply`, `merge_generate`). Structural-merge
semantics, conflict shapes and seeded properties (commutativity of clean
merges, conflict symmetry, non-overlapping composition, formatting-only
non-conflicts) live in `tests/merge.rs`. Semantic tree diff parity,
keyed matching, moves/renames, duplicate subtrees and the MB-scale
performance sanity live in `tests/semantic_diff.rs`. The streaming lane's corpus
parity and divergence ledger, chunk-boundary independence and writer
behaviour contracts live in `tests/streaming.rs`; the bounded-memory
proof (counting allocator over generated documents) lives in
`tests/streaming_memory.rs`. The dual JCS conformance suite (RFC 8785 and
OSTERA TS 1000 v1.0 vectors, rule-derived ECMA-262 threshold/tie cases and
non-I-JSON refusal cases, shared byte-for-byte with the Ruby gem's
`spec/fixtures/jcs_vectors/`) lives in `tests/jcs_vectors.rs`.
