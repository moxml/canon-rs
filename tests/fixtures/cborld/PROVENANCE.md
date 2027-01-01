# Provenance

The fixtures in this directory support the CBOR-LD 1.0 lane
(`Canon::Cborld`, moxml/canon#528).

## Specification vectors (`spec-encoded-examples.json`)

- Upstream specification: W3C **CBOR-LD 1.0** Working Draft (Editor's
  Draft), <https://w3c.github.io/cbor-ld/>
- Source repository: <https://github.com/w3c/cbor-ld>
- Revision: `df52dbaa5ff8be0c5d76c2caad139fded1be0397` (2026-12-29)
- Sections used: *Choosing Compression Strategies* (Example Input,
  Results, Encoded Examples), *CBOR Tags for CBOR-LD*, *Algorithms* and
  *Codecs*
- License: W3C Software and Document License (see `LICENSE.md`)

The vendored input document (`documents/ticket.json`) is the
specification's event-ticket document (435 bytes compact JSON), and the
context document (`contexts/ticket-v1.jsonld`) is the specification's
`https://example.org/contexts/ticket/v1` context. The specification's
Encoded Examples show the encoded document in CBOR diagnostic notation
for four combinations of compression strategies, and its Results table
gives the encoded-document size for all eight combinations. Every
combination is vendored as a vector:

| Vector | Semantic | Codecs | Dictionaries | Size | Spec diagnostic notation |
| --- | --- | --- | --- | --- | --- |
| `no-strategies` | no | no | no | 400 | yes |
| `semantic` | yes | no | no | 337 | yes |
| `codecs-only` | no | yes | no | 356 | no (Results table) |
| `dictionaries-only` | no | no | yes | 299 | no (Results table) |
| `semantic-codecs` | yes | yes | no | 231 | yes |
| `semantic-dictionaries` | yes | no | yes | 236 | no (Results table) |
| `codecs-dictionaries` | no | yes | yes | 255 | no (Results table) |
| `all-strategies` | yes | yes | yes | 136 | yes |

The registry entries for the vectors are synthetic (IDs 7000-7007,
marked provisional and unregistered): the specification says each
combination corresponds to a registry entry whose `processingModel`
enables or disables semantic compression and the codecs, and whose
`typeTables` either contain the ticket dictionaries or are empty. The
encoded-document bytes (`expected_suffix_hex`) are the RFC 8949
Section 4.2.1 deterministic CBOR encoding of the diagnostic-notation
value; `expected_payload_hex` prepends tag 51997 (`0xCB1D`) and the
registry entry ID. The four encodings shown in the specification are
also stored verbatim under `spec_diagnostic_notation`.

### Pending W3C test suite

No W3C CBOR-LD 1.0 test suite had been published as of 2027-01-02 (the
specification is still a Working Draft and the only available normative
vectors are its Encoded Examples plus the published registry entries).
`manifest.json` records this under `pending_suites` and documents the
`format: canon-cborld-vectors/1` vector schema so a published W3C suite
can be dropped into this directory and listed in `suites[]` without
changing the gate.

## Published registry snapshot (`registry/`)

- Upstream registry: <https://json-ld.github.io/cborld-registry/>
- Source repository: <https://github.com/json-ld/cborld-registry>
- Revision: `c7ece75bae6ef40c23e19ce111b5c51f3cf38950` (2026-07-30)
- Files: the nine `tables/*.yml` entries verbatim
  (`0.yml`, `1.yml`, `100.yml`, `10001.yml`-`10003.yml`,
  `31000000.yml`, `31000001.yml`, `32000000.yml`)
- License: W3C Document License (see `LICENSE.md`)

`Canon::Cborld::PublishedRegistry::ENTRIES` mirrors these files, and a
spec asserts that the bundled snapshot normalizes identically to the
vendored YAML.
