# Agent-payload conformance vectors — provenance

`vectors.json` is the vendored conformance corpus for
`Canon::AgentPayload` (Ruby, moxml/canon) and
`canon_rs::agent_payload` (Rust, moxml/canon-rs), delivered for
moxml/canon#480. The same file is checked into both repositories:

- Ruby canon: `spec/fixtures/agent_payload/vectors.json`
- canon-rs: `tests/fixtures/agent_payload/vectors.json`

The two copies MUST stay byte-identical. Schema:
`canon-agent-payload-vectors/1`.

## How the expected values were produced

Every expected value is computed by a shipped implementation and
cross-verified; none were hand-written from memory.

- **JCS canonical text, number serialization, key sorting, digests**:
  computed by Ruby `Canon::AgentPayload` / `Canon::Json::JCS` and
  re-computed independently by `canon_rs::agent_payload` /
  `canon_rs::jcs_canonicalize` in canon-rs `tests/agent_payload.rs`.
  Each `sha256` field was additionally recomputed with Python
  `hashlib.sha256` over the canonical UTF-8 bytes.
- **RFC 8785 Appendix B numbers**: the 24 IEEE 754 bit patterns and
  expected JSON strings are transcribed from RFC 8785 Appendix B
  Table 1; Ruby canon, canon-rs and Node.js `JSON.stringify()`
  (ECMAScript `Number::toString`) all agree on every row.
- **RFC 8785 §3.2.2–3.2.4 worked example**: the `canonical_hex` field
  is the published hex byte sequence from RFC 8785 §3.2.4 and the
  canonical string is asserted byte-equal to it in the generator.
  `sha256` is `2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb`.
- **RFC 8785 §3.2.3 sorting example**: the vector carries the RFC's
  seven-key input verbatim; the canonical key order is asserted to
  yield the RFC's published argument order (Carriage Return, One,
  Control, Latin Small Letter O With Diaeresis, Euro Sign, Emoji:
  Grinning Face, Hebrew Letter Dalet With Dagesh).
- **JWK thumbprints**: `rfc7638-3.1-rsa` is the RFC 7638 §3.1 example
  JWK (with extra `alg`/`kid` members to prove they are excluded); its
  thumbprint `NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs` is the
  published RFC value, reproduced by both runtimes. The EC, OKP and
  `oct` entries are synthetic JWKs built from public test-vector key
  material (RFC 7515 Appendix A.1 P-256 coordinates and HMAC key,
  RFC 8037 Appendix A.2 Ed25519 key) with extra members (`d`, `use`,
  `alg`, `kid`) chosen synthetically; their thumbprints follow the
  RFC 7638 rule (SHA-256 of the JCS canonical required-members object,
  base64url without padding) and were also recomputed independently
  with Python `hashlib`/`base64`.
- **CBOR vectors**: canonical bytes are computed with Ruby
  `Canon::Cbor.encode_deterministic` and re-canonicalized with
  `canon_rs::cbor::canonical_form` (and the reverse for the
  non-canonical inputs); SHA-256 digests were recomputed with Python
  `hashlib`. The non-canonical inputs use reversed map entries,
  non-preferred integer/text-length arguments and a 4-byte map length
  to pin preferred serialization, definite lengths and bytewise map
  key ordering.

## Sources by section

| Section | Source |
| --- | --- |
| `jcs_vectors` (`rfc8785-*`) | RFC 8785 §3.2.2, §3.2.3, §3.2.4 (worked example, sorting example, string escaping rules) |
| `jcs_vectors` (`utf16-order-*`, `valid-surrogate-pair`) | RFC 8785 §3.2.2.2 / §3.2.3 rules, synthetic inputs |
| `jcs_number_vectors` | RFC 8785 Appendix B Table 1 (24 rows) |
| `jcs_number_text_vectors` | RFC 8785 §3.2.2.3 / §3.2.3 ECMA-262 `Number::toString` boundaries (synthetic) |
| `jcs_refusals` | RFC 7493 I-JSON (duplicate keys, 2^53 range), RFC 8785 §3.2.2.2 (lone surrogates), §3.2.2.3 (non-finite), §3.2.4 / RFC 3629 (invalid UTF-8), RFC 8259 (malformed JSON) |
| `jwk_thumbprints` (`rfc7638-3.1-rsa`) | RFC 7638 §3.1 example |
| `jwk_thumbprints` (EC/OKP/oct) | Synthetic JWKs from RFC 7515 A.1 / RFC 8037 A.2 key material, RFC 7638 rule |
| `payloads` | Synthetic payloads authored for moxml/canon#480 (not copied from a published document; see below) |
| `jws_vectors` | RFC 7515 §5.1 signing input over the synthetic payloads / headers |
| `cbor_vectors` (`cose-*`) | RFC 9052 §3.1 COSE header labels (`1` alg: `-7` ES256, `-8` EdDSA; `3` content type; `4` kid) and §4.4 `Sig_structure`; synthetic examples |
| `cbor_vectors` (`c2pa-claim-synthetic`) | C2PA 2.2 §10.1 deterministic CBOR claim encoding rules; synthetic claim map |
| `cbor_refusals` | RFC 8949 §4.2.1 (duplicate map keys), §3 (UTF-8 text strings, well-formedness) |

## Synthetic payloads

The four `payloads` and the JWS/CBOR examples are **synthetic**,
authored for this issue to model the 2026 agent-interop document
shapes:

- **A2A Agent Card** — an unsigned A2A 1.0 Agent Card with `name`,
  `description`, `version`, `url`, `supportedInterfaces`, `provider`,
  `capabilities`, `defaultInputModes`, `defaultOutputModes` and
  `skills`; the description carries non-ASCII UTF-8 characters.
- **VERNOT-style signed-message envelope** — a JCS preimage envelope
  carrying `alg`, `format`, `key_id`, `message`, `to` and `vernot`.
- **x402-style payment receipt** — `x402Version`, `scheme`, `network`,
  `resource`, `payTo`, `asset`, `amount`, `payer`, `nonce`,
  `validAfter`, `validBefore`, `txHash`, `settledAt`.
- **SCITT signed-statement payload binding** — `payload_binding: "jcs"`
  with an embedded payload, issuer, subject and timestamps.
- **C2PA-style claim** — a synthetic CBOR claim map using integer labels
  `1` (claim generator), `3` (signature reference), `6` (assertions)
  and `8` (claim generator info). The label numbering is illustrative
  of the C2PA 2.x claim-map shape and is **not** a byte-compatibility
  claim against C2PA reference implementations; only the deterministic
  CBOR encoding rules are asserted.

## Cross-runtime divergence found during verification

Cross-verification of the RFC 8785 Appendix B rows surfaced a number
formatting divergence in canon-rs: for IEEE 754 bits
`43143ff3c1cb0959` (`1424953923781206.25`) the RFC's canonical form is
`1424953923781206.2` (round to the closest even value), which Ruby
canon and Node.js produce, while canon-rs's `util::shortest_digits`
produced `1424953923781206.3` (Rust's shortest formatter breaks the
equidistant tie away from zero). canon-rs's `shortest_digits` now
re-derives an odd last digit with round-half-to-even fixed-precision
formatting, and `jcs_number_vectors_match_ruby_canon` in canon-rs pins
all 24 Appendix B rows.

## Refusal reason vocabulary

Shared by Ruby `Canon::AgentPayload::Error#reason` and the canon-rs
test mapping:

- `duplicate_key` — an object repeats a key (escaped or literal)
- `lone_surrogate` — an unpaired `\uXXXX` surrogate escape in JSON text
- `invalid_utf8` — invalid UTF-8 bytes in text or binary input
- `non_finite` — NaN, ±Infinity, or a number beyond IEEE 754 double range
- `integer_out_of_range` — an integer beyond the 2^53 exact range
- `malformed_json` — a JSON syntax error
- `duplicate_key`, `invalid_utf8`, `malformed_cbor` — CBOR refusals
  (raised by `Canon::Cbor` / `canon_rs::cbor`)

## Follow-up

The vectors live in their own fixture file rather than the shared
cross-runtime identity corpus (`tests/fixtures/conformance.json` in
canon-rs / `spec/fixtures/corpora` in canon). The identity workflow runs
against the released canon gem and published canon-rs versions, which do
not yet contain `AgentPayload`; add `agent_payload` corpus rows to the
shared identity gate after the release that ships these APIs.


## A2A signed-receipt and PQ delegation vectors (moxml/canon#524)

* `a2a/signed_receipts_vectors.json` — verbatim copy of the Council of
  AI `signed-receipts/v1` draft 0.3 conformance vectors
  (`https://councilof.ai/spec/signed-receipts/v1/conformance/vectors.json`,
  Apache-2.0), retrieved 2027-01-01. 17 core Ed25519 cases plus the 4
  ML-DSA-65 interop cases copied from
  `@fractalai/pqc-agent-receipts-conformance` 0.3.1 (Apache-2.0).
* `durga/delegation_vectors.json` — verbatim copy of the
  `johnInarti/pqc-agentic-delegation-vectors` `vectors.json`
  (Apache-2.0), retrieved 2027-01-01; the Apache-2.0 test vectors for
  `draft-durga-pquip-pqc-agentic-delegation-02` (Appendix A, pos-01
  through neg-11), using public test-only seeds.
