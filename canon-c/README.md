# canon-c — the C ABI of canon (`libcanon`)

`canon-c` is the stable C ABI over [canon-rs](../README.md): canonical
forms, canonical SHA-256 digests, equivalence, structured comparison,
structural three-way merge, RFC 6902 / RFC 5261 / RFC 7396 patch for
XML, JSON, YAML and HTML, and the signing-preimage helpers (COSE_Sign1,
C2PA, SCITT, Data Integrity, JWS, A2A receipts and PQ hybrid delegation). It builds the shared library `libcanon`
(`libcanon.so`, `libcanon.dylib`, `canon.dll`), the static library
(`libcanon.a`, `canon.lib`) and an rlib from the repository's own core
crate (`canon-rs`, a path dependency), so the C surface always matches the
Rust runtime at the same commit.

The C header is committed at [`include/canon.h`](include/canon.h). It is
hand-written and versioned with the crate; there is no code generator in
the build.

## ABI versioning

- `CANON_ABI_VERSION` (currently `1`) in `canon.h` is the ABI version the
  header describes. `canon_abi_version()` returns the same value from the
  loaded library; a consumer checks `canon_abi_version() ==
  CANON_ABI_VERSION` at load time.
- The ABI version is bumped on any incompatible change to symbols, types
  or documented semantics. Additive functions keep the version.
- `canon_version()` returns the wrapped canon-rs crate version (e.g.
  `"0.1.6"`) as a static string valid for the process lifetime — do not
  free it.
- Every exported symbol is prefixed `canon_`: data-producing functions are
  `canon_<verb>_<noun>` (`canon_canonical_form`, `canon_patch_apply`,
  `canon_merge`, ...), the opaque result handle is `canon_result`, and its
  accessors are `canon_result_*`.

## Build

`canon-c` is its own workspace root (`canon-c/Cargo.toml`, `publish =
false`; build artifacts ship as GitHub release assets). The
`--features vendored` lane compiles the leptris and yeptris engines from
their bundled sources with nothing but a C compiler:

```bash
cd canon-c
cargo build --release --features vendored
# target/release/libcanon.so (Linux), libcanon.dylib (macOS), canon.dll (Windows)
# target/release/libcanon.a (Linux/macOS), canon.lib (Windows), canon.dll.lib
```

Without `vendored`, the leptris and yeptris crates link dynamically
against the engines built from source (`LEPTRIS_LIB_PATH` /
`YEPTRIS_LIB_PATH`), the same lane the root crate documents.

## Quick start

```c
#include "canon.h"
#include <stdio.h>
#include <string.h>

int main(void) {
  if (canon_abi_version() != CANON_ABI_VERSION) {
    fprintf(stderr, "libcanon ABI mismatch: header %u, library %u\n",
            (unsigned)CANON_ABI_VERSION, (unsigned)canon_abi_version());
    return 1;
  }

  const char *xml = "<r b=\"2\" a=\"1\"/>";
  canon_result *form = canon_canonical_form("xml", xml, strlen(xml));
  if (canon_result_status(form) != CANON_OK) {
    char *message = canon_last_error();
    fprintf(stderr, "canon: %s\n", message != NULL ? message : "(no error)");
    canon_string_free(message);
    canon_result_free(form);
    return 1;
  }

  size_t len = 0;
  const char *data = canon_result_data(form, &len);
  printf("%.*s\n", (int)len, data); /* <r a="1" b="2"></r> */
  canon_result_free(form);
  return 0;
}
```

Compile and link against the shared library (the `-Wl,-rpath` flag points
the binary at the build directory; install the library and use your
platform's loader path instead for a system install):

```bash
cd canon-c
cargo build --release --features vendored
cc -std=c11 -Wall -Wextra -I include example.c \
  -L target/release -lcanon \
  -Wl,-rpath,"$(pwd)/target/release" \
  -o example
./example
```

Static link against `libcanon.a` (add `-lpthread -ldl -lm` on Linux if
your toolchain asks for them):

```bash
cc -std=c11 -Wall -Wextra -I include example.c target/release/libcanon.a -o example
```

On Windows with MSVC, link the import library next to `canon.dll`:

```bat
cl /std:c11 /I canon-c\include example.c canon-c\target\release\canon.dll.lib /Fe:example.exe
copy canon-c\target\release\canon.dll .
example.exe
```

## API summary

| Function | Returns | Purpose |
|---|---|---|
| `canon_abi_version()` | `uint32_t` | ABI version (`CANON_ABI_VERSION`) |
| `canon_version()` | `const char *` | Wrapped canon-rs version (static; do not free) |
| `canon_canonical_form(format, input, input_len)` | `canon_result *` | Canonical form (XML C14N 1.1 without comments, JSON RFC 8785 JCS, key-sorted YAML, HTML canonical form) |
| `canon_canonical_bytes(format, input, input_len)` | `canon_result *` | Canonical form as UTF-8 bytes |
| `canon_canonical_digest(format, input, input_len)` | `canon_result *` | Lowercase SHA-256 hex digest of the canonical form |
| `canon_ruby_canonical_form(format, input, input_len)` | `canon_result *` | Ruby `Canon.format` parity (JSON: sorted pretty JSON) |
| `canon_ruby_canonical_digest(format, input, input_len)` | `canon_result *` | Ruby `Canon.digest` parity |
| `canon_jcs_canonicalize(input, input_len)` | `canon_result *` | RFC 8785 JCS canonicalization of JSON |
| `canon_cbor_canonical_form(input, input_len)` | `canon_result *` | RFC 8949 Section 4.2.1 deterministic CBOR encoding (binary payload; raw-byte input) |
| `canon_cbor_canonical_digest(input, input_len)` | `canon_result *` | SHA-256 hex digest of the canonical CBOR bytes |
| `canon_cbor_equivalent(first, first_len, second, second_len, out_equivalent)` | `canon_status` | Sets `*out_equivalent` to 1 or 0 |
| `canon_cbor_diff(first, first_len, second, second_len)` | `canon_result *` | CBOR diff as JSON text (`equivalent`, `differences`) |
| `canon_rdfc_canonicalize(input, input_len)` | `canon_result *` | W3C RDFC-1.0 canonical N-Quads for an N-Quads document |
| `canon_rdfc_canonical_digest(input, input_len)` | `canon_result *` | SHA-256 hex digest of the canonical N-Quads form |
| `canon_rdfc_equivalent(first, first_len, second, second_len, out_equivalent)` | `canon_status` | Sets `*out_equivalent` to 1 or 0 (RDF dataset isomorphism) |
| `canon_rdfc_diff(first, first_len, second, second_len)` | `canon_result *` | RDF dataset diff as JSON text (`equivalent`, `differences`) |
| `canon_yaml_multidoc_canonical_form(input, input_len)` | `canon_result *` | Canonical YAML multi-document stream (each document canonicalized, concatenated) |
| `canon_yaml_multidoc_canonical_digest(input, input_len)` | `canon_result *` | SHA-256 hex digest of the canonical YAML multi-document stream |
| `canon_yaml_multidoc_digests(input, input_len)` | `canon_result *` | Per-document SHA-256 hex digests as a JSON array of strings |
| `canon_yaml_multidoc_equivalent(first, first_len, second, second_len, out_equivalent)` | `canon_status` | Document-count-aware stream equivalence; sets `*out_equivalent` |
| `canon_jsonl_canonical_form(input, input_len, sorted)` | `canon_result *` | Canonical JSON Lines stream (one JCS record per `\n`-terminated line; `sorted` non-zero selects sorted-set mode) |
| `canon_jsonl_canonical_digest(input, input_len, sorted)` | `canon_result *` | SHA-256 hex digest of the canonical JSON Lines records (newline-free; one-record digest matches `canon_canonical_digest("json", ...)`) |
| `canon_jsonl_digests(input, input_len)` | `canon_result *` | Per-record SHA-256 hex digests as a JSON array of strings |
| `canon_jsonl_equivalent(first, first_len, second, second_len, sorted, out_equivalent)` | `canon_status` | JSON Lines equivalence (order-sensitive by default, sorted multiset when `sorted` is non-zero) |
| `canon_jsonld_canonical_rdf(input, input_len)` | `canon_result *` | JSON-LD 1.1 expansion to RDF, RDFC-1.0 canonical N-Quads |
| `canon_jsonld_canonical_digest(input, input_len)` | `canon_result *` | SHA-256 hex digest of the canonical N-Quads form |
| `canon_jsonld_equivalent(first, first_len, second, second_len, out_equivalent)` | `canon_status` | Sets `*out_equivalent` to 1 or 0 (JSON-LD dataset isomorphism) |
| `canon_equivalent(format, first, first_len, second, second_len, profile, out_equivalent)` | `canon_status` | Sets `*out_equivalent` to 1 or 0 |
| `canon_diff(format, first, first_len, second, second_len, profile)` | `canon_result *` | Structured comparison as JSON text |
| `canon_merge(format, base, base_len, ours, ours_len, theirs, theirs_len)` | `canon_result *` | Structural three-way merge (JSON/YAML/TOML/XML/HTML) as JSON text |
| `canon_merge_options(format, base, base_len, ours, ours_len, theirs, theirs_len, identity_attribute)` | `canon_result *` | XML/HTML merge with an explicit element identity attribute (NULL = format default, "" = disabled) |
| `canon_patch_generate(format, from, from_len, to, to_len)` | `canon_result *` | RFC 6902 operations (JSON/YAML/TOML) or RFC 5261 `<diff>` (XML) |
| `canon_patch_apply(format, document, document_len, patch, patch_len)` | `canon_result *` | Apply RFC 6902 / RFC 5261 patch |
| `canon_merge_patch(format, target, target_len, patch, patch_len)` | `canon_result *` | Apply RFC 7396 JSON Merge Patch |
| `canon_merge_generate(format, from, from_len, to, to_len)` | `canon_result *` | Generate RFC 7396 merge patch as JSON text |
| `canon_cose_sig_structure(payload, payload_len, protected_header_bytes, protected_header_bytes_len, external_aad, external_aad_len)` | `canon_result *` | RFC 9052 `Sig_structure` bytes (`Signature1`, binary) |
| `canon_cose_protected_header_encode(header_cbor, header_cbor_len)` | `canon_result *` | Deterministic CBOR of a COSE protected header map |
| `canon_cose_sign1_create(payload, payload_len, protected_header_cbor, protected_header_cbor_len, private_key, private_key_len, unprotected_header_cbor, unprotected_header_cbor_len, external_aad, external_aad_len, detached, tagged, backend)` | `canon_result *` | Build/sign a COSE_Sign1 through the test backend (binary CBOR) |
| `canon_cose_sign1_verify(message, message_len, public_key, public_key_len, external_aad, external_aad_len, backend)` | `canon_result *` | Verify an attached COSE_Sign1; JSON `{valid, reason}` |
| `canon_cose_sign1_verify_detached(message, message_len, public_key, public_key_len, payload, payload_len, external_aad, external_aad_len, backend)` | `canon_result *` | Verify a detached COSE_Sign1; JSON `{valid, reason}` |
| `canon_c2pa_claim_cbor(claim_cbor, claim_cbor_len)` | `canon_result *` | Deterministic CBOR of a C2PA claim map (binary) |
| `canon_c2pa_claim_digest(claim_cbor, claim_cbor_len)` | `canon_result *` | Lowercase SHA-256 hex digest of the claim CBOR |
| `canon_c2pa_sig_structure(claim_cbor, claim_cbor_len, protected_header_cbor, protected_header_cbor_len)` | `canon_result *` | C2PA `Sig_structure` preimage bytes (binary) |
| `canon_c2pa_sign_claim(claim_cbor, claim_cbor_len, protected_header_cbor, protected_header_cbor_len, private_key, private_key_len, unprotected_header_cbor, unprotected_header_cbor_len, backend)` | `canon_result *` | Sign a C2PA claim as a detached COSE_Sign1_Tagged (binary) |
| `canon_c2pa_verify_claim(claim_cbor, claim_cbor_len, signature, signature_len, public_key, public_key_len, backend)` | `canon_result *` | Verify a C2PA claim signature; JSON `{valid, reason}` |
| `canon_scitt_inclusion_proof_content(tree_size, leaf_index, inclusion_path_hex, inclusion_path_hex_count)` | `canon_result *` | RFC 9162 inclusion proof content CBOR (binary) |
| `canon_scitt_consistency_proof_content(tree_size_1, tree_size_2, consistency_path_hex, consistency_path_hex_count)` | `canon_result *` | RFC 9162 consistency proof content CBOR (binary) |
| `canon_scitt_signed_statement_sig_structure(payload, payload_len, issuer, issuer_len, subject, subject_len, protected_header_cbor, protected_header_cbor_len, cwt_claims_cbor, cwt_claims_cbor_len, external_aad, external_aad_len)` | `canon_result *` | SCITT Signed Statement `Sig_structure` bytes (binary) |
| `canon_scitt_signed_statement(payload, payload_len, issuer, issuer_len, subject, subject_len, protected_header_cbor, protected_header_cbor_len, private_key, private_key_len, cwt_claims_cbor, cwt_claims_cbor_len, detached, external_aad, external_aad_len, backend)` | `canon_result *` | Build/sign a SCITT Signed Statement (binary CBOR) |
| `canon_scitt_verify_signed_statement(message, message_len, public_key, public_key_len, external_aad, external_aad_len, backend)` | `canon_result *` | Verify an attached Signed Statement; JSON `{valid, reason}` |
| `canon_scitt_verify_signed_statement_detached(message, message_len, public_key, public_key_len, payload, payload_len, external_aad, external_aad_len, backend)` | `canon_result *` | Verify a detached Signed Statement; JSON `{valid, reason}` |
| `canon_scitt_inclusion_receipt_sig_structure(root, root_len, issuer, issuer_len, subject, subject_len, protected_header_cbor, protected_header_cbor_len, tree_size, leaf_index, inclusion_path_hex, inclusion_path_hex_count, cwt_claims_cbor, cwt_claims_cbor_len, external_aad, external_aad_len)` | `canon_result *` | Inclusion receipt `Sig_structure` bytes (binary) |
| `canon_scitt_consistency_receipt_sig_structure(newer_root, newer_root_len, issuer, issuer_len, subject, subject_len, protected_header_cbor, protected_header_cbor_len, tree_size_1, tree_size_2, consistency_path_hex, consistency_path_hex_count, cwt_claims_cbor, cwt_claims_cbor_len, external_aad, external_aad_len)` | `canon_result *` | Consistency receipt `Sig_structure` bytes (binary) |
| `canon_scitt_inclusion_receipt(root, root_len, issuer, issuer_len, subject, subject_len, protected_header_cbor, protected_header_cbor_len, private_key, private_key_len, tree_size, leaf_index, inclusion_path_hex, inclusion_path_hex_count, cwt_claims_cbor, cwt_claims_cbor_len, detached, external_aad, external_aad_len, backend)` | `canon_result *` | Build/sign an RFC 9162 inclusion receipt (binary CBOR) |
| `canon_scitt_consistency_receipt(newer_root, newer_root_len, issuer, issuer_len, subject, subject_len, protected_header_cbor, protected_header_cbor_len, private_key, private_key_len, tree_size_1, tree_size_2, consistency_path_hex, consistency_path_hex_count, cwt_claims_cbor, cwt_claims_cbor_len, detached, external_aad, external_aad_len, backend)` | `canon_result *` | Build/sign an RFC 9162 consistency receipt (binary CBOR) |
| `canon_scitt_verify_receipt(receipt, receipt_len, public_key, public_key_len, external_aad, external_aad_len, backend)` | `canon_result *` | Verify an attached receipt; JSON `{valid, reason}` |
| `canon_scitt_verify_receipt_detached(receipt, receipt_len, public_key, public_key_len, root, root_len, external_aad, external_aad_len, backend)` | `canon_result *` | Verify a detached receipt against root; JSON `{valid, reason}` |
| `canon_data_integrity_proof_configuration(document, document_len, proof_options, proof_options_len, cryptosuite, cryptosuite_len, contexts_json, contexts_json_len)` | `canon_result *` | Canonical Data Integrity proof configuration (JCS/N-Quads) |
| `canon_data_integrity_transformed_document(document, document_len, cryptosuite, cryptosuite_len, contexts_json, contexts_json_len)` | `canon_result *` | Canonical transformed unsecured document |
| `canon_data_integrity_hash_data(document, document_len, proof_options, proof_options_len, cryptosuite, cryptosuite_len, contexts_json, contexts_json_len)` | `canon_result *` | Binary `hashData` preimage (binary) |
| `canon_data_integrity_hash_data_hex(document, document_len, proof_options, proof_options_len, cryptosuite, cryptosuite_len, contexts_json, contexts_json_len)` | `canon_result *` | Lowercase hex of the `hashData` preimage |
| `canon_data_integrity_create_proof(document, document_len, proof_options, proof_options_len, private_key, private_key_len, cryptosuite, cryptosuite_len, contexts_json, contexts_json_len, backend)` | `canon_result *` | Create a proof through the test backend; proof JSON |
| `canon_data_integrity_verify_proof(document, document_len, public_key, public_key_len, contexts_json, contexts_json_len, backend)` | `canon_result *` | Verify a Data Integrity proof; JSON result with artifacts |
| `canon_jws_encode_protected_header(header_json, header_json_len)` | `canon_result *` | base64url(JCS(header)) |
| `canon_jws_decode_protected_header(encoded, encoded_len)` | `canon_result *` | Decode a base64url protected header to canonical JSON |
| `canon_jws_signing_input(header_json, header_json_len, payload_json, payload_json_len)` | `canon_result *` | RFC 7515 signing input over JCS header and JSON payload |
| `canon_jws_signing_input_bytes(header_json, header_json_len, payload, payload_len)` | `canon_result *` | RFC 7515 signing input over JCS header and raw octets |
| `canon_jws_sign(header_json, header_json_len, payload_json, payload_json_len, private_key, private_key_len, backend, alg, alg_len)` | `canon_result *` | Sign a JWS over a JSON payload; `{protected, signature}` JSON |
| `canon_jws_sign_bytes(header_json, header_json_len, payload, payload_len, private_key, private_key_len, backend, alg, alg_len)` | `canon_result *` | Sign a JWS over raw octets; `{protected, signature}` JSON |
| `canon_jws_verify(protected_header, protected_header_len, payload_json, payload_json_len, signature, signature_len, public_key, public_key_len, backend, out_verified)` | `canon_status` | Verify a JWS over a JSON payload (`*out_verified` 1/0) |
| `canon_jws_verify_bytes(protected_header, protected_header_len, payload, payload_len, signature, signature_len, public_key, public_key_len, backend, out_verified)` | `canon_status` | Verify a JWS over raw octets (`*out_verified` 1/0) |
| `canon_agent_card_canonical_payload(card_json, card_json_len)` | `canon_result *` | A2A Agent Card canonical payload (JCS minus signatures) |
| `canon_agent_card_sign(card_json, card_json_len, protected_header_json, protected_header_json_len, private_key, private_key_len, unprotected_header_json, unprotected_header_json_len, backend, alg, alg_len)` | `canon_result *` | Create an A2A AgentCardSignature JSON object |
| `canon_agent_card_verify(card_json, card_json_len, signature_json, signature_json_len, public_key, public_key_len, backend, out_verified)` | `canon_status` | Verify an AgentCardSignature (`*out_verified` 1/0) |
| `canon_signed_receipt_content_id(receipt_json, receipt_json_len)` | `canon_result *` | Lowercase SHA-256 hex `content_id` of a signed receipt |
| `canon_signed_receipt_signature_preimage(receipt_json, receipt_json_len)` | `canon_result *` | JCS signature preimage of a signed receipt |
| `canon_signed_receipt_sign(receipt_json, receipt_json_len, private_key, private_key_len, kid, kid_len, signer_public_key, signer_public_key_len, alg, alg_len, backend)` | `canon_result *` | Sign an A2A signed receipt; sealed receipt JSON |
| `canon_signed_receipt_verify(receipt_json, receipt_json_len, did_documents_json, did_documents_json_len, trusted_public_keys_json, trusted_public_keys_json_len, backend)` | `canon_result *` | Verify an A2A signed receipt; JSON `{code, result, reason}` |
| `canon_pq_delegation_canonical_bytes(envelope_json, envelope_json_len)` | `canon_result *` | JCS bytes of a PQ delegation envelope without signatures |
| `canon_pq_delegation_preimage(envelope_json, envelope_json_len)` | `canon_result *` | Binary PQ delegation signing preimage |
| `canon_pq_delegation_preimage_hex(envelope_json, envelope_json_len)` | `canon_result *` | Lowercase hex of the PQ delegation preimage |
| `canon_pq_delegation_composite_kid(ed25519_public_key_hex, ed25519_public_key_hex_len, ml_dsa_65_public_key_hex, ml_dsa_65_public_key_hex_len)` | `canon_result *` | Composite `shake256:` key identifier from hex keys |
| `canon_pq_delegation_sign(envelope_json, envelope_json_len, ed25519_private_key, ed25519_private_key_len, ml_dsa_65_private_key, ml_dsa_65_private_key_len, backend)` | `canon_result *` | Sign a PQ hybrid delegation envelope; signed envelope JSON |
| `canon_pq_delegation_verify(envelope_json, envelope_json_len, ed25519_public_key_hex, ed25519_public_key_hex_len, ml_dsa_65_public_key_hex, ml_dsa_65_public_key_hex_len, verification_time, backend)` | `canon_result *` | Verify a PQ delegation envelope; `VALID`/`MALFORMED`/`KID_MISMATCH`/`SIGNATURE_INVALID`/`EXPIRED` |
| `canon_result_status(result)` | `canon_status` | Result status (`CANON_ERROR_INVALID_ARGUMENT` for NULL) |
| `canon_result_data(result, &len)` | `const char *` | Borrowed payload (or error message); NUL-terminated at `len` |
| `canon_result_len(result)` | `size_t` | Payload length in bytes (0 for NULL) |
| `canon_result_free(result)` | `void` | Free a result handle (NULL is a no-op) |
| `canon_last_error()` | `char *` | Newly allocated copy of the thread's last error message, or NULL |
| `canon_string_free(string)` | `void` | Free a string from `canon_last_error` (NULL is a no-op) |

`format` is a NUL-terminated name: `"xml"`, `"json"`, `"yaml"` (or
`"yml"`), `"toml"`, `"html"`, `"html4"`, `"html5"`, `"string"`
(comparison-only).
`profile` is a NUL-terminated comparison profile name (`"default"`,
`"strict"`, `"rendered"`, `"spec_friendly"`, `"content_only"`, `"html4"`,
`"html5"`); `NULL` or `""` selects `"default"`. The `canon_cbor_*`
functions take raw `(pointer, length)` byte pairs (CBOR is binary, never
validated as UTF-8); `canon_cbor_canonical_form` returns the canonical
CBOR bytes as a binary payload. The `canon_rdfc_*` functions take UTF-8
N-Quads text pairs (strict N-Quads: malformed input is
`CANON_ERROR_PARSE`); `canon_rdfc_diff` reports `graph`, `kind`
(`missing_quad` / `extra_quad`), `message` and `statement` per difference.

## Memory and error model

- **Results are handles.** Every data-producing function returns an
  allocated `canon_result *`, released with `canon_result_free`. The
  payload from `canon_result_data` is borrowed from the handle and is valid
  until the handle is freed. Free handles with `canon_result_free`, never
  `free()`.
- **Payload contract.** `canon_result_data(result, &len)` writes the exact
  byte length to `*len` and returns a pointer whose byte at index `len` is
  `\0`. Treat the payload as `len` UTF-8 bytes (the terminator is a
  convenience and is not counted). On a failed result the payload is the
  error message.
- **Thread-local last error.** Every data-producing and comparison call
  clears the calling thread's last-error slot before it runs and sets it on
  failure. `canon_last_error()` returns a newly allocated copy of that slot
  (or `NULL` after a successful call); free it with `canon_string_free`.
  The accessor and free functions never touch the slot. Threads are
  isolated; all functions are reentrant and handles are independent.
- **Status codes.**
  - `CANON_OK` — success.
  - `CANON_ERROR_INVALID_ARGUMENT` — NULL required pointer, NULL document
    pointer with non-zero length, NULL `out_equivalent`, or non-UTF-8
    input bytes.
  - `CANON_ERROR_UNSUPPORTED` — unknown format or profile, a profile the
    format does not accept, an unsupported YAML construct, HTML patch, or
    a merge for the comparison-only `string` format.
  - `CANON_ERROR_PARSE` — malformed XML/HTML/JSON/YAML, a C14N or JCS
    refusal, duplicate JSON keys, out-of-range JCS numbers.
  - `CANON_ERROR_PATCH` — a patch operation failed (unresolved pointer,
    failed `test`, out-of-range index, unknown op) or the documents cannot
    be represented in the requested patch format.
  - `CANON_ERROR_PANIC` — an internal panic was caught at the ABI
    boundary; the message is in the result and last-error slot. A panic
    never unwinds across the ABI.
- **NULL inputs.** A `NULL` document pointer with length `0` is the empty
  document (which parsers reject with a parse error); a `NULL` pointer with
  a non-zero length is `CANON_ERROR_INVALID_ARGUMENT`. A `NULL` required
  pointer (format, result target) is `CANON_ERROR_INVALID_ARGUMENT`.

## Result shapes

`canon_diff` returns JSON text (object keys are sorted):

```json
{
  "differences": [
    {
      "code": "unequal_primitives",
      "dimension": "value",
      "normative": true,
      "path": "key",
      "reason": "primitives differ: \"value1\" vs \"value2\"",
      "value_a": "value1",
      "value_b": "value2"
    }
  ],
  "equivalent": false,
  "format": "json",
  "profile": "default",
  "profile_definition": null,
  "summary": "Not equivalent: ..."
}
```

`canon_merge` returns JSON text:

```json
{
  "clean": false,
  "conflicts": [
    {"base": 1, "ours": 2, "path": "/a", "reason": "value", "theirs": 3}
  ],
  "merged": "{\"a\":2}"
}
```

`merged` is the merged document in the format's canonical form (ours wins
at each conflict; non-conflicting theirs changes apply). `conflicts` is in
ascending path order; absent values are `null`. For JSON/YAML the path is
an RFC 6901 pointer and values are JSON values; for XML/HTML it is an
XPath/selector path (`doc/item[2]/@status`, `doc/a/text()[1]`) and the
values are strings (attribute values, text content, serialized nodes) or
arrays of those for sequence-overlap slices. The shapes match the wasm
bundle's `diff` and `merge` exports (`src/wasmface.rs`, where
`merge_options` carries the identity attribute).

The signing helpers return binary payloads where the structure is binary (COSE/SCITT/C2PA messages and `Sig_structure`s, Data Integrity `hashData`, PQ delegation preimages) and JSON text for verification decisions: COSE, SCITT and C2PA verification return `{"reason": ..., "valid": bool}`; Data Integrity verification returns an object with `verified`, `cryptosuite`, `reason`, the canonical artifacts and the preimage/proof hex values; `canon_jws_verify*` and `canon_agent_card_verify` write `1`/`0` to `out_verified` and return `CANON_OK` on a decision; `canon_signed_receipt_verify` returns `{code, result, reason}`; `canon_pq_delegation_verify` returns the plain result string `VALID`, `MALFORMED`, `KID_MISMATCH`, `SIGNATURE_INVALID` or `EXPIRED`. The signing helpers accept `backend` = `"test"` (the non-cryptographic deterministic `TestBackend` for structural/tamper tests) or `NULL`/`""`; a real crypto backend is provided through the Rust `canon_rs::signing::Backend` trait.

`canon_patch_generate` returns compact RFC 6902 JSON text for JSON and
YAML, and an RFC 5261 `<diff>` XML document for XML. `canon_patch_apply`
(JSON, YAML and XML) and `canon_merge_patch` return the patched document
in the patch layer's rendered canonical form (for JSON, Ruby canon's
sorted pretty JSON; for XML, C14N 1.1 with comments; for YAML, the
key-sorted canonical form).

## Go via cgo

Go reaches the same ABI through cgo. [`tests/go/main.go`](tests/go/main.go)
includes `canon.h` with `#cgo` directives, links the shared library from
`target/release`, and asserts the same corpus goldens as the C smoke
test (canonical forms and digests, equivalence, diff JSON, error paths
and last-error lifecycle):

```go
/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: -L${SRCDIR}/../../target/release -lcanon -Wl,-rpath,${SRCDIR}/../../target/release
#include "canon.h"
*/
import "C"

form := C.canon_canonical_form(cFormat, cInput, C.size_t(len(input)))
status := C.canon_result_status(form)
var length C.size_t
data := C.canon_result_data(form, &length)
text := C.GoStringN(data, C.int(length))
C.canon_result_free(form)
```

Run it (the script builds canon-c with `--features vendored`, then runs
`go run .` from `tests/go`):

```bash
canon-c/tests/go/run.sh
canon-c/tests/go/run.sh --no-build   # reuse an existing build
```

The same recipe applies to any language with a C FFI: declare the header
functions from `canon.h`, pass explicit byte lengths, read the payload
with `canon_result_data`/`canon_result_len`, and free every handle with
`canon_result_free` (and every `canon_last_error()` string with
`canon_string_free`). Java reaches the library through the Foreign Function
& Memory API (first-party binding: [`../bindings/java`](../bindings/java/README.md)),
.NET through P/Invoke (first-party binding: [`../bindings/dotnet`](../bindings/dotnet/README.md)),
PHP through FFI — all against the same `canon_*` symbols and
`CANON_ABI_VERSION`.

## Smoke test and corpus

The C smoke program [`tests/c/smoke.c`](tests/c/smoke.c) includes
`canon.h`, links `libcanon`, and asserts canonical forms, digests,
equivalence, diff JSON, merge JSON, patch/apply round trips, the signing
preimage vectors and create/verify/tamper flows (COSE, C2PA, SCITT, Data
Integrity, JWS, A2A receipts, PQ delegation), error paths, last-error
lifecycle, and free semantics. Its expectations are
deterministic rows from the shared conformance corpus in
`tests/fixtures/conformance.json` and `tests/fixtures/html_conformance.json`
(the same goldens the Rust and Ruby runtimes assert):

```bash
# Linux / macOS
canon-c/tests/c/run.sh

# Windows (from a VS developer prompt, or after ilammy/msvc-dev-cmd)
pwsh canon-c/tests/c/run.ps1
```

Both scripts build `canon-c` with `--features vendored`, compile
`smoke.c` against `include/canon.h`, link the shared library, and run the
program. The Go cgo smoke (`tests/go/run.sh`) drives the same ABI from Go.
Rust-side coverage of the same entry points lives in `tests/abi.rs`
(`cargo test --features vendored` inside `canon-c`).

## CI and release artifacts

[`.github/workflows/c-abi.yml`](../.github/workflows/c-abi.yml) builds
`canon-c` and runs the C smoke test on Ubuntu, macOS and Windows (plus the
Go cgo smoke test on Ubuntu) for pull requests touching `canon-c/`,
`src/`, the manifests or the workflow.

On a published GitHub release it also packages and attaches the C ABI
archives to the release:

- `canon-c-<version>-x86_64-unknown-linux-gnu.tar.gz` — `canon.h`,
  `libcanon.so`, `libcanon.a`
- `canon-c-<version>-aarch64-apple-darwin.tar.gz` — `canon.h`,
  `libcanon.dylib`, `libcanon.a`
- `canon-c-<version>-x86_64-pc-windows-msvc.zip` — `canon.h`, `canon.dll`,
  `canon.dll.lib`, `canon.lib`

Consumers unpack the archive for their platform, put `canon.h` on the
include path, and link `libcanon` (shared or static) or `canon.dll.lib`.
The header in the archive is the same file as `include/canon.h` at the
release tag; the ABI version is checked at runtime with
`canon_abi_version()`.

## Scope and follow-ups

- Structural three-way merge covers JSON, YAML, XML and HTML (the XML/HTML
  lane lands with moxml/canon-rs#41 / moxml/canon#478).
- The patch layer covers JSON, YAML (RFC 6902 / RFC 7396) and XML
  (RFC 5261); HTML has no patch layer.
- The signing-preimage layer ships the preimages, structures, header
  validation and the non-cryptographic `TestBackend`; the C ABI and wasm
  face expose that backend only. Real cryptography plugs in through the
  Rust `Backend` trait.
- `canon-c` is native-only. The WASI command lives in
  [`canon-wasi/`](../canon-wasi/README.md) and is built for
  wasm32-wasip1. The remaining canon-rs surfaces (exclusive C14N and
  subset C14N, streaming digest, semantic diff) are follow-ups under
  moxml/canon#454 and moxml/canon-rs#21.
