/*
 * canon.h — the stable C ABI of canon (libcanon) over canon-rs.
 *
 * Canonicalization, canonical digests, equivalence, structured comparison,
 * structural three-way merge and patch (RFC 6902, RFC 5261, RFC 7396) for
 * XML, JSON, YAML and HTML, plus RFC 8949 Section 4.2.1 deterministic CBOR
 * encoding, digest, equivalence and diff for binary CBOR, W3C RDF Dataset
 * Canonicalization 1.0 (RDFC-1.0) canonical N-Quads, digest, equivalence
 * and diff for N-Quads datasets, JSON-LD 1.1 expansion to RDF with
 * RDFC-1.0 canonical N-Quads, digest and equivalence, and CBOR-LD 1.0
 * encode/decode, backed by the one Rust implementation (canon-rs).
 *
 * ABI version
 * -----------
 * CANON_ABI_VERSION is the ABI version this header describes. A consumer
 * checks canon_abi_version() == CANON_ABI_VERSION at load time. The ABI
 * version is bumped on any incompatible change to the symbols, types or
 * documented semantics below; canon_version() reports the wrapped canon-rs
 * crate version separately.
 *
 * Symbol naming
 * -------------
 * Every exported symbol is prefixed `canon_`: data-producing functions are
 * `canon_<verb>_<noun>` (e.g. canon_canonical_form, canon_patch_apply),
 * the opaque result handle is `canon_result`, and its accessors are
 * `canon_result_*`.
 *
 * Memory ownership
 * ----------------
 * - Every data-producing function returns an allocated canon_result*
 *   handle. Read it with canon_result_status / canon_result_data /
 *   canon_result_len, then release it with canon_result_free. Never call
 *   free() on a canon_result.
 * - canon_result_data returns a borrowed pointer valid only until the
 *   result is freed. The payload is UTF-8 bytes of length *out_len, always
 *   followed by a NUL byte at index *out_len (not counted in *out_len) for
 *   C-string convenience. On a failed result the payload is the error
 *   message.
 * - canon_last_error() returns a newly allocated error string (or NULL);
 *   release it with canon_string_free. canon_string_free(NULL) is a no-op.
 * - canon_version() returns a static string valid for the process
 *   lifetime; do NOT free it.
 * - canon_result_free(NULL) and canon_string_free(NULL) are no-ops.
 *
 * Strings and input validation
 * ----------------------------
 * - `format` is a NUL-terminated ASCII format name: "xml", "json", "yaml"
 *   (or "yml"), "toml", "html", "html4", "html5" or "string"
 *   (comparison-only).
 * - `profile` is a NUL-terminated comparison profile name: "default",
 *   "strict", "rendered", "spec_friendly", "content_only", "html4" or
 *   "html5". NULL or an empty string selects "default".
 * - Every document, patch and patch-document input is an explicit
 *   (pointer, length) pair of UTF-8 bytes; it need not be NUL-terminated,
 *   and embedded NUL bytes are passed through as data. A NULL pointer with
 *   length 0 is the empty document; a NULL pointer with a non-zero length
 *   is CANON_ERROR_INVALID_ARGUMENT. An unknown format or profile is
 *   CANON_ERROR_UNSUPPORTED; bytes that are not valid UTF-8 are
 *   CANON_ERROR_INVALID_ARGUMENT.
 * - The canon_cbor_* functions take explicit (pointer, length) raw byte
 *   pairs: CBOR input is binary and is never validated as UTF-8. A NULL
 *   pointer with length 0 is the empty input (refused by the CBOR parser);
 *   a NULL pointer with non-zero length is CANON_ERROR_INVALID_ARGUMENT.
 *   The canon_cbor_canonical_form payload is binary CBOR, not text.
 * - The canon_rdfc_* functions take (pointer, length) UTF-8 N-Quads text
 *   pairs like every other text surface. A NULL pointer with length 0 is
 *   the empty document (a valid empty dataset); a NULL pointer with
 *   non-zero length is CANON_ERROR_INVALID_ARGUMENT.
 * - The canon_jsonld_* functions take (pointer, length) UTF-8 JSON-LD
 *   1.1 text pairs with the default options: no static context map and no
 *   resolver are supplied over the C ABI, so remote contexts are always
 *   refused (CANON_ERROR_PARSE; canon never performs network access).
 *   A NULL pointer with length 0 is the empty text, which is not a JSON
 *   document and is refused by the JSON parser (CANON_ERROR_PARSE); a
 *   NULL pointer with non-zero length is CANON_ERROR_INVALID_ARGUMENT.
 * - The canon_cborld_* functions take (pointer, length) UTF-8 JSON-LD
 *   document text or raw CBOR payload bytes plus an optional
 *   (pointer, length) UTF-8 options JSON pair (NULL or empty selects the
 *   default options: published registry entry 1, no remote contexts).
 *   Remote contexts resolve only through the options object's `contexts`
 *   (no network access).
 *
 * Error handling
 * --------------
 * - Status-only functions (canon_equivalent) return a canon_status
 *   directly. Data-producing functions return a canon_result whose
 *   canon_result_status is CANON_OK or an error code.
 * - On every failure the calling thread's last-error slot is set. Every
 *   data-producing or comparison call clears that slot before it runs;
 *   canon_last_error() copies the slot (the copy is owned by the caller)
 *   without clearing it. Result accessors and free functions do not touch
 *   the slot.
 * - The slot is thread-local: each thread has its own error. All functions
 *   are reentrant, and a result handle is independent of the call stack
 *   that produced it.
 * - No panic crosses the ABI: an internal panic is caught and reported as
 *   CANON_ERROR_PANIC with a message in the last-error slot.
 *
 * Status codes
 * ------------
 * CANON_OK                     success
 * CANON_ERROR_INVALID_ARGUMENT NULL required pointer, bad length/target or
 *                              non-UTF-8 input
 * CANON_ERROR_UNSUPPORTED      unsupported format, profile, patch format
 *                              (HTML has no patch layer) or merge format
 *                              (string is comparison-only)
 * CANON_ERROR_PARSE            malformed XML/HTML/JSON/YAML/CBOR/N-Quads, a
 *                              C14N or JCS refusal, an unsupported YAML
 *                              construct, a CBOR duplicate map key, an
 *                              RDFC-1.0 work-budget refusal (dataset
 *                              poisoning defense), or a CBOR/RDFC document
 *                              past a hazard limit
 * CANON_ERROR_PATCH            a patch operation failed, or a document
 *                              cannot be expressed as the requested patch
 *                              format
 * CANON_ERROR_PANIC            internal panic caught at the ABI boundary
 *
 * Result formats
 * --------------
 * canon_diff returns JSON text (object keys sorted):
 *   {
 *     "differences": [ { "code": "...", "dimension": "...", "normative": bool,
 *                        "path": "...", "reason": "...",
 *                        "value_a": <value|null>, "value_b": <value|null> } ],
 *     "equivalent": bool,
 *     "format": "json",
 *     "profile": "default",
 *     "profile_definition": null | "name",
 *     "summary": "..."
 *   }
 *
 * canon_merge returns JSON text (object keys sorted):
 *   {
 *     "clean": bool,
 *     "conflicts": [ { "base": <value|null>, "ours": <value|null>,
 *                      "path": "/pointer or selector", "reason": "value|
 *                      add_add|modify_delete|sequence_overlap",
 *                      "theirs": <value|null> } ],
 *     "merged": "<merged document in canonical form>"
 *   }
 * For JSON/YAML the conflict path is an RFC 6901 pointer and the values
 * are JSON values; for XML/HTML the path is an XPath/selector
 * (doc/item[2]/@status, doc/a/text()[1]) and the values are strings
 * (attribute values, text content, serialized nodes) or arrays of those
 * for sequence-overlap slices.
 *
 * canon_patch_generate returns RFC 6902 operations as compact JSON text
 * for JSON/YAML, or an RFC 5261 <diff> document for XML. canon_patch_apply
 * returns the patched document in the format's canonical form.
 * canon_merge_patch returns the RFC 7396-patched document in canonical
 * form; canon_merge_generate returns the RFC 7396 patch as compact JSON.
 *
 * Thread safety
 * -------------
 * Every function may be called concurrently from multiple threads. Result
 * handles are not internally shared: free each on any thread exactly once.
 */

#ifndef CANON_H
#define CANON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ABI version described by this header (see canon_abi_version). */
#define CANON_ABI_VERSION 1

/* Export/import decoration hook. Empty by default: the shared library
 * exports every canon_* symbol, and the Windows import library links
 * without __declspec(dllimport). Consumers may predefine CANON_API. */
#ifndef CANON_API
#define CANON_API
#endif

/* Status code of a canon ABI call. */
typedef enum canon_status {
  CANON_OK = 0,
  CANON_ERROR_INVALID_ARGUMENT = 1,
  CANON_ERROR_UNSUPPORTED = 2,
  CANON_ERROR_PARSE = 3,
  CANON_ERROR_PATCH = 4,
  CANON_ERROR_PANIC = 5
} canon_status;

/* Opaque result handle. Free with canon_result_free. */
typedef struct canon_result canon_result;

/* -- version ------------------------------------------------------------- */

/* Returns CANON_ABI_VERSION. */
CANON_API uint32_t canon_abi_version(void);

/* Returns the wrapped canon-rs crate version as a static NUL-terminated
 * string (e.g. "0.1.6"). Valid for the process lifetime; do not free. */
CANON_API const char *canon_version(void);

/* -- canonical forms and digests ----------------------------------------- */

/* Canonical form of input in format, as UTF-8 text.
 *
 * XML: Inclusive C14N 1.1 with comments dropped (the canonical digest
 * shape). JSON: RFC 8785 JCS. YAML: canon's key-sorted canonical form.
 * HTML: the HTML canonical form. */
CANON_API canon_result *canon_canonical_form(const char *format,
                                             const char *input,
                                             size_t input_len);

/* Canonical form as UTF-8 bytes (same bytes as canon_canonical_form). */
CANON_API canon_result *canon_canonical_bytes(const char *format,
                                              const char *input,
                                              size_t input_len);

/* Lowercase SHA-256 hex digest of the canonical form (64 ASCII bytes). */
CANON_API canon_result *canon_canonical_digest(const char *format,
                                               const char *input,
                                               size_t input_len);

/* Ruby Canon.format parity: for JSON, Ruby's sorted pretty-print form
 * (distinct from RFC 8785 JCS); other formats match canon_canonical_form. */
CANON_API canon_result *canon_ruby_canonical_form(const char *format,
                                                  const char *input,
                                                  size_t input_len);

/* Ruby Canon.digest parity: SHA-256 hex of canon_ruby_canonical_form. */
CANON_API canon_result *canon_ruby_canonical_digest(const char *format,
                                                    const char *input,
                                                    size_t input_len);

/* RFC 8785 JCS canonicalization of JSON text. */
CANON_API canon_result *canon_jcs_canonicalize(const char *input,
                                               size_t input_len);

/* -- deterministic CBOR (RFC 8949 Section 4.2.1) ------------------------- */

/* Deterministic CBOR encoding of any well-formed CBOR input (input: raw
 * bytes, input_len bytes). The payload is the canonical CBOR bytes (binary,
 * not text; read it with canon_result_len / canon_result_data). */
CANON_API canon_result *canon_cbor_canonical_form(const char *input,
                                                  size_t input_len);

/* Lowercase SHA-256 hex digest of the deterministic CBOR encoding of input
 * (64 ASCII bytes, no newline). */
CANON_API canon_result *canon_cbor_canonical_digest(const char *input,
                                                    size_t input_len);

/* Sets *out_equivalent to 1 when first and second are equivalent CBOR
 * documents (same decoded data model, hence the same canonical form),
 * 0 otherwise, and returns CANON_OK. */
CANON_API canon_status canon_cbor_equivalent(const char *first,
                                             size_t first_len,
                                             const char *second,
                                             size_t second_len,
                                             int *out_equivalent);

/* Structured CBOR comparison as JSON text (object keys sorted): equivalent
 * and differences (each path, kind, message, value_a, value_b). kind is
 * "missing_node", "extra_node", "type_mismatch" or "value_mismatch". */
CANON_API canon_result *canon_cbor_diff(const char *first,
                                        size_t first_len,
                                        const char *second,
                                        size_t second_len);

/* -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ------------------------- */

/* W3C RDF Dataset Canonicalization 1.0 (RDFC-1.0) canonical N-Quads form
 * of a strict N-Quads document (input: UTF-8 text, input_len bytes). The
 * payload is the canonical N-Quads text: blank nodes relabeled c14n0,
 * c14n1, ..., statements sorted into code point order, each ending
 * " .\n"; empty input yields the empty payload. */
CANON_API canon_result *canon_rdfc_canonicalize(const char *input,
                                                size_t input_len);

/* Lowercase SHA-256 hex digest of the canonical N-Quads form of input
 * (64 ASCII bytes, no newline). */
CANON_API canon_result *canon_rdfc_canonical_digest(const char *input,
                                                    size_t input_len);

/* Sets *out_equivalent to 1 when first and second describe equivalent
 * RDF datasets (identical canonical N-Quads forms: blank node labels are
 * renamed canonically, every other term must match), 0 otherwise, and
 * returns CANON_OK. */
CANON_API canon_status canon_rdfc_equivalent(const char *first,
                                             size_t first_len,
                                             const char *second,
                                             size_t second_len,
                                             int *out_equivalent);

/* Structured RDF dataset comparison as JSON text (object keys sorted):
 * equivalent and differences (each graph, kind, message, statement).
 * graph is "" for the default graph or the canonical graph term
 * (e.g. "<urn:g>", "_:c14n0"); kind is "missing_quad" or "extra_quad";
 * statement is the canonical N-Quads statement without the trailing
 * newline. */
CANON_API canon_result *canon_rdfc_diff(const char *first,
                                        size_t first_len,
                                        const char *second,
                                        size_t second_len);

/* -- JSON-LD 1.1 expansion to RDF ---------------------------------------- */

/* W3C JSON-LD 1.1 expansion to an RDF dataset, canonicalized under
 * W3C RDF Dataset Canonicalization 1.0 (RDFC-1.0): the canonical N-Quads
 * form of the JSON-LD document (input: UTF-8 text, input_len bytes).
 * Remote contexts are refused (no context loader over the C ABI; no
 * network access). Blank nodes are relabeled c14n0, c14n1, ... and
 * statements sorted into code point order, each ending " .\n"; an empty
 * dataset yields an empty payload. */
CANON_API canon_result *canon_jsonld_canonical_rdf(const char *input,
                                                   size_t input_len);

/* Lowercase SHA-256 hex digest of the canonical N-Quads form of a
 * JSON-LD 1.1 document's RDF dataset (64 ASCII bytes, no newline). */
CANON_API canon_result *canon_jsonld_canonical_digest(const char *input,
                                                      size_t input_len);

/* Sets *out_equivalent to 1 when first and second are JSON-LD 1.1
 * documents describing equivalent RDF datasets (identical RDFC-1.0
 * canonical N-Quads forms), 0 otherwise, and returns CANON_OK. */
CANON_API canon_status canon_jsonld_equivalent(const char *first,
                                               size_t first_len,
                                               const char *second,
                                               size_t second_len,
                                               int *out_equivalent);

/* -- CBOR-LD 1.0 --------------------------------------------------------- */

/* Encodes a JSON-LD document (UTF-8 text, document_len bytes) as a
 * CBOR-LD 1.0 payload (binary CBOR output). options_json is a UTF-8
 * JSON options object ({"registry_entry": ..., "registry_entry_id": ...,
 * "registry": ..., "contexts": {url: context}, "type_tables": ...});
 * NULL or empty selects the published default entry 1 with no remote
 * contexts. Remote contexts resolve only through "contexts". */
CANON_API canon_result *canon_cborld_encode(const char *document,
                                            size_t document_len,
                                            const char *options_json,
                                            size_t options_json_len);

/* Decodes a CBOR-LD 1.0 payload (binary CBOR, payload_len bytes) to its
 * JSON-LD document (UTF-8 compact JSON text). options_json is the
 * options object described at canon_cborld_encode; NULL or empty selects
 * the default options. */
CANON_API canon_result *canon_cborld_decode(const char *payload,
                                            size_t payload_len,
                                            const char *options_json,
                                            size_t options_json_len);

/* -- comparison ---------------------------------------------------------- */

/* Sets *out_equivalent to 1 when first and second are canonically
 * equivalent under profile, 0 otherwise, and returns CANON_OK. */
CANON_API canon_status canon_equivalent(const char *format,
                                        const char *first,
                                        size_t first_len,
                                        const char *second,
                                        size_t second_len,
                                        const char *profile,
                                        int *out_equivalent);

/* Structured comparison under profile. Returns JSON text: format, profile,
 * profile_definition, equivalent, summary, differences. */
CANON_API canon_result *canon_diff(const char *format,
                                   const char *first,
                                   size_t first_len,
                                   const char *second,
                                   size_t second_len,
                                   const char *profile);

/* -- structural three-way merge ------------------------------------------ */

/* Three-way merge of base, ours and theirs in format (JSON, YAML, XML or
 * HTML; other formats return CANON_ERROR_UNSUPPORTED). XML and HTML
 * align elements by the default identity attribute (xml:id / id) and
 * report selector conflict paths. Returns JSON text: merged (canonical
 * form, ours wins at conflicts), clean, conflicts. */
CANON_API canon_result *canon_merge(const char *format,
                                    const char *base,
                                    size_t base_len,
                                    const char *ours,
                                    size_t ours_len,
                                    const char *theirs,
                                    size_t theirs_len);

/* Three-way merge with an explicit XML/HTML element identity attribute
 * (additive over canon_merge). identity_attribute is a NUL-terminated
 * attribute name ("xml:id", "id", "{urn:x}id"); NULL selects the format
 * default (xml:id for XML, id for HTML); an empty string disables
 * identity alignment. Ignored by JSON/YAML. */
CANON_API canon_result *canon_merge_options(const char *format,
                                            const char *base,
                                            size_t base_len,
                                            const char *ours,
                                            size_t ours_len,
                                            const char *theirs,
                                            size_t theirs_len,
                                            const char *identity_attribute);

/* -- patch --------------------------------------------------------------- */

/* Generate a patch from from to to: RFC 6902 JSON operations as compact
 * JSON text for JSON/YAML, an RFC 5261 <diff> document for XML. */
CANON_API canon_result *canon_patch_generate(const char *format,
                                             const char *from,
                                             size_t from_len,
                                             const char *to,
                                             size_t to_len);

/* Apply a patch document to document and return the patched document in
 * the format's canonical form. patch is an RFC 6902 operations document
 * for JSON/YAML or an RFC 5261 <diff> document for XML. */
CANON_API canon_result *canon_patch_apply(const char *format,
                                          const char *document,
                                          size_t document_len,
                                          const char *patch,
                                          size_t patch_len);

/* Apply an RFC 7396 JSON Merge Patch to target and return the patched
 * document in the format's canonical form. */
CANON_API canon_result *canon_merge_patch(const char *format,
                                          const char *target,
                                          size_t target_len,
                                          const char *patch,
                                          size_t patch_len);

/* Generate the RFC 7396 JSON Merge Patch from from to to, as compact JSON
 * text. */
CANON_API canon_result *canon_merge_generate(const char *format,
                                             const char *from,
                                             size_t from_len,
                                             const char *to,
                                             size_t to_len);

/* -- multi-document streams (moxml/canon#447) ---------------------------- */

/* Canonical YAML multi-document stream: every ---separated document
 * canonicalized by the single-document YAML canonicalizer and
 * concatenated (each document's form starts with "---" and ends with
 * "\n"; a document-less stream is the empty string). */
CANON_API canon_result *canon_yaml_multidoc_canonical_form(const char *input,
                                                           size_t input_len);

/* Lowercase SHA-256 hex digest of the canonical YAML multi-document
 * stream (64 ASCII bytes, no newline). */
CANON_API canon_result *canon_yaml_multidoc_canonical_digest(const char *input,
                                                             size_t input_len);

/* Per-document SHA-256 hex digests of a YAML multi-document stream as
 * a JSON array of strings, in stream order. */
CANON_API canon_result *canon_yaml_multidoc_digests(const char *input,
                                                    size_t input_len);

/* Document-count-aware equivalence of two YAML multi-document streams:
 * true when both have the same number of documents and each
 * corresponding document has the same canonical form. Writes 1 or 0 to
 * out_equivalent. */
CANON_API canon_status canon_yaml_multidoc_equivalent(const char *first,
                                                      size_t first_len,
                                                      const char *second,
                                                      size_t second_len,
                                                      int *out_equivalent);

/* Canonical JSON Lines form: one RFC 8785 JCS canonical JSON record per
 * line, each terminated with "\n" ("" for zero records). sorted is 0
 * for the order-sensitive default or non-zero for the sorted-set
 * dataset mode (records sorted bytewise). */
CANON_API canon_result *canon_jsonl_canonical_form(const char *input,
                                                   size_t input_len,
                                                   int sorted);

/* Lowercase SHA-256 hex digest of the canonical JSON Lines stream: the
 * canonical records joined by "\n" without the final terminator, so a
 * one-record stream matches canon_canonical_digest("json", record). */
CANON_API canon_result *canon_jsonl_canonical_digest(const char *input,
                                                     size_t input_len,
                                                     int sorted);

/* Per-record SHA-256 hex digests of a JSON Lines stream as a JSON array
 * of strings, in input order. */
CANON_API canon_result *canon_jsonl_digests(const char *input,
                                            size_t input_len);

/* JSON Lines equivalence: order-sensitive when sorted is 0, sorted
 * multiset when non-zero. Writes 1 or 0 to out_equivalent. */
CANON_API canon_status canon_jsonl_equivalent(const char *first,
                                              size_t first_len,
                                              const char *second,
                                              size_t second_len,
                                              int sorted,
                                              int *out_equivalent);

/* -- result handle ------------------------------------------------------- */

/* Status of result; CANON_ERROR_INVALID_ARGUMENT when result is NULL. */
CANON_API canon_status canon_result_status(const canon_result *result);

/* Borrowed pointer to the result payload (canonical text, JSON text, digest
 * or error message). *out_len (when out_len is non-NULL) receives the
 * payload length in bytes, excluding the trailing NUL byte written at
 * index *out_len. The pointer is valid until canon_result_free(result).
 * Returns NULL (and stores 0 in *out_len) when result is NULL. */
CANON_API const char *canon_result_data(const canon_result *result,
                                        size_t *out_len);

/* Payload length in bytes (excluding the trailing NUL). 0 when result is
 * NULL. */
CANON_API size_t canon_result_len(const canon_result *result);

/* Frees a result handle. NULL is a no-op. */
CANON_API void canon_result_free(canon_result *result);

/* -- last error ---------------------------------------------------------- */

/* Returns a newly allocated copy of the calling thread's last error
 * message, or NULL when the last data-producing/comparison call on this
 * thread succeeded. Free it with canon_string_free. Does not clear the
 * slot. */
CANON_API char *canon_last_error(void);

/* Frees a string returned by canon_last_error. NULL is a no-op. */
CANON_API void canon_string_free(char *string);

/* -- wave-2 signing preimages: COSE, SCITT, C2PA (moxml/canon-rs#64) ------ */

/* Every signing operation computes canonical preimages or signature
 * structures and delegates cryptography to a pluggable backend. The C ABI
 * ships the deterministic `test` backend name (no cryptography; structure,
 * preimage and tamper tests only). CBOR header arguments are raw CBOR map
 * bytes; an empty (NULL, 0) header is the empty map. Path arguments are
 * arrays of NUL-terminated lowercase hex strings (32-byte hashes). Binary
 * preimage results are raw bytes (read with canon_result_len /
 * canon_result_data, not as text); verify results are JSON text
 * `{ "valid": bool, "reason": string|null }`. */

/* RFC 9052 Section 4.4 Sig_structure bytes (deterministic CBOR). */
CANON_API canon_result *canon_cose_sig_structure(const char *payload,
                                                 size_t payload_len,
                                                 const char *protected_header_bytes,
                                                 size_t protected_header_bytes_len,
                                                 const char *external_aad,
                                                 size_t external_aad_len);

/* Deterministic encoding of a COSE protected header CBOR map. */
CANON_API canon_result *canon_cose_protected_header_encode(const char *header_cbor,
                                                           size_t header_cbor_len);

/* Builds and signs a COSE_Sign1 message through the pluggable test backend.
 * Returns the deterministic CBOR message (binary). */
CANON_API canon_result *canon_cose_sign1_create(const char *payload,
                                                size_t payload_len,
                                                const char *protected_header_cbor,
                                                size_t protected_header_cbor_len,
                                                const char *private_key,
                                                size_t private_key_len,
                                                const char *unprotected_header_cbor,
                                                size_t unprotected_header_cbor_len,
                                                const char *external_aad,
                                                size_t external_aad_len,
                                                int detached,
                                                int tagged,
                                                const char *backend);

/* Verifies a COSE_Sign1 message with an attached payload; returns JSON
 * {valid, reason}. An empty public_key (NULL, 0 or length 0) is treated as
 * absent (verification reports missing_key). */
CANON_API canon_result *canon_cose_sign1_verify(const char *message,
                                                size_t message_len,
                                                const char *public_key,
                                                size_t public_key_len,
                                                const char *external_aad,
                                                size_t external_aad_len,
                                                const char *backend);

/* Verifies a detached COSE_Sign1 message against payload. */
CANON_API canon_result *canon_cose_sign1_verify_detached(const char *message,
                                                         size_t message_len,
                                                         const char *public_key,
                                                         size_t public_key_len,
                                                         const char *payload,
                                                         size_t payload_len,
                                                         const char *external_aad,
                                                         size_t external_aad_len,
                                                         const char *backend);

/* Deterministic CBOR of a C2PA claim map (binary). */
CANON_API canon_result *canon_c2pa_claim_cbor(const char *claim_cbor,
                                              size_t claim_cbor_len);

/* Lowercase SHA-256 hex digest of the deterministic C2PA claim CBOR. */
CANON_API canon_result *canon_c2pa_claim_digest(const char *claim_cbor,
                                                size_t claim_cbor_len);

/* The C2PA Sig_structure preimage bytes (binary). */
CANON_API canon_result *canon_c2pa_sig_structure(const char *claim_cbor,
                                                 size_t claim_cbor_len,
                                                 const char *protected_header_cbor,
                                                 size_t protected_header_cbor_len);

/* Signs a C2PA claim as a detached COSE_Sign1_Tagged (binary CBOR). */
CANON_API canon_result *canon_c2pa_sign_claim(const char *claim_cbor,
                                              size_t claim_cbor_len,
                                              const char *protected_header_cbor,
                                              size_t protected_header_cbor_len,
                                              const char *private_key,
                                              size_t private_key_len,
                                              const char *unprotected_header_cbor,
                                              size_t unprotected_header_cbor_len,
                                              const char *backend);

/* Verifies a C2PA claim signature; returns JSON {valid, reason}. */
CANON_API canon_result *canon_c2pa_verify_claim(const char *claim_cbor,
                                                size_t claim_cbor_len,
                                                const char *signature,
                                                size_t signature_len,
                                                const char *public_key,
                                                size_t public_key_len,
                                                const char *backend);

/* RFC 9162 inclusion proof content CBOR                                */
/* [tree_size, leaf_index, [hash, ...]] (binary). */
CANON_API canon_result *canon_scitt_inclusion_proof_content(uint64_t tree_size,
                                                            uint64_t leaf_index,
                                                            const char *const *inclusion_path_hex,
                                                            size_t inclusion_path_hex_count);

/* RFC 9162 consistency proof content CBOR                             */
/* [tree_size_1, tree_size_2, [hash, ...]] (binary). */
CANON_API canon_result *canon_scitt_consistency_proof_content(uint64_t tree_size_1,
                                                              uint64_t tree_size_2,
                                                              const char *const *consistency_path_hex,
                                                              size_t consistency_path_hex_count);

/* The deterministic Sig_structure preimage bytes of a SCITT Signed
 * Statement (binary). */
CANON_API canon_result *canon_scitt_signed_statement_sig_structure(const char *payload,
                                                                   size_t payload_len,
                                                                   const char *issuer,
                                                                   size_t issuer_len,
                                                                   const char *subject,
                                                                   size_t subject_len,
                                                                   const char *protected_header_cbor,
                                                                   size_t protected_header_cbor_len,
                                                                   const char *cwt_claims_cbor,
                                                                   size_t cwt_claims_cbor_len,
                                                                   const char *external_aad,
                                                                   size_t external_aad_len);

/* Builds and signs a SCITT Signed Statement (binary CBOR). */
CANON_API canon_result *canon_scitt_signed_statement(const char *payload,
                                                     size_t payload_len,
                                                     const char *issuer,
                                                     size_t issuer_len,
                                                     const char *subject,
                                                     size_t subject_len,
                                                     const char *protected_header_cbor,
                                                     size_t protected_header_cbor_len,
                                                     const char *private_key,
                                                     size_t private_key_len,
                                                     const char *cwt_claims_cbor,
                                                     size_t cwt_claims_cbor_len,
                                                     int detached,
                                                     const char *external_aad,
                                                     size_t external_aad_len,
                                                     const char *backend);

/* Verifies a SCITT Signed Statement (attached payload); JSON {valid, reason}. */
CANON_API canon_result *canon_scitt_verify_signed_statement(const char *message,
                                                            size_t message_len,
                                                            const char *public_key,
                                                            size_t public_key_len,
                                                            const char *external_aad,
                                                            size_t external_aad_len,
                                                            const char *backend);

/* Verifies a detached SCITT Signed Statement against payload. */
CANON_API canon_result *canon_scitt_verify_signed_statement_detached(const char *message,
                                                                     size_t message_len,
                                                                     const char *public_key,
                                                                     size_t public_key_len,
                                                                     const char *payload,
                                                                     size_t payload_len,
                                                                     const char *external_aad,
                                                                     size_t external_aad_len,
                                                                     const char *backend);

/* The deterministic Sig_structure preimage bytes of an RFC 9162 inclusion
 * receipt (binary). */
CANON_API canon_result *canon_scitt_inclusion_receipt_sig_structure(const char *root,
                                                                    size_t root_len,
                                                                    const char *issuer,
                                                                    size_t issuer_len,
                                                                    const char *subject,
                                                                    size_t subject_len,
                                                                    const char *protected_header_cbor,
                                                                    size_t protected_header_cbor_len,
                                                                    uint64_t tree_size,
                                                                    uint64_t leaf_index,
                                                                    const char *const *inclusion_path_hex,
                                                                    size_t inclusion_path_hex_count,
                                                                    const char *cwt_claims_cbor,
                                                                    size_t cwt_claims_cbor_len,
                                                                    const char *external_aad,
                                                                    size_t external_aad_len);

/* The deterministic Sig_structure preimage bytes of an RFC 9162 consistency
 * receipt (binary). */
CANON_API canon_result *canon_scitt_consistency_receipt_sig_structure(const char *newer_root,
                                                                      size_t newer_root_len,
                                                                      const char *issuer,
                                                                      size_t issuer_len,
                                                                      const char *subject,
                                                                      size_t subject_len,
                                                                      const char *protected_header_cbor,
                                                                      size_t protected_header_cbor_len,
                                                                      uint64_t tree_size_1,
                                                                      uint64_t tree_size_2,
                                                                      const char *const *consistency_path_hex,
                                                                      size_t consistency_path_hex_count,
                                                                      const char *cwt_claims_cbor,
                                                                      size_t cwt_claims_cbor_len,
                                                                      const char *external_aad,
                                                                      size_t external_aad_len);

/* Builds and signs an RFC 9162 inclusion receipt (binary CBOR). */
CANON_API canon_result *canon_scitt_inclusion_receipt(const char *root,
                                                      size_t root_len,
                                                      const char *issuer,
                                                      size_t issuer_len,
                                                      const char *subject,
                                                      size_t subject_len,
                                                      const char *protected_header_cbor,
                                                      size_t protected_header_cbor_len,
                                                      const char *private_key,
                                                      size_t private_key_len,
                                                      uint64_t tree_size,
                                                      uint64_t leaf_index,
                                                      const char *const *inclusion_path_hex,
                                                      size_t inclusion_path_hex_count,
                                                      const char *cwt_claims_cbor,
                                                      size_t cwt_claims_cbor_len,
                                                      int detached,
                                                      const char *external_aad,
                                                      size_t external_aad_len,
                                                      const char *backend);

/* Builds and signs an RFC 9162 consistency receipt (binary CBOR). */
CANON_API canon_result *canon_scitt_consistency_receipt(const char *newer_root,
                                                        size_t newer_root_len,
                                                        const char *issuer,
                                                        size_t issuer_len,
                                                        const char *subject,
                                                        size_t subject_len,
                                                        const char *protected_header_cbor,
                                                        size_t protected_header_cbor_len,
                                                        const char *private_key,
                                                        size_t private_key_len,
                                                        uint64_t tree_size_1,
                                                        uint64_t tree_size_2,
                                                        const char *const *consistency_path_hex,
                                                        size_t consistency_path_hex_count,
                                                        const char *cwt_claims_cbor,
                                                        size_t cwt_claims_cbor_len,
                                                        int detached,
                                                        const char *external_aad,
                                                        size_t external_aad_len,
                                                        const char *backend);

/* Verifies a SCITT or COSE receipt (attached payload); JSON {valid, reason}. */
CANON_API canon_result *canon_scitt_verify_receipt(const char *receipt,
                                                   size_t receipt_len,
                                                   const char *public_key,
                                                   size_t public_key_len,
                                                   const char *external_aad,
                                                   size_t external_aad_len,
                                                   const char *backend);

/* Verifies a detached SCITT or COSE receipt against root. */
CANON_API canon_result *canon_scitt_verify_receipt_detached(const char *receipt,
                                                            size_t receipt_len,
                                                            const char *public_key,
                                                            size_t public_key_len,
                                                            const char *root,
                                                            size_t root_len,
                                                            const char *external_aad,
                                                            size_t external_aad_len,
                                                            const char *backend);

/* -- wave-2 signing preimages: Data Integrity (moxml/canon-rs#65) -------- */

/* contexts_json is a JSON object mapping remote context URLs to context
 * documents (JSON objects or JSON text strings). */

/* Canonical Data Integrity proof configuration (JCS text or canonical
 * N-Quads). cryptosuite may be NULL/empty to use the proof option. */
CANON_API canon_result *canon_data_integrity_proof_configuration(const char *document,
                                                                 size_t document_len,
                                                                 const char *proof_options,
                                                                 size_t proof_options_len,
                                                                 const char *cryptosuite,
                                                                 size_t cryptosuite_len,
                                                                 const char *contexts_json,
                                                                 size_t contexts_json_len);

/* Canonical transformed unsecured document (JCS text or canonical N-Quads). */
CANON_API canon_result *canon_data_integrity_transformed_document(const char *document,
                                                                  size_t document_len,
                                                                  const char *cryptosuite,
                                                                  size_t cryptosuite_len,
                                                                  const char *contexts_json,
                                                                  size_t contexts_json_len);

/* The binary Data Integrity signing preimage                            */
/* (proofConfigHash || transformedDocumentHash). */
CANON_API canon_result *canon_data_integrity_hash_data(const char *document,
                                                       size_t document_len,
                                                       const char *proof_options,
                                                       size_t proof_options_len,
                                                       const char *cryptosuite,
                                                       size_t cryptosuite_len,
                                                       const char *contexts_json,
                                                       size_t contexts_json_len);

/* Lowercase hex of the Data Integrity signing preimage. */
CANON_API canon_result *canon_data_integrity_hash_data_hex(const char *document,
                                                           size_t document_len,
                                                           const char *proof_options,
                                                           size_t proof_options_len,
                                                           const char *cryptosuite,
                                                           size_t cryptosuite_len,
                                                           const char *contexts_json,
                                                           size_t contexts_json_len);

/* Creates a Data Integrity proof through the pluggable test backend;
 * returns the proof JSON object. */
CANON_API canon_result *canon_data_integrity_create_proof(const char *document,
                                                          size_t document_len,
                                                          const char *proof_options,
                                                          size_t proof_options_len,
                                                          const char *private_key,
                                                          size_t private_key_len,
                                                          const char *cryptosuite,
                                                          size_t cryptosuite_len,
                                                          const char *contexts_json,
                                                          size_t contexts_json_len,
                                                          const char *backend);

/* Verifies a Data Integrity proof; returns JSON with verified,
 * cryptosuite, reason, canonical artifacts and the preimage hex values.
 * An empty public_key resolves the did:key verificationMethod. */
CANON_API canon_result *canon_data_integrity_verify_proof(const char *document,
                                                          size_t document_len,
                                                          const char *public_key,
                                                          size_t public_key_len,
                                                          const char *contexts_json,
                                                          size_t contexts_json_len,
                                                          const char *backend);

/* -- wave-2 signing preimages: JWS, A2A receipts, PQ delegation (#66) ---- */

/* Encodes a JWS protected header JSON object as base64url(JCS(header)). */
CANON_API canon_result *canon_jws_encode_protected_header(const char *header_json,
                                                          size_t header_json_len);

/* Decodes a base64url protected header into canonical JSON text. */
CANON_API canon_result *canon_jws_decode_protected_header(const char *encoded,
                                                          size_t encoded_len);

/* RFC 7515 Section 5.1 signing input over a JCS header and JSON payload. */
CANON_API canon_result *canon_jws_signing_input(const char *header_json,
                                                size_t header_json_len,
                                                const char *payload_json,
                                                size_t payload_json_len);

/* RFC 7515 Section 5.1 signing input over a JCS header and raw octets. */
CANON_API canon_result *canon_jws_signing_input_bytes(const char *header_json,
                                                      size_t header_json_len,
                                                      const char *payload,
                                                      size_t payload_len);

/* Signs a JWS over a JSON payload through the pluggable test backend;
 * returns {protected, signature} JSON. */
CANON_API canon_result *canon_jws_sign(const char *header_json,
                                       size_t header_json_len,
                                       const char *payload_json,
                                       size_t payload_json_len,
                                       const char *private_key,
                                       size_t private_key_len,
                                       const char *backend,
                                       const char *alg,
                                       size_t alg_len);

/* Signs a JWS over raw payload octets through the pluggable test backend. */
CANON_API canon_result *canon_jws_sign_bytes(const char *header_json,
                                             size_t header_json_len,
                                             const char *payload,
                                             size_t payload_len,
                                             const char *private_key,
                                             size_t private_key_len,
                                             const char *backend,
                                             const char *alg,
                                             size_t alg_len);

/* Verifies a JWS signature over a JSON payload; writes 1 or 0 to
 * out_verified and returns CANON_OK on a decision (bad signature -> 0). */
CANON_API canon_status canon_jws_verify(const char *protected_header,
                                        size_t protected_header_len,
                                        const char *payload_json,
                                        size_t payload_json_len,
                                        const char *signature,
                                        size_t signature_len,
                                        const char *public_key,
                                        size_t public_key_len,
                                        const char *backend,
                                        int *out_verified);

/* Verifies a JWS signature over raw payload octets. */
CANON_API canon_status canon_jws_verify_bytes(const char *protected_header,
                                              size_t protected_header_len,
                                              const char *payload,
                                              size_t payload_len,
                                              const char *signature,
                                              size_t signature_len,
                                              const char *public_key,
                                              size_t public_key_len,
                                              const char *backend,
                                              int *out_verified);

/* Canonical A2A Agent Card payload (JCS without signatures). */
CANON_API canon_result *canon_agent_card_canonical_payload(const char *card_json,
                                                           size_t card_json_len);

/* Creates an A2A AgentCardSignature JSON object through the pluggable test
 * backend. */
CANON_API canon_result *canon_agent_card_sign(const char *card_json,
                                              size_t card_json_len,
                                              const char *protected_header_json,
                                              size_t protected_header_json_len,
                                              const char *private_key,
                                              size_t private_key_len,
                                              const char *unprotected_header_json,
                                              size_t unprotected_header_json_len,
                                              const char *backend,
                                              const char *alg,
                                              size_t alg_len);

/* Verifies an A2A AgentCardSignature JSON object; writes 1 or 0 to
 * out_verified. */
CANON_API canon_status canon_agent_card_verify(const char *card_json,
                                               size_t card_json_len,
                                               const char *signature_json,
                                               size_t signature_json_len,
                                               const char *public_key,
                                               size_t public_key_len,
                                               const char *backend,
                                               int *out_verified);

/* Lowercase hex SHA-256 content_id of an A2A signed receipt. */
CANON_API canon_result *canon_signed_receipt_content_id(const char *receipt_json,
                                                        size_t receipt_json_len);

/* The JCS signature preimage of an A2A signed receipt. */
CANON_API canon_result *canon_signed_receipt_signature_preimage(const char *receipt_json,
                                                                size_t receipt_json_len);

/* Signs an A2A signed receipt through the pluggable test backend. */
CANON_API canon_result *canon_signed_receipt_sign(const char *receipt_json,
                                                  size_t receipt_json_len,
                                                  const char *private_key,
                                                  size_t private_key_len,
                                                  const char *kid,
                                                  size_t kid_len,
                                                  const char *signer_public_key,
                                                  size_t signer_public_key_len,
                                                  const char *alg,
                                                  size_t alg_len,
                                                  const char *backend);

/* Verifies an A2A signed receipt; returns JSON {code, result, reason}. */
CANON_API canon_result *canon_signed_receipt_verify(const char *receipt_json,
                                                    size_t receipt_json_len,
                                                    const char *did_documents_json,
                                                    size_t did_documents_json_len,
                                                    const char *trusted_public_keys_json,
                                                    size_t trusted_public_keys_json_len,
                                                    const char *backend);

/* The JCS bytes of a PQ hybrid delegation envelope without signatures. */
CANON_API canon_result *canon_pq_delegation_canonical_bytes(const char *envelope_json,
                                                            size_t envelope_json_len);

/* The binary PQ hybrid delegation signing preimage. */
CANON_API canon_result *canon_pq_delegation_preimage(const char *envelope_json,
                                                     size_t envelope_json_len);

/* The lowercase hex form of the PQ hybrid delegation signing preimage. */
CANON_API canon_result *canon_pq_delegation_preimage_hex(const char *envelope_json,
                                                         size_t envelope_json_len);

/* The composite shake256: key identifier from hex-encoded Ed25519 and
 * ML-DSA-65 public keys. */
CANON_API canon_result *canon_pq_delegation_composite_kid(const char *ed25519_public_key_hex,
                                                          size_t ed25519_public_key_hex_len,
                                                          const char *ml_dsa_65_public_key_hex,
                                                          size_t ml_dsa_65_public_key_hex_len);

/* Signs a PQ hybrid delegation envelope through the pluggable test backend. */
CANON_API canon_result *canon_pq_delegation_sign(const char *envelope_json,
                                                 size_t envelope_json_len,
                                                 const char *ed25519_private_key,
                                                 size_t ed25519_private_key_len,
                                                 const char *ml_dsa_65_private_key,
                                                 size_t ml_dsa_65_private_key_len,
                                                 const char *backend);

/* Verifies a PQ hybrid delegation envelope; returns the result string
 * VALID, MALFORMED, KID_MISMATCH, SIGNATURE_INVALID or EXPIRED. */
CANON_API canon_result *canon_pq_delegation_verify(const char *envelope_json,
                                                   size_t envelope_json_len,
                                                   const char *ed25519_public_key_hex,
                                                   size_t ed25519_public_key_hex_len,
                                                   const char *ml_dsa_65_public_key_hex,
                                                   size_t ml_dsa_65_public_key_hex_len,
                                                   int64_t verification_time,
                                                   const char *backend);

#ifdef __cplusplus
}
#endif

#endif /* CANON_H */
