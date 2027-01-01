# Provenance and divergence ledger

The fixtures in this directory are a curated subset of open W3C
JSON-LD 1.2 draft `toRdf` evaluation tests, vendored alongside the
pinned W3C JSON-LD 1.1 subset in `../jsonld/` (moxml/canon-rs#68).

- Upstream repository: <https://github.com/w3c/json-ld-api>
- Test directory: `tests/toRdf/` (`tests/toRdf-manifest.jsonld`)
- Draft date: December 2026 (open draft PR branches)
- Retrieved: 2027-01-02
- License: W3C Software and Document License (see `LICENSE.md`)

The JSON-LD 1.2 API draft lives on the `w3c/json-ld-api`
`prepare-json-ld12` branch (draft API text; the 1.2 test suite is still
the 1.1 test tree) and new draft tests arrive through open PR
branches. This subset vendors the eight `toRdf` delta rows those open
draft PRs add:

| Local test | Upstream test | PR | Source ref | Commit |
| --- | --- | --- | --- | --- |
| `#t0135` | `toRdf/0135-{in.jsonld,out.nq}` | w3c/json-ld-api#770 | `w3c/json-ld-api` branch `anatoly/750-container-null` | `0341d41c62d20a5b1b1d70bf8f6d267c40dcd0e1` |
| `#t0200`-`#t0203` | `toRdf/020{0,1,2,3}-{in.jsonld,out.nq}` | w3c/json-ld-api#585 | `w3c/json-ld-api` branch `add-graph-container-array-tests` | `cb225ffe15ec02a15aad8f18544097f929d94bc5` |
| `#tc039`, `#tc040` | `toRdf/c03{9,0}-{in.jsonld,out.nq}` | w3c/json-ld-api#720 | `skydudie/json-ld-api` branch `test/embedded-and-isolated-type-scoped-contexts` | `224179166cb57e51d13265d3746235b733563291` |
| `#tpr44` | `toRdf/pr44-{in.jsonld,out.nq}` | w3c/json-ld-api#721 | `skydudie/json-ld-api` branch `test/protected-term-redefinition-spellings` | `fd1f263adf8283bdf055e886abac87022ecaafd1` |

`manifest.json` lists the eight selected tests with their input,
expected output, options, upstream source (repository, PR, branch,
commit) and any ledger family. Fixture files keep their upstream
relative paths under `toRdf/`. The files are byte-identical to the
copies migrated into the moxml/conformance corpus
(`manifests/jsonld12.json` and `vectors/jsonld12/`, PR #25) and to the
canon Ruby subset (`spec/fixtures/jsonld/draft12/`, moxml/canon#529).

The pinned W3C JSON-LD 1.1 suite subset in `../jsonld/` is unchanged
(78 rows in `tests/jsonld.rs`, plus the optional full 1.1 runner in
`tests/jsonld_w3c.rs`).

## Status of the eight draft rows

`tests/jsonld12.rs` runs every row through
`canon_rs::jsonld::canonical_rdf_with` and compares RDFC-1.0 canonical
N-Quads.

| Test | Outcome | Detail |
| --- | --- | --- |
| `#t0135` | pass | 1.1-to-1.2 delta, `container_null`: `"@container": null` is equivalent to no `@container` entry (PR #770, draft changelog 2026-12-29, issue #750). Implemented in `src/jsonld/context.rs`; pinned by `jsonld12_container_null_is_equivalent_to_no_container_mapping`. |
| `#tc039` | pass | 1.1 erratum: type-scoped context defined in an embedded context. |
| `#tc040` | pass | 1.1 erratum: outer type-scoped context does not survive a property-scoped context null reset. |
| `#tpr44` | pass | 1.1 erratum: protected term redefinition compared after IRI expansion. |
| `#t0200` | ledgered | `graph_container_array` (see below). |
| `#t0201` | ledgered | `graph_container_array` (see below). |
| `#t0202` | ledgered | `graph_container_array` (see below). |
| `#t0203` | ledgered | `graph_container_array` (see below). |

### Implemented 1.1-to-1.2 deltas

* **`@container: null`** (PR #770, `#t0135`): a term definition with
  `"@container": null` is treated as having no container mapping
  (previously rejected as `invalid container mapping`). Other invalid
  `@container` values (empty arrays, booleans, numbers, unknown
  keywords) remain refused. Valid 1.1 documents are unaffected.
* **`@version: 1.2`** (JSON-LD 1.2 Processing Algorithms and API draft,
  Context Processing Algorithm step 5.3): context processing accepts
  both `1.1` and `1.2` as `@version` values; `1.0` and any other value
  is still refused (the 1.1 negative row `#tep03` uses `@version: 1.0`
  and stays green). Results for 1.2 contexts are identical to the
  equivalent 1.1 context. Pinned by
  `jsonld12_context_version_1_2_is_accepted_with_1_1_results`; there is
  no draft row for `@version` in this subset. (The canon Ruby
  implementation still accepts only `1.1`.)

### Ledgered divergence: `graph_container_array` (#t0200-#t0203)

Draft PR #585 (`add-graph-container-array-tests`) adds four tests whose
expected `toRdf` dataset is empty and whose expected expansion is `[]`:
a `@graph` container holds an array of plain literals (`#t0200`,
`#t0202`) or IRIs via `@type: @id` (`#t0201`, `#t0203`), with and
without a nullified property-scoped context.

canon's expansion wraps each non-graph item of a `@graph` container in
a graph object
(`{"@graph": [ev]}`), per the JSON-LD 1.1 expansion algorithm, and
Node Map Generation creates a blank-node graph for it; toRDF then emits
one blank-node reference quad per item. All four rows therefore
produce, stably:

```nquads
<ex:outer> <ex:p> _:c14n0 .
<ex:outer> <ex:p> _:c14n1 .
```

where the draft expects the values dropped (empty N-Quads).

The family is ledgered as a known divergence pending the JSON-LD 1.2
draft surface: PR #585 has been open since December 2023 and the
expected behavior changes `@graph` container handling relative to the
current 1.1 algorithm, so it is not implemented while the drafts are
unsettled. `tests/jsonld12.rs` pins the exact divergent canonical
output above and fails if a ledgered row passes (stale ledger) or
drifts to a different failure. This matches the canon Ruby ledger
(`spec/fixtures/jsonld/draft12/manifest.json`) and the moxml/conformance
`jsonld12` manifest (`upstream ledger_family: graph_container_array`).

## Out of scope for this subset

* Expansion-only (`tests/expand/`), compaction, flattening and framing
  rows (canon-rs exposes expansion/toRDF only).
* JSON-LD-star and RDF 1.2 triple terms (the RDFC-1.0 lane does not
  model triple terms; see the README's RDFC-1.0 out-of-scope note).
* Remote document loading over the network (the offline loader still
  applies; none of the eight rows uses a remote context).

## Running the full W3C suite

* JSON-LD 1.1: `CANON_JSONLD_W3C_TESTS=<checkout>/tests cargo test
  --test jsonld_w3c` (unchanged; `w3c/json-ld-api` main
  `fd4f7eb41f679fb73a54923143c473c3a1d06093` runs 433 pass, 0 fail, 35
  skipped).
* JSON-LD 1.2 draft: `CANON_JSONLD12_W3C_TESTS=<checkout>/tests cargo
  test --test jsonld12_w3c`, where `<checkout>` is a W3C JSON-LD
  test-suite checkout that includes the draft rows (for example
  `w3c/json-ld-api` `main` or `prepare-json-ld12` with the eight rows
  above merged into `toRdf/` and `toRdf-manifest.jsonld`). With the
  eight draft rows merged onto main (`fd4f7eb`), the run reports
  `pass=437 ledgered=4 fail=0 skip=35`: the 433 in-scope 1.1 rows plus
  `#t0135`, `#tc039`, `#tc040`, `#tpr44` pass, and `#t0200`-`#t0203`
  ledger. The runner applies the same ledger and fails on unexpected
  failures, stale ledger entries or a changed ledgered divergence.
