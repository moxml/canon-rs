# Benchmarks — native fast paths (#69) and streaming/small-document XML (#70)

This page records the benchmark harness and the measured numbers for
canon-rs issues [#69](https://github.com/moxml/canon-rs/issues/69)
(native fast paths for JCS, deterministic CBOR, JSON Lines and RDFC
writers) and [#70](https://github.com/moxml/canon-rs/issues/70)
(streaming C14N/digest and small-document XML parse fast paths), for
the canon performance umbrella
(moxml/canon#521, moxml/canon#516).

## Harness

The harness is the example binary `examples/field_board_bench.rs`
(no new dependencies; uses the crate's own `sha2`). It generates the
same documents deterministically as the canon field board
(`scripts/competitor_bench.rb` in moxml/canon), and checks the exact
byte counts of the generated corpus against that board:

| Lane | Documents |
| --- | --- |
| JCS | JSON 100 KB (123,452 B), 1 MB (1,282,521 B), 10 MB (13,301,583 B) |
| deterministic CBOR | non-canonical CBOR 50 KB (26,280 B), 200 KB (106,107 B) |
| JSON Lines | 100 KB (129,801 B), 1 MB (1,348,015 B) |
| RDFC-1.0 | N-Quads with blank nodes 50 KB (48,007 B), 200 KB (201,652 B) |
| XML C14N / digest | fixture `isodoc-figures-spec-1-prex.xml` (6,664 B), 100 KB (113,438 B), 1 MB (1,171,314 B), 10 MB (12,078,969 B), optional 50 MB (61,814,172 B) |

The XML fixture is `tests/fixtures/xml/isodoc-figures-spec-1-prex.xml`,
copied byte-for-byte from the canon field board fixture
(`spec/fixtures/xml/isodoc-figures-spec-1-prex.xml` in moxml/canon,
MIT, same organization).

Commands:

```bash
# canonical run: all Rust lanes, best-of-N process CPU time
cargo run --release --features vendored --example field_board_bench

# also run the same-run Python/Ruby field baselines over the same files
# (needs jcs 0.3.0, canonicaljson 2.0.0, cbor2, nokogiri 1.20.0/libxml2 2.13.9)
PYTHONPATH=<deps> cargo run --release --features vendored \
  --example field_board_bench -- --competitors

# options: --quick, --lane <jcs,cbor,jsonl,rdfc,xml,stream> (comma-separated),
#          --stream-large (adds the 50 MB single-pass streaming row),
#          --docs-dir <path> (document cache, default target/field-board-docs)
```

`--competitors` drives `scripts/field_board_competitors.py` and
`scripts/field_board_competitors.rb`, which run the exact expressions
from the canon field board:

* `jcs`: `jcs.canonicalize(json.loads(text))`
* `canonicaljson`: `canonicaljson.encode_canonical_json(json.loads(text))`
* `cbor2`: `cbor2.dumps(cbor2.loads(data), canonical=True)`
* `jsonl`: `"\n".join(json.dumps(json.loads(line), sort_keys=True, separators=(",", ":")) for line in data.splitlines())`
* `nokogiri-c14n`: `Nokogiri::XML(xml, &:noblanks).canonicalize(XML_C14N_1_1, nil, false)`
* `nokogiri-digest`: `OpenSSL::Digest.new("SHA256").hexdigest(nokogiri_c14n(xml))`

### Methodology

Every lane is timed with **process CPU time**, not wall clock:
`CLOCK_PROCESS_CPUTIME_ID` on Unix (wall clock on non-Unix), warm-up
call, then the minimum of 3–9 consecutive samples with a 1.2 s budget
(`--quick`: minimum of 2–3 samples, 0.4 s). The Python baselines use
`time.process_time()` and the Ruby baselines use
`Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)` with the same
sample policy. This keeps a shared, heavily loaded host from distorting
the same-row ratios the way wall-clock means do; absolute ops/s still
drops under host load (cache/memory-bandwidth contention is counted as
CPU time), so the same-run ratios are the durable signal.

Each row also records the first 8 bytes (16 hex digits) of SHA-256 of
the produced bytes, so every optimization can be checked for
byte-identical output against the pre-change baseline.

### Environment and caveats

| | Value |
| --- | --- |
| Machine | Apple M5 Max (18 CPUs) |
| OS | macOS 27.2 (Darwin 27.2.0) |
| Host load | shared host, load average (1 m) roughly 75–160 during the runs (the committed field board ran on an M1 Max at load ~35) |
| Rust | 1.95.0, `--release`, `--features vendored` (leptris 1.10.40, yeptris/teptris vendored) |
| Python | 3.15.3: jcs 0.3.0, canonicaljson 2.0.0, cbor2 6.4.0 |
| Ruby | 4.1.0: nokogiri 1.20.0 (libxml2 2.13.9) |

The host is shared and loaded. Treat absolute throughput as depressed
relative to the committed field board (M1 Max at load ~35); the
same-run canon-rs-to-competitor ratios are the reliable comparison.
The "before" column was measured with `--quick` at the start of the
branch and the "after" column with the full sample policy; both are
best-of-N process CPU time.

## Results

Canon-rs lane rows (after):

| Lane | Document | Bytes | best ms | ops/s | MB/s | check |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| canon-rs (JCS) | 100 KB | 123,452 | 0.3690 | 2,710.0 | 334.56 | `569ee9e2ef124ad6` |
| canon-rs (JCS) | 1 MB | 1,282,521 | 4.2250 | 236.7 | 303.56 | `f96cf17a59527799` |
| canon-rs (JCS) | 10 MB | 13,301,583 | 46.7550 | 21.4 | 284.50 | `22ca8adea49dd656` |
| canon-rs (deterministic CBOR) | 50 KB | 26,280 | 0.0860 | 11,627.9 | 305.58 | `f8f99b16d1d6b274` |
| canon-rs (deterministic CBOR) | 200 KB | 106,107 | 0.3290 | 3,039.5 | 322.51 | `d64bd9977333dc10` |
| canon-rs (JSON Lines) | 100 KB | 129,801 | 0.5450 | 1,834.9 | 238.17 | `80b141866aeab898` |
| canon-rs (JSON Lines) | 1 MB | 1,348,015 | 4.8390 | 206.7 | 278.57 | `e3402d4cdb11362f` |
| canon-rs (Jsonl.digest_io, streaming digest) | 100 KB | 129,801 | 0.9030 | 1,107.4 | 143.74 | `5f6e6cd9b332f4ab` |
| canon-rs (Jsonl.digest_io, streaming digest) | 1 MB | 1,348,015 | 7.4320 | 134.6 | 181.38 | `c8be90a3df9a74ed` |
| canon-rs (RDFC-1.0) | 50 KB | 48,007 | 0.9670 | 1,034.1 | 49.65 | `9a6b13a67f006bcf` |
| canon-rs (RDFC-1.0) | 200 KB | 201,652 | 4.2380 | 236.0 | 47.58 | `2d57ac5ab6917897` |
| canon-rs (in-memory C14N 1.1) | fixture `isodoc-figures-spec-1-prex.xml` | 6,664 | 0.0530 | 18,867.9 | 125.74 | `554ba4607cc7d0d6` |
| canon-rs (in-memory C14N 1.1) | 100 KB | 113,438 | 1.3480 | 741.8 | 84.15 | `4b3e90948a200272` |
| canon-rs (in-memory C14N 1.1) | 1 MB | 1,171,314 | 13.3730 | 74.8 | 87.59 | `07ed57bbf2ae3fb1` |
| canon-rs (in-memory C14N 1.1) | 10 MB | 12,078,969 | 154.9100 | 6.5 | 77.97 | `843ee4860002d6be` |
| canon-rs (digest_io, streaming) | fixture `isodoc-figures-spec-1-prex.xml` | 6,664 | 0.0510 | 19,607.8 | 130.67 | `709bd589c8f3ace7` |
| canon-rs (Digest, in-memory) | fixture `isodoc-figures-spec-1-prex.xml` | 6,664 | 0.0590 | 16,949.2 | 112.95 | `709bd589c8f3ace7` |
| canon-rs (digest_io, streaming) | 10 MB | 12,078,969 | 79.8030 | 12.5 | 151.36 | `33c99e790de7b18d` |
| canon-rs (Digest, in-memory) | 10 MB | 12,078,969 | 180.5190 | 5.5 | 66.91 | `33c99e790de7b18d` |
| canon-rs (digest_io, streaming) | 50 MB | 61,814,172 | 422.3280 | 2.4 | 146.37 | `e076e8e73034f416` |

Same-run competitor baselines:

| Lane | Document | best ms | ops/s | MB/s | check |
| --- | --- | ---: | ---: | ---: | --- |
| jcs (Python) | 100 KB | 6.1030 | 163.9 | 20.23 | `569ee9e2ef124ad6` |
| canonicaljson (Python) | 100 KB | 1.1840 | 844.6 | 104.27 | `569ee9e2ef124ad6` |
| jcs (Python) | 1 MB | 68.7660 | 14.5 | 18.65 | `f96cf17a59527799` |
| canonicaljson (Python) | 1 MB | 13.7760 | 72.6 | 93.10 | `f96cf17a59527799` |
| jcs (Python) | 10 MB | 761.6800 | 1.3 | 17.46 | `22ca8adea49dd656` |
| canonicaljson (Python) | 10 MB | 149.1610 | 6.7 | 89.18 | `22ca8adea49dd656` |
| cbor2 canonical=True (Python) | 50 KB | 0.6240 | 1,602.6 | 42.12 | `f8f99b16d1d6b274` |
| cbor2 canonical=True (Python) | 200 KB | 2.4560 | 407.2 | 43.20 | `d64bd9977333dc10` |
| python json.loads + json.dumps(sort_keys) | 100 KB | 4.2930 | 232.9 | 30.24 | `db6e8dba4e4141b3` |
| python json.loads + json.dumps(sort_keys) | 1 MB | 46.8490 | 21.3 | 28.77 | `3bdd893fd54ab894` |
| nokogiri (libxml2 C14N 1.1) | fixture `isodoc-figures-spec-1-prex.xml` | 0.0800 | 12,500.0 | 83.30 | `554ba4607cc7d0d6` |
| nokogiri (libxml2 C14N 1.1) | 100 KB | 1.9250 | 519.5 | 58.93 | `4b3e90948a200272` |
| nokogiri (libxml2 C14N 1.1) | 1 MB | 18.5840 | 53.8 | 63.03 | `07ed57bbf2ae3fb1` |
| nokogiri (libxml2 C14N 1.1) | 10 MB | 236.2190 | 4.2 | 51.13 | `843ee4860002d6be` |
| libxml2 canonical bytes + OpenSSL | fixture `isodoc-figures-spec-1-prex.xml` | 0.0780 | 12,820.5 | 85.44 | `709bd589c8f3ace7` |
| libxml2 canonical bytes + OpenSSL | 10 MB | 236.2890 | 4.2 | 51.12 | `33c99e790de7b18d` |

Same-run field-board ratios (canon-rs ops/s ÷ best competitor ops/s;
`> 1.00x` means canon-rs leads):

| Lane | Document | Before | After | Best competitor after |
| --- | --- | ---: | ---: | --- |
| JCS | 100 KB | 1.41x | **3.21x** | canonicaljson (Python) |
| JCS | 1 MB | 1.44x | **3.26x** | canonicaljson (Python) |
| JCS | 10 MB | 1.45x | **3.19x** | canonicaljson (Python) |
| CBOR | 50 KB | 1.73x | **7.26x** | cbor2 canonical=True (Python) |
| CBOR | 200 KB | 1.76x | **7.47x** | cbor2 canonical=True (Python) |
| JSON Lines | 100 KB | 3.41x | **7.88x** | python json.loads + json.dumps(sort_keys) |
| JSON Lines | 1 MB | 3.59x | **9.68x** | python json.loads + json.dumps(sort_keys) |
| XML C14N | fixture | 0.96x | **1.51x** | nokogiri (libxml2 C14N 1.1) |
| XML C14N | 100 KB | 1.09x | **1.43x** | nokogiri (libxml2 C14N 1.1) |
| XML C14N | 1 MB | 1.10x | **1.39x** | nokogiri (libxml2 C14N 1.1) |
| XML C14N | 10 MB | 1.37x | **1.52x** | nokogiri (libxml2 C14N 1.1) |
| XML digest stream | fixture | 1.34x | **1.53x** | libxml2 canonical bytes + OpenSSL |
| XML digest stream | 10 MB | 2.26x | **2.96x** | libxml2 canonical bytes + OpenSSL |

RDFC-1.0 is canon-only on the field board (no eligible RDFC-1.0
implementation installed in the harness). For reference, the committed
field board's pure-Ruby RDFC lane measured 20.8 ops/s at 50 KB and
3.297 ops/s at 200 KB; canon-rs measures 1,034.1 and 236.0 ops/s on
the same documents (~50x and ~72x, on a different host).

### Before/after throughput (same harness)

| Lane | Document | Before MB/s | After MB/s | Speed-up |
| --- | --- | ---: | ---: | ---: |
| JCS | 100 KB | 145.07 | 334.56 | 2.31x |
| JCS | 1 MB | 148.29 | 303.56 | 2.05x |
| JCS | 10 MB | 141.28 | 284.50 | 2.01x |
| deterministic CBOR | 50 KB | 74.24 | 305.58 | 4.12x |
| deterministic CBOR | 200 KB | 75.15 | 322.51 | 4.29x |
| JSON Lines | 100 KB | 104.59 | 238.17 | 2.28x |
| JSON Lines | 1 MB | 111.52 | 278.57 | 2.50x |
| Jsonl.digest_io (streaming) | 100 KB | 78.67 | 143.74 | 1.83x |
| Jsonl.digest_io (streaming) | 1 MB | 94.68 | 181.38 | 1.92x |
| RDFC-1.0 | 50 KB | 26.38 | 49.65 | 1.88x |
| RDFC-1.0 | 200 KB | 25.41 | 47.58 | 1.87x |
| in-memory C14N 1.1 | fixture | 86.55 | 125.74 | 1.45x |
| in-memory C14N 1.1 | 100 KB | 66.34 | 84.15 | 1.27x |
| in-memory C14N 1.1 | 1 MB | 72.16 | 87.59 | 1.21x |
| in-memory C14N 1.1 | 10 MB | 66.60 | 77.97 | 1.17x |
| digest_io (streaming) | fixture | 90.05 | 130.67 | 1.45x |
| digest_io (streaming) | 10 MB | 116.61 | 151.36 | 1.30x |
| Digest (in-memory) | fixture | 57.95 | 112.95 | 1.95x |
| Digest (in-memory) | 10 MB | 57.09 | 66.91 | 1.17x |

Every row's output checksum is identical before and after.

### Relation to the committed field-board numbers

The committed field board (moxml/canon
`docs/_references/field-board.adoc`) was measured with the pure-Ruby
canon lanes on an M1 Max at load ~35. Absolute ops/s are not
comparable across hosts; the same-run ratios above are the acceptance
signal. For orientation, the **committed competitor ops/s × our
same-run ratio** cross-check:

| Row | Committed field-board competitor | Committed competitor ops/s | canon-rs same-run ratio | Implied canon-rs floor |
| --- | --- | ---: | ---: | ---: |
| JCS 100 KB | canonicaljson | 397 | 3.21x | 1,274 ops/s |
| JCS 10 MB | canonicaljson | 3.402 | 3.19x | 10.9 ops/s |
| CBOR 50 KB | cbor2 | 378 | 7.26x | 2,744 ops/s |
| CBOR 200 KB | cbor2 | 137 | 7.47x | 1,023 ops/s |
| JSON Lines 100 KB | CPython | 62.8 | 7.88x | 495 ops/s |
| JSON Lines 1 MB | CPython | 4.855 | 9.68x | 47.0 ops/s |
| XML C14N fixture | nokogiri (libxml2) | 7,081 | 1.51x | 10,692 ops/s |
| XML digest stream fixture | libxml2 + OpenSSL | 2,109 | 1.53x | 3,227 ops/s |
| XML digest stream 10 MB | libxml2 + OpenSSL | 0.931 | 2.96x | 2.76 ops/s |

canon-rs's measured absolute throughput exceeds both the committed
field-board competitor numbers and every implied floor on this host
(notwithstanding this host's heavier load); see the results tables
above. The limiting factor remains sharing a loaded host, so the
same-run ratios are the acceptance signal.

## What changed

### #69 — canonical writer fast paths

* **JCS** (`src/json/canonical.rs`, new): single-pass parse-and-emit
  canonicalizer. Scalars, arrays and string values write straight to
  the output buffer; object members stage decoded keys and canonical
  value bytes in per-nesting-level scratch buffers (taken out of the
  pool and returned when the object closes), checked for duplicates at
  the key as the tree parser did, and sorted with a direct UTF-16
  code-unit comparator (no `Vec<u16>` per key, stack index array for
  objects up to 16 members). Integers are written without an
  intermediate `String`; JCS string escaping copies raw byte runs.
  `jcs_serialize(&JsonValue)` also sorts small objects with a stack
  array and no per-key allocation.
* **JSON Lines** (`src/multidoc/jsonl.rs`): reuses one record buffer
  and one JCS scratch pool across records; `canonical_digest` hashes
  records without collecting them; the streaming `JsonlEngine`
  canonicalizes a line straight from the input chunk when it fits
  (no pending-line copy), reuses its record buffer and scratch pool,
  and returns pending-line capacity to the pool. `canonical_form` is
  written into a pre-sized output buffer without an intermediate
  `Vec<String>`.
* **Deterministic CBOR** (`src/cbor/canonical.rs`, new): fused
  parse-and-canonical-encode. Arrays/scalars stream directly to the
  output; map entries record canonical key/value byte ranges in
  reusable per-nesting-level scratch arenas, sort the ranges and emit
  them in canonical order. Indefinite-length strings/arrays use a
  pooled temporary buffer. Duplicate key detection, node/depth limits,
  preferred float/simple/argument normalization and error variants
  match the decoder; `parse`/`parse_strict`/`encode_deterministic`
  remain unchanged.
* **RDFC-1.0** (`src/rdfc/canonicalize.rs`, `src/rdfc/nquads.rs`):
  blank node labels are interned once to code-point-ordered ids;
  mention sets, first-degree hashes and permutation lists operate on
  ids (no `String` clones into `BTreeMap`/`Vec<String>` per step);
  first-degree mention sets are staged in one reusable buffer and
  hashed by sorted byte range (no per-quad string or joined-string
  allocation); canonical N-Quads output and `NQuads::serialize` stage
  statements in a single buffer and sort ranges. N-Quads parsing
  deduplicates by quad hash against the stored dataset (no clone per
  parsed quad into a `HashSet`), copies IRI/literal runs instead of
  pushing char-by-char, and escapes IRIs/literals with byte-run copies.
  JSON text canonicalization no longer uses the tree parser.

### #70 — streaming C14N/digest and small-document XML

* **Streaming C14N writer** (`src/stream/xml.rs`,
  `src/stream/engine.rs`, `src/stream/mod.rs`): the namespace scope is
  mutated in place with a small undo frame per declaring element
  instead of cloning the scope map two to three times per attributed
  element; elements without namespace declarations no longer allocate
  attribute lists (stack arrays up to 8, overflow only beyond that);
  SAX attribute records reuse one staging vector and borrow UTF-8
  slices directly (lossy fallback only for invalid bytes); text and
  attribute escaping copies runs between escaped bytes; chunk
  normalization passes CR-free chunks straight to the recorder once
  the BOM decision is settled; the digest sink hashes full output
  buffers directly instead of copying them through a 64 KB buffer.
* **Small-document XML parse + C14N** (`src/xml/c14n.rs`): the
  inclusive C14N data-model pass merges blank-run pruning and
  relative-namespace validation into one allocation-free tree walk
  (previously two walks, a `Vec<Node>` per element, and a batched
  attribute snapshot per element). `xml:space` detection first checks
  raw attribute names and skips the snapshot for elements without a
  `space` attribute; documents without `xmlns` skip namespace
  validation. `canonicalize_subset` shares the same combined pass.

## Verification

```bash
bash scripts/fetch-parity-matrix.sh
bash scripts/fetch-conformance-views.sh
cargo fmt --check
cargo test --features vendored        # all suites green
cargo build --release --features vendored --example field_board_bench
cargo check --target wasm32-unknown-unknown --features wasm
canon-c/tests/c/run.sh                # C ABI smoke test on macOS
```

* Existing conformance suites stay green, including the Ruby-derived
  `tests/fixtures/conformance.json` goldens (JCS vectors, CBOR
  vectors, XML C14N incl. blank-run fixtures, streaming digests, RDFC
  W3C suite, JSON-LD, parity surface).
* MSRV unchanged: `rust-version = "1.85"` in `Cargo.toml`; no new
  dependencies and no `Cargo.toml` change.
* `cargo clippy --all-targets --features vendored -- -D warnings` is
  clean apart from two pre-existing `collapsible_match` lints in
  `src/xml/c14n.rs` and `src/xml/selection.rs` fixed on main by PR #81
  (`fix/clippy-collapsible-match`); run with
  `-A clippy::collapsible_match` on this branch before #81 merges.
* No wasm exports or `canon-c` symbols changed; the existing
  `jcs_canonicalize`, `cbor_canonical_form`, `jsonl_*`, `rdfc_*` and
  streaming exports cover the fast paths, so the parity manifest is
  unchanged.

## Remaining gaps and risks

* XML C14N and XML canonical digest lead libxml2/Nokogiri by 1.4–1.5x
  on the same run; the margin is real but modest under host load.
  Further gains would need parse-side work in the engine or a
  hardware-accelerated SHA-256 backend (the `sha2` crate's default
  backend is software; enabling its `asm` feature would add a
  dependency and was deliberately avoided).
* JCS is 3.2x canonicaljson on the same run; the direct writer still
  copies each object's staged values into its parent's buffer (a
  single-member root object stages the whole document twice). A
  zero-copy fast path for single-member objects could close the
  remaining gap but is not needed for parity.
* RDFC-1.0 has no eligible field competitor; its remaining cost is
  dominated by the algorithm's one-SHA-256-per-blank-node first-degree
  hashing and N-Quads parsing allocations (owned `String` term fields
  are part of the public `Dataset` API).
* The accepted benchmark ratios are same-run; re-run on a quiet host
  for reference absolute numbers.
