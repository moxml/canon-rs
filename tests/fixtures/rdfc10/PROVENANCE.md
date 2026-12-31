# RDFC-1.0 W3C test suite fixtures

Vendored from the W3C RDF Dataset Canonicalization test suite:

- Repository: <https://github.com/w3c/rdf-canon>
- Path: `tests/rdfc10/`, `tests/manifest.csv`, `tests/LICENCE.md`
- Commit: `5ffaaa13c0e19a2a2f9e60d0ecd9efaf3edab633` (2026-11-14)
- Files copied verbatim: every `test*-in.nq`, `test*-rdfc10.nq` and
  `test*-rdfc10map.json` under `tests/rdfc10/`, plus `manifest.csv` and
  `LICENCE.md`.

Distribution: under both the W3C Test Suite License and the W3C 3-clause
BSD License (see `LICENCE.md`).

Test kinds (from the upstream `manifest.ttl`):

- `RDFC10EvalTest` (64 tests): `<test>-in.nq` canonicalizes byte-for-byte
  to `<test>-rdfc10.nq` under SHA-256.
- `RDFC10NegativeEvalTest` (`test074`, "poison - Clique Graph"): the
  implementation must refuse the input because the Hash N-Degree Quads
  work budget is exhausted.
- `RDFC10MapTest` (21 tests): the issued identifiers map (input blank
  node label -> canonical identifier) equals `<test>-rdfc10map.json`.

`test075` carries `rdfc:hashAlgorithm "SHA384"` in the manifest. RDFC-1.0
specifies SHA-256 as its hash algorithm and canon-rs implements SHA-256
only, so `tests/rdfc.rs` skips `test075` (its files stay vendored
verbatim so the directory matches the upstream suite).

`tests/rdfc.rs` drives every fixture in this directory.
