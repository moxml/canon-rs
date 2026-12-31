# Provenance

The fixtures in this directory are a curated subset of the W3C JSON-LD
1.1 Processing Algorithms and API `toRdf` evaluation test suite.

- Upstream repository: <https://github.com/w3c/json-ld-api>
- Commit: `fd4f7eb41f679fb73a54923143c473c3a1d06093` (2026-11-18)
- Upstream test directory: `tests/toRdf/` (manifest: `tests/toRdf-manifest.jsonld`)
- License: W3C Test Suite License / BSD 3-Clause (see `LICENSE.md`)

`manifest.json` lists the 78 selected tests (`id`, `name`,
`input`, `expect` or `expect_error`, and the relevant options). The
fixture files keep their upstream relative paths under `toRdf/`,
including the remote context documents (`*-context*.jsonld`) they
reference; tests resolve those through the offline static context
loader keyed by `https://w3c.github.io/json-ld-api/tests/<relative
path>`, never over the network.

Tests whose upstream `specVersion` is `json-ld-1.0` (the JSON-LD 1.0
processing mode) or that require generalised RDF are not included.
