# toml-test corpus provenance

The files under `valid/` and `invalid/` are copied verbatim from the
[toml-test](https://github.com/toml-lang/toml-test) suite
(`tests/valid/`, `tests/invalid/`), the language-agnostic TOML 1.0 /
TOML 1.1 conformance suite.

- Repository: https://github.com/toml-lang/toml-test
- Commit: `96fd088448ec0f4d9f061c730ed7854399c46faf` (2026-10-27)
- License: MIT — copied verbatim as `LICENSE` in this directory.
- Subset: 26 valid vectors and 13 invalid vectors spanning arrays, arrays
  of tables, inline tables, dotted and quoted keys, strings (including the
  TOML 1.1 `\e` and `\xNN` escapes and multi-line forms), integers, floats
  (`inf`/`nan`, underscores, zero forms), date-times (offset, local, local
  date/time, TOML 1.1 optional seconds, edge dates), and malformed inputs
  covering syntax, range and duplicate-definition violations.

The canon-rs tests (`tests/toml.rs`, `toml_test_corpus_vectors`) assert
that every valid vector canonicalizes to a fixed point that the strict
TOML 1.0 grammar accepts, and every invalid vector is refused with
`Error::TomlParse`. The same subset is vendored in the Ruby canon
repository (`spec/fixtures/toml/toml-test`) for `Canon::Toml`.
