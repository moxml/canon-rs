# canon language bindings

First-party bindings over the stable [canon-c](../canon-c/README.md) C ABI
(`libcanon`), covering the same surface and conformance goldens as the C and
Go smoke tests:

- [`java/`](java/README.md) — Java binding over the Foreign Function & Memory
  API (JDK 22+), `org.moxml.canon`.
- [`dotnet/`](dotnet/README.md) — .NET binding over P/Invoke, `Moxml.Canon`
  (NuGet layout).

Both bindings pin the same ABI version (`CANON_ABI_VERSION`, currently 1) and
the same released canon-c archives:

- `canon-c-<version>-x86_64-unknown-linux-gnu.tar.gz`
- `canon-c-<version>-aarch64-apple-darwin.tar.gz`
- `canon-c-<version>-x86_64-pc-windows-msvc.zip`

attached to GitHub releases `v<version>` of this repository. Each binding has
its own CI smoke workflow
([`.github/workflows/java-binding.yml`](../.github/workflows/java-binding.yml),
[`.github/workflows/dotnet-binding.yml`](../.github/workflows/dotnet-binding.yml))
that downloads the released archive for Linux x86_64, macOS aarch64 and
Windows x86_64 and runs the smoke suite against it.

Publishing (Maven Central, NuGet) is documented in each binding's README and
requires owner authorization; the workflows never publish.

Both bindings cover every `canon_*` function declared in
`canon-c/include/canon.h` at canon-c 0.1.13 (41 exported functions, plus the
`canon_result_*` / `canon_last_error` / `canon_string_free` accessors and
`canon_abi_version` / `canon_version` metadata). Signing-preimage symbols
planned for canon-c wave 2 are not present in canon-c 0.1.13 and are not yet
bound; each README documents the three-step recipe for adding a new additive
`canon_*` symbol.

Both bindings are permissively licensed under the MIT License, the same
license as canon-c (see each directory's `LICENSE`).
