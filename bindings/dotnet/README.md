# canon .NET binding (`Moxml.Canon`)

.NET binding to the stable [canon-c](../../canon-c/README.md) C ABI
(`libcanon`) over P/Invoke (unmanaged function pointers resolved from
`canon.dll` / `libcanon.so` / `libcanon.dylib`). It covers the full canon-c
surface: canonical forms and digests (XML C14N 1.1, JSON JCS, YAML, TOML,
HTML, Ruby Canon parity), equivalence and structured diff, structural
three-way merge, RFC 6902 / RFC 5261 / RFC 7396 patch, deterministic CBOR
(RFC 8949 §4.2.1), RDFC-1.0 canonical N-Quads, JSON-LD 1.1 expansion to RDF,
and multi-document YAML / JSON Lines streams.

Licensed under the MIT License (see `LICENSE`), the same license as canon-c.

## Requirements

- .NET SDK 8.0 or newer (`net8.0` target).
- `libcanon` for the platform: the NuGet package built by `pack.sh` ships the
  released canon-c binaries under `runtimes/<rid>/native/`
  (`linux-x64`, `osx-arm64`, `win-x64`). When using a plain project reference
  or a managed-only package, provide `libcanon` via the `CANON_LIBRARY`
  environment variable (file or directory), `Canon.LoadLibrary(path)`, or by
  placing it next to the application.

## Quick start

```csharp
using Moxml.Canon;

string canonical = Canon.CanonicalForm("xml", "<r b=\"2\" a=\"1\"/>");
// <r a="1" b="2"></r>
string digest = Canon.CanonicalDigest("json", "{\"b\": 2, \"a\": 1}");
// d5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd

bool equivalent = Canon.Equivalent("json", "{\"a\":1,\"b\":2}", "{\"b\":2,\"a\":1}");
string diff = Canon.Diff("json", "{\"key\":\"value1\"}", "{\"key\":\"value2\"}");
string merge = Canon.Merge("json", baseDoc, ours, theirs);
string patch = Canon.PatchGenerate("json", "{\"a\":1}", "{\"a\":2}");
string patched = Canon.PatchApply("json", "{\"a\":1}", patch);

byte[] cbor = Canon.CborCanonicalForm(indefiniteMapCbor);
bool same = Canon.CborEquivalent(indefiniteMapCbor, canonicalCbor);
string nquads = Canon.RdfcCanonicalize(nquadsInput);
string jsonld = Canon.JsonLdCanonicalRdf(jsonldInput);
string stream = Canon.YamlMultidocCanonicalForm("b: 2\na: 1\n---\nc: 3\n");
string jsonl = Canon.JsonlCanonicalForm("{\"b\":1,\"a\":2}\n", false);
```

Run out of tree with the local build:

```bash
CANON_LIBRARY=/path/to/canon-c-lib dotnet run --project smoke/Moxml.Canon.Smoke -c Release
```

### Locating libcanon

`CanonNative` resolves the library in this order:

1. `Canon.LoadLibrary(path)` (file or directory), called before the first
   ABI call;
2. the `CANON_LIBRARY` environment variable (file or directory);
3. the runtime's default DllImport-style probing for the library name
   `canon` (including NuGet `runtimes/<rid>/native/` assets);
4. explicit probes next to the application and under
   `<app>/runtimes/<RuntimeIdentifier>/native/`.

The ABI version is checked at load time (`canon_abi_version()` must equal
`CANON_ABI_VERSION`, currently 1); a mismatch raises
`InvalidOperationException`. A missing library or export raises
`DllNotFoundException` / `EntryPointNotFoundException`.

## API

Every data-producing canon-c function has a convenience method returning the
decoded value and an `Open*` method returning an owned, `IDisposable`
`CanonResult` for callers that want the raw status and payload:

| Canon-c surface | Convenience methods |
|---|---|
| canonical form/bytes/digest | `CanonicalForm`, `CanonicalBytes`, `CanonicalDigest` |
| Ruby Canon parity | `RubyCanonicalForm`, `RubyCanonicalDigest` |
| JCS | `JcsCanonicalize` |
| deterministic CBOR | `CborCanonicalForm` (`byte[]`), `CborCanonicalDigest`, `CborEquivalent`, `CborDiff` |
| RDFC-1.0 | `RdfcCanonicalize`, `RdfcCanonicalDigest`, `RdfcEquivalent`, `RdfcDiff` |
| JSON-LD 1.1 | `JsonLdCanonicalRdf`, `JsonLdCanonicalDigest`, `JsonLdEquivalent` |
| comparison | `Equivalent`, `Diff` (default profile or explicit `profile`) |
| three-way merge | `Merge` (4 args or explicit `identityAttribute`; `OpenMergeOptions` for `canon_merge_options`) |
| patch | `PatchGenerate`, `PatchApply`, `MergePatch`, `MergeGenerate` |
| multi-document | `YamlMultidocCanonicalForm`, `YamlMultidocCanonicalDigest`, `YamlMultidocDigests`, `YamlMultidocEquivalent`, `JsonlCanonicalForm(input, sorted)`, `JsonlCanonicalDigest`, `JsonlDigests`, `JsonlEquivalent` |
| metadata | `AbiVersion`, `Version`, `LastError`, `LoadLibrary` |

Text methods take a C# `string` (UTF-8) and also have `byte[]` overloads that
pass exact bytes through the ABI (so invalid UTF-8 surfaces as
`CanonInvalidArgumentException`). CBOR input and the canonical CBOR payload
are binary (`byte[]`). A `null` profile selects the default profile; a
`null` identity attribute selects the format default; a `null` format is
passed through as `NULL` and surfaces `CanonInvalidArgumentException`.

### Result handles, IDisposable and memory ownership

- Input buffers and NUL-terminated format/profile strings are pinned for the
  duration of the native call only.
- `CanonResult` owns the `canon_result*` handle (allocated by libcanon until
  `canon_result_free`). Use `using (CanonResult result = Canon.OpenDiff(...))`
  or call `Dispose()`; disposing twice is a no-op, reading after dispose
  throws `ObjectDisposedException`, and a finalizer releases a handle whose
  owner forgot to dispose it.
- `CanonResult.Status` returns `CanonStatus`; `Text()` / `Bytes()` copy the
  payload; `Length` reports its byte length; `RequireOk()` throws the mapped
  exception on failure.
- The convenience methods decode and dispose the handle automatically.
- `Canon.LastError()` returns the calling thread's last ABI error message
  (or `null`), mirroring the thread-local `canon_last_error()` slot.

### Error mapping

| `canon_status` | `CanonStatus` | Exception |
|---|---|---|
| `CANON_OK` (0) | `Ok` | — |
| `CANON_ERROR_INVALID_ARGUMENT` (1) | `InvalidArgument` | `CanonInvalidArgumentException` |
| `CANON_ERROR_UNSUPPORTED` (2) | `Unsupported` | `CanonUnsupportedException` |
| `CANON_ERROR_PARSE` (3) | `Parse` | `CanonParseException` |
| `CANON_ERROR_PATCH` (4) | `Patch` | `CanonPatchException` |
| `CANON_ERROR_PANIC` (5) | `Panic` | `CanonPanicException` |
| unknown | `Unknown` | `CanonException` |

All exceptions extend `CanonException` and expose `Status`.

## Build, test and package

```bash
bindings/dotnet/run-smoke.sh                 # build + run the smoke test against libcanon
bindings/dotnet/run-smoke.sh --library-dir DIR --no-build-canon-c
bindings/dotnet/pack.sh                      # -> bindings/dotnet/build/nupkg/Moxml.Canon.<version>.nupkg (+ .snupkg)
bindings/dotnet/pack.sh --no-natives         # managed-only package (requires system libcanon)
```

`run-smoke.sh` builds canon-c with the vendored engines when no local library
is present (`CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --features
vendored`; the `STRIP=none` workaround avoids rust-lang/rust#157750
misaligned LINKEDIT on macOS 27 + Rust 1.95), sets `CANON_LIBRARY`, and runs
`smoke/Moxml.Canon.Smoke`. The smoke asserts the same conformance-corpus
goldens as `canon-c/tests/c/smoke.c`, `canon-c/tests/go` and the Java smoke
(canonical forms and digests, JCS, equivalence, diff, merge, patch round
trips, CBOR, RDFC-1.0, JSON-LD, YAML multi-document, JSON Lines, error paths
and last-error lifecycle), plus .NET-specific `CanonResult` ownership, typed
error mapping and thread-local last-error checks.

`pack.sh` downloads the three released canon-c archives for the canon-c
version in `canon-c/Cargo.toml` (override with `--canon-c-version`) and stages
them into the NuGet native layout before `dotnet pack`:

```
runtimes/linux-x64/native/libcanon.so
runtimes/osx-arm64/native/libcanon.dylib
runtimes/win-x64/native/canon.dll
```

The package metadata (id `Moxml.Canon`, MIT license, README, repository,
symbols) lives in `src/Moxml.Canon/Moxml.Canon.csproj`; the package version
defaults to the canon-c crate version and can be overridden with
`--version`.

CI: [`.github/workflows/dotnet-binding.yml`](../../.github/workflows/dotnet-binding.yml)
downloads the released canon-c archive for Linux x86_64, macOS aarch64 and
Windows x86_64 (or builds canon-c from source when the archive for the
current canon-c version is not yet published) and runs the same smoke test
with .NET 8.

## Adding a new canon-c symbol

`CanonNative` is the single place that knows C names and signatures:

1. Add a function pointer field in `CanonNative`, initialized in the static
   constructor with `Export("canon_new_symbol")` cast to the matching
   `delegate* unmanaged[Cdecl]<...>`.
2. Add the wrapper in `Canon` using the existing call helpers (`FormatInput`,
   `Input`, …) or a new helper for a new signature shape.
3. Extend `Program.cs` in the smoke project with a golden or error assertion.

No code generation is involved; the ABI version guard in `CanonNative` keeps
incompatible library changes from loading silently. Signing-preimage symbols
planned for canon-c wave 2 are not in canon-c 0.1.13 yet and are not bound;
when they land in `canon.h`, follow the recipe above (one function pointer
field plus one `Canon` wrapper each).

## Publishing (NuGet)

Publishing to NuGet.org is **not** automated and requires explicit owner
authorization. No workflow in this repository pushes a package. The intended
steps:

1. Set the release version (`bindings/dotnet/pack.sh --version X.Y.Z` or the
   `Version` property in `Moxml.Canon.csproj`; keep it in sync with
   `canon-c/Cargo.toml`).
2. Run `bindings/dotnet/run-smoke.sh` and inspect the packed `.nupkg`
   (`unzip -l build/nupkg/Moxml.Canon.<version>.nupkg`) to confirm the
   `runtimes/<rid>/native/` entries and README/LICENSE are present.
3. With an owner API key or NuGet trusted-publishing credential supplied out
   of band:
   `dotnet nuget push bindings/dotnet/build/nupkg/Moxml.Canon.<version>.nupkg --source https://api.nuget.org/v3/index.json --api-key "$NUGET_API_KEY"`.
4. Verify the package page and the symbols package on nuget.org before
   announcing the release.

The package id `Moxml.Canon` and its owner must be reserved/verified on
nuget.org before the first push.

## License

MIT License — Copyright (c) 2026 Ribose Inc. See [`LICENSE`](LICENSE). The
license text mirrors the canon-c / canon-rs license; the `libcanon` native
libraries shipped in the package are from the canon-c release archives and
are under the same MIT license.
