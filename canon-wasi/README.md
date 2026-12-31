# canon-wasi — the canon contract as a WASI command

`canon-wasi` is a small command-line face over [canon-rs](../README.md)
built for **wasm32-wasip1**: canonical forms, canonical SHA-256 digests,
equivalence and structured diff for XML, JSON and HTML, packaged as one
`.wasm` module for sandboxed and edge invocation (WASI preview1 runtimes
such as wasmtime, WAMR, WasmEdge or Node's `node:wasi`).

The module embeds the leptris engine (compiled from its bundled C sources
by wasi-sdk's clang); it needs no host libraries and no preopens unless
you pass file paths.

## Build

Requirements: a Rust toolchain with the `wasm32-wasip1` target and a
[wasi-sdk](https://github.com/WebAssembly/wasi-sdk) release providing a
C compiler and WASI sysroot for the engine sources:

```bash
rustup target add wasm32-wasip1
WASI_SDK=/path/to/wasi-sdk-35.0-arm64-macos canon-wasi/build.sh   # the archive for your host

# canon-wasi/target/wasm32-wasip1/release/canon-wasi.wasm
```

The `vendored` feature compiles the leptris engine from its bundled
sources (the lane canon-c and the canon-py wheels use). `build.sh` points
`cc` at wasi-sdk's clang and supplies an empty `libm.a` placeholder to
the link search: leptris's vendored build emits
`cargo:rustc-link-lib=m` on every target except Windows, macOS and iOS,
WASI libc folds the math functions into `libc.a`, and the Rust
wasm32-wasip1 sysroot ships no `libm.a` of its own.

## Usage

```bash
# Canonical form (C14N 1.1 for XML) from stdin or a file
printf '<r b="2" a="1"/>' | wasmtime run canon-wasi.wasm canonicalize xml -
wasmtime run --dir=. canon-wasi.wasm canonicalize xml doc.xml

# Canonical SHA-256 digest
wasmtime run --dir=. canon-wasi.wasm digest json doc.json

# Equivalence: exit 0 when equivalent, 1 when not
wasmtime run --dir=. canon-wasi.wasm equivalent xml first.xml second.xml
wasmtime run --dir=. canon-wasi.wasm equivalent --profile strict xml first.xml second.xml

# Structured diff as JSON text (same shape as the C ABI and wasm bundle)
wasmtime run --dir=. canon-wasi.wasm diff json first.json second.json

# Version / usage
wasmtime run canon-wasi.wasm version
```

```
USAGE:
  canon-wasi canonicalize [--with-comments] <format> [file]
  canon-wasi digest <format> [file]
  canon-wasi equivalent [--profile <name>] <format> <first> <second>
  canon-wasi diff [--profile <name>] <format> <first> <second>
  canon-wasi version | --version
  canon-wasi help | --help
```

- A document argument is a file path (a WASI preopen, e.g. `--dir=.` in
  wasmtime) or `-` for stdin; `canonicalize` and `digest` read stdin when
  the file is omitted. At most one comparison input may be `-`.
- `--with-comments` keeps XML comments in the canonical form; the default
  drops them (the canonical digest shape).
- Formats: `xml`, `json`, `html`, `html4`, `html5` (`string` compares
  only). **YAML is refused** in every wasm32 build of canon-rs (the
  refusal message is `yaml is not available in the wasm bundle ...`); use
  a native binding for YAML.
- Profiles: `default`, `strict`, `rendered`, `spec_friendly`,
  `content_only`, `html4`, `html5`.
- Output: `canonicalize` writes the canonical form; `digest` writes the
  lowercase SHA-256 hex digest and a newline; `equivalent` writes `true`
  or `false`; `diff` writes the comparison result as JSON text whose
  object keys are sorted, matching `canon-c`'s `canon_diff`:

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

- Exit status: `0` success (for `equivalent`, the documents are
  equivalent); `1` `equivalent` only: the documents are not equivalent;
  `2` usage error, unreadable input or a canon refusal (message on
  stderr, prefixed `canon-wasi:`).

## Smoke test

[`tests/smoke.sh`](tests/smoke.sh) runs the module under wasmtime
(`WASMTIME` overrides the runtime) and asserts the same conformance-corpus
goldens as the C ABI smoke test (`canon-c/tests/c/smoke.c`): XML, JSON
and HTML canonical forms and digests, equivalence across profiles, the
diff JSON shape, and the refusal/exit-code contract:

```bash
canon-wasi/tests/smoke.sh canon-wasi/target/wasm32-wasip1/release/canon-wasi.wasm
```

## CI and release artifacts

[`.github/workflows/wasi.yml`](../.github/workflows/wasi.yml) installs
wasi-sdk and wasmtime, builds the module, runs the smoke test, and on a
published GitHub release attaches `canon-wasi-<version>.wasm` to the
release.

## Scope and follow-ups

- The command exposes canonicalize, digest, equivalent and diff. The
  remaining canon-rs surfaces (CBOR, RDFC-1.0, semantic diff, merge,
  patch, streaming, exclusive/subset C14N) are available through the
  native [C ABI](../canon-c/README.md) and the wasm-bindgen face; adding
  them to `canon-wasi` is a follow-up.
- YAML is unavailable in all wasm32 builds of canon-rs (the yeptris engine
  has no freestanding wasm build).
