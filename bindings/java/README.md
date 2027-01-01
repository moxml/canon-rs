# canon Java binding (`org.moxml.canon`)

Java binding to the stable [canon-c](../../canon-c/README.md) C ABI
(`libcanon`) over the Foreign Function & Memory API (final in JDK 22, no JNI,
no native compilation). It covers the full canon-c surface: canonical forms
and digests (XML C14N 1.1, JSON JCS, YAML, TOML, HTML, Ruby Canon parity),
equivalence and structured diff, structural three-way merge, RFC 6902 /
RFC 5261 / RFC 7396 patch, deterministic CBOR (RFC 8949 §4.2.1), RDFC-1.0
canonical N-Quads, JSON-LD 1.1 expansion to RDF, and multi-document YAML /
JSON Lines streams.

Licensed under the MIT License (see `LICENSE`), the same license as canon-c.

## Requirements

- JDK 22 or newer (tested on JDK 27).
- `libcanon` for the platform: unpack one of the release archives attached to
  a canon-rs GitHub release `v<version>`:
  - `canon-c-<version>-x86_64-unknown-linux-gnu.tar.gz` (`libcanon.so`)
  - `canon-c-<version>-aarch64-apple-darwin.tar.gz` (`libcanon.dylib`)
  - `canon-c-<version>-x86_64-pc-windows-msvc.zip` (`canon.dll`)
- Run Java with `--enable-native-access=ALL-UNNAMED` (or
  `--enable-native-access=org.moxml.canon` when the jar is on the module
  path) so the FFM API may open the native library; JDK 24+ warns without
  it and future releases block restricted methods.

## Quick start

```java
import java.nio.file.Path;
import org.moxml.canon.Canon;

public class Example {
    public static void main(String[] args) {
        // Optional: point at a specific libcanon file or directory.
        // Canon.loadLibrary(Path.of("/opt/canon/libcanon.so"));

        String canonical = Canon.canonicalForm("xml", "<r b=\"2\" a=\"1\"/>");
        // <r a="1" b="2"></r>
        String digest = Canon.canonicalDigest("json", "{\"b\": 2, \"a\": 1}");
        // d5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd

        boolean equivalent = Canon.equivalent("json", "{\"a\":1,\"b\":2}", "{\"b\":2,\"a\":1}");
        String diff = Canon.diff("json", "{\"key\":\"value1\"}", "{\"key\":\"value2\"}");
        String merge = Canon.merge("json", base, ours, theirs);
        String patch = Canon.patchGenerate("json", "{\"a\":1}", "{\"a\":2}");
        String patched = Canon.patchApply("json", "{\"a\":1}", patch);

        byte[] cbor = Canon.cborCanonicalForm(indefiniteMapCbor);
        boolean same = Canon.cborEquivalent(indefiniteMapCbor, canonicalCbor);
        String nquads = Canon.rdfcCanonicalize(nquadsInput);
        String jsonld = Canon.jsonldCanonicalRdf(jsonldInput);
        String stream = Canon.yamlMultidocCanonicalForm("b: 2\na: 1\n---\nc: 3\n");
        String jsonl = Canon.jsonlCanonicalForm("{\"b\":1,\"a\":2}\n", false);
    }
}
```

Compile and run against the jar (from `bindings/java`):

```bash
javac --release 22 -cp build/canon-java-0.1.13.jar Example.java
java --enable-native-access=ALL-UNNAMED \
  -Dcanon.library.path=/path/to/canon-c-lib \
  -cp build/canon-java-0.1.13.jar:. Example
```

### Locating libcanon

`CanonLibrary` searches, in order:

1. `Canon.loadLibrary(path)` (file or directory), called before the first
   ABI call;
2. the `canon.library.path` system property (file or directory);
3. the `CANON_LIBRARY` environment variable (file or directory);
4. `java.library.path`, `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `PATH`;
5. `canon-c/target/release` relative to the working directory.

The ABI version is checked at load time (`canon_abi_version()` must equal
`CANON_ABI_VERSION`, currently 1); a mismatch raises
`IllegalStateException`. A missing library or symbol raises
`UnsatisfiedLinkError`.

## API

Every data-producing canon-c function has a convenience method returning the
decoded value and a `*Result` method returning an owned, `AutoCloseable`
`CanonResult` for callers that want the raw status and payload:

| Canon-c surface | Convenience methods |
|---|---|
| canonical form/bytes/digest | `canonicalForm`, `canonicalBytes`, `canonicalDigest` |
| Ruby Canon parity | `rubyCanonicalForm`, `rubyCanonicalDigest` |
| JCS | `jcsCanonicalize` |
| deterministic CBOR | `cborCanonicalForm` (`byte[]`), `cborCanonicalDigest`, `cborEquivalent`, `cborDiff` |
| RDFC-1.0 | `rdfcCanonicalize`, `rdfcCanonicalDigest`, `rdfcEquivalent`, `rdfcDiff` |
| JSON-LD 1.1 | `jsonldCanonicalRdf`, `jsonldCanonicalDigest`, `jsonldEquivalent` |
| comparison | `equivalent`, `diff` (default profile or explicit `profile`) |
| three-way merge | `merge` (4 args or explicit `identityAttribute`; `mergeOptionsResult` for `canon_merge_options`) |
| patch | `patchGenerate`, `patchApply`, `mergePatch`, `mergeGenerate` |
| multi-document | `yamlMultidocCanonicalForm`, `yamlMultidocCanonicalDigest`, `yamlMultidocDigests`, `yamlMultidocEquivalent`, `jsonlCanonicalForm(input, sorted)`, `jsonlCanonicalDigest`, `jsonlDigests`, `jsonlEquivalent` |
| metadata | `abiVersion`, `version`, `lastError`, `loadLibrary` |

Text methods take Java `String` (UTF-8) and also have `byte[]` overloads
that pass exact bytes through the ABI (so invalid UTF-8 surfaces as
`CanonInvalidArgumentException`). CBOR input and the canonical CBOR payload
are binary (`byte[]`). A `null` profile selects the default profile; a
`null` identity attribute selects the format default; a `null` format is
passed through as `NULL` and surfaces `CanonInvalidArgumentException`.

### Result handles and memory ownership

- Each call uses a confined `Arena` for the duration of the native call;
  input and format strings are released when the call returns.
- `CanonResult` owns the `canon_result*` handle (allocated by libcanon until
  `canon_result_free`). Use `try (CanonResult result = Canon.diffResult(...))`
  or call `close()`; closing twice is a no-op and reading after close throws
  `IllegalStateException`.
- `CanonResult.status()` returns `CanonStatus`; `text()` / `bytes()` copy
  the payload; `length()` reports its byte length; `requireOk()` throws the
  mapped exception on failure.
- The convenience methods decode and close the handle automatically.
- `Canon.lastError()` returns the calling thread's last ABI error message
  (or `null`), mirroring the thread-local `canon_last_error()` slot.

### Error mapping

| `canon_status` | `CanonStatus` | Exception |
|---|---|---|
| `CANON_OK` (0) | `OK` | — |
| `CANON_ERROR_INVALID_ARGUMENT` (1) | `INVALID_ARGUMENT` | `CanonInvalidArgumentException` |
| `CANON_ERROR_UNSUPPORTED` (2) | `UNSUPPORTED` | `CanonUnsupportedException` |
| `CANON_ERROR_PARSE` (3) | `PARSE` | `CanonParseException` |
| `CANON_ERROR_PATCH` (4) | `PATCH` | `CanonPatchException` |
| `CANON_ERROR_PANIC` (5) | `PANIC` | `CanonPanicException` |
| unknown | `UNKNOWN` | `CanonException` |

All exceptions extend `CanonException` and expose `status()`.

## Build and packaging

The jar is built with plain `javac` + `jar` (JDK 22+):

```bash
bindings/java/build.sh                    # -> bindings/java/build/canon-java-<version>.jar
bindings/java/build.sh --version 0.1.13   # explicit jar version
```

The version defaults to the canon-c crate version in `canon-c/Cargo.toml`.
A `pom.xml` (`org.moxml:canon`) is included for Maven consumers and as the
POM for a Maven Central release; its `<version>` should be kept in sync with
`canon-c/Cargo.toml`. `Automatic-Module-Name` is `org.moxml.canon`.

## Smoke test

```bash
bindings/java/run-smoke.sh
```

The script builds canon-c with the vendored engines when no local library is
present (`CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --features
vendored`; the `STRIP=none` workaround avoids rust-lang/rust#157750
misaligned LINKEDIT on macOS 27 + Rust 1.95), builds the jar and the smoke
test (`src/smoke/java/org/moxml/canon/smoke/Smoke.java`), and runs it against
libcanon. Options: `--library FILE`, `--library-dir DIR`,
`--no-build-canon-c`.

The smoke asserts the same conformance-corpus goldens as
`canon-c/tests/c/smoke.c` and `canon-c/tests/go` (canonical forms and
digests, JCS, equivalence, diff, merge, patch round trips, CBOR, RDFC-1.0,
JSON-LD, YAML multi-document, JSON Lines, error paths and last-error
lifecycle), plus Java-specific `CanonResult` ownership, typed error mapping
and thread-local last-error checks.

CI: [`.github/workflows/java-binding.yml`](../../.github/workflows/java-binding.yml)
downloads the released canon-c archive for Linux x86_64, macOS aarch64 and
Windows x86_64 (or builds canon-c from source when the archive for the
current canon-c version is not yet published) and runs the same smoke test
with Temurin JDK 22.

## Adding a new canon-c symbol

`CanonLibrary` is the single place that knows C names and signatures:

1. Add a `MethodHandle` field in `CanonLibrary`, initialized with
   `downcall(lookup, "canon_new_symbol", FunctionDescriptor.of(...))`.
2. Add the wrapper in `Canon` using the existing call helpers
   (`formatInput`, `inputOnly`, …) or a new helper for a new signature shape.
3. Extend `Smoke.java` with a golden or error assertion.

No code generation is involved; the ABI version guard in `CanonLibrary`
keeps incompatible library changes from loading silently. Signing-preimage
symbols planned for canon-c wave 2 are not in canon-c 0.1.13 yet and are not
bound; when they land in `canon.h`, follow the recipe above (one
`MethodHandle` field plus one `Canon` wrapper each).

## Publishing (Maven Central)

Publishing to Maven Central is **not** automated and requires explicit owner
authorization. No workflow in this repository pushes a release. The intended
steps:

1. Confirm ownership of the `org.moxml` groupId with the Central Portal
   (domain or GitHub organization verification) or use a verified groupId.
2. Set the release version in `bindings/java/pom.xml` (and keep it in sync
   with `canon-c/Cargo.toml`).
3. Build and test: `bindings/java/run-smoke.sh`.
4. Produce the signed bundle: `mvn -f bindings/java/pom.xml verify -P
   release` with GPG signing enabled (sources and javadoc jars are attached
   by the POM's plugins), using a `central-publishing-maven-plugin` or the
   Central Portal API with a user token supplied out of band.
5. Publish as a new deployment in the Central Portal, verify the artifact on
   central.sonatype.com, and only then announce the release.

The jar is also usable without Maven Central: attach
`build/canon-java-<version>.jar` to a GitHub release or distribute it
alongside the matching canon-c archive.

## License

MIT License — Copyright (c) 2026 Ribose Inc. See [`LICENSE`](LICENSE). The
license text mirrors the canon-c / canon-rs license; the `libcanon` native
library shipped in the canon-c release archives is under the same MIT
license.
