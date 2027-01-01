package org.moxml.canon;

import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Java binding to the canon C ABI (libcanon) over the Foreign Function and
 * Memory API (JDK 22+).
 *
 * <p>Every data-producing call has two shapes:
 *
 * <ul>
 *   <li>a convenience method returning the decoded value ({@code String},
 *       {@code byte[]} or {@code boolean}); the native handle is released
 *       before the method returns, and a failed status is thrown as a typed
 *       {@link CanonException} carrying the ABI error message;
 *   <li>a {@code *Result} overload returning an owned {@link CanonResult}
 *       (try-with-resources) for callers that want the raw status and
 *       payload, or the custom error mapping themselves.
 * </ul>
 *
 * <p>Text inputs are UTF-8; the {@code byte[]} overloads pass the exact
 * bytes through the ABI (so invalid UTF-8 surfaces as
 * {@link CanonInvalidArgumentException}, matching the C contract). CBOR
 * input and the deterministic CBOR canonical form are binary and use
 * {@code byte[]} only. A {@code null} profile selects the default profile;
 * a {@code null} identity attribute selects the format default.
 *
 * <p>Run with {@code --enable-native-access=ALL-UNNAMED} (or the module
 * name when {@code org.moxml.canon} is on the module path) so the FFM API
 * may open the native library on JDK 24+.
 */
@SuppressWarnings("restricted") // FFM downcalls are the binding's purpose.
public final class Canon {
    private static final ValueLayout.OfInt C_INT = JAVA_INT;

    private Canon() {
    }

    // -- configuration and metadata -----------------------------------------

    /**
     * Loads libcanon from an explicit file (or a directory containing it).
     * Must be called before the first ABI call; the {@code canon.library.path}
     * system property and the {@code CANON_LIBRARY} environment variable are
     * also honored without this call.
     */
    public static void loadLibrary(Path path) {
        Objects.requireNonNull(path, "path");
        CanonLibrary.configure(path);
    }

    /** The ABI version the loaded library reports (checked against {@code CANON_ABI_VERSION} at load). */
    public static int abiVersion() {
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> (int) lib.canonAbiVersion.invokeExact());
    }

    /** The wrapped canon-rs crate version reported by {@code canon_version()}. */
    public static String version() {
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> readCString((MemorySegment) lib.canonVersion.invokeExact()));
    }

    /**
     * The calling thread's last ABI error message, or {@code null} when the
     * last data-producing or comparison call on this thread succeeded.
     */
    public static String lastError() {
        return takeLastError(CanonLibrary.get());
    }

    // -- canonical forms and digests ----------------------------------------

    public static CanonResult canonicalFormResult(String format, byte[] input) {
        return formatInput(CanonLibrary.get().canonicalForm, format, input);
    }

    public static String canonicalForm(String format, String input) {
        return decodeUtf8(canonicalFormResult(format, utf8(input)));
    }

    public static String canonicalForm(String format, byte[] input) {
        return decodeUtf8(canonicalFormResult(format, input));
    }

    public static CanonResult canonicalBytesResult(String format, byte[] input) {
        return formatInput(CanonLibrary.get().canonicalBytes, format, input);
    }

    public static byte[] canonicalBytes(String format, String input) {
        return decodeBytes(canonicalBytesResult(format, utf8(input)));
    }

    public static byte[] canonicalBytes(String format, byte[] input) {
        return decodeBytes(canonicalBytesResult(format, input));
    }

    public static CanonResult canonicalDigestResult(String format, byte[] input) {
        return formatInput(CanonLibrary.get().canonicalDigest, format, input);
    }

    public static String canonicalDigest(String format, String input) {
        return decodeUtf8(canonicalDigestResult(format, utf8(input)));
    }

    public static String canonicalDigest(String format, byte[] input) {
        return decodeUtf8(canonicalDigestResult(format, input));
    }

    public static CanonResult rubyCanonicalFormResult(String format, byte[] input) {
        return formatInput(CanonLibrary.get().rubyCanonicalForm, format, input);
    }

    public static String rubyCanonicalForm(String format, String input) {
        return decodeUtf8(rubyCanonicalFormResult(format, utf8(input)));
    }

    public static String rubyCanonicalForm(String format, byte[] input) {
        return decodeUtf8(rubyCanonicalFormResult(format, input));
    }

    public static CanonResult rubyCanonicalDigestResult(String format, byte[] input) {
        return formatInput(CanonLibrary.get().rubyCanonicalDigest, format, input);
    }

    public static String rubyCanonicalDigest(String format, String input) {
        return decodeUtf8(rubyCanonicalDigestResult(format, utf8(input)));
    }

    public static String rubyCanonicalDigest(String format, byte[] input) {
        return decodeUtf8(rubyCanonicalDigestResult(format, input));
    }

    public static CanonResult jcsCanonicalizeResult(byte[] input) {
        return inputOnly(CanonLibrary.get().jcsCanonicalize, input);
    }

    public static String jcsCanonicalize(String input) {
        return decodeUtf8(jcsCanonicalizeResult(utf8(input)));
    }

    public static String jcsCanonicalize(byte[] input) {
        return decodeUtf8(jcsCanonicalizeResult(input));
    }

    // -- deterministic CBOR (RFC 8949 Section 4.2.1) ------------------------

    public static CanonResult cborCanonicalFormResult(byte[] input) {
        return inputOnly(CanonLibrary.get().cborCanonicalForm, input);
    }

    public static byte[] cborCanonicalForm(byte[] input) {
        return decodeBytes(cborCanonicalFormResult(input));
    }

    public static CanonResult cborCanonicalDigestResult(byte[] input) {
        return inputOnly(CanonLibrary.get().cborCanonicalDigest, input);
    }

    public static String cborCanonicalDigest(byte[] input) {
        return decodeUtf8(cborCanonicalDigestResult(input));
    }

    public static boolean cborEquivalent(byte[] first, byte[] second) {
        return equivalentNoFormat(CanonLibrary.get().cborEquivalent, first, second);
    }

    public static CanonResult cborDiffResult(byte[] first, byte[] second) {
        return inputPair(CanonLibrary.get().cborDiff, first, second);
    }

    public static String cborDiff(byte[] first, byte[] second) {
        return decodeUtf8(cborDiffResult(first, second));
    }

    // -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ------------------------

    public static CanonResult rdfcCanonicalizeResult(byte[] input) {
        return inputOnly(CanonLibrary.get().rdfcCanonicalize, input);
    }

    public static String rdfcCanonicalize(String input) {
        return decodeUtf8(rdfcCanonicalizeResult(utf8(input)));
    }

    public static String rdfcCanonicalize(byte[] input) {
        return decodeUtf8(rdfcCanonicalizeResult(input));
    }

    public static CanonResult rdfcCanonicalDigestResult(byte[] input) {
        return inputOnly(CanonLibrary.get().rdfcCanonicalDigest, input);
    }

    public static String rdfcCanonicalDigest(String input) {
        return decodeUtf8(rdfcCanonicalDigestResult(utf8(input)));
    }

    public static String rdfcCanonicalDigest(byte[] input) {
        return decodeUtf8(rdfcCanonicalDigestResult(input));
    }

    public static boolean rdfcEquivalent(String first, String second) {
        return rdfcEquivalent(utf8(first), utf8(second));
    }

    public static boolean rdfcEquivalent(byte[] first, byte[] second) {
        return equivalentNoFormat(CanonLibrary.get().rdfcEquivalent, first, second);
    }

    public static CanonResult rdfcDiffResult(byte[] first, byte[] second) {
        return inputPair(CanonLibrary.get().rdfcDiff, first, second);
    }

    public static String rdfcDiff(String first, String second) {
        return decodeUtf8(rdfcDiffResult(utf8(first), utf8(second)));
    }

    public static String rdfcDiff(byte[] first, byte[] second) {
        return decodeUtf8(rdfcDiffResult(first, second));
    }

    // -- JSON-LD 1.1 expansion to RDF ---------------------------------------

    public static CanonResult jsonldCanonicalRdfResult(byte[] input) {
        return inputOnly(CanonLibrary.get().jsonldCanonicalRdf, input);
    }

    public static String jsonldCanonicalRdf(String input) {
        return decodeUtf8(jsonldCanonicalRdfResult(utf8(input)));
    }

    public static String jsonldCanonicalRdf(byte[] input) {
        return decodeUtf8(jsonldCanonicalRdfResult(input));
    }

    public static CanonResult jsonldCanonicalDigestResult(byte[] input) {
        return inputOnly(CanonLibrary.get().jsonldCanonicalDigest, input);
    }

    public static String jsonldCanonicalDigest(String input) {
        return decodeUtf8(jsonldCanonicalDigestResult(utf8(input)));
    }

    public static String jsonldCanonicalDigest(byte[] input) {
        return decodeUtf8(jsonldCanonicalDigestResult(input));
    }

    public static boolean jsonldEquivalent(String first, String second) {
        return jsonldEquivalent(utf8(first), utf8(second));
    }

    public static boolean jsonldEquivalent(byte[] first, byte[] second) {
        return equivalentNoFormat(CanonLibrary.get().jsonldEquivalent, first, second);
    }

    // -- comparison ---------------------------------------------------------

    public static boolean equivalent(String format, String first, String second) {
        return equivalent(format, first, second, null);
    }

    public static boolean equivalent(String format, String first, String second, String profile) {
        return equivalentCall(CanonLibrary.get().equivalent, format, utf8(first), utf8(second), profile);
    }

    public static boolean equivalent(String format, byte[] first, byte[] second) {
        return equivalent(format, first, second, null);
    }

    public static boolean equivalent(String format, byte[] first, byte[] second, String profile) {
        return equivalentCall(CanonLibrary.get().equivalent, format, first, second, profile);
    }

    public static CanonResult diffResult(String format, byte[] first, byte[] second, String profile) {
        return diffCall(CanonLibrary.get().diff, format, first, second, profile);
    }

    public static String diff(String format, String first, String second) {
        return diff(format, first, second, null);
    }

    public static String diff(String format, String first, String second, String profile) {
        return decodeUtf8(diffResult(format, utf8(first), utf8(second), profile));
    }

    public static String diff(String format, byte[] first, byte[] second) {
        return decodeUtf8(diffResult(format, first, second, null));
    }

    public static String diff(String format, byte[] first, byte[] second, String profile) {
        return decodeUtf8(diffResult(format, first, second, profile));
    }

    // -- structural three-way merge -----------------------------------------

    public static CanonResult mergeResult(String format, byte[] base, byte[] ours, byte[] theirs) {
        return mergeCall(CanonLibrary.get().merge, format, base, ours, theirs);
    }

    public static CanonResult mergeOptionsResult(
            String format, byte[] base, byte[] ours, byte[] theirs, String identityAttribute) {
        return mergeOptionsCall(CanonLibrary.get().mergeOptions, format, base, ours, theirs, identityAttribute);
    }

    public static String merge(String format, String base, String ours, String theirs) {
        return decodeUtf8(mergeResult(format, utf8(base), utf8(ours), utf8(theirs)));
    }

    public static String merge(
            String format, String base, String ours, String theirs, String identityAttribute) {
        return decodeUtf8(
                mergeOptionsResult(format, utf8(base), utf8(ours), utf8(theirs), identityAttribute));
    }

    public static String merge(String format, byte[] base, byte[] ours, byte[] theirs) {
        return decodeUtf8(mergeResult(format, base, ours, theirs));
    }

    public static String merge(
            String format, byte[] base, byte[] ours, byte[] theirs, String identityAttribute) {
        return decodeUtf8(mergeOptionsResult(format, base, ours, theirs, identityAttribute));
    }

    // -- patch ---------------------------------------------------------------

    public static CanonResult patchGenerateResult(String format, byte[] from, byte[] to) {
        return formatPair(CanonLibrary.get().patchGenerate, format, from, to);
    }

    public static CanonResult patchApplyResult(String format, byte[] document, byte[] patch) {
        return formatPair(CanonLibrary.get().patchApply, format, document, patch);
    }

    public static CanonResult mergePatchResult(String format, byte[] target, byte[] patch) {
        return formatPair(CanonLibrary.get().mergePatch, format, target, patch);
    }

    public static CanonResult mergeGenerateResult(String format, byte[] from, byte[] to) {
        return formatPair(CanonLibrary.get().mergeGenerate, format, from, to);
    }

    public static String patchGenerate(String format, String from, String to) {
        return decodeUtf8(patchGenerateResult(format, utf8(from), utf8(to)));
    }

    public static String patchGenerate(String format, byte[] from, byte[] to) {
        return decodeUtf8(patchGenerateResult(format, from, to));
    }

    public static String patchApply(String format, String document, String patch) {
        return decodeUtf8(patchApplyResult(format, utf8(document), utf8(patch)));
    }

    public static String patchApply(String format, byte[] document, byte[] patch) {
        return decodeUtf8(patchApplyResult(format, document, patch));
    }

    public static String mergePatch(String format, String target, String patch) {
        return decodeUtf8(mergePatchResult(format, utf8(target), utf8(patch)));
    }

    public static String mergePatch(String format, byte[] target, byte[] patch) {
        return decodeUtf8(mergePatchResult(format, target, patch));
    }

    public static String mergeGenerate(String format, String from, String to) {
        return decodeUtf8(mergeGenerateResult(format, utf8(from), utf8(to)));
    }

    public static String mergeGenerate(String format, byte[] from, byte[] to) {
        return decodeUtf8(mergeGenerateResult(format, from, to));
    }

    // -- multi-document streams ---------------------------------------------

    public static CanonResult yamlMultidocCanonicalFormResult(byte[] input) {
        return inputOnly(CanonLibrary.get().yamlMultidocCanonicalForm, input);
    }

    public static String yamlMultidocCanonicalForm(String input) {
        return decodeUtf8(yamlMultidocCanonicalFormResult(utf8(input)));
    }

    public static String yamlMultidocCanonicalForm(byte[] input) {
        return decodeUtf8(yamlMultidocCanonicalFormResult(input));
    }

    public static CanonResult yamlMultidocCanonicalDigestResult(byte[] input) {
        return inputOnly(CanonLibrary.get().yamlMultidocCanonicalDigest, input);
    }

    public static String yamlMultidocCanonicalDigest(String input) {
        return decodeUtf8(yamlMultidocCanonicalDigestResult(utf8(input)));
    }

    public static String yamlMultidocCanonicalDigest(byte[] input) {
        return decodeUtf8(yamlMultidocCanonicalDigestResult(input));
    }

    public static CanonResult yamlMultidocDigestsResult(byte[] input) {
        return inputOnly(CanonLibrary.get().yamlMultidocDigests, input);
    }

    public static String yamlMultidocDigests(String input) {
        return decodeUtf8(yamlMultidocDigestsResult(utf8(input)));
    }

    public static String yamlMultidocDigests(byte[] input) {
        return decodeUtf8(yamlMultidocDigestsResult(input));
    }

    public static boolean yamlMultidocEquivalent(String first, String second) {
        return yamlMultidocEquivalent(utf8(first), utf8(second));
    }

    public static boolean yamlMultidocEquivalent(byte[] first, byte[] second) {
        return equivalentNoFormat(CanonLibrary.get().yamlMultidocEquivalent, first, second);
    }

    public static CanonResult jsonlCanonicalFormResult(byte[] input, boolean sorted) {
        return jsonlCall(CanonLibrary.get().jsonlCanonicalForm, input, sorted);
    }

    public static String jsonlCanonicalForm(String input, boolean sorted) {
        return decodeUtf8(jsonlCanonicalFormResult(utf8(input), sorted));
    }

    public static String jsonlCanonicalForm(byte[] input, boolean sorted) {
        return decodeUtf8(jsonlCanonicalFormResult(input, sorted));
    }

    public static CanonResult jsonlCanonicalDigestResult(byte[] input, boolean sorted) {
        return jsonlCall(CanonLibrary.get().jsonlCanonicalDigest, input, sorted);
    }

    public static String jsonlCanonicalDigest(String input, boolean sorted) {
        return decodeUtf8(jsonlCanonicalDigestResult(utf8(input), sorted));
    }

    public static String jsonlCanonicalDigest(byte[] input, boolean sorted) {
        return decodeUtf8(jsonlCanonicalDigestResult(input, sorted));
    }

    public static CanonResult jsonlDigestsResult(byte[] input) {
        return inputOnly(CanonLibrary.get().jsonlDigests, input);
    }

    public static String jsonlDigests(String input) {
        return decodeUtf8(jsonlDigestsResult(utf8(input)));
    }

    public static String jsonlDigests(byte[] input) {
        return decodeUtf8(jsonlDigestsResult(input));
    }

    public static boolean jsonlEquivalent(String first, String second, boolean sorted) {
        return jsonlEquivalent(utf8(first), utf8(second), sorted);
    }

    public static boolean jsonlEquivalent(byte[] first, byte[] second, boolean sorted) {
        return jsonlEquivalentCall(CanonLibrary.get().jsonlEquivalent, first, second, sorted);
    }

    // -- call helpers -------------------------------------------------------

    private static CanonResult formatInput(MethodHandle handle, String format, byte[] input) {
        Objects.requireNonNull(input, "input");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                optString(arena, format), bytesSegment(arena, input), (long) input.length)));
    }

    private static CanonResult inputOnly(MethodHandle handle, byte[] input) {
        Objects.requireNonNull(input, "input");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                bytesSegment(arena, input), (long) input.length)));
    }

    private static CanonResult formatPair(
            MethodHandle handle, String format, byte[] first, byte[] second) {
        Objects.requireNonNull(first, "first");
        Objects.requireNonNull(second, "second");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                optString(arena, format),
                bytesSegment(arena, first), (long) first.length,
                bytesSegment(arena, second), (long) second.length)));
    }

    private static CanonResult inputPair(MethodHandle handle, byte[] first, byte[] second) {
        Objects.requireNonNull(first, "first");
        Objects.requireNonNull(second, "second");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                bytesSegment(arena, first), (long) first.length,
                bytesSegment(arena, second), (long) second.length)));
    }

    private static CanonResult diffCall(
            MethodHandle handle, String format, byte[] first, byte[] second, String profile) {
        Objects.requireNonNull(first, "first");
        Objects.requireNonNull(second, "second");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                optString(arena, format),
                bytesSegment(arena, first), (long) first.length,
                bytesSegment(arena, second), (long) second.length,
                optString(arena, profile))));
    }

    private static CanonResult mergeCall(
            MethodHandle handle, String format, byte[] base, byte[] ours, byte[] theirs) {
        Objects.requireNonNull(base, "base");
        Objects.requireNonNull(ours, "ours");
        Objects.requireNonNull(theirs, "theirs");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                optString(arena, format),
                bytesSegment(arena, base), (long) base.length,
                bytesSegment(arena, ours), (long) ours.length,
                bytesSegment(arena, theirs), (long) theirs.length)));
    }

    private static CanonResult mergeOptionsCall(
            MethodHandle handle, String format, byte[] base, byte[] ours, byte[] theirs,
            String identityAttribute) {
        Objects.requireNonNull(base, "base");
        Objects.requireNonNull(ours, "ours");
        Objects.requireNonNull(theirs, "theirs");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                optString(arena, format),
                bytesSegment(arena, base), (long) base.length,
                bytesSegment(arena, ours), (long) ours.length,
                bytesSegment(arena, theirs), (long) theirs.length,
                optString(arena, identityAttribute))));
    }

    private static CanonResult jsonlCall(MethodHandle handle, byte[] input, boolean sorted) {
        Objects.requireNonNull(input, "input");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> new CanonResult(lib, (MemorySegment) handle.invokeExact(
                bytesSegment(arena, input), (long) input.length, sorted ? 1 : 0)));
    }

    private static boolean equivalentCall(
            MethodHandle handle, String format, byte[] first, byte[] second, String profile) {
        Objects.requireNonNull(first, "first");
        Objects.requireNonNull(second, "second");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> {
            MemorySegment out = arena.allocate(C_INT);
            int status = (int) handle.invokeExact(
                    optString(arena, format),
                    bytesSegment(arena, first), (long) first.length,
                    bytesSegment(arena, second), (long) second.length,
                    optString(arena, profile),
                    out);
            checkStatus(lib, status);
            return out.get(C_INT, 0) != 0;
        });
    }

    private static boolean equivalentNoFormat(MethodHandle handle, byte[] first, byte[] second) {
        Objects.requireNonNull(first, "first");
        Objects.requireNonNull(second, "second");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> {
            MemorySegment out = arena.allocate(C_INT);
            int status = (int) handle.invokeExact(
                    bytesSegment(arena, first), (long) first.length,
                    bytesSegment(arena, second), (long) second.length,
                    out);
            checkStatus(lib, status);
            return out.get(C_INT, 0) != 0;
        });
    }

    private static boolean jsonlEquivalentCall(
            MethodHandle handle, byte[] first, byte[] second, boolean sorted) {
        Objects.requireNonNull(first, "first");
        Objects.requireNonNull(second, "second");
        CanonLibrary lib = CanonLibrary.get();
        return withArena(arena -> {
            MemorySegment out = arena.allocate(C_INT);
            int status = (int) handle.invokeExact(
                    bytesSegment(arena, first), (long) first.length,
                    bytesSegment(arena, second), (long) second.length,
                    sorted ? 1 : 0,
                    out);
            checkStatus(lib, status);
            return out.get(C_INT, 0) != 0;
        });
    }

    private static void checkStatus(CanonLibrary lib, int statusCode) {
        if (statusCode == 0) {
            return;
        }
        throw CanonException.from(CanonStatus.fromCode(statusCode), takeLastError(lib));
    }

    private static String takeLastError(CanonLibrary lib) {
        return withArena(arena -> {
            MemorySegment pointer = (MemorySegment) lib.lastError.invokeExact();
            if (pointer.equals(MemorySegment.NULL)) {
                return null;
            }
            try {
                return readCString(pointer);
            } finally {
                lib.stringFree.invokeExact(pointer);
            }
        });
    }

    private static String readCString(MemorySegment pointer) {
        if (pointer.equals(MemorySegment.NULL)) {
            return null;
        }
        return pointer.reinterpret(Long.MAX_VALUE).getString(0);
    }

    private static String decodeUtf8(CanonResult result) {
        try (result) {
            result.requireOk();
            return result.text();
        }
    }

    private static byte[] decodeBytes(CanonResult result) {
        try (result) {
            result.requireOk();
            return result.bytes();
        }
    }

    private static byte[] utf8(String text) {
        Objects.requireNonNull(text, "input");
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static MemorySegment optString(Arena arena, String text) {
        return text == null ? MemorySegment.NULL : arena.allocateFrom(text);
    }

    private static MemorySegment bytesSegment(Arena arena, byte[] bytes) {
        if (bytes.length == 0) {
            return arena.allocate(1);
        }
        MemorySegment segment = arena.allocate(bytes.length);
        MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.length);
        return segment;
    }

    @FunctionalInterface
    private interface ArenaCall<T> {
        T call(Arena arena) throws Throwable;
    }

    private static <T> T withArena(ArenaCall<T> call) {
        try (Arena arena = Arena.ofConfined()) {
            return call.call(arena);
        } catch (Throwable throwable) {
            throw CanonLibrary.rethrow(throwable);
        }
    }
}
