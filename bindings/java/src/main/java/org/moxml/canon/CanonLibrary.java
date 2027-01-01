package org.moxml.canon;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * Loads libcanon and resolves its FFM downcall handles.
 *
 * <p>This is the single place that knows the C symbol names and their
 * signatures. Adding a new {@code canon_*} symbol to the binding means
 * adding one {@link MethodHandle} field initialized with
 * {@link #downcall(SymbolLookup, String, FunctionDescriptor)} and one
 * wrapper method in {@link Canon}.
 *
 * <p>The library is located, in order, from {@code Canon.loadLibrary(path)},
 * the {@code canon.library.path} system property, the {@code CANON_LIBRARY}
 * environment variable (each may name the library file or a directory
 * containing it), {@code java.library.path}, {@code LD_LIBRARY_PATH} /
 * {@code DYLD_LIBRARY_PATH} / {@code PATH}, and finally
 * {@code canon-c/target/release} relative to the working directory.
 */
@SuppressWarnings("restricted") // FFM downcalls are the binding's purpose.
final class CanonLibrary {
    /** ABI version expected by this binding; equals CANON_ABI_VERSION in canon.h. */
    static final int ABI_VERSION = 1;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final FunctionDescriptor RESULT_OF_FORMAT_INPUT =
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG);
    private static final FunctionDescriptor RESULT_OF_INPUT =
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG);
    private static final FunctionDescriptor RESULT_OF_INPUT_PAIR =
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final FunctionDescriptor RESULT_OF_FORMAT_PAIR =
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final FunctionDescriptor RESULT_OF_DIFF =
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
    private static final FunctionDescriptor RESULT_OF_MERGE =
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final FunctionDescriptor RESULT_OF_MERGE_OPTIONS =
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
    private static final FunctionDescriptor RESULT_OF_JSONL =
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT);
    private static final FunctionDescriptor EQUIVALENT =
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS);
    private static final FunctionDescriptor EQUIVALENT_NO_FORMAT =
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
    private static final FunctionDescriptor JSONL_EQUIVALENT =
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS);

    private static volatile Path configuredPath;
    private static volatile CanonLibrary instance;

    final MethodHandle canonAbiVersion;
    final MethodHandle canonVersion;
    final MethodHandle canonicalForm;
    final MethodHandle canonicalBytes;
    final MethodHandle canonicalDigest;
    final MethodHandle rubyCanonicalForm;
    final MethodHandle rubyCanonicalDigest;
    final MethodHandle jcsCanonicalize;
    final MethodHandle cborCanonicalForm;
    final MethodHandle cborCanonicalDigest;
    final MethodHandle cborEquivalent;
    final MethodHandle cborDiff;
    final MethodHandle rdfcCanonicalize;
    final MethodHandle rdfcCanonicalDigest;
    final MethodHandle rdfcEquivalent;
    final MethodHandle rdfcDiff;
    final MethodHandle jsonldCanonicalRdf;
    final MethodHandle jsonldCanonicalDigest;
    final MethodHandle jsonldEquivalent;
    final MethodHandle equivalent;
    final MethodHandle diff;
    final MethodHandle merge;
    final MethodHandle mergeOptions;
    final MethodHandle patchGenerate;
    final MethodHandle patchApply;
    final MethodHandle mergePatch;
    final MethodHandle mergeGenerate;
    final MethodHandle yamlMultidocCanonicalForm;
    final MethodHandle yamlMultidocCanonicalDigest;
    final MethodHandle yamlMultidocDigests;
    final MethodHandle yamlMultidocEquivalent;
    final MethodHandle jsonlCanonicalForm;
    final MethodHandle jsonlCanonicalDigest;
    final MethodHandle jsonlDigests;
    final MethodHandle jsonlEquivalent;
    final MethodHandle resultStatus;
    final MethodHandle resultData;
    final MethodHandle resultLen;
    final MethodHandle resultFree;
    final MethodHandle lastError;
    final MethodHandle stringFree;

    /** Configures the library path; must be called before the first ABI call. */
    static void configure(Path path) {
        synchronized (CanonLibrary.class) {
            if (instance != null) {
                throw new IllegalStateException(
                        "libcanon is already loaded; loadLibrary must be called before first use");
            }
            configuredPath = path;
        }
    }

    static CanonLibrary get() {
        CanonLibrary lib = instance;
        if (lib != null) {
            return lib;
        }
        synchronized (CanonLibrary.class) {
            if (instance == null) {
                instance = new CanonLibrary(configuredPath);
            }
            return instance;
        }
    }

    private CanonLibrary(Path configured) {
        SymbolLookup lookup = open(resolve(configured));

        this.canonAbiVersion = downcall(lookup, "canon_abi_version", FunctionDescriptor.of(JAVA_INT));
        int abi = invokeInt(canonAbiVersion);
        if (abi != ABI_VERSION) {
            throw new IllegalStateException("libcanon ABI mismatch: binding expects " + ABI_VERSION
                    + ", library reports " + abi);
        }
        this.canonVersion = downcall(lookup, "canon_version", FunctionDescriptor.of(ADDRESS));

        this.canonicalForm = downcall(lookup, "canon_canonical_form", RESULT_OF_FORMAT_INPUT);
        this.canonicalBytes = downcall(lookup, "canon_canonical_bytes", RESULT_OF_FORMAT_INPUT);
        this.canonicalDigest = downcall(lookup, "canon_canonical_digest", RESULT_OF_FORMAT_INPUT);
        this.rubyCanonicalForm = downcall(lookup, "canon_ruby_canonical_form", RESULT_OF_FORMAT_INPUT);
        this.rubyCanonicalDigest = downcall(lookup, "canon_ruby_canonical_digest", RESULT_OF_FORMAT_INPUT);
        this.jcsCanonicalize = downcall(lookup, "canon_jcs_canonicalize", RESULT_OF_INPUT);

        this.cborCanonicalForm = downcall(lookup, "canon_cbor_canonical_form", RESULT_OF_INPUT);
        this.cborCanonicalDigest = downcall(lookup, "canon_cbor_canonical_digest", RESULT_OF_INPUT);
        this.cborEquivalent = downcall(lookup, "canon_cbor_equivalent", EQUIVALENT_NO_FORMAT);
        this.cborDiff = downcall(lookup, "canon_cbor_diff", RESULT_OF_INPUT_PAIR);

        this.rdfcCanonicalize = downcall(lookup, "canon_rdfc_canonicalize", RESULT_OF_INPUT);
        this.rdfcCanonicalDigest = downcall(lookup, "canon_rdfc_canonical_digest", RESULT_OF_INPUT);
        this.rdfcEquivalent = downcall(lookup, "canon_rdfc_equivalent", EQUIVALENT_NO_FORMAT);
        this.rdfcDiff = downcall(lookup, "canon_rdfc_diff", RESULT_OF_INPUT_PAIR);

        this.jsonldCanonicalRdf = downcall(lookup, "canon_jsonld_canonical_rdf", RESULT_OF_INPUT);
        this.jsonldCanonicalDigest = downcall(lookup, "canon_jsonld_canonical_digest", RESULT_OF_INPUT);
        this.jsonldEquivalent = downcall(lookup, "canon_jsonld_equivalent", EQUIVALENT_NO_FORMAT);

        this.equivalent = downcall(lookup, "canon_equivalent", EQUIVALENT);
        this.diff = downcall(lookup, "canon_diff", RESULT_OF_DIFF);

        this.merge = downcall(lookup, "canon_merge", RESULT_OF_MERGE);
        this.mergeOptions = downcall(lookup, "canon_merge_options", RESULT_OF_MERGE_OPTIONS);

        this.patchGenerate = downcall(lookup, "canon_patch_generate", RESULT_OF_FORMAT_PAIR);
        this.patchApply = downcall(lookup, "canon_patch_apply", RESULT_OF_FORMAT_PAIR);
        this.mergePatch = downcall(lookup, "canon_merge_patch", RESULT_OF_FORMAT_PAIR);
        this.mergeGenerate = downcall(lookup, "canon_merge_generate", RESULT_OF_FORMAT_PAIR);

        this.yamlMultidocCanonicalForm =
                downcall(lookup, "canon_yaml_multidoc_canonical_form", RESULT_OF_INPUT);
        this.yamlMultidocCanonicalDigest =
                downcall(lookup, "canon_yaml_multidoc_canonical_digest", RESULT_OF_INPUT);
        this.yamlMultidocDigests = downcall(lookup, "canon_yaml_multidoc_digests", RESULT_OF_INPUT);
        this.yamlMultidocEquivalent =
                downcall(lookup, "canon_yaml_multidoc_equivalent", EQUIVALENT_NO_FORMAT);

        this.jsonlCanonicalForm = downcall(lookup, "canon_jsonl_canonical_form", RESULT_OF_JSONL);
        this.jsonlCanonicalDigest = downcall(lookup, "canon_jsonl_canonical_digest", RESULT_OF_JSONL);
        this.jsonlDigests = downcall(lookup, "canon_jsonl_digests", RESULT_OF_INPUT);
        this.jsonlEquivalent = downcall(lookup, "canon_jsonl_equivalent", JSONL_EQUIVALENT);

        this.resultStatus = downcall(lookup, "canon_result_status",
                FunctionDescriptor.of(JAVA_INT, ADDRESS));
        this.resultData = downcall(lookup, "canon_result_data",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        this.resultLen = downcall(lookup, "canon_result_len",
                FunctionDescriptor.of(JAVA_LONG, ADDRESS));
        this.resultFree = downcall(lookup, "canon_result_free",
                FunctionDescriptor.ofVoid(ADDRESS));

        this.lastError = downcall(lookup, "canon_last_error", FunctionDescriptor.of(ADDRESS));
        this.stringFree = downcall(lookup, "canon_string_free", FunctionDescriptor.ofVoid(ADDRESS));
    }

    private static int invokeInt(MethodHandle handle) {
        try {
            return (int) handle.invokeExact();
        } catch (Throwable throwable) {
            throw rethrow(throwable);
        }
    }

    private static MethodHandle downcall(SymbolLookup lookup, String name, FunctionDescriptor descriptor) {
        MemorySegment symbol = lookup.find(name)
                .orElseThrow(() -> new UnsatisfiedLinkError("libcanon does not export " + name));
        return LINKER.downcallHandle(symbol, descriptor);
    }

    private static SymbolLookup open(Path library) {
        try {
            return SymbolLookup.libraryLookup(library, Arena.global());
        } catch (IllegalArgumentException e) {
            UnsatisfiedLinkError error = new UnsatisfiedLinkError(
                    "could not load libcanon from " + library + ": " + e.getMessage());
            error.initCause(e);
            throw error;
        }
    }

    private static Path resolve(Path configured) {
        List<Path> candidates = new ArrayList<>();
        if (configured != null) {
            addCandidates(candidates, configured);
        }
        addFromValue(candidates, System.getProperty("canon.library.path"));
        addFromValue(candidates, System.getenv("CANON_LIBRARY"));
        addFromPathList(candidates, System.getProperty("java.library.path"));
        addFromPathList(candidates, System.getenv("LD_LIBRARY_PATH"));
        addFromPathList(candidates, System.getenv("DYLD_LIBRARY_PATH"));
        addFromPathList(candidates, System.getenv("PATH"));
        addCandidates(candidates, Path.of("canon-c", "target", "release"));
        for (Path candidate : candidates) {
            if (Files.isRegularFile(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        throw new UnsatisfiedLinkError("libcanon not found. Point the canon.library.path system property "
                + "or the CANON_LIBRARY environment variable at the libcanon file or its directory "
                + "(searched: " + candidates + ")");
    }

    private static void addFromValue(List<Path> candidates, String value) {
        if (value != null && !value.isBlank()) {
            addCandidates(candidates, Path.of(value));
        }
    }

    private static void addFromPathList(List<Path> candidates, String value) {
        if (value == null || value.isBlank()) {
            return;
        }
        for (String entry : value.split(java.io.File.pathSeparator)) {
            if (!entry.isBlank()) {
                addCandidates(candidates, Path.of(entry));
            }
        }
    }

    private static void addCandidates(List<Path> candidates, Path path) {
        if (Files.isDirectory(path)) {
            for (String name : libraryFileNames()) {
                Path file = path.resolve(name);
                if (Files.isRegularFile(file)) {
                    candidates.add(file);
                }
            }
        } else {
            candidates.add(path);
        }
    }

    private static List<String> libraryFileNames() {
        LinkedHashSet<String> names = new LinkedHashSet<>();
        names.add(System.mapLibraryName("canon"));
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("mac") || os.contains("darwin")) {
            names.add("libcanon.dylib");
            names.add("canon.dylib");
        } else if (os.contains("win")) {
            names.add("canon.dll");
            names.add("libcanon.dll");
        } else {
            names.add("libcanon.so");
        }
        return new ArrayList<>(names);
    }

    static RuntimeException rethrow(Throwable throwable) {
        if (throwable instanceof RuntimeException runtime) {
            throw runtime;
        }
        if (throwable instanceof Error error) {
            throw error;
        }
        throw new IllegalStateException("libcanon call failed", throwable);
    }
}
