package org.moxml.canon.smoke;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicInteger;

import org.moxml.canon.Canon;
import org.moxml.canon.CanonException;
import org.moxml.canon.CanonInvalidArgumentException;
import org.moxml.canon.CanonPanicException;
import org.moxml.canon.CanonParseException;
import org.moxml.canon.CanonPatchException;
import org.moxml.canon.CanonResult;
import org.moxml.canon.CanonStatus;
import org.moxml.canon.CanonUnsupportedException;

/**
 * Smoke test for the Java binding over the canon C ABI (libcanon).
 *
 * <p>The deterministic expectations are the same conformance-corpus goldens
 * the C smoke program (canon-c/tests/c/smoke.c) and the Go cgo smoke
 * (canon-c/tests/go) assert, plus the Java-specific resource ownership,
 * typed error mapping and thread-local last-error checks.
 */
public final class Smoke {
    private static final AtomicInteger failures = new AtomicInteger();

    private Smoke() {
    }

    public static void main(String[] args) {
        if (args.length > 0) {
            Canon.loadLibrary(Path.of(args[0]));
        }
        try {
            run();
        } catch (Throwable throwable) {
            System.err.println("FAIL: unexpected " + throwable);
            throwable.printStackTrace();
            failures.incrementAndGet();
        }
        if (failures.get() != 0) {
            System.err.printf("%d Java smoke check(s) failed%n", failures.get());
            System.exit(1);
        }
        System.out.printf("canon Java smoke: all checks passed (ABI %d, canon %s)%n",
                Canon.abiVersion(), Canon.version());
    }

    private static void run() {
        // -- ABI and version -------------------------------------------------
        check(Canon.abiVersion() == 1, "canon_abi_version() == 1");
        String version = Canon.version();
        check(version != null && !version.isEmpty(), "canon_version() is non-empty");
        check(Canon.lastError() == null, "last-error slot is empty at start");

        // -- canonical form, bytes and digest: XML ---------------------------
        String xmlInput = "<r b=\"2\" a=\"1\"/>";
        String xmlCanonical = "<r a=\"1\" b=\"2\"></r>";
        expectEqual("xml canonical form", xmlCanonical, Canon.canonicalForm("xml", xmlInput));
        expectEqual("xml canonical bytes", xmlCanonical,
                new String(Canon.canonicalBytes("xml", xmlInput), StandardCharsets.UTF_8));
        expectEqual("xml canonical digest",
                "c26e858d13007de4510422bd23a80bd7fd6bababd661a242586896ab2fae7023",
                Canon.canonicalDigest("xml", xmlInput));

        // -- JSON: JCS canonical form, digest, Ruby parity -------------------
        String jsonInput = "{\"b\": 2, \"a\": [1, true, null]}";
        String jsonCanonical = "{\"a\":[1,true,null],\"b\":2}";
        expectEqual("jcs canonicalize", jsonCanonical, Canon.jcsCanonicalize(jsonInput));
        expectEqual("json canonical form", jsonCanonical, Canon.canonicalForm("json", jsonInput));
        expectEqual("json canonical digest",
                "d5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd",
                Canon.canonicalDigest("json", jsonInput));
        expectEqual("json ruby canonical digest",
                "d03fb50656146e3a3f751d732954b274a405e3e32ff0d6e27ff50d376681e563",
                Canon.rubyCanonicalDigest("json", jsonInput));

        String formatterInput = "{\"b\":2,\"a\":1}";
        expectEqual("json ruby canonical form", "{\n  \"a\": 1,\n  \"b\": 2\n}",
                Canon.rubyCanonicalForm("json", formatterInput));
        expectEqual("json ruby formatter digest",
                "c81ded0f93b4c797225630516d7e3e02ada5e65cd20b7e91736767d4496793d3",
                Canon.rubyCanonicalDigest("json", formatterInput));

        // -- YAML canonical form and digest ----------------------------------
        expectEqual("yaml canonical form", "---\na: 1\nb: 2\n",
                Canon.canonicalForm("yaml", "b: 2\na: 1\n"));
        expectEqual("yaml canonical digest",
                "b2705c736611aa4e1c64c0d35a2ea9bc8d811d37aa000307a0db22e77fa093d2",
                Canon.canonicalDigest("yaml", "b: 2\na: 1\n"));

        // -- TOML canonical form and digest ----------------------------------
        expectEqual("toml canonical form", "a = 1\nb = 2\n",
                Canon.canonicalForm("toml", "b = 2\na = 1\n"));
        expectEqual("toml canonical digest",
                "fe9c2dadb34bee2ae03fc8fe25e26c64ce2f572a53a127db5d6e73899b64fc11",
                Canon.canonicalDigest("toml", "b = 2\na = 1\n"));

        // -- HTML canonical form and digest ----------------------------------
        expectEqual("html canonical form", "<html><head></head><body><p>hi</p></body></html>",
                Canon.canonicalForm("html", "<p>hi</p>"));
        expectEqual("html canonical digest",
                "4e6536be746d833c4309428adae5fd624126ffd370b0fc3fff5d89dde87188cb",
                Canon.canonicalDigest("html", "<p>hi</p>"));

        // -- equivalence ------------------------------------------------------
        String jsonA = "{\"b\":2,\"a\":1}";
        String jsonB = "{\"a\":1,\"b\":2}";
        check(Canon.equivalent("json", jsonA, jsonB), "json reordered keys equivalent");
        check(Canon.equivalent("json", "{}", "{}", ""), "empty profile selects default");
        check(!Canon.equivalent("xml", "<root><item>Test</item></root>",
                "<root><other>Test</other></root>"), "xml element diff not equivalent");
        String attrA = "<r b=\"2\" a=\"1\"/>";
        String attrB = "<r a=\"1\" b=\"2\"/>";
        check(Canon.equivalent("xml", attrA, attrB), "xml attribute order equivalent");
        check(!Canon.equivalent("xml", attrA, attrB, "strict"),
                "xml strict rejects reordered attributes");

        // -- structured diff (JSON text) --------------------------------------
        String diff = Canon.diff("json", "{\"key\":\"value1\"}", "{\"key\":\"value2\"}");
        expectContains("json diff", diff,
                "\"equivalent\":false",
                "\"format\":\"json\"",
                "\"profile\":\"default\"",
                "\"path\":\"key\"",
                "\"code\":\"unequal_primitives\"",
                "\"value_a\":\"value1\"",
                "\"value_b\":\"value2\"",
                "\"normative\":true");
        String sameDiff = Canon.diff("json", "{\"key\":\"value1\"}", "{\"key\":\"value1\"}");
        expectContains("json diff equivalent", sameDiff,
                "\"differences\":[]",
                "\"equivalent\":true",
                "\"summary\":\"Equivalent\"");
        String strictDiff = Canon.diff("xml", attrA, attrB, "strict");
        expectContains("xml strict diff", strictDiff,
                "\"equivalent\":false",
                "\"profile\":\"strict\"");

        // -- structural three-way merge (JSON text) ---------------------------
        String mergeClean = Canon.merge("json",
                "{\"a\":1,\"b\":{\"c\":2,\"d\":3}}",
                "{\"a\":1,\"b\":{\"c\":9,\"d\":3}}",
                "{\"a\":1,\"b\":{\"c\":2,\"d\":4}}");
        expectContains("json merge clean", mergeClean,
                "\"clean\":true",
                "\"conflicts\":[]",
                "\"merged\":\"{\\\"a\\\":1,\\\"b\\\":{\\\"c\\\":9,\\\"d\\\":4}}\"");

        String mergeConflict = Canon.merge("json", "{\"a\":1}", "{\"a\":2}", "{\"a\":3}");
        expectContains("json merge conflict", mergeConflict,
                "\"clean\":false",
                "\"conflicts\":[{\"base\":1,\"ours\":2,\"path\":\"/a\",\"reason\":\"value\",\"theirs\":3}]",
                "\"merged\":\"{\\\"a\\\":2}\"");

        // -- structural three-way merge (XML and HTML) ------------------------
        String xmlBase = "<doc><item xml:id=\"a\" status=\"old\">1</item>"
                + "<item xml:id=\"b\">2</item></doc>";
        String xmlOurs = "<doc><item xml:id=\"a\" status=\"new\">1</item>"
                + "<item xml:id=\"b\">2</item></doc>";
        String xmlTheirs = "<doc><item xml:id=\"a\" status=\"old\">1</item>"
                + "<item xml:id=\"b\">20</item></doc>";
        expectContains("xml merge clean",
                Canon.merge("xml", xmlBase, xmlOurs, xmlTheirs),
                "\"clean\":true",
                "\"conflicts\":[]",
                "\"merged\":\"<doc><item status=\\\"new\\\" xml:id=\\\"a\\\">1</item>"
                        + "<item xml:id=\\\"b\\\">20</item></doc>\"");

        String xmlConflictBase = "<doc><a x=\"1\"/></doc>";
        String xmlConflictOurs = "<doc><a x=\"2\"/></doc>";
        String xmlConflictTheirs = "<doc><a x=\"3\"/></doc>";
        expectContains("xml merge conflict",
                Canon.merge("xml", xmlConflictBase, xmlConflictOurs, xmlConflictTheirs),
                "\"clean\":false",
                "\"path\":\"doc/a/@x\"",
                "\"reason\":\"value\"",
                "\"merged\":\"<doc><a x=\\\"2\\\"></a></doc>\"");

        String idBase = "<doc><item id=\"a\">1</item><item id=\"b\">2</item></doc>";
        String idOurs = "<doc><item id=\"b\">2</item><item id=\"a\">1</item></doc>";
        String idTheirs = "<doc><item id=\"a\">10</item><item id=\"b\">2</item></doc>";
        expectContains("xml merge options identity",
                Canon.merge("xml", idBase, idOurs, idTheirs, "id"),
                "\"clean\":true",
                "\"merged\":\"<doc><item id=\\\"b\\\">2</item>"
                        + "<item id=\\\"a\\\">10</item></doc>\"");
        expectContains("xml merge options default identity",
                Canon.merge("xml", xmlConflictBase, xmlConflictOurs, xmlConflictTheirs, null),
                "\"clean\":false",
                "\"merged\":\"<doc><a x=\\\"2\\\"></a></doc>\"");

        String htmlBase = "<div><p id=\"a\">one</p><p id=\"b\">two</p></div>";
        String htmlOurs = "<div><p id=\"a\">one</p><p id=\"b\">TWO</p></div>";
        String htmlTheirs = "<div><p id=\"a\" class=\"x\">one</p><p id=\"b\">two</p></div>";
        expectContains("html merge clean",
                Canon.merge("html", htmlBase, htmlOurs, htmlTheirs),
                "\"clean\":true",
                "class=\\\"x\\\"",
                "TWO");

        // -- patch: RFC 6902 generate/apply, RFC 5261 XML, RFC 7396 -----------
        expectEqual("json patch generate",
                "[{\"op\":\"replace\",\"path\":\"/b\",\"value\":3}]",
                Canon.patchGenerate("json", "{\"a\":1,\"b\":2}", "{\"a\":1,\"b\":3}"));

        String jsonDocument = "{\"a\":1}";
        String jsonPatch = "[{\"op\":\"test\",\"path\":\"/a\",\"value\":1},"
                + "{\"op\":\"replace\",\"path\":\"/a\",\"value\":10},"
                + "{\"op\":\"add\",\"path\":\"/c\",\"value\":true},"
                + "{\"op\":\"move\",\"from\":\"/c\",\"path\":\"/d\"},"
                + "{\"op\":\"copy\",\"from\":\"/a\",\"path\":\"/e\"},"
                + "{\"op\":\"remove\",\"path\":\"/d\"}]";
        expectEqual("json patch apply", "{\n  \"a\": 10,\n  \"e\": 10\n}",
                Canon.patchApply("json", jsonDocument, jsonPatch));

        String yamlFrom = "a: 1\nb: [1, 2, 3]\n";
        String yamlTo = "a: 2\nb: [3, 1, 2]\n";
        expectEqual("yaml patch generate",
                "[{\"op\":\"replace\",\"path\":\"/a\",\"value\":2},"
                        + "{\"op\":\"move\",\"from\":\"/b/2\",\"path\":\"/b/0\"}]",
                Canon.patchGenerate("yaml", yamlFrom, yamlTo));
        expectPatchRoundTrip("yaml", yamlFrom, yamlTo, "yaml patch round trip");
        expectPatchRoundTrip("xml", "<r><a/></r>", "<r><a>1</a></r>", "xml patch round trip");

        expectEqual("yaml merge patch apply", "---\na: 1\nc: 3\n",
                Canon.mergePatch("yaml", "a: 1\nb: 2\n", "{\"b\":null,\"c\":3}"));

        expectContains("json merge generate",
                Canon.mergeGenerate("json", "{\"a\":1,\"b\":2}", "{\"a\":1,\"c\":3}"),
                "\"b\":null", "\"a\":1", "\"c\":3");

        // -- error mapping and last-error lifecycle ---------------------------
        CanonParseException parseError = expectError(CanonParseException.class, CanonStatus.PARSE,
                "malformed xml", () -> Canon.canonicalForm("xml", "<r>"));
        String lastError = Canon.lastError();
        check(parseError != null && parseError.getMessage().contains("XML parse error"),
                "malformed xml carries the ABI message");
        check(lastError != null && lastError.contains("XML parse error"),
                "malformed xml sets last-error");

        expectEqual("xml empty element", "<r></r>", Canon.canonicalForm("xml", "<r/>"));
        check(Canon.lastError() == null, "successful call clears the last error");

        CanonUnsupportedException formatError = expectError(
                CanonUnsupportedException.class, CanonStatus.UNSUPPORTED,
                "unsupported format", () -> Canon.canonicalForm("ini", "x"));
        check(formatError != null && formatError.getMessage().contains("Unsupported format"),
                "unsupported format carries the ABI message");
        String unsupportedLast = Canon.lastError();
        check(unsupportedLast != null && unsupportedLast.contains("Unsupported format"),
                "unsupported format sets last-error");

        expectError(CanonUnsupportedException.class, CanonStatus.UNSUPPORTED,
                "unknown profile",
                () -> Canon.equivalent("json", "{}", "{}", "nope"));
        String profileLast = Canon.lastError();
        check(profileLast != null && profileLast.contains("unknown profile"),
                "unknown profile sets last-error");

        expectError(CanonUnsupportedException.class, CanonStatus.UNSUPPORTED,
                "rendered profile is XML-only",
                () -> Canon.equivalent("json", "{\"a\":1}", "{\"a\":1}", "rendered"));

        // NULL required pointer: a null format is passed as NULL by the ABI.
        expectError(CanonInvalidArgumentException.class, CanonStatus.INVALID_ARGUMENT,
                "null format", () -> Canon.canonicalForm((String) null, "<r/>"));

        // Non-UTF-8 input bytes.
        expectError(CanonInvalidArgumentException.class, CanonStatus.INVALID_ARGUMENT,
                "invalid utf-8",
                () -> Canon.canonicalForm("json", new byte[] {(byte) 0xff, (byte) 0xfe}));

        // Empty documents are parse errors.
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "empty xml document", () -> Canon.canonicalForm("xml", ""));
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "empty json document", () -> Canon.canonicalForm("json", ""));

        // Unsupported merge and patch formats.
        expectError(CanonUnsupportedException.class, CanonStatus.UNSUPPORTED,
                "string merge unsupported", () -> Canon.merge("string", "a", "b", "c"));
        expectError(CanonUnsupportedException.class, CanonStatus.UNSUPPORTED,
                "html patch unsupported", () -> Canon.patchGenerate("html", "<p>a</p>", "<p>b</p>"));

        // A failed patch operation is CANON_ERROR_PATCH.
        CanonPatchException patchError = expectError(CanonPatchException.class, CanonStatus.PATCH,
                "patch apply failure",
                () -> Canon.patchApply("json", "{\"a\":1}",
                        "[{\"op\":\"replace\",\"path\":\"/nope\",\"value\":1}]"));
        check(patchError != null && patchError.getMessage().contains("/nope"),
                "patch failure message names the pointer");
        String patchLast = Canon.lastError();
        check(patchLast != null && patchLast.contains("/nope"), "patch failure sets last-error");

        // JSON duplicate keys and JCS integer range refusals are parse errors.
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "duplicate json key", () -> Canon.canonicalForm("json", "{\"a\":1,\"a\":2}"));
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "jcs integer out of range",
                () -> Canon.jcsCanonicalize("[9007199254740993]"));

        // -- deterministic CBOR (RFC 8949 Section 4.2.1) ----------------------
        byte[] cborIndefinite = hex("bf6346756ef563416d7421ff");
        byte[] cborCanonical = hex("a263416d74216346756ef5");
        byte[] cborForm = Canon.cborCanonicalForm(cborIndefinite);
        check(java.util.Arrays.equals(cborCanonical, cborForm),
                "cbor canonical form matches RFC 8949 Appendix A");
        check(java.util.Arrays.equals(cborCanonical, Canon.cborCanonicalForm(cborCanonical)),
                "cbor canonical form is a fixed point");
        String cborDigest = Canon.cborCanonicalDigest(cborIndefinite);
        check(cborDigest.length() == 64 && cborDigest.matches("[0-9a-f]{64}"),
                "cbor digest is lowercase SHA-256 hex");
        expectEqual("cbor canonical digest", cborDigest, Canon.cborCanonicalDigest(cborCanonical));
        check(Canon.cborEquivalent(cborIndefinite, cborCanonical),
                "cbor indefinite and canonical maps are equivalent");
        check(!Canon.cborEquivalent(new byte[] {0x01}, hex("f93c00")),
                "cbor integer and float are distinct");
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "cbor stray break", () -> Canon.cborCanonicalForm(new byte[] {(byte) 0xff}));
        expectContains("cbor diff integer vs float",
                Canon.cborDiff(new byte[] {0x01}, hex("f93c00")),
                "\"equivalent\":false", "\"kind\":\"type_mismatch\"");
        check(java.util.Arrays.equals(hex("4400010203"),
                Canon.cborCanonicalForm(hex("4400010203"))),
                "cbor binary payload with embedded NUL passes through");

        // -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ----------------------
        String rdfcInput = "<http://example.com/#p> <http://example.com/#q> _:e0 .\n"
                + "<http://example.com/#p> <http://example.com/#r> _:e1 .\n"
                + "_:e0 <http://example.com/#s> <http://example.com/#u> .\n"
                + "_:e1 <http://example.com/#t> <http://example.com/#u> .\n";
        String rdfcExpected = "<http://example.com/#p> <http://example.com/#q> _:c14n0 .\n"
                + "<http://example.com/#p> <http://example.com/#r> _:c14n1 .\n"
                + "_:c14n0 <http://example.com/#s> <http://example.com/#u> .\n"
                + "_:c14n1 <http://example.com/#t> <http://example.com/#u> .\n";
        expectEqual("rdfc canonicalize", rdfcExpected, Canon.rdfcCanonicalize(rdfcInput));
        expectEqual("rdfc canonical form is a fixed point", rdfcExpected,
                Canon.rdfcCanonicalize(rdfcExpected));
        String rdfcDigest = Canon.rdfcCanonicalDigest(rdfcInput);
        check(rdfcDigest.length() == 64 && rdfcDigest.matches("[0-9a-f]{64}"),
                "rdfc digest is lowercase SHA-256 hex");
        expectEqual("rdfc digest agrees for equivalent input", rdfcDigest,
                Canon.rdfcCanonicalDigest(rdfcExpected));
        String emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        expectEqual("rdfc empty dataset canonical form", "", Canon.rdfcCanonicalize(""));
        expectEqual("rdfc empty dataset digest", emptyDigest, Canon.rdfcCanonicalDigest(""));
        String rdfcRelabeled = "_:zz1 <http://example.com/#s> <http://example.com/#u> .\n"
                + "_:zz2 <http://example.com/#t> <http://example.com/#u> .\n"
                + "<http://example.com/#p> <http://example.com/#r> _:zz2 .\n"
                + "<http://example.com/#p> <http://example.com/#q> _:zz1 .\n";
        check(Canon.rdfcEquivalent(rdfcInput, rdfcRelabeled),
                "rdfc relabeled blank nodes are equivalent");
        check(!Canon.rdfcEquivalent("<urn:s> <urn:p> \"a\" .\n", "<urn:s> <urn:p> \"b\" .\n"),
                "rdfc changed literal is not equivalent");
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "malformed n-quads", () -> Canon.rdfcCanonicalize("<urn:s> <urn:p> <urn:o>\n"));
        expectContains("rdfc diff",
                Canon.rdfcDiff("<urn:s> <urn:p> \"a\" .\n", "<urn:s> <urn:p> \"b\" .\n"),
                "\"equivalent\":false", "\"kind\":\"missing_quad\"", "\"kind\":\"extra_quad\"");
        check(Canon.rdfcEquivalent("", ""), "rdfc empty datasets are equivalent");

        // -- JSON-LD 1.1 expansion to RDF -------------------------------------
        String jsonldInput = "{\"@context\":{\"ex\":\"http://example.org/\"},"
                + "\"@id\":\"http://example.org/a\",\"ex:name\":\"Alice\"}";
        String jsonldExpected = "<http://example.org/a> <http://example.org/name> \"Alice\" .\n";
        expectEqual("jsonld canonical rdf", jsonldExpected, Canon.jsonldCanonicalRdf(jsonldInput));
        expectEqual("jsonld canonical digest",
                "25004c257c0e7f52a66392c785deafc1d8e8826dfda0cc3796df1bce05b6cf00",
                Canon.jsonldCanonicalDigest(jsonldInput));
        String jsonldFirst = "{\"@context\":{\"ex\":\"http://example.org/\"},"
                + "\"ex:knows\":{\"@id\":\"_:a\"},\"ex:owner\":{\"ex:name\":\"Alice\"}}";
        String jsonldSecond = "{\"ex:owner\":{\"ex:name\":\"Alice\"},"
                + "\"ex:knows\":{\"@id\":\"_:z\"},\"@context\":{\"ex\":\"http://example.org/\"}}";
        String jsonldChanged = "{\"@context\":{\"ex\":\"http://example.org/\"},"
                + "\"ex:knows\":{\"@id\":\"_:a\"},\"ex:owner\":{\"ex:name\":\"Bob\"}}";
        check(Canon.jsonldEquivalent(jsonldFirst, jsonldSecond),
                "jsonld reordered/re-labeled documents are equivalent");
        check(!Canon.jsonldEquivalent(jsonldFirst, jsonldChanged),
                "jsonld changed literal is not equivalent");
        check(Canon.jsonldEquivalent("{}", "{}"), "jsonld empty object documents are equivalent");
        CanonParseException remoteError = expectError(CanonParseException.class, CanonStatus.PARSE,
                "jsonld remote context",
                () -> Canon.jsonldCanonicalRdf(
                        "{\"@context\":\"https://example.org/ctx.jsonld\","
                                + "\"@id\":\"http://example.org/a\"}"));
        check(remoteError != null && remoteError.getMessage().contains("remote context refused"),
                "jsonld remote context message");
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "jsonld malformed", () -> Canon.jsonldCanonicalRdf("{not json"));
        expectError(CanonParseException.class, CanonStatus.PARSE,
                "jsonld empty input", () -> Canon.jsonldCanonicalRdf(""));

        // -- multi-document streams (moxml/canon#447) -------------------------
        String yamlDocs = "b: 2\na: 1\n---\nc: 3\n";
        expectEqual("yaml multidoc canonical form", "---\na: 1\nb: 2\n---\nc: 3\n",
                Canon.yamlMultidocCanonicalForm(yamlDocs));
        expectContains("yaml multidoc digests", Canon.yamlMultidocDigests(yamlDocs),
                "[\"", "\",\"", "\"]");
        String yamlMultidocDigest = Canon.yamlMultidocCanonicalDigest(yamlDocs);
        check(yamlMultidocDigest.length() == 64 && yamlMultidocDigest.matches("[0-9a-f]{64}"),
                "yaml multidoc digest is lowercase SHA-256 hex");
        check(Canon.yamlMultidocEquivalent(yamlDocs, yamlDocs),
                "yaml multidoc stream equivalent to itself");
        check(!Canon.yamlMultidocEquivalent("a: 1\n", "a: 1\n---\n"),
                "yaml multidoc document count matters");
        expectEqual("yaml multidoc empty stream", "", Canon.yamlMultidocCanonicalForm(""));
        check(Canon.yamlMultidocEquivalent("", ""), "yaml multidoc empty streams are equivalent");

        expectEqual("jsonl canonical form", "{\"a\":2,\"b\":1}\n{\"a\":3}\n",
                Canon.jsonlCanonicalForm("{\"b\":1,\"a\":2}\n{\"a\":3}\n", false));
        expectEqual("jsonl sorted-set form", "1\n2\n",
                Canon.jsonlCanonicalForm("2\n1\n", true));
        expectContains("jsonl digests", Canon.jsonlDigests("{\"b\":1,\"a\":2}\n{\"a\":3}\n"),
                "[\"", "\",\"", "\"]");
        String singleRecord = "{\"b\":1,\"a\":2}";
        expectEqual("jsonl one-record digest equals json canonical digest",
                Canon.canonicalDigest("json", singleRecord),
                Canon.jsonlCanonicalDigest(singleRecord, false));
        check(!Canon.jsonlEquivalent("2\n1\n", "1\n2\n", false),
                "jsonl order-sensitive inequivalence");
        check(Canon.jsonlEquivalent("2\n1\n", "1\n2\n", true),
                "jsonl sorted-set equivalence");
        expectEqual("jsonl empty stream", "", Canon.jsonlCanonicalForm("", false));
        CanonParseException jsonlError = expectError(CanonParseException.class, CanonStatus.PARSE,
                "malformed jsonl line",
                () -> Canon.jsonlCanonicalForm("{\"a\":1}\nnope\n", false));
        check(jsonlError != null && jsonlError.getMessage().contains("line 2"),
                "jsonl error message names the line");

        // -- CanonResult ownership (AutoCloseable) ----------------------------
        try (CanonResult result = Canon.canonicalFormResult("xml", xmlInput.getBytes(StandardCharsets.UTF_8))) {
            check(result.status() == CanonStatus.OK, "result status OK");
            check(result.isOk(), "result isOk");
            check(result.length() == xmlCanonical.length(), "result length agrees with payload");
            expectEqual("result text", xmlCanonical, result.text());
            result.requireOk();
        }

        CanonResult failed = Canon.canonicalFormResult("xml", "<r>".getBytes(StandardCharsets.UTF_8));
        try {
            check(failed.status() == CanonStatus.PARSE, "failed result status PARSE");
            check(failed.text().contains("XML parse error"), "failed result carries the message");
            boolean thrown = false;
            try {
                failed.requireOk();
            } catch (CanonParseException expected) {
                thrown = true;
                check(expected.status() == CanonStatus.PARSE, "requireOk exception status PARSE");
                check(expected.getMessage().contains("XML parse error"),
                        "requireOk exception carries the message");
            }
            check(thrown, "requireOk throws on a failed result");
        } finally {
            failed.close();
        }

        CanonResult closed = Canon.canonicalFormResult("json", "{}".getBytes(StandardCharsets.UTF_8));
        closed.close();
        closed.close();
        boolean closedThrew = false;
        try {
            closed.text();
        } catch (IllegalStateException expected) {
            closedThrew = true;
        }
        check(closedThrew, "reading a closed CanonResult throws IllegalStateException");

        boolean doubleLoadThrew = false;
        try {
            Canon.loadLibrary(Path.of("."));
        } catch (IllegalStateException expected) {
            doubleLoadThrew = true;
        }
        check(doubleLoadThrew, "loadLibrary after first use throws IllegalStateException");

        // -- thread-local last error ------------------------------------------
        check(Canon.lastError() == null, "main thread last error is clear before thread check");
        Thread worker = new Thread(() -> {
            check(Canon.lastError() == null, "worker thread starts with an empty last-error slot");
            expectError(CanonParseException.class, CanonStatus.PARSE,
                    "worker malformed xml", () -> Canon.canonicalForm("xml", "<r>"));
            String message = Canon.lastError();
            check(message != null && message.contains("XML parse error"),
                    "worker thread sees its own last error");
        }, "canon-smoke-worker");
        worker.start();
        try {
            worker.join();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            fail("worker thread interrupted");
        }

        // CanonPanicException exists for the ABI panic mapping even though no
        // input triggers a panic deterministically.
        check(new CanonPanicException("x").status() == CanonStatus.PANIC, "panic exception maps status 5");
    }

    private static void expectPatchRoundTrip(String format, String from, String to, String label) {
        String patch = Canon.patchGenerate(format, from, to);
        String applied = Canon.patchApply(format, from, patch);
        String canonical = Canon.canonicalForm(format, to);
        expectEqual(label, canonical, applied);
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            fail(message);
        }
    }

    private static void expectEqual(String label, String expected, String actual) {
        if (!expected.equals(actual)) {
            fail(label + ": expected " + quote(expected) + ", got " + quote(actual));
        }
    }

    private static void expectContains(String label, String text, String... needles) {
        for (String needle : needles) {
            if (text == null || !text.contains(needle)) {
                fail(label + ": missing " + quote(needle) + " in " + quote(text));
            }
        }
    }

    private static <T extends CanonException> T expectError(
            Class<T> expectedType, CanonStatus expectedStatus, String label, Action action) {
        try {
            action.run();
            fail(label + ": expected " + expectedType.getSimpleName() + ", but the call succeeded");
            return null;
        } catch (CanonException exception) {
            check(expectedType.isInstance(exception),
                    label + ": expected " + expectedType.getSimpleName() + ", got "
                            + exception.getClass().getSimpleName() + " (" + exception.getMessage() + ")");
            check(exception.status() == expectedStatus,
                    label + ": expected status " + expectedStatus + ", got " + exception.status());
            @SuppressWarnings("unchecked")
            T typed = (T) exception;
            return typed;
        } catch (Exception exception) {
            fail(label + ": unexpected exception " + exception);
            return null;
        }
    }

    private static byte[] hex(String text) {
        return HexFormat.of().parseHex(text);
    }

    private static String quote(String text) {
        return text == null ? "null" : "\"" + text + "\"";
    }

    private static void fail(String message) {
        System.err.println("FAIL " + message);
        failures.incrementAndGet();
    }

    @FunctionalInterface
    private interface Action {
        void run() throws Exception;
    }
}
