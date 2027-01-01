using System;
using System.Linq;
using System.Text;
using System.Threading;

using Moxml.Canon;

/// <summary>
/// Smoke test for the .NET binding over the canon C ABI (libcanon).
///
/// The deterministic expectations are the same conformance-corpus goldens
/// the C smoke program (canon-c/tests/c/smoke.c), the Go cgo smoke
/// (canon-c/tests/go) and the Java smoke (bindings/java) assert, plus the
/// .NET-specific IDisposable resource ownership, typed error mapping and
/// thread-local last-error checks.
/// </summary>
internal static class Program
{
    private static int _failures;

    private static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            Canon.LoadLibrary(args[0]);
        }
        try
        {
            Run();
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine($"FAIL: unexpected {exception}");
            _failures++;
        }
        if (_failures != 0)
        {
            Console.Error.WriteLine($"{_failures} .NET smoke check(s) failed");
            return 1;
        }
        Console.WriteLine($"canon .NET smoke: all checks passed (ABI {Canon.AbiVersion()}, canon {Canon.Version()})");
        return 0;
    }

    private static void Run()
    {
        // -- ABI and version -------------------------------------------------
        Check(Canon.AbiVersion() == 1, "canon_abi_version() == 1");
        string version = Canon.Version();
        Check(!string.IsNullOrEmpty(version), "canon_version() is non-empty");
        Check(Canon.LastError() is null, "last-error slot is empty at start");

        // -- canonical form, bytes and digest: XML ---------------------------
        const string xmlInput = "<r b=\"2\" a=\"1\"/>";
        const string xmlCanonical = "<r a=\"1\" b=\"2\"></r>";
        ExpectEqual("xml canonical form", xmlCanonical, Canon.CanonicalForm("xml", xmlInput));
        ExpectEqual("xml canonical bytes", xmlCanonical,
            Encoding.UTF8.GetString(Canon.CanonicalBytes("xml", xmlInput)));
        ExpectEqual("xml canonical digest",
            "c26e858d13007de4510422bd23a80bd7fd6bababd661a242586896ab2fae7023",
            Canon.CanonicalDigest("xml", xmlInput));

        // -- JSON: JCS canonical form, digest, Ruby parity -------------------
        const string jsonInput = "{\"b\": 2, \"a\": [1, true, null]}";
        const string jsonCanonical = "{\"a\":[1,true,null],\"b\":2}";
        ExpectEqual("jcs canonicalize", jsonCanonical, Canon.JcsCanonicalize(jsonInput));
        ExpectEqual("json canonical form", jsonCanonical, Canon.CanonicalForm("json", jsonInput));
        ExpectEqual("json canonical digest",
            "d5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd",
            Canon.CanonicalDigest("json", jsonInput));
        ExpectEqual("json ruby canonical digest",
            "d03fb50656146e3a3f751d732954b274a405e3e32ff0d6e27ff50d376681e563",
            Canon.RubyCanonicalDigest("json", jsonInput));

        const string formatterInput = "{\"b\":2,\"a\":1}";
        ExpectEqual("json ruby canonical form", "{\n  \"a\": 1,\n  \"b\": 2\n}",
            Canon.RubyCanonicalForm("json", formatterInput));
        ExpectEqual("json ruby formatter digest",
            "c81ded0f93b4c797225630516d7e3e02ada5e65cd20b7e91736767d4496793d3",
            Canon.RubyCanonicalDigest("json", formatterInput));

        // -- YAML canonical form and digest ----------------------------------
        ExpectEqual("yaml canonical form", "---\na: 1\nb: 2\n",
            Canon.CanonicalForm("yaml", "b: 2\na: 1\n"));
        ExpectEqual("yaml canonical digest",
            "b2705c736611aa4e1c64c0d35a2ea9bc8d811d37aa000307a0db22e77fa093d2",
            Canon.CanonicalDigest("yaml", "b: 2\na: 1\n"));

        // -- TOML canonical form and digest ----------------------------------
        ExpectEqual("toml canonical form", "a = 1\nb = 2\n",
            Canon.CanonicalForm("toml", "b = 2\na = 1\n"));
        ExpectEqual("toml canonical digest",
            "fe9c2dadb34bee2ae03fc8fe25e26c64ce2f572a53a127db5d6e73899b64fc11",
            Canon.CanonicalDigest("toml", "b = 2\na = 1\n"));

        // -- HTML canonical form and digest ----------------------------------
        ExpectEqual("html canonical form", "<html><head></head><body><p>hi</p></body></html>",
            Canon.CanonicalForm("html", "<p>hi</p>"));
        ExpectEqual("html canonical digest",
            "4e6536be746d833c4309428adae5fd624126ffd370b0fc3fff5d89dde87188cb",
            Canon.CanonicalDigest("html", "<p>hi</p>"));

        // -- equivalence ------------------------------------------------------
        const string jsonA = "{\"b\":2,\"a\":1}";
        const string jsonB = "{\"a\":1,\"b\":2}";
        Check(Canon.Equivalent("json", jsonA, jsonB), "json reordered keys equivalent");
        Check(Canon.Equivalent("json", "{}", "{}", ""), "empty profile selects default");
        Check(!Canon.Equivalent("xml", "<root><item>Test</item></root>",
            "<root><other>Test</other></root>"), "xml element diff not equivalent");
        const string attrA = "<r b=\"2\" a=\"1\"/>";
        const string attrB = "<r a=\"1\" b=\"2\"/>";
        Check(Canon.Equivalent("xml", attrA, attrB), "xml attribute order equivalent");
        Check(!Canon.Equivalent("xml", attrA, attrB, "strict"),
            "xml strict rejects reordered attributes");

        // -- structured diff (JSON text) --------------------------------------
        string diff = Canon.Diff("json", "{\"key\":\"value1\"}", "{\"key\":\"value2\"}");
        ExpectContains("json diff", diff,
            "\"equivalent\":false",
            "\"format\":\"json\"",
            "\"profile\":\"default\"",
            "\"path\":\"key\"",
            "\"code\":\"unequal_primitives\"",
            "\"value_a\":\"value1\"",
            "\"value_b\":\"value2\"",
            "\"normative\":true");
        string sameDiff = Canon.Diff("json", "{\"key\":\"value1\"}", "{\"key\":\"value1\"}");
        ExpectContains("json diff equivalent", sameDiff,
            "\"differences\":[]",
            "\"equivalent\":true",
            "\"summary\":\"Equivalent\"");
        ExpectContains("xml strict diff", Canon.Diff("xml", attrA, attrB, "strict"),
            "\"equivalent\":false",
            "\"profile\":\"strict\"");

        // -- structural three-way merge (JSON text) ---------------------------
        string mergeClean = Canon.Merge("json",
            "{\"a\":1,\"b\":{\"c\":2,\"d\":3}}",
            "{\"a\":1,\"b\":{\"c\":9,\"d\":3}}",
            "{\"a\":1,\"b\":{\"c\":2,\"d\":4}}");
        ExpectContains("json merge clean", mergeClean,
            "\"clean\":true",
            "\"conflicts\":[]",
            "\"merged\":\"{\\\"a\\\":1,\\\"b\\\":{\\\"c\\\":9,\\\"d\\\":4}}\"");

        string mergeConflict = Canon.Merge("json", "{\"a\":1}", "{\"a\":2}", "{\"a\":3}");
        ExpectContains("json merge conflict", mergeConflict,
            "\"clean\":false",
            "\"conflicts\":[{\"base\":1,\"ours\":2,\"path\":\"/a\",\"reason\":\"value\",\"theirs\":3}]",
            "\"merged\":\"{\\\"a\\\":2}\"");

        // -- structural three-way merge (XML and HTML) ------------------------
        const string xmlBase = "<doc><item xml:id=\"a\" status=\"old\">1</item>"
            + "<item xml:id=\"b\">2</item></doc>";
        const string xmlOurs = "<doc><item xml:id=\"a\" status=\"new\">1</item>"
            + "<item xml:id=\"b\">2</item></doc>";
        const string xmlTheirs = "<doc><item xml:id=\"a\" status=\"old\">1</item>"
            + "<item xml:id=\"b\">20</item></doc>";
        ExpectContains("xml merge clean", Canon.Merge("xml", xmlBase, xmlOurs, xmlTheirs),
            "\"clean\":true",
            "\"conflicts\":[]",
            "\"merged\":\"<doc><item status=\\\"new\\\" xml:id=\\\"a\\\">1</item>"
                + "<item xml:id=\\\"b\\\">20</item></doc>\"");

        const string xmlConflictBase = "<doc><a x=\"1\"/></doc>";
        const string xmlConflictOurs = "<doc><a x=\"2\"/></doc>";
        const string xmlConflictTheirs = "<doc><a x=\"3\"/></doc>";
        ExpectContains("xml merge conflict",
            Canon.Merge("xml", xmlConflictBase, xmlConflictOurs, xmlConflictTheirs),
            "\"clean\":false",
            "\"path\":\"doc/a/@x\"",
            "\"reason\":\"value\"",
            "\"merged\":\"<doc><a x=\\\"2\\\"></a></doc>\"");

        const string idBase = "<doc><item id=\"a\">1</item><item id=\"b\">2</item></doc>";
        const string idOurs = "<doc><item id=\"b\">2</item><item id=\"a\">1</item></doc>";
        const string idTheirs = "<doc><item id=\"a\">10</item><item id=\"b\">2</item></doc>";
        ExpectContains("xml merge options identity",
            Canon.Merge("xml", idBase, idOurs, idTheirs, "id"),
            "\"clean\":true",
            "\"merged\":\"<doc><item id=\\\"b\\\">2</item>"
                + "<item id=\\\"a\\\">10</item></doc>\"");
        ExpectContains("xml merge options default identity",
            Canon.Merge("xml", xmlConflictBase, xmlConflictOurs, xmlConflictTheirs, null),
            "\"clean\":false",
            "\"merged\":\"<doc><a x=\\\"2\\\"></a></doc>\"");

        const string htmlBase = "<div><p id=\"a\">one</p><p id=\"b\">two</p></div>";
        const string htmlOurs = "<div><p id=\"a\">one</p><p id=\"b\">TWO</p></div>";
        const string htmlTheirs = "<div><p id=\"a\" class=\"x\">one</p><p id=\"b\">two</p></div>";
        ExpectContains("html merge clean",
            Canon.Merge("html", htmlBase, htmlOurs, htmlTheirs),
            "\"clean\":true",
            "class=\\\"x\\\"",
            "TWO");

        // -- patch: RFC 6902 generate/apply, RFC 5261 XML, RFC 7396 -----------
        ExpectEqual("json patch generate",
            "[{\"op\":\"replace\",\"path\":\"/b\",\"value\":3}]",
            Canon.PatchGenerate("json", "{\"a\":1,\"b\":2}", "{\"a\":1,\"b\":3}"));

        const string jsonDocument = "{\"a\":1}";
        const string jsonPatch = "[{\"op\":\"test\",\"path\":\"/a\",\"value\":1},"
            + "{\"op\":\"replace\",\"path\":\"/a\",\"value\":10},"
            + "{\"op\":\"add\",\"path\":\"/c\",\"value\":true},"
            + "{\"op\":\"move\",\"from\":\"/c\",\"path\":\"/d\"},"
            + "{\"op\":\"copy\",\"from\":\"/a\",\"path\":\"/e\"},"
            + "{\"op\":\"remove\",\"path\":\"/d\"}]";
        ExpectEqual("json patch apply", "{\n  \"a\": 10,\n  \"e\": 10\n}",
            Canon.PatchApply("json", jsonDocument, jsonPatch));

        const string yamlFrom = "a: 1\nb: [1, 2, 3]\n";
        const string yamlTo = "a: 2\nb: [3, 1, 2]\n";
        ExpectEqual("yaml patch generate",
            "[{\"op\":\"replace\",\"path\":\"/a\",\"value\":2},"
                + "{\"op\":\"move\",\"from\":\"/b/2\",\"path\":\"/b/0\"}]",
            Canon.PatchGenerate("yaml", yamlFrom, yamlTo));
        ExpectPatchRoundTrip("yaml", yamlFrom, yamlTo, "yaml patch round trip");
        ExpectPatchRoundTrip("xml", "<r><a/></r>", "<r><a>1</a></r>", "xml patch round trip");

        ExpectEqual("yaml merge patch apply", "---\na: 1\nc: 3\n",
            Canon.MergePatch("yaml", "a: 1\nb: 2\n", "{\"b\":null,\"c\":3}"));

        ExpectContains("json merge generate",
            Canon.MergeGenerate("json", "{\"a\":1,\"b\":2}", "{\"a\":1,\"c\":3}"),
            "\"b\":null", "\"a\":1", "\"c\":3");

        // -- error mapping and last-error lifecycle ---------------------------
        CanonParseException parseError = ExpectError<CanonParseException>(CanonStatus.Parse,
            "malformed xml", () => Canon.CanonicalForm("xml", "<r>"));
        Check(parseError is not null && parseError.Message.Contains("XML parse error"),
            "malformed xml carries the ABI message");
        string? lastError = Canon.LastError();
        Check(lastError is not null && lastError.Contains("XML parse error"),
            "malformed xml sets last-error");

        ExpectEqual("xml empty element", "<r></r>", Canon.CanonicalForm("xml", "<r/>"));
        Check(Canon.LastError() is null, "successful call clears the last error");

        CanonUnsupportedException formatError = ExpectError<CanonUnsupportedException>(
            CanonStatus.Unsupported, "unsupported format", () => Canon.CanonicalForm("ini", "x"));
        Check(formatError is not null && formatError.Message.Contains("Unsupported format"),
            "unsupported format carries the ABI message");
        string? unsupportedLast = Canon.LastError();
        Check(unsupportedLast is not null && unsupportedLast.Contains("Unsupported format"),
            "unsupported format sets last-error");

        ExpectError<CanonUnsupportedException>(CanonStatus.Unsupported, "unknown profile",
            () => Canon.Equivalent("json", "{}", "{}", "nope"));
        string? profileLast = Canon.LastError();
        Check(profileLast is not null && profileLast.Contains("unknown profile"),
            "unknown profile sets last-error");

        ExpectError<CanonUnsupportedException>(CanonStatus.Unsupported,
            "rendered profile is XML-only",
            () => Canon.Equivalent("json", "{\"a\":1}", "{\"a\":1}", "rendered"));

        // NULL required pointer: a null format is passed as NULL by the ABI.
        ExpectError<CanonInvalidArgumentException>(CanonStatus.InvalidArgument,
            "null format", () => Canon.CanonicalForm(null!, "<r/>"));

        // Non-UTF-8 input bytes.
        ExpectError<CanonInvalidArgumentException>(CanonStatus.InvalidArgument,
            "invalid utf-8", () => Canon.CanonicalForm("json", new byte[] { 0xff, 0xfe }));

        // Empty documents are parse errors.
        ExpectError<CanonParseException>(CanonStatus.Parse, "empty xml document",
            () => Canon.CanonicalForm("xml", ""));
        ExpectError<CanonParseException>(CanonStatus.Parse, "empty json document",
            () => Canon.CanonicalForm("json", ""));

        // Unsupported merge and patch formats.
        ExpectError<CanonUnsupportedException>(CanonStatus.Unsupported,
            "string merge unsupported", () => Canon.Merge("string", "a", "b", "c"));
        ExpectError<CanonUnsupportedException>(CanonStatus.Unsupported,
            "html patch unsupported", () => Canon.PatchGenerate("html", "<p>a</p>", "<p>b</p>"));

        // A failed patch operation is CANON_ERROR_PATCH.
        CanonPatchException patchError = ExpectError<CanonPatchException>(CanonStatus.Patch,
            "patch apply failure", () => Canon.PatchApply("json", "{\"a\":1}",
                "[{\"op\":\"replace\",\"path\":\"/nope\",\"value\":1}]"));
        Check(patchError is not null && patchError.Message.Contains("/nope"),
            "patch failure message names the pointer");
        string? patchLast = Canon.LastError();
        Check(patchLast is not null && patchLast.Contains("/nope"), "patch failure sets last-error");

        // JSON duplicate keys and JCS integer range refusals are parse errors.
        ExpectError<CanonParseException>(CanonStatus.Parse, "duplicate json key",
            () => Canon.CanonicalForm("json", "{\"a\":1,\"a\":2}"));
        ExpectError<CanonParseException>(CanonStatus.Parse, "jcs integer out of range",
            () => Canon.JcsCanonicalize("[9007199254740993]"));

        // -- deterministic CBOR (RFC 8949 Section 4.2.1) ----------------------
        byte[] cborIndefinite = Hex("bf6346756ef563416d7421ff");
        byte[] cborCanonical = Hex("a263416d74216346756ef5");
        byte[] cborForm = Canon.CborCanonicalForm(cborIndefinite);
        Check(cborCanonical.SequenceEqual(cborForm),
            "cbor canonical form matches RFC 8949 Appendix A");
        Check(cborCanonical.SequenceEqual(Canon.CborCanonicalForm(cborCanonical)),
            "cbor canonical form is a fixed point");
        string cborDigest = Canon.CborCanonicalDigest(cborIndefinite);
        Check(cborDigest.Length == 64 && cborDigest.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')),
            "cbor digest is lowercase SHA-256 hex");
        ExpectEqual("cbor canonical digest", cborDigest, Canon.CborCanonicalDigest(cborCanonical));
        Check(Canon.CborEquivalent(cborIndefinite, cborCanonical),
            "cbor indefinite and canonical maps are equivalent");
        Check(!Canon.CborEquivalent(new byte[] { 0x01 }, Hex("f93c00")),
            "cbor integer and float are distinct");
        ExpectError<CanonParseException>(CanonStatus.Parse, "cbor stray break",
            () => Canon.CborCanonicalForm(new byte[] { 0xff }));
        ExpectContains("cbor diff integer vs float",
            Canon.CborDiff(new byte[] { 0x01 }, Hex("f93c00")),
            "\"equivalent\":false", "\"kind\":\"type_mismatch\"");
        Check(Hex("4400010203").SequenceEqual(Canon.CborCanonicalForm(Hex("4400010203"))),
            "cbor binary payload with embedded NUL passes through");

        // -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ----------------------
        const string rdfcInput = "<http://example.com/#p> <http://example.com/#q> _:e0 .\n"
            + "<http://example.com/#p> <http://example.com/#r> _:e1 .\n"
            + "_:e0 <http://example.com/#s> <http://example.com/#u> .\n"
            + "_:e1 <http://example.com/#t> <http://example.com/#u> .\n";
        const string rdfcExpected = "<http://example.com/#p> <http://example.com/#q> _:c14n0 .\n"
            + "<http://example.com/#p> <http://example.com/#r> _:c14n1 .\n"
            + "_:c14n0 <http://example.com/#s> <http://example.com/#u> .\n"
            + "_:c14n1 <http://example.com/#t> <http://example.com/#u> .\n";
        ExpectEqual("rdfc canonicalize", rdfcExpected, Canon.RdfcCanonicalize(rdfcInput));
        ExpectEqual("rdfc canonical form is a fixed point", rdfcExpected,
            Canon.RdfcCanonicalize(rdfcExpected));
        string rdfcDigest = Canon.RdfcCanonicalDigest(rdfcInput);
        Check(rdfcDigest.Length == 64 && rdfcDigest.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')),
            "rdfc digest is lowercase SHA-256 hex");
        ExpectEqual("rdfc digest agrees for equivalent input", rdfcDigest,
            Canon.RdfcCanonicalDigest(rdfcExpected));
        const string emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        ExpectEqual("rdfc empty dataset canonical form", "", Canon.RdfcCanonicalize(""));
        ExpectEqual("rdfc empty dataset digest", emptyDigest, Canon.RdfcCanonicalDigest(""));
        const string rdfcRelabeled = "_:zz1 <http://example.com/#s> <http://example.com/#u> .\n"
            + "_:zz2 <http://example.com/#t> <http://example.com/#u> .\n"
            + "<http://example.com/#p> <http://example.com/#r> _:zz2 .\n"
            + "<http://example.com/#p> <http://example.com/#q> _:zz1 .\n";
        Check(Canon.RdfcEquivalent(rdfcInput, rdfcRelabeled),
            "rdfc relabeled blank nodes are equivalent");
        Check(!Canon.RdfcEquivalent("<urn:s> <urn:p> \"a\" .\n", "<urn:s> <urn:p> \"b\" .\n"),
            "rdfc changed literal is not equivalent");
        ExpectError<CanonParseException>(CanonStatus.Parse, "malformed n-quads",
            () => Canon.RdfcCanonicalize("<urn:s> <urn:p> <urn:o>\n"));
        ExpectContains("rdfc diff",
            Canon.RdfcDiff("<urn:s> <urn:p> \"a\" .\n", "<urn:s> <urn:p> \"b\" .\n"),
            "\"equivalent\":false", "\"kind\":\"missing_quad\"", "\"kind\":\"extra_quad\"");
        Check(Canon.RdfcEquivalent("", ""), "rdfc empty datasets are equivalent");

        // -- JSON-LD 1.1 expansion to RDF -------------------------------------
        const string jsonldInput = "{\"@context\":{\"ex\":\"http://example.org/\"},"
            + "\"@id\":\"http://example.org/a\",\"ex:name\":\"Alice\"}";
        const string jsonldExpected = "<http://example.org/a> <http://example.org/name> \"Alice\" .\n";
        ExpectEqual("jsonld canonical rdf", jsonldExpected, Canon.JsonLdCanonicalRdf(jsonldInput));
        ExpectEqual("jsonld canonical digest",
            "25004c257c0e7f52a66392c785deafc1d8e8826dfda0cc3796df1bce05b6cf00",
            Canon.JsonLdCanonicalDigest(jsonldInput));
        const string jsonldFirst = "{\"@context\":{\"ex\":\"http://example.org/\"},"
            + "\"ex:knows\":{\"@id\":\"_:a\"},\"ex:owner\":{\"ex:name\":\"Alice\"}}";
        const string jsonldSecond = "{\"ex:owner\":{\"ex:name\":\"Alice\"},"
            + "\"ex:knows\":{\"@id\":\"_:z\"},\"@context\":{\"ex\":\"http://example.org/\"}}";
        const string jsonldChanged = "{\"@context\":{\"ex\":\"http://example.org/\"},"
            + "\"ex:knows\":{\"@id\":\"_:a\"},\"ex:owner\":{\"ex:name\":\"Bob\"}}";
        Check(Canon.JsonLdEquivalent(jsonldFirst, jsonldSecond),
            "jsonld reordered/re-labeled documents are equivalent");
        Check(!Canon.JsonLdEquivalent(jsonldFirst, jsonldChanged),
            "jsonld changed literal is not equivalent");
        Check(Canon.JsonLdEquivalent("{}", "{}"), "jsonld empty object documents are equivalent");
        CanonParseException remoteError = ExpectError<CanonParseException>(CanonStatus.Parse,
            "jsonld remote context",
            () => Canon.JsonLdCanonicalRdf(
                "{\"@context\":\"https://example.org/ctx.jsonld\","
                    + "\"@id\":\"http://example.org/a\"}"));
        Check(remoteError is not null && remoteError.Message.Contains("remote context refused"),
            "jsonld remote context message");
        ExpectError<CanonParseException>(CanonStatus.Parse, "jsonld malformed",
            () => Canon.JsonLdCanonicalRdf("{not json"));
        ExpectError<CanonParseException>(CanonStatus.Parse, "jsonld empty input",
            () => Canon.JsonLdCanonicalRdf(""));

        // -- multi-document streams (moxml/canon#447) -------------------------
        const string yamlDocs = "b: 2\na: 1\n---\nc: 3\n";
        ExpectEqual("yaml multidoc canonical form", "---\na: 1\nb: 2\n---\nc: 3\n",
            Canon.YamlMultidocCanonicalForm(yamlDocs));
        ExpectContains("yaml multidoc digests", Canon.YamlMultidocDigests(yamlDocs),
            "[\"", "\",\"", "\"]");
        string yamlMultidocDigest = Canon.YamlMultidocCanonicalDigest(yamlDocs);
        Check(yamlMultidocDigest.Length == 64
            && yamlMultidocDigest.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')),
            "yaml multidoc digest is lowercase SHA-256 hex");
        Check(Canon.YamlMultidocEquivalent(yamlDocs, yamlDocs),
            "yaml multidoc stream equivalent to itself");
        Check(!Canon.YamlMultidocEquivalent("a: 1\n", "a: 1\n---\n"),
            "yaml multidoc document count matters");
        ExpectEqual("yaml multidoc empty stream", "", Canon.YamlMultidocCanonicalForm(""));
        Check(Canon.YamlMultidocEquivalent("", ""), "yaml multidoc empty streams are equivalent");

        ExpectEqual("jsonl canonical form", "{\"a\":2,\"b\":1}\n{\"a\":3}\n",
            Canon.JsonlCanonicalForm("{\"b\":1,\"a\":2}\n{\"a\":3}\n", false));
        ExpectEqual("jsonl sorted-set form", "1\n2\n",
            Canon.JsonlCanonicalForm("2\n1\n", true));
        ExpectContains("jsonl digests", Canon.JsonlDigests("{\"b\":1,\"a\":2}\n{\"a\":3}\n"),
            "[\"", "\",\"", "\"]");
        const string singleRecord = "{\"b\":1,\"a\":2}";
        ExpectEqual("jsonl one-record digest equals json canonical digest",
            Canon.CanonicalDigest("json", singleRecord),
            Canon.JsonlCanonicalDigest(singleRecord, false));
        Check(!Canon.JsonlEquivalent("2\n1\n", "1\n2\n", false),
            "jsonl order-sensitive inequivalence");
        Check(Canon.JsonlEquivalent("2\n1\n", "1\n2\n", true),
            "jsonl sorted-set equivalence");
        ExpectEqual("jsonl empty stream", "", Canon.JsonlCanonicalForm("", false));
        CanonParseException jsonlError = ExpectError<CanonParseException>(CanonStatus.Parse,
            "malformed jsonl line", () => Canon.JsonlCanonicalForm("{\"a\":1}\nnope\n", false));
        Check(jsonlError is not null && jsonlError.Message.Contains("line 2"),
            "jsonl error message names the line");

        // -- CanonResult ownership (IDisposable) ------------------------------
        using (CanonResult result = Canon.OpenCanonicalForm("xml", Utf8(xmlInput)))
        {
            Check(result.Status == CanonStatus.Ok, "result status OK");
            Check(result.IsOk, "result isOk");
            Check(result.Length == (ulong)xmlCanonical.Length, "result length agrees with payload");
            ExpectEqual("result text", xmlCanonical, result.Text());
            result.RequireOk();
        }

        CanonResult failed = Canon.OpenCanonicalForm("xml", Utf8("<r>"));
        try
        {
            Check(failed.Status == CanonStatus.Parse, "failed result status Parse");
            Check(failed.Text().Contains("XML parse error"), "failed result carries the message");
            bool thrown = false;
            try
            {
                failed.RequireOk();
            }
            catch (CanonParseException expected)
            {
                thrown = true;
                Check(expected.Status == CanonStatus.Parse, "RequireOk exception status Parse");
                Check(expected.Message.Contains("XML parse error"),
                    "RequireOk exception carries the message");
            }
            Check(thrown, "RequireOk throws on a failed result");
        }
        finally
        {
            failed.Dispose();
        }

        CanonResult closed = Canon.OpenCanonicalForm("json", Utf8("{}"));
        closed.Dispose();
        closed.Dispose();
        bool closedThrew = false;
        try
        {
            _ = closed.Text();
        }
        catch (ObjectDisposedException)
        {
            closedThrew = true;
        }
        Check(closedThrew, "reading a disposed CanonResult throws ObjectDisposedException");

        bool doubleLoadThrew = false;
        try
        {
            Canon.LoadLibrary(".");
        }
        catch (InvalidOperationException)
        {
            doubleLoadThrew = true;
        }
        Check(doubleLoadThrew, "LoadLibrary after first use throws InvalidOperationException");

        // -- thread-local last error ------------------------------------------
        Check(Canon.LastError() is null, "main thread last error is clear before thread check");
        var worker = new Thread(() =>
        {
            Check(Canon.LastError() is null, "worker thread starts with an empty last-error slot");
            ExpectError<CanonParseException>(CanonStatus.Parse, "worker malformed xml",
                () => Canon.CanonicalForm("xml", "<r>"));
            string? message = Canon.LastError();
            Check(message is not null && message.Contains("XML parse error"),
                "worker thread sees its own last error");
        });
        worker.Start();
        worker.Join();

        // CanonPanicException exists for the ABI panic mapping even though no
        // input triggers a panic deterministically.
        Check(new CanonPanicException("x").Status == CanonStatus.Panic, "panic exception maps status 5");
    }

    private static void ExpectPatchRoundTrip(string format, string from, string to, string label)
    {
        string patch = Canon.PatchGenerate(format, from, to);
        string applied = Canon.PatchApply(format, from, patch);
        string canonical = Canon.CanonicalForm(format, to);
        ExpectEqual(label, canonical, applied);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
        {
            Fail(message);
        }
    }

    private static void ExpectEqual(string label, string expected, string actual)
    {
        if (!string.Equals(expected, actual, StringComparison.Ordinal))
        {
            Fail($"{label}: expected \"{expected}\", got \"{actual}\"");
        }
    }

    private static void ExpectContains(string label, string text, params string[] needles)
    {
        foreach (string needle in needles)
        {
            if (text is null || !text.Contains(needle, StringComparison.Ordinal))
            {
                Fail($"{label}: missing \"{needle}\" in \"{text}\"");
            }
        }
    }

    private static T ExpectError<T>(CanonStatus expectedStatus, string label, Action action)
        where T : CanonException
    {
        try
        {
            action();
            Fail($"{label}: expected {typeof(T).Name}, but the call succeeded");
            return null!;
        }
        catch (T exception)
        {
            Check(exception.Status == expectedStatus,
                $"{label}: expected status {expectedStatus}, got {exception.Status}");
            return exception;
        }
        catch (CanonException exception)
        {
            Fail($"{label}: expected {typeof(T).Name}, got {exception.GetType().Name}"
                + $" ({exception.Message})");
            return null!;
        }
    }

    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    private static byte[] Hex(string text) => Convert.FromHexString(text);

    private static void Fail(string message)
    {
        Console.Error.WriteLine($"FAIL {message}");
        Interlocked.Increment(ref _failures);
    }
}
