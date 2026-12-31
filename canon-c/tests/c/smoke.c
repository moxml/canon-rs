/*
 * C smoke test for the canon C ABI (include/canon.h + libcanon).
 *
 * The deterministic expectations below are taken from the shared
 * conformance corpus in tests/fixtures/conformance.json and
 * tests/fixtures/html_conformance.json (the same goldens the Rust and Ruby
 * runtimes assert), so a passing run pins the C ABI to the corpus:
 *
 *   canonical form/digest  xml_c14n["attribute-order:false"], digests
 *                          (xml-attribute-order, json-jcs,
 *                          json-ruby-formatter, yaml-key-order, html-simple)
 *   JCS                    jcs/pi-key style ordering via json_in
 *   equivalence            xml_equivalence/identical, element-diff;
 *                          strict rejects reordered attributes
 *   diff                   json_diffs/value
 *   merge                  tests/merge.rs json_non_overlapping_changes_compose,
 *                          json_value_conflict_keeps_ours_and_reports_pointer
 *   patch                  patch/patch_generate["json-scalar-replace",
 *                          "yaml-mapping-sequence"], patch_apply
 *                          ["json-all-operations"], merge_apply["yaml-merge"]
 *   html                   html_canon["simple-p"]
 *   toml                   toml_canonical["tables"] (canonical form and
 *                          digest)
 */

#include "canon.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition)                                                     \
  do {                                                                       \
    if (!(condition)) {                                                      \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);   \
      failures++;                                                            \
    }                                                                        \
  } while (0)

static int contains(const char *text, size_t text_len, const char *needle) {
  size_t needle_len = strlen(needle);
  size_t i;
  if (needle_len == 0) {
    return 1;
  }
  if (needle_len > text_len) {
    return 0;
  }
  for (i = 0; i + needle_len <= text_len; i++) {
    if (memcmp(text + i, needle, needle_len) == 0) {
      return 1;
    }
  }
  return 0;
}

/* Returns the borrowed payload of an OK result, or NULL after reporting a
 * failure. The caller always frees the result. */
static const char *ok_data(canon_result *result, size_t *out_len,
                           const char *label) {
  canon_status status;
  size_t len = 0;
  const char *data;
  *out_len = 0;
  if (result == NULL) {
    fprintf(stderr, "FAIL %s: NULL result\n", label);
    failures++;
    return NULL;
  }
  status = canon_result_status(result);
  if (status != CANON_OK) {
    data = canon_result_data(result, &len);
    fprintf(stderr, "FAIL %s: expected CANON_OK, got status %d: %.*s\n", label,
            (int)status, (int)len, data != NULL ? data : "(null)");
    failures++;
    return NULL;
  }
  data = canon_result_data(result, &len);
  if (data == NULL) {
    fprintf(stderr, "FAIL %s: NULL payload\n", label);
    failures++;
    return NULL;
  }
  *out_len = len;
  return data;
}

static void expect_ok_str(canon_result *result, const char *expected,
                          const char *label) {
  size_t len = 0;
  const char *data = ok_data(result, &len, label);
  if (data != NULL) {
    size_t expected_len = strlen(expected);
    if (len != expected_len || memcmp(data, expected, expected_len) != 0) {
      fprintf(stderr, "FAIL %s: expected \"%s\", got \"%.*s\"\n", label,
              expected, (int)len, data);
      failures++;
    }
    if (data[len] != '\0') {
      fprintf(stderr, "FAIL %s: payload is not NUL-terminated at len\n", label);
      failures++;
    }
    if (canon_result_len(result) != len) {
      fprintf(stderr, "FAIL %s: canon_result_len disagrees with out_len\n",
              label);
      failures++;
    }
  }
  canon_result_free(result);
}

static void expect_ok_contains(canon_result *result,
                               const char *const *needles,
                               size_t needle_count, const char *label) {
  size_t len = 0;
  size_t i;
  const char *data = ok_data(result, &len, label);
  if (data != NULL) {
    for (i = 0; i < needle_count; i++) {
      if (!contains(data, len, needles[i])) {
        fprintf(stderr, "FAIL %s: missing \"%s\" in \"%.*s\"\n", label,
                needles[i], (int)len, data);
        failures++;
      }
    }
    if (data[len] != '\0') {
      fprintf(stderr, "FAIL %s: payload is not NUL-terminated at len\n", label);
      failures++;
    }
    if (canon_result_len(result) != len) {
      fprintf(stderr, "FAIL %s: canon_result_len disagrees with out_len\n",
              label);
      failures++;
    }
  }
  canon_result_free(result);
}

static void expect_error(canon_result *result, canon_status expected,
                         const char *label) {
  canon_status status;
  size_t len = 0;
  const char *data;
  if (result == NULL) {
    fprintf(stderr, "FAIL %s: NULL result\n", label);
    failures++;
    return;
  }
  status = canon_result_status(result);
  if (status != expected) {
    data = canon_result_data(result, &len);
    fprintf(stderr, "FAIL %s: expected status %d, got %d (%.*s)\n", label,
            (int)expected, (int)status, (int)len, data != NULL ? data : "(null)");
    failures++;
  }
  data = canon_result_data(result, &len);
  if (data == NULL || len == 0) {
    fprintf(stderr, "FAIL %s: error result carries no message\n", label);
    failures++;
  } else if (data[len] != '\0' || canon_result_len(result) != len) {
    fprintf(stderr, "FAIL %s: error message length/NUL contract broken\n",
            label);
    failures++;
  }
  canon_result_free(result);
}

/* patch_apply(from, patch_generate(from, to)) must equal the canonical form
 * of to (the round-trip property of the patch layer). */
static void expect_patch_round_trip(const char *format, const char *from,
                                    const char *to, const char *label) {
  canon_result *generated = canon_patch_generate(
      format, from, strlen(from), to, strlen(to));
  size_t patch_len = 0;
  const char *patch_text = ok_data(generated, &patch_len, label);
  if (patch_text != NULL) {
    canon_result *applied = canon_patch_apply(
        format, from, strlen(from), patch_text, patch_len);
    canon_result *canonical = canon_canonical_form(format, to, strlen(to));
    size_t applied_len = 0;
    size_t canonical_len = 0;
    const char *applied_text = ok_data(applied, &applied_len, label);
    const char *canonical_text = ok_data(canonical, &canonical_len, label);
    if (applied_text != NULL && canonical_text != NULL) {
      CHECK(applied_len == canonical_len);
      if (applied_len == canonical_len) {
        CHECK(memcmp(applied_text, canonical_text, applied_len) == 0);
      }
    }
    canon_result_free(applied);
    canon_result_free(canonical);
  }
  canon_result_free(generated);
}

int main(void) {
  int equal = -1;
  canon_status status;
  canon_result *result;
  char *error_text;

  /* No call has failed yet: the last-error slot is empty. */
  CHECK(canon_last_error() == NULL);

  /* -- ABI and version -------------------------------------------------- */
  CHECK(CANON_ABI_VERSION == 1);
  CHECK(canon_abi_version() == (uint32_t)CANON_ABI_VERSION);
  CHECK(canon_version() != NULL && strlen(canon_version()) > 0);

  /* -- canonical form, bytes and digest: XML ---------------------------- */
  {
    const char *input = "<r b=\"2\" a=\"1\"/>";
    expect_ok_str(canon_canonical_form("xml", input, strlen(input)),
                  "<r a=\"1\" b=\"2\"></r>", "xml canonical form");
    expect_ok_str(canon_canonical_bytes("xml", input, strlen(input)),
                  "<r a=\"1\" b=\"2\"></r>", "xml canonical bytes");
    expect_ok_str(canon_canonical_digest("xml", input, strlen(input)),
                  "c26e858d13007de4510422bd23a80bd7fd6bababd661a242586896ab2fae7023",
                  "xml canonical digest");
  }

  /* -- JSON: JCS canonical form, digest, Ruby parity -------------------- */
  {
    const char *input = "{\"b\": 2, \"a\": [1, true, null]}";
    const char *canonical = "{\"a\":[1,true,null],\"b\":2}";
    expect_ok_str(canon_jcs_canonicalize(input, strlen(input)), canonical,
                  "jcs canonicalize");
    expect_ok_str(canon_canonical_form("json", input, strlen(input)), canonical,
                  "json canonical form");
    expect_ok_str(canon_canonical_digest("json", input, strlen(input)),
                  "d5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd",
                  "json canonical digest");
    expect_ok_str(canon_ruby_canonical_digest("json", input, strlen(input)),
                  "d03fb50656146e3a3f751d732954b274a405e3e32ff0d6e27ff50d376681e563",
                  "json ruby canonical digest");

    const char *formatter_input = "{\"b\":2,\"a\":1}";
    expect_ok_str(
        canon_ruby_canonical_form("json", formatter_input,
                                  strlen(formatter_input)),
        "{\n  \"a\": 1,\n  \"b\": 2\n}", "json ruby canonical form");
    expect_ok_str(canon_ruby_canonical_digest("json", formatter_input,
                                              strlen(formatter_input)),
                  "c81ded0f93b4c797225630516d7e3e02ada5e65cd20b7e91736767d4496793d3",
                  "json ruby formatter digest");
  }

  /* -- YAML canonical form and digest ----------------------------------- */
  {
    const char *input = "b: 2\na: 1\n";
    expect_ok_str(canon_canonical_form("yaml", input, strlen(input)),
                  "---\na: 1\nb: 2\n", "yaml canonical form");
    expect_ok_str(canon_canonical_digest("yaml", input, strlen(input)),
                  "b2705c736611aa4e1c64c0d35a2ea9bc8d811d37aa000307a0db22e77fa093d2",
                  "yaml canonical digest");
  }

  /* -- TOML canonical form and digest ----------------------------------- */
  {
    const char *input = "b = 2\na = 1\n";
    expect_ok_str(canon_canonical_form("toml", input, strlen(input)),
                  "a = 1\nb = 2\n", "toml canonical form");
    expect_ok_str(canon_canonical_digest("toml", input, strlen(input)),
                  "fe9c2dadb34bee2ae03fc8fe25e26c64ce2f572a53a127db5d6e73899b64fc11",
                  "toml canonical digest");
  }

  /* -- HTML canonical form and digest ----------------------------------- */
  {
    const char *input = "<p>hi</p>";
    expect_ok_str(canon_canonical_form("html", input, strlen(input)),
                  "<html><head></head><body><p>hi</p></body></html>",
                  "html canonical form");
    expect_ok_str(canon_canonical_digest("html", input, strlen(input)),
                  "4e6536be746d833c4309428adae5fd624126ffd370b0fc3fff5d89dde87188cb",
                  "html canonical digest");
  }

  /* -- equivalence ------------------------------------------------------- */
  {
    const char *json_a = "{\"b\":2,\"a\":1}";
    const char *json_b = "{\"a\":1,\"b\":2}";
    equal = -1;
    status = canon_equivalent("json", json_a, strlen(json_a), json_b,
                              strlen(json_b), NULL, &equal);
    CHECK(status == CANON_OK);
    CHECK(equal == 1);

    const char *xml_a = "<root><item>Test</item></root>";
    const char *xml_b = "<root><other>Test</other></root>";
    equal = -1;
    status = canon_equivalent("xml", xml_a, strlen(xml_a), xml_b, strlen(xml_b),
                              NULL, &equal);
    CHECK(status == CANON_OK);
    CHECK(equal == 0);

    const char *attr_a = "<r b=\"2\" a=\"1\"/>";
    const char *attr_b = "<r a=\"1\" b=\"2\"/>";
    equal = -1;
    status = canon_equivalent("xml", attr_a, strlen(attr_a), attr_b,
                              strlen(attr_b), NULL, &equal);
    CHECK(status == CANON_OK);
    CHECK(equal == 1);
    equal = -1;
    status = canon_equivalent("xml", attr_a, strlen(attr_a), attr_b,
                              strlen(attr_b), "strict", &equal);
    CHECK(status == CANON_OK);
    CHECK(equal == 0);
  }

  /* -- structured diff (JSON text) -------------------------------------- */
  {
    const char *first = "{\"key\":\"value1\"}";
    const char *second = "{\"key\":\"value2\"}";
    const char *const needles[] = {
        "\"equivalent\":false",
        "\"format\":\"json\"",
        "\"profile\":\"default\"",
        "\"path\":\"key\"",
        "\"code\":\"unequal_primitives\"",
        "\"value_a\":\"value1\"",
        "\"value_b\":\"value2\"",
        "\"normative\":true",
    };
    result = canon_diff("json", first, strlen(first), second, strlen(second),
                        NULL);
    expect_ok_contains(result, needles, sizeof(needles) / sizeof(needles[0]),
                       "json diff");

    const char *const equal_needles[] = {
        "\"differences\":[]",
        "\"equivalent\":true",
        "\"summary\":\"Equivalent\"",
    };
    result = canon_diff("json", first, strlen(first), first, strlen(first),
                        NULL);
    expect_ok_contains(result, equal_needles,
                       sizeof(equal_needles) / sizeof(equal_needles[0]),
                       "json diff equivalent");
  }

  /* -- structural three-way merge (JSON text) --------------------------- */
  {
    const char *base = "{\"a\":1,\"b\":{\"c\":2,\"d\":3}}";
    const char *ours = "{\"a\":1,\"b\":{\"c\":9,\"d\":3}}";
    const char *theirs = "{\"a\":1,\"b\":{\"c\":2,\"d\":4}}";
    const char *const clean_needles[] = {
        "\"clean\":true",
        "\"conflicts\":[]",
        "\"merged\":\"{\\\"a\\\":1,\\\"b\\\":{\\\"c\\\":9,\\\"d\\\":4}}\"",
    };
    result = canon_merge("json", base, strlen(base), ours, strlen(ours),
                         theirs, strlen(theirs));
    expect_ok_contains(result, clean_needles,
                       sizeof(clean_needles) / sizeof(clean_needles[0]),
                       "json merge clean");

    const char *conflict_base = "{\"a\":1}";
    const char *conflict_ours = "{\"a\":2}";
    const char *conflict_theirs = "{\"a\":3}";
    const char *const conflict_needles[] = {
        "\"clean\":false",
        "\"conflicts\":[{\"base\":1,\"ours\":2,\"path\":\"/a\",\"reason\":\"value\",\"theirs\":3}]",
        "\"merged\":\"{\\\"a\\\":2}\"",
    };
    result = canon_merge("json", conflict_base, strlen(conflict_base),
                         conflict_ours, strlen(conflict_ours), conflict_theirs,
                         strlen(conflict_theirs));
    expect_ok_contains(result, conflict_needles,
                       sizeof(conflict_needles) / sizeof(conflict_needles[0]),
                       "json merge conflict");
  }

  /* -- structural three-way merge (XML and HTML) ------------------------ */
  {
    const char *base =
        "<doc><item xml:id=\"a\" status=\"old\">1</item>"
        "<item xml:id=\"b\">2</item></doc>";
    const char *ours =
        "<doc><item xml:id=\"a\" status=\"new\">1</item>"
        "<item xml:id=\"b\">2</item></doc>";
    const char *theirs =
        "<doc><item xml:id=\"a\" status=\"old\">1</item>"
        "<item xml:id=\"b\">20</item></doc>";
    const char *const xml_needles[] = {
        "\"clean\":true",
        "\"conflicts\":[]",
        ("\"merged\":\"<doc><item status=\\\"new\\\" xml:id=\\\"a\\\">1</item>"
         "<item xml:id=\\\"b\\\">20</item></doc>\""),
    };
    result = canon_merge("xml", base, strlen(base), ours, strlen(ours),
                         theirs, strlen(theirs));
    expect_ok_contains(result, xml_needles,
                       sizeof(xml_needles) / sizeof(xml_needles[0]),
                       "xml merge clean");

    const char *conflict_base = "<doc><a x=\"1\"/></doc>";
    const char *conflict_ours = "<doc><a x=\"2\"/></doc>";
    const char *conflict_theirs = "<doc><a x=\"3\"/></doc>";
    const char *const xml_conflict_needles[] = {
        "\"clean\":false",
        "\"path\":\"doc/a/@x\"",
        "\"reason\":\"value\"",
        "\"merged\":\"<doc><a x=\\\"2\\\"></a></doc>\"",
    };
    result = canon_merge("xml", conflict_base, strlen(conflict_base),
                         conflict_ours, strlen(conflict_ours), conflict_theirs,
                         strlen(conflict_theirs));
    expect_ok_contains(result, xml_conflict_needles,
                       sizeof(xml_conflict_needles) /
                           sizeof(xml_conflict_needles[0]),
                       "xml merge conflict");

    /* canon_merge_options selects a caller-supplied identity attribute. */
    const char *id_base = "<doc><item id=\"a\">1</item><item id=\"b\">2</item></doc>";
    const char *id_ours = "<doc><item id=\"b\">2</item><item id=\"a\">1</item></doc>";
    const char *id_theirs = "<doc><item id=\"a\">10</item><item id=\"b\">2</item></doc>";
    const char *const id_needles[] = {
        "\"clean\":true",
        "\"merged\":\"<doc><item id=\\\"b\\\">2</item><item id=\\\"a\\\">10</item></doc>\"",
    };
    result = canon_merge_options("xml", id_base, strlen(id_base), id_ours,
                                 strlen(id_ours), id_theirs, strlen(id_theirs),
                                 "id");
    expect_ok_contains(result, id_needles,
                       sizeof(id_needles) / sizeof(id_needles[0]),
                       "xml merge options identity");

    const char *html_base = "<div><p id=\"a\">one</p><p id=\"b\">two</p></div>";
    const char *html_ours = "<div><p id=\"a\">one</p><p id=\"b\">TWO</p></div>";
    const char *html_theirs = "<div><p id=\"a\" class=\"x\">one</p><p id=\"b\">two</p></div>";
    const char *const html_needles[] = {
        "\"clean\":true",
        "class=\\\"x\\\"",
        "TWO",
    };
    result = canon_merge("html", html_base, strlen(html_base), html_ours,
                         strlen(html_ours), html_theirs, strlen(html_theirs));
    expect_ok_contains(result, html_needles,
                       sizeof(html_needles) / sizeof(html_needles[0]),
                       "html merge clean");
  }

  /* -- patch: RFC 6902 generate/apply, RFC 5261 XML, RFC 7396 ----------- */
  {
    const char *from = "{\"a\":1,\"b\":2}";
    const char *to = "{\"a\":1,\"b\":3}";
    result = canon_patch_generate("json", from, strlen(from), to, strlen(to));
    expect_ok_str(result, "[{\"op\":\"replace\",\"path\":\"/b\",\"value\":3}]",
                  "json patch generate");

    const char *document = "{\"a\":1}";
    const char *patch =
        "[{\"op\":\"test\",\"path\":\"/a\",\"value\":1},"
        "{\"op\":\"replace\",\"path\":\"/a\",\"value\":10},"
        "{\"op\":\"add\",\"path\":\"/c\",\"value\":true},"
        "{\"op\":\"move\",\"from\":\"/c\",\"path\":\"/d\"},"
        "{\"op\":\"copy\",\"from\":\"/a\",\"path\":\"/e\"},"
        "{\"op\":\"remove\",\"path\":\"/d\"}]";
    result =
        canon_patch_apply("json", document, strlen(document), patch,
                          strlen(patch));
    expect_ok_str(result, "{\n  \"a\": 10,\n  \"e\": 10\n}",
                  "json patch apply");

    const char *yaml_from = "a: 1\nb: [1, 2, 3]\n";
    const char *yaml_to = "a: 2\nb: [3, 1, 2]\n";
    result = canon_patch_generate("yaml", yaml_from, strlen(yaml_from),
                                  yaml_to, strlen(yaml_to));
    expect_ok_str(
        result,
        "[{\"op\":\"replace\",\"path\":\"/a\",\"value\":2},"
        "{\"op\":\"move\",\"from\":\"/b/2\",\"path\":\"/b/0\"}]",
        "yaml patch generate");
    expect_patch_round_trip("yaml", yaml_from, yaml_to, "yaml patch round trip");

    expect_patch_round_trip("xml", "<r><a/></r>", "<r><a>1</a></r>",
                            "xml patch round trip");

    const char *target = "a: 1\nb: 2\n";
    const char *merge_patch = "{\"b\":null,\"c\":3}";
    result = canon_merge_patch("yaml", target, strlen(target), merge_patch,
                               strlen(merge_patch));
    expect_ok_str(result, "---\na: 1\nc: 3\n", "yaml merge patch apply");

    const char *mg_from = "{\"a\":1,\"b\":2}";
    const char *mg_to = "{\"a\":1,\"c\":3}";
    const char *const merge_generate_needles[] = {
        "\"b\":null",
        "\"a\":1",
        "\"c\":3",
    };
    result = canon_merge_generate("json", mg_from, strlen(mg_from), mg_to,
                                  strlen(mg_to));
    expect_ok_contains(
        result, merge_generate_needles,
        sizeof(merge_generate_needles) / sizeof(merge_generate_needles[0]),
        "json merge generate");
  }

  /* -- error paths and last-error lifecycle ----------------------------- */
  {
    /* Malformed XML: parse error, message in result and last error. */
    result = canon_canonical_form("xml", "<r>", 3);
    expect_error(result, CANON_ERROR_PARSE, "malformed xml");
    error_text = canon_last_error();
    CHECK(error_text != NULL);
    if (error_text != NULL) {
      CHECK(strstr(error_text, "XML parse error") != NULL);
      canon_string_free(error_text);
    }

    /* A successful call clears the last error. */
    result = canon_canonical_form("xml", "<r/>", 4);
    expect_ok_str(result, "<r></r>", "xml empty element");
    CHECK(canon_last_error() == NULL);

    /* Unsupported format and unknown profile. */
    result = canon_canonical_form("ini", "x", 1);
    expect_error(result, CANON_ERROR_UNSUPPORTED, "unsupported format");
    error_text = canon_last_error();
    CHECK(error_text != NULL);
    if (error_text != NULL) {
      CHECK(strstr(error_text, "Unsupported format") != NULL);
      canon_string_free(error_text);
    }

    equal = -1;
    status = canon_equivalent("json", "{}", 2, "{}", 2, "nope", &equal);
    CHECK(status == CANON_ERROR_UNSUPPORTED);
    CHECK(equal == -1);
    error_text = canon_last_error();
    CHECK(error_text != NULL);
    if (error_text != NULL) {
      CHECK(strstr(error_text, "unknown profile") != NULL);
      canon_string_free(error_text);
    }

    /* Unsupported profile for a format (rendered is XML-only). */
    equal = -1;
    status = canon_equivalent("json", "{\"a\":1}", 7, "{\"a\":1}", 7, "rendered",
                              &equal);
    CHECK(status == CANON_ERROR_UNSUPPORTED);
    CHECK(equal == -1);

    /* NULL required pointers. */
    result = canon_canonical_form(NULL, "{}", 2);
    expect_error(result, CANON_ERROR_INVALID_ARGUMENT, "null format");
    result = canon_canonical_form("json", NULL, 5);
    expect_error(result, CANON_ERROR_INVALID_ARGUMENT,
                 "null input with non-zero length");
    status = canon_equivalent("json", "{}", 2, "{}", 2, NULL, NULL);
    CHECK(status == CANON_ERROR_INVALID_ARGUMENT);
    error_text = canon_last_error();
    CHECK(error_text != NULL);
    if (error_text != NULL) {
      CHECK(strstr(error_text, "out_equivalent") != NULL);
      canon_string_free(error_text);
    }

    /* NULL pointer with zero length is the empty document. */
    result = canon_canonical_form("xml", NULL, 0);
    expect_error(result, CANON_ERROR_PARSE, "empty xml document");
    result = canon_canonical_form("json", "", 0);
    expect_error(result, CANON_ERROR_PARSE, "empty json document");

    /* Non-UTF-8 input bytes. */
    {
      const unsigned char invalid_utf8[] = {0xffu, 0xfeu};
      result = canon_canonical_form("json", (const char *)invalid_utf8,
                                    sizeof(invalid_utf8));
      expect_error(result, CANON_ERROR_INVALID_ARGUMENT, "invalid utf-8");
    }

    /* Unsupported merge and patch formats. */
    result = canon_merge("string", "a", 1, "b", 1, "c", 1);
    expect_error(result, CANON_ERROR_UNSUPPORTED, "string merge unsupported");
    result = canon_patch_generate("html", "<p>a</p>", 8, "<p>b</p>", 8);
    expect_error(result, CANON_ERROR_UNSUPPORTED, "html patch unsupported");

    /* A failed patch operation is CANON_ERROR_PATCH. */
    {
      const char *document = "{\"a\":1}";
      const char *bad_patch =
          "[{\"op\":\"replace\",\"path\":\"/nope\",\"value\":1}]";
      result = canon_patch_apply("json", document, strlen(document), bad_patch,
                                 strlen(bad_patch));
      expect_error(result, CANON_ERROR_PATCH, "patch apply failure");
      error_text = canon_last_error();
      CHECK(error_text != NULL);
      if (error_text != NULL) {
        CHECK(strstr(error_text, "/nope") != NULL);
        canon_string_free(error_text);
      }
    }

    /* JSON duplicate keys and JCS integer range refusals are parse errors. */
    result = canon_canonical_form("json", "{\"a\":1,\"a\":2}", 13);
    expect_error(result, CANON_ERROR_PARSE, "duplicate json key");
    result = canon_jcs_canonicalize("[9007199254740993]", 18);
    expect_error(result, CANON_ERROR_PARSE, "jcs integer out of range");

    /* Deterministic CBOR (RFC 8949 Section 4.2.1): the Appendix A
     * {_ "Fun": true, "Amt": -2} normalizes to the sorted definite-length
     * map { "Amt": -2, "Fun": true }. */
    {
      static const unsigned char indefinite_map[] = {
          0xbf, 0x63, 0x46, 0x75, 0x6e, 0xf5, 0x63,
          0x41, 0x6d, 0x74, 0x21, 0xff};
      static const unsigned char canonical_map[] = {
          0xa2, 0x63, 0x41, 0x6d, 0x74, 0x21, 0x63, 0x46, 0x75, 0x6e, 0xf5};
      static const unsigned char bad_break[] = {0xff};
      const char *needles[] = {"\"equivalent\":false", "\"kind\":\"type_mismatch\""};
      canon_result *cbor_result;
      size_t cbor_len = 0;
      const char *cbor_data;
      cbor_result = canon_cbor_canonical_form((const char *)indefinite_map,
                                              sizeof(indefinite_map));
      cbor_data = ok_data(cbor_result, &cbor_len, "cbor canonical form");
      if (cbor_data != NULL) {
        CHECK(cbor_len == sizeof(canonical_map));
        CHECK(cbor_len == sizeof(canonical_map) &&
              memcmp(cbor_data, canonical_map, cbor_len) == 0);
      }
      canon_result_free(cbor_result);

      equal = -1;
      status = canon_cbor_equivalent((const char *)indefinite_map,
                                     sizeof(indefinite_map),
                                     (const char *)canonical_map,
                                     sizeof(canonical_map), &equal);
      CHECK(status == CANON_OK && equal == 1);

      expect_error(canon_cbor_canonical_form((const char *)bad_break,
                                             sizeof(bad_break)),
                   CANON_ERROR_PARSE, "cbor stray break");

      expect_ok_contains(
          canon_cbor_diff("\x01", 1, "\xf9\x3c\x00", 3), needles, 2,
          "cbor diff integer vs float");
    }

    /* RDF Dataset Canonicalization 1.0 (RDFC-1.0): blank node _:x is
     * issued c14n0 and the statements sort into code point order. */
    {
      const char *rdfc_input =
          "<urn:s> <urn:p> _:x .\n<urn:s> <urn:p> <urn:o> .\n";
      const char *rdfc_expected = "<urn:s> <urn:p> <urn:o> .\n"
                                  "<urn:s> <urn:p> _:c14n0 .\n";
      const char *rdfc_relabeled =
          "<urn:s> <urn:p> _:zzz .\n<urn:s> <urn:p> <urn:o> .\n";
      const char *rdfc_bad = "<urn:s> <urn:p> <urn:o>";
      const char *rdfc_diff_a = "<urn:s> <urn:p> <urn:a> .\n";
      const char *rdfc_diff_b = "<urn:s> <urn:p> <urn:b> .\n";
      const char *diff_needles[] = {"\"equivalent\":false",
                                    "\"kind\":\"missing_quad\"",
                                    "\"kind\":\"extra_quad\""};
      size_t rdfc_len = 0;
      const char *rdfc_data;
      canon_result *rdfc_result;

      rdfc_result = canon_rdfc_canonicalize(rdfc_input, strlen(rdfc_input));
      rdfc_data = ok_data(rdfc_result, &rdfc_len, "rdfc canonicalize");
      if (rdfc_data != NULL) {
        CHECK(rdfc_len == strlen(rdfc_expected));
        CHECK(rdfc_len == strlen(rdfc_expected) &&
              memcmp(rdfc_data, rdfc_expected, rdfc_len) == 0);
      }
      canon_result_free(rdfc_result);

      equal = -1;
      status = canon_rdfc_equivalent(rdfc_input, strlen(rdfc_input),
                                     rdfc_relabeled, strlen(rdfc_relabeled),
                                     &equal);
      CHECK(status == CANON_OK && equal == 1);

      expect_error(canon_rdfc_canonicalize(rdfc_bad, strlen(rdfc_bad)),
                   CANON_ERROR_PARSE, "malformed n-quads");

      expect_ok_contains(
          canon_rdfc_diff(rdfc_diff_a, strlen(rdfc_diff_a), rdfc_diff_b,
                          strlen(rdfc_diff_b)),
          diff_needles, 3, "rdfc diff");
    }

    /* Multi-document streams (moxml/canon#447): YAML multi-document and
     * JSON Lines canonical forms, digests and equivalence. */
    {
      const char *yaml_docs = "b: 2\na: 1\n---\nc: 3\n";
      const char *yaml_canonical = "---\na: 1\nb: 2\n---\nc: 3\n";
      const char *yaml_two = "a: 1\n---\n";
      const char *yaml_one = "a: 1\n";
      const char *jsonl = "{\"b\":1,\"a\":2}\n{\"a\":3}\n";
      const char *jsonl_canonical = "{\"a\":2,\"b\":1}\n{\"a\":3}\n";
      const char *jsonl_a = "2\n1\n";
      const char *jsonl_b = "1\n2\n";
      const char *digest_rows[] = {"[\"", "\",\"", "\"]"};
      const char *single = "{\"b\":1,\"a\":2}";
      size_t len = 0;
      const char *data;
      canon_result *md_result;

      expect_ok_str(canon_yaml_multidoc_canonical_form(yaml_docs,
                                                       strlen(yaml_docs)),
                    yaml_canonical, "yaml multidoc canonical form");
      expect_ok_contains(
          canon_yaml_multidoc_digests(yaml_docs, strlen(yaml_docs)),
          digest_rows, 3, "yaml multidoc digests");

      equal = -1;
      status = canon_yaml_multidoc_equivalent(
          yaml_docs, strlen(yaml_docs), yaml_docs, strlen(yaml_docs), &equal);
      CHECK(status == CANON_OK && equal == 1);
      equal = -1;
      status = canon_yaml_multidoc_equivalent(
          yaml_one, strlen(yaml_one), yaml_two, strlen(yaml_two), &equal);
      CHECK(status == CANON_OK && equal == 0);

      expect_ok_str(canon_jsonl_canonical_form(jsonl, strlen(jsonl), 0),
                    jsonl_canonical, "jsonl canonical form");
      expect_ok_str(canon_jsonl_canonical_form(jsonl_a, strlen(jsonl_a), 1),
                    jsonl_b, "jsonl sorted-set form");
      expect_ok_contains(canon_jsonl_digests(jsonl, strlen(jsonl)), digest_rows,
                         3, "jsonl digests");

      /* One-record JSON Lines digest equals the single-document JSON
       * canonical digest. */
      md_result = canon_jsonl_canonical_digest(single, strlen(single), 0);
      data = ok_data(md_result, &len, ("jsonl one-record digest"));
      if (data != NULL) {
        canon_result *single_result =
            canon_canonical_digest("json", single, strlen(single));
        size_t single_len = 0;
        const char *single_data =
            ok_data(single_result, &single_len, "json digest");
        if (single_data != NULL) {
          CHECK(len == single_len && memcmp(data, single_data, len) == 0);
        }
        canon_result_free(single_result);
      }
      canon_result_free(md_result);

      equal = -1;
      status = canon_jsonl_equivalent(jsonl_a, strlen(jsonl_a), jsonl_b,
                                      strlen(jsonl_b), 0, &equal);
      CHECK(status == CANON_OK && equal == 0);
      equal = -1;
      status = canon_jsonl_equivalent(jsonl_a, strlen(jsonl_a), jsonl_b,
                                      strlen(jsonl_b), 1, &equal);
      CHECK(status == CANON_OK && equal == 1);

      expect_error(
          canon_jsonl_canonical_form("1\nnope\n", strlen("1\nnope\n"), 0),
          CANON_ERROR_PARSE, "malformed jsonl line");
    }
  }

  /* -- accessors and free semantics on NULL ----------------------------- */
  {
    size_t null_len = 99;
    CHECK(canon_result_status(NULL) == CANON_ERROR_INVALID_ARGUMENT);
    CHECK(canon_result_len(NULL) == 0);
    CHECK(canon_result_data(NULL, &null_len) == NULL);
    CHECK(null_len == 0);
    CHECK(canon_result_data(NULL, NULL) == NULL);
    canon_result_free(NULL);
    canon_string_free(NULL);

    /* A successful equivalence check clears the last error too. */
    equal = -1;
    status = canon_equivalent("json", "{}", 2, "{}", 2, NULL, &equal);
    CHECK(status == CANON_OK);
    CHECK(equal == 1);
    CHECK(canon_last_error() == NULL);
  }

  if (failures != 0) {
    fprintf(stderr, "%d C ABI smoke check(s) failed\n", failures);
    return 1;
  }
  printf("canon C ABI smoke: all checks passed (ABI %u, canon %s)\n",
         (unsigned)canon_abi_version(), canon_version());
  return 0;
}
