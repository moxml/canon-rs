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


/* Hex digit value, or -1 for a non-hex character. */
static int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decode a lowercase hex string into bytes; returns the byte count. */
static size_t unhex(const char *hex, unsigned char *out) {
  size_t n = strlen(hex);
  size_t i;
  for (i = 0; i + 1 < n; i += 2) {
    int high = hex_digit(hex[i]);
    int low = hex_digit(hex[i + 1]);
    out[i / 2] = (high < 0 || low < 0)
                     ? 0
                     : (unsigned char)((high << 4) | low);
  }
  return n / 2;
}

/* Expect an OK result whose binary payload equals the given hex bytes. */
static void expect_ok_hex(canon_result *result, const char *expected_hex,
                          const char *label) {
  static unsigned char expected[1024];
  size_t len = 0;
  const char *data = ok_data(result, &len, label);
  size_t expected_len = unhex(expected_hex, expected);
  if (data != NULL) {
    if (expected_len >= sizeof(expected)) {
      fprintf(stderr, "FAIL %s: expected hex too long\n", label);
      failures++;
    } else if (len != expected_len ||
               memcmp(data, expected, expected_len) != 0) {
      fprintf(stderr, "FAIL %s: binary payload does not match expected hex\n",
              label);
      failures++;
    }
  }
  canon_result_free(result);
}

/* Extract a flat string member from a compact JSON object. */
static int json_string_field(const char *json, size_t json_len,
                             const char *field, char *out, size_t out_cap) {
  char pattern[128];
  size_t pattern_len;
  size_t i;
  snprintf(pattern, sizeof(pattern), "\"%s\":\"", field);
  pattern_len = strlen(pattern);
  if (pattern_len > json_len) {
    return 0;
  }
  for (i = 0; i + pattern_len <= json_len; i++) {
    if (memcmp(json + i, pattern, pattern_len) == 0) {
      size_t start = i + pattern_len;
      size_t end = start;
      while (end < json_len && json[end] != '"') {
        end++;
      }
      if (end >= json_len || end - start + 1 > out_cap) {
        return 0;
      }
      memcpy(out, json + start, end - start);
      out[end - start] = '\0';
      return 1;
    }
  }
  return 0;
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

  /* -- CBOR-LD 1.0 encode/decode ---------------------------------------- */
  {
    const char *doc = "{\"@context\":{\"foo\":\"ex:foo\"},\"foo\":\"bar\"}";
    canon_result *encoded = canon_cborld_encode(doc, strlen(doc), NULL, 0);
    size_t len = 0;
    const char *data = ok_data(encoded, &len, "cborld encode");
    if (data != NULL) {
      CHECK(len > 5);
      CHECK((unsigned char)data[0] == 0xd9 &&
            (unsigned char)data[1] == 0xcb &&
            (unsigned char)data[2] == 0x1d &&
            (unsigned char)data[3] == 0x82 &&
            (unsigned char)data[4] == 0x01);
      expect_ok_str(canon_cborld_decode(data, len, NULL, 0),
                    "{\"@context\":{\"foo\":\"ex:foo\"},\"foo\":\"bar\"}",
                    "cborld decode");
    }
    canon_result_free(encoded);
    result = canon_cborld_decode("\x00", 1, NULL, 0);
    expect_error(result, CANON_ERROR_PARSE, "cborld non-tag payload");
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


  /* -- wave-2 signing preimages: COSE, SCITT, C2PA (#64) --------------- */
  {
    static const char private_key[] = "smoke-cose-key";
    static const char ed_pub_hex[] =
        "71cb7794ea13ab2b6ac6aceb20766f06c82999526862a80c3d049684ef07e209";
    static const char backend[] = "test";
    unsigned char ed_pub[64];
    size_t ed_pub_len = unhex(ed_pub_hex, ed_pub);

    /* COSE: protected header, WG Sig_structure vector, Sign1 round-trip. */
    {
      static const char protected_ed[] = "\xa1\x01\x27";
      static const char protected_wg[] = "\xa2\x01\x27\x03\x00";
      static const char payload[] = "This is the content.";

      expect_ok_hex(canon_cose_protected_header_encode(
                        protected_ed, sizeof(protected_ed) - 1),
                    "a10127", "cose protected header encode");
      expect_ok_hex(
          canon_cose_sig_structure(payload, strlen(payload), protected_wg,
                                   sizeof(protected_wg) - 1, NULL, 0),
          "846a5369676e61747572653145a2012703004054546869732069732074686520"
          "636f6e74656e742e",
          "cose sig_structure eddsa vector");

      {
        canon_result *cose = canon_cose_sign1_create(
            payload, strlen(payload), protected_wg, sizeof(protected_wg) - 1,
            private_key, strlen(private_key), NULL, 0, NULL, 0, 0, 1, backend);
        size_t msg_len = 0;
        const char *msg = ok_data(cose, &msg_len, "cose sign1 create");
        if (msg != NULL) {
          static const char *const valid_needles[] = {"\"valid\":true",
                                                       "\"reason\":null"};
          static const char *const invalid_needles[] = {
              "\"valid\":false", "\"reason\":\"invalid_signature\""};
          unsigned char tampered[512];
          expect_ok_contains(canon_cose_sign1_verify(
                                 msg, msg_len, (const char *)ed_pub, ed_pub_len,
                                 NULL, 0, backend),
                             valid_needles, 2, "cose sign1 verify");
          CHECK(msg_len < sizeof(tampered));
          if (msg_len < sizeof(tampered)) {
            memcpy(tampered, msg, msg_len);
            tampered[msg_len - 1] ^= 0x01;
            expect_ok_contains(
                canon_cose_sign1_verify((const char *)tampered, msg_len,
                                        (const char *)ed_pub, ed_pub_len, NULL,
                                        0, backend),
                invalid_needles, 2, "cose sign1 tamper");
          }
        }
        canon_result_free(cose);
      }

      {
        canon_result *detached = canon_cose_sign1_create(
            payload, strlen(payload), protected_wg, sizeof(protected_wg) - 1,
            private_key, strlen(private_key), NULL, 0, NULL, 0, 1, 1,
            backend);
        size_t detached_len = 0;
        const char *detached_msg =
            ok_data(detached, &detached_len, "cose detached create");
        if (detached_msg != NULL) {
          static const char *const missing_needles[] = {
              "\"valid\":false", "\"reason\":\"missing_payload\""};
          static const char *const valid_needles[] = {"\"valid\":true"};
          expect_ok_contains(
              canon_cose_sign1_verify(detached_msg, detached_len,
                                      (const char *)ed_pub, ed_pub_len, NULL,
                                      0, backend),
              missing_needles, 2, "cose detached without payload");
          expect_ok_contains(
              canon_cose_sign1_verify_detached(
                  detached_msg, detached_len, (const char *)ed_pub, ed_pub_len,
                  payload, strlen(payload), NULL, 0, backend),
              valid_needles, 1, "cose verify detached");
        }
        canon_result_free(detached);
      }
    }

    /* C2PA claim CBOR, digest, sig_structure and sign/verify. */
    {
      static const char protected_ed[] = "\xa1\x01\x27";
      static const char claim[] = "\xa1\x61\x61\x01";
      static const char altered_claim[] = "\xa1\x61\x62\x01";
      static const char *const valid_needles[] = {"\"valid\":true"};
      static const char *const invalid_needles[] = {
          "\"valid\":false", "\"reason\":\"invalid_signature\""};

      expect_ok_hex(
          canon_c2pa_claim_cbor(claim, sizeof(claim) - 1), "a1616101",
          "c2pa claim cbor");
      expect_ok_str(
          canon_c2pa_claim_digest(claim, sizeof(claim) - 1),
          "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926",
          "c2pa claim digest");
      expect_ok_hex(
          canon_c2pa_sig_structure(claim, sizeof(claim) - 1, protected_ed,
                                   sizeof(protected_ed) - 1),
          "846a5369676e61747572653143a101274044a1616101",
          "c2pa sig_structure");

      {
        canon_result *signature = canon_c2pa_sign_claim(
            claim, sizeof(claim) - 1, protected_ed,
            sizeof(protected_ed) - 1, private_key, strlen(private_key), NULL,
            0, backend);
        size_t signature_len = 0;
        const char *signature_data =
            ok_data(signature, &signature_len, "c2pa sign claim");
        if (signature_data != NULL) {
          expect_ok_contains(
              canon_c2pa_verify_claim(claim, sizeof(claim) - 1,
                                      signature_data, signature_len,
                                      (const char *)ed_pub, ed_pub_len,
                                      backend),
              valid_needles, 1, "c2pa verify claim");
          expect_ok_contains(
              canon_c2pa_verify_claim(altered_claim,
                                      sizeof(altered_claim) - 1,
                                      signature_data, signature_len,
                                      (const char *)ed_pub, ed_pub_len,
                                      backend),
              invalid_needles, 2, "c2pa verify altered claim");
        }
        canon_result_free(signature);
      }
    }

    /* SCITT: proof content, Signed Statement and inclusion receipt. */
    {
      static const char payload[] = "statement payload";
      static const char issuer[] = "https://issuer.example";
      static const char subject[] = "https://subject.example";
      static const char scitt_protected[] =
          "\xa2\x01\x27\x04\x45"
          "key-1";
      char hash1[65];
      char hash2[65];
      const char *paths[2];
      char expected[160];
      size_t i;
      for (i = 0; i < 64; i++) {
        hash1[i] = (i % 2 == 0) ? '0' : '2';
        hash2[i] = (i % 2 == 0) ? '0' : '3';
      }
      hash1[64] = '\0';
      hash2[64] = '\0';
      paths[0] = hash1;
      paths[1] = hash2;

      snprintf(expected, sizeof(expected), "830807825820%s5820%s", hash1,
               hash2);
      expect_ok_hex(canon_scitt_inclusion_proof_content(8, 7, paths, 2),
                    expected, "scitt inclusion proof content");
      snprintf(expected, sizeof(expected), "830408815820%s", hash1);
      expect_ok_hex(canon_scitt_consistency_proof_content(4, 8, paths, 1),
                    expected, "scitt consistency proof content");

      {
        canon_result *preimage = canon_scitt_signed_statement_sig_structure(
            payload, strlen(payload), issuer, strlen(issuer), subject,
            strlen(subject), scitt_protected,
            sizeof(scitt_protected) - 1, NULL, 0, NULL, 0);
        size_t pre_len = 0;
        const char *pre =
            ok_data(preimage, &pre_len, "scitt statement sig_structure");
        if (pre != NULL) {
          CHECK(pre_len > 12);
          CHECK((unsigned char)pre[0] == 0x84);
          CHECK((unsigned char)pre[1] == 0x6a);
          CHECK(memcmp(pre + 2, "Signature1", 10) == 0);
        }
        canon_result_free(preimage);
      }

      {
        canon_result *statement = canon_scitt_signed_statement(
            payload, strlen(payload), issuer, strlen(issuer), subject,
            strlen(subject), scitt_protected, sizeof(scitt_protected) - 1,
            private_key, strlen(private_key), NULL, 0, 0, NULL, 0, backend);
        size_t statement_len = 0;
        const char *statement_data =
            ok_data(statement, &statement_len, "scitt signed statement");
        if (statement_data != NULL) {
          static const char *const valid_needles[] = {"\"valid\":true"};
          expect_ok_contains(
              canon_scitt_verify_signed_statement(
                  statement_data, statement_len, (const char *)ed_pub,
                  ed_pub_len, NULL, 0, backend),
              valid_needles, 1, "scitt verify signed statement");
        }
        canon_result_free(statement);
      }

      {
        canon_result *detached = canon_scitt_signed_statement(
            payload, strlen(payload), issuer, strlen(issuer), subject,
            strlen(subject), scitt_protected, sizeof(scitt_protected) - 1,
            private_key, strlen(private_key), NULL, 0, 1, NULL, 0, backend);
        size_t detached_len = 0;
        const char *detached_data =
            ok_data(detached, &detached_len, "scitt detached statement");
        if (detached_data != NULL) {
          static const char *const valid_needles[] = {"\"valid\":true"};
          expect_ok_contains(
              canon_scitt_verify_signed_statement_detached(
                  detached_data, detached_len, (const char *)ed_pub, ed_pub_len,
                  payload, strlen(payload), NULL, 0, backend),
              valid_needles, 1, "scitt verify detached statement");
        }
        canon_result_free(detached);
      }

      {
        unsigned char root[32];
        unsigned char wrong_root[32];
        memset(root, 7, sizeof(root));
        memset(wrong_root, 9, sizeof(wrong_root));
        canon_result *receipt = canon_scitt_inclusion_receipt(
            (const char *)root, sizeof(root), issuer, strlen(issuer), subject,
            strlen(subject), scitt_protected, sizeof(scitt_protected) - 1,
            private_key, strlen(private_key), 8, 7, paths, 2, NULL, 0, 1,
            NULL, 0, backend);
        size_t receipt_len = 0;
        const char *receipt_data =
            ok_data(receipt, &receipt_len, "scitt inclusion receipt");
        if (receipt_data != NULL) {
          static const char *const valid_needles[] = {"\"valid\":true"};
          static const char *const invalid_needles[] = {
              "\"valid\":false", "\"reason\":\"invalid_signature\""};
          expect_ok_contains(
              canon_scitt_verify_receipt_detached(
                  receipt_data, receipt_len, (const char *)ed_pub, ed_pub_len,
                  (const char *)root, sizeof(root), NULL, 0, backend),
              valid_needles, 1, "scitt verify inclusion receipt");
          expect_ok_contains(
              canon_scitt_verify_receipt_detached(
                  receipt_data, receipt_len, (const char *)ed_pub, ed_pub_len,
                  (const char *)wrong_root, sizeof(wrong_root), NULL, 0,
                  backend),
              invalid_needles, 2, "scitt verify wrong-root receipt");
        }
        canon_result_free(receipt);
      }
    }

    /* Data Integrity (#65): proof configuration, hash data, proof round-trip. */
    {
      static const char contexts[] = "{}";
      static const char document[] =
          "{\"@context\":{\"@vocab\":\"https://example.org/\"},"
          "\"id\":\"urn:example:doc\",\"description\":\"hello\"}";
      static const char options[] =
          "{\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"eddsa-jcs-2022\","
          "\"created\":\"2023-02-24T23:38:38Z\","
          "\"verificationMethod\":\"did:example:1#key-1\","
          "\"proofPurpose\":\"assertionMethod\"}";
      static const char cryptosuite[] = "eddsa-jcs-2022";
      static const char *const config_needles[] = {
          "\"cryptosuite\":\"eddsa-jcs-2022\""};
      static const char *const doc_needles[] = {"\"@context\":",
                                                 "\"description\":\"hello\""};
      static const char *const valid_needles[] = {"\"verified\":true"};
      static const char *const invalid_needles[] = {
          "\"verified\":false", "\"reason\":\"verification_failed\""};
      char proof_text[1024];
      char secured[2048];
      char tampered[2048];

      expect_ok_contains(
          canon_data_integrity_proof_configuration(
              document, strlen(document), options, strlen(options), "", 0,
              contexts, strlen(contexts)),
          config_needles, 1, "data integrity proof configuration");
      expect_ok_contains(
          canon_data_integrity_transformed_document(
              document, strlen(document), cryptosuite, strlen(cryptosuite),
              contexts, strlen(contexts)),
          doc_needles, 2, "data integrity transformed document");
      {
        canon_result *hex = canon_data_integrity_hash_data_hex(
            document, strlen(document), options, strlen(options), "", 0,
            contexts, strlen(contexts));
        size_t hex_len = 0;
        const char *hex_data =
            ok_data(hex, &hex_len, "data integrity hash data hex");
        if (hex_data != NULL) {
          CHECK(hex_len == 128);
        }
        canon_result_free(hex);
      }

      {
        canon_result *proof = canon_data_integrity_create_proof(
            document, strlen(document), options, strlen(options), private_key,
            strlen(private_key), "", 0, contexts, strlen(contexts), backend);
        size_t proof_len = 0;
        const char *proof_data =
            ok_data(proof, &proof_len, "data integrity create proof");
        if (proof_data != NULL) {
          CHECK(contains(proof_data, proof_len, "\"proofValue\":\"z"));
          CHECK(proof_len < sizeof(proof_text));
          if (proof_len < sizeof(proof_text)) {
            memcpy(proof_text, proof_data, proof_len);
            proof_text[proof_len] = '\0';
            snprintf(secured, sizeof(secured),
                     "{\"@context\":{\"@vocab\":\"https://example.org/\"},"
                     "\"id\":\"urn:example:doc\",\"description\":\"hello\","
                     "\"proof\":%s}",
                     proof_text);
            snprintf(tampered, sizeof(tampered),
                     "{\"@context\":{\"@vocab\":\"https://example.org/\"},"
                     "\"id\":\"urn:example:doc\",\"description\":\"goodbye\","
                     "\"proof\":%s}",
                     proof_text);
            expect_ok_contains(
                canon_data_integrity_verify_proof(
                    secured, strlen(secured), (const char *)ed_pub, ed_pub_len,
                    contexts, strlen(contexts), backend),
                valid_needles, 1, "data integrity verify proof");
            expect_ok_contains(
                canon_data_integrity_verify_proof(
                    tampered, strlen(tampered), (const char *)ed_pub,
                    ed_pub_len, contexts, strlen(contexts), backend),
                invalid_needles, 2, "data integrity verify tampered proof");
          }
        }
        canon_result_free(proof);
      }
    }

    /* JWS, A2A Agent Card, signed receipt and PQ delegation (#66). */
    {
      static const char header[] = "{\"alg\":\"EdDSA\",\"kid\":\"key-1\"}";
      static const char payload[] = "{\"b\":1,\"a\":[true,null]}";
      static const char encoded_expected[] =
          "eyJhbGciOiJFZERTQSIsImtpZCI6ImtleS0xIn0";
      static const char signing_input_expected[] =
          "eyJhbGciOiJFZERTQSIsImtpZCI6ImtleS0xIn0."
          "eyJhIjpbdHJ1ZSxudWxsXSwiYiI6MX0";

      expect_ok_str(canon_jws_encode_protected_header(header, strlen(header)),
                    encoded_expected, "jws encode protected header");
      expect_ok_str(canon_jws_decode_protected_header(
                        encoded_expected, strlen(encoded_expected)),
                    header, "jws decode protected header");
      expect_ok_str(
          canon_jws_signing_input(header, strlen(header), payload,
                                  strlen(payload)),
          signing_input_expected, "jws signing input");
      {
        char expected_raw[256];
        snprintf(expected_raw, sizeof(expected_raw), "%s.cmF3",
                 encoded_expected);
        expect_ok_str(canon_jws_signing_input_bytes(
                          header, strlen(header), "raw", 3),
                      expected_raw, "jws signing input bytes");
      }

      {
        canon_result *signed_result = canon_jws_sign(
            header, strlen(header), payload, strlen(payload), private_key,
            strlen(private_key), backend, "", 0);
        size_t signed_len = 0;
        const char *signed_data =
            ok_data(signed_result, &signed_len, "jws sign");
        if (signed_data != NULL) {
          char protected_buf[256];
          char signature_buf[256];
          static const char tampered_payload[] = "{\"a\":[false],\"b\":1}";
          int verified = -1;
          protected_buf[0] = '\0';
          signature_buf[0] = '\0';
          CHECK(json_string_field(signed_data, signed_len, "protected",
                                  protected_buf, sizeof(protected_buf)));
          CHECK(json_string_field(signed_data, signed_len, "signature",
                                  signature_buf, sizeof(signature_buf)));
          if (protected_buf[0] != '\0' && signature_buf[0] != '\0') {
            CHECK(strcmp(protected_buf, encoded_expected) == 0);
            CHECK(canon_jws_verify(protected_buf, strlen(protected_buf),
                                   payload, strlen(payload), signature_buf,
                                   strlen(signature_buf),
                                   (const char *)ed_pub, ed_pub_len, backend,
                                   &verified) == CANON_OK);
            CHECK(verified == 1);
            verified = -1;
            CHECK(canon_jws_verify(protected_buf, strlen(protected_buf),
                                   tampered_payload, strlen(tampered_payload),
                                   signature_buf, strlen(signature_buf),
                                   (const char *)ed_pub, ed_pub_len, backend,
                                   &verified) == CANON_OK);
            CHECK(verified == 0);
          }
        }
        canon_result_free(signed_result);
      }

      {
        canon_result *raw_result = canon_jws_sign_bytes(
            header, strlen(header), "raw", 3, private_key, strlen(private_key),
            backend, "", 0);
        size_t raw_len = 0;
        const char *raw_data = ok_data(raw_result, &raw_len, "jws sign bytes");
        if (raw_data != NULL) {
          char protected_buf[256];
          char signature_buf[256];
          int verified = -1;
          protected_buf[0] = '\0';
          signature_buf[0] = '\0';
          CHECK(json_string_field(raw_data, raw_len, "protected",
                                  protected_buf, sizeof(protected_buf)));
          CHECK(json_string_field(raw_data, raw_len, "signature",
                                  signature_buf, sizeof(signature_buf)));
          if (protected_buf[0] != '\0' && signature_buf[0] != '\0') {
            CHECK(canon_jws_verify_bytes(
                      protected_buf, strlen(protected_buf), "raw", 3,
                      signature_buf, strlen(signature_buf),
                      (const char *)ed_pub, ed_pub_len, backend,
                      &verified) == CANON_OK);
            CHECK(verified == 1);
            verified = -1;
            CHECK(canon_jws_verify_bytes(
                      protected_buf, strlen(protected_buf), "rax", 3,
                      signature_buf, strlen(signature_buf),
                      (const char *)ed_pub, ed_pub_len, backend,
                      &verified) == CANON_OK);
            CHECK(verified == 0);
          }
        }
        canon_result_free(raw_result);
      }

      /* A2A Agent Card. */
      {
        static const char card[] =
            "{\"name\":\"Agent\",\"description\":\"Planner\","
            "\"version\":\"1.0\"}";
        static const char card_canonical[] =
            "{\"description\":\"Planner\",\"name\":\"Agent\","
            "\"version\":\"1.0\"}";
        static const char card_header[] =
            "{\"alg\":\"EdDSA\",\"typ\":\"JOSE\","
            "\"kid\":\"did:web:issuer.example#key-1\"}";
        static const char other_card[] =
            "{\"name\":\"Other\",\"description\":\"Planner\","
            "\"version\":\"1.0\"}";
        expect_ok_str(canon_agent_card_canonical_payload(card, strlen(card)),
                      card_canonical, "agent card canonical payload");
        canon_result *card_sig = canon_agent_card_sign(
            card, strlen(card), card_header, strlen(card_header), private_key,
            strlen(private_key), NULL, 0, backend, "", 0);
        size_t card_sig_len = 0;
        const char *card_sig_data =
            ok_data(card_sig, &card_sig_len, "agent card sign");
        if (card_sig_data != NULL) {
          int verified = -1;
          CHECK(canon_agent_card_verify(
                    card, strlen(card), card_sig_data, card_sig_len,
                    (const char *)ed_pub, ed_pub_len, backend,
                    &verified) == CANON_OK);
          CHECK(verified == 1);
          verified = -1;
          CHECK(canon_agent_card_verify(
                    other_card, strlen(other_card), card_sig_data,
                    card_sig_len, (const char *)ed_pub, ed_pub_len, backend,
                    &verified) == CANON_OK);
          CHECK(verified == 0);
        }
        canon_result_free(card_sig);
      }

      /* A2A signed receipt. */
      {
        static const char body[] =
            "{\"schema\":\"a2a.signed-receipt/0.1\","
            "\"issuer\":\"did:web:issuer.example\",\"task_id\":\"task-1\","
            "\"claims\":[],\"issued_at\":\"2026-09-28T00:00:00Z\"}";
        static const char kid[] = "did:web:issuer.example#key-1";
        canon_result *sealed_result = canon_signed_receipt_sign(
            body, strlen(body), private_key, strlen(private_key), kid,
            strlen(kid), NULL, 0, "Ed25519", 7, backend);
        size_t sealed_len = 0;
        const char *sealed_data =
            ok_data(sealed_result, &sealed_len, "signed receipt sign");
        if (sealed_data != NULL) {
          char sealed[2048];
          char sealed_content_id[128];
          CHECK(sealed_len < sizeof(sealed));
          if (sealed_len < sizeof(sealed)) {
            memcpy(sealed, sealed_data, sealed_len);
            sealed[sealed_len] = '\0';
            sealed_content_id[0] = '\0';
            CHECK(json_string_field(sealed, sealed_len, "content_id",
                                    sealed_content_id,
                                    sizeof(sealed_content_id)));
            {
              canon_result *cid =
                  canon_signed_receipt_content_id(sealed, sealed_len);
              size_t cid_len = 0;
              const char *cid_data =
                  ok_data(cid, &cid_len, "signed receipt content id");
              if (cid_data != NULL && sealed_content_id[0] != '\0') {
                CHECK(cid_len == strlen(sealed_content_id));
                if (cid_len == strlen(sealed_content_id)) {
                  CHECK(memcmp(cid_data, sealed_content_id, cid_len) == 0);
                }
              }
              canon_result_free(cid);
            }
            {
              canon_result *pre =
                  canon_signed_receipt_signature_preimage(sealed, sealed_len);
              size_t pre_len = 0;
              const char *pre_data =
                  ok_data(pre, &pre_len, "signed receipt preimage");
              if (pre_data != NULL) {
                CHECK(pre_len > 2 && pre_data[0] == '{');
              }
              canon_result_free(pre);
            }
            {
              char did_docs[1024];
              static const char *const receipt_needles[] = {
                  "\"code\":\"VALID\"", "\"reason\":\"key_resolved\""};
              snprintf(did_docs, sizeof(did_docs),
                       "{\"did:web:issuer.example\":{\"id\":"
                       "\"did:web:issuer.example\",\"verificationMethod\":[{"
                       "\"id\":\"did:web:issuer.example#key-1\",\"type\":"
                       "\"JsonWebKey2020\",\"publicKeyHex\":\"%s\"}]}}",
                       ed_pub_hex);
              expect_ok_contains(
                  canon_signed_receipt_verify(sealed, sealed_len, did_docs,
                                              strlen(did_docs), "[]", 2,
                                              backend),
                  receipt_needles, 2, "signed receipt verify");
            }
          }
        }
        canon_result_free(sealed_result);
      }

      /* PQ hybrid delegation. */
      {
        static const char ml_priv[] = "smoke-pq-key";
        static const char ml_pub_hex[] =
    "d191ffb02c7e8b51307f5086e8fc45d7509d8fd8d8213f62eea5bbc0ba7af481e4fc0d61fc02e42c4b5e4156320e60af"
    "8ddd255ee20213addc226fd37467e8e45b957b72ff818432f95aeba2a6964a1a4f25cb597b43122332d399503f4618a7"
    "8495e562d0ec05339c9ac4ce25df6689c9a79a9e51f13fb06e807224440ed90c4c36efbccc82d0b96cccdf560b3e3a24"
    "652c25b5b9dec299ac31fa644f4ead4378cf4a625eff60ea9f8782e8bd28692b3dbd3047bc9f068163725dfe35714738"
    "ba7b8740281732297091069a0e39ed0cbf8e6c8a6cb8a30c53137f32e7f3a7743827b6e26b6f337145d5f4aa599e643a"
    "80a8ed2aa573fdf6de3e7ed3ee8c223c0b439dd4969c917c0c3ffc49399b69f6db2a25ade16dbdff8cfe377835494e01"
    "2cfb7e5e4f24b5953b824ffc26fb2b0b5f67ee5f129e13a1644fe6e028cf648a04f96b728add3afa269ddc737a770d85"
    "620c4ab365c77740e67568c4fa42d64d317921a158e630f41324df0d0b3b703619b7a5bd587c9a22754f7a14dd35f0f5"
    "69edad08ea3305af8c0c07cab7cd35c91b3c3947a883ffafdb5a4faa067731984708380213d577effa7201b0478213b3"
    "ea99f18c436f04841ef54a8676925262d1949dfb6ab542d6a862579b85f0866f03732d8509f03bc0d9c6d569ae7ca000"
    "e971bfbec3a85128d6df7184578bcbd2e64fab65b8bc7061703eb9ed12297e88faf0b9aa820136d7fe414f7d84456b35"
    "d5ea43b3d6cdddd20c0acd6bb4119ed8cfac0be0ef820b41e4cc7836bb7a4622dc60702a33cfb6268265fd59e2fe2edf"
    "aed1a6851e701a166b14fa9b54f79d3fc1c8df14107d38892a193c51b6587cac0d3c6e120bcd0a7407d1861d002ecd27"
    "fa73c6bb5de721f3644cd7e582b68703d207cd71ae58a2a9ec28f89e9e3f6b59baa125d19dc4b9dbfb3c8f658e7b0ede"
    "21f70d519fd6063874a2f449d4324443053b5eea3723bf7f534901b1cd62f00af99ce8e72ef8d85b851a7f6ca83a9677"
    "903fe08281739dced56410e03d5a99e5b19a9b5e33af096068279ac6540da914f7d43514d9a6005c05e5e7b62fcf68c9"
    "7af31d7a29c4952e7ab418de5f4fea8f0d6a11ad434aa1ac954c54c187b03b70baf6ea83c8bbdb716614eb8ee6d18636"
    "e64a5a4d5dd6ae3e24a2553606dbe83454eac165a70d1936f19c58823cd5460e194661e14fe012bd691184a6d74cb4e1"
    "102d8aeff940fe9df024be5068c13c16557832e9e76de85ab0a91e2113a8bf08c2aa32428e5bb599e5d8742b92f29467"
    "886c1b2891e60dd401cf8b43776a20a8a59cbfbe00d72ff4decb1e9a8e834176507658f13395d9418e577857bda88e22"
    "f6eb7f8c8d1a2ca788f6a4014ef93ce4abafb9108b1e9d1289e41ed593bf8545cb7fd90c7c176bfb80b47f71b6344c58"
    "64523e7ec511e76545f4e4d5d459ac721bd0e6b1e672145d9fa21d9b0f40f78dab00b6a8c060446877fe7891a8037eb8"
    "3947788ca48126b9839184d0b892b682fda1c82590a3a5c01e07a0c0de242d09dd550e9a4d04f0c75cb5a5042084c310"
    "2324ebff7c4919de846964cebcbb3ddb29f05885e9aa93cba577dd2013426b8bafea5d7d799a4325a09141524c0b5a87"
    "fae20e94180c9e84ccec67665a50cfe434ea1f327cbdddb0e418c07d76176e2774bb2cf6de29cfeb32b3deefd4a80a08"
    "7ea3ced46cfff9bd3a47abd5c366506688f83006abb4578534ce453a7e7d755364be56b5d640d1aa603998b4dabdec69"
    "b8efc196b5aeb8a79a6e722985e427c7aa6842a5e65ac9ac228083fb291c4704fa2bcc53ff3190e1b9581d4d870a0d57"
    "9b3c463a68e79fade829c1f857bac445b20fb17fdb4fcf8d211e10c7d754b254b0c82c421fe8cf6df7264640d5957be2"
    "066cfb11ccef52233dd74de1f8f8e768a9f1a2b9a355f5d1b72c5ac2ccc02bc68f3fc8585c3613723592a400e5b47bce"
    "1bcc34f70db9688e11a13105cd408caf352f1756db01f4b8747615fea3544ddfea8904c215594367787a51ee182913dd"
    "0ec0856345809cef256f2a068420ceaf539ac02483eb238a90aca94291f5ba1f6f53481406ee7ca991df8474d4a26b12"
    "a49431255cd60fc43c9d91380517f84edb91977320da0e34f46b2cb311b65843a72f70780f6a97a608e8222655154cbf"
    "3c561d185dab817f64922f6044cf3359e91e3d06e42d6855ac2baa510d0e92dcb3d8917404ee8d8ed8bb0b4f9d07e83a"
    "ff6ed4284ab7f5eaab3bb5388f95c64c70c4672601905e8f5a2c055bd569dcbc5c976b148755a94e43a49b1945845a66"
    "82cec4159d087748a0d57be37c3c400d4fa37a3eb22bbd41db96e21e46fbec22ef81b232601169a40eaa07187a641392"
    "e7362c7678ae30ab37c8d35ad5da960bf16ae4edab94e6a7537d73eb93596797d6be578784ffc5b805e19ba5a85223a8"
    "36dbeceec739d85d3907b1d8f5ca4047287b177a8fa19acbdb4aaa1be2031310bf3158b0e0496e1e25e0c5abffd919d9"
    "2a81a30ba823513045d583740d2314222fc07a517d1093228ee11ecb8390285e3a5860a96e1f04c130d15d37d6511c53"
    "28d7689a0bf0d8e5341963b6b9415265a27dc3d4c6a29db2b9281d6b85dd3fe42d30ccf21590621ac0291be7aeea86b0"
    "c402847e1dfcd0c7f87203cd72c35eb93cbc6a9158d5e86d5aebeedcafd67fa5cd0efceff51e585310b6dc0821037acd"
    "636523a7bcab22ada231ac9ade926fafb6bad4548fcb84556340a37a5c97efd9";
        static const char domain[] = "PQ-AGENTIC-DELEGATION-V1";
        static const char *const preimage_hex_needles[] = {
            "50512d4147454e5449432d44454c45474154494f4e2d563100"};
        unsigned char ml_pub[2048];
        size_t ml_pub_len = unhex(ml_pub_hex, ml_pub);
        char composite[128];
        char envelope[1400];
        CHECK(ml_pub_len == 1952);
        composite[0] = '\0';
        {
          canon_result *kid_result = canon_pq_delegation_composite_kid(
              ed_pub_hex, strlen(ed_pub_hex), ml_pub_hex, strlen(ml_pub_hex));
          size_t kid_len = 0;
          const char *kid_data =
              ok_data(kid_result, &kid_len, "pq composite kid");
          if (kid_data != NULL) {
            CHECK(kid_len > 9 && memcmp(kid_data, "shake256:", 9) == 0);
            CHECK(kid_len < sizeof(composite));
            if (kid_len < sizeof(composite)) {
              memcpy(composite, kid_data, kid_len);
              composite[kid_len] = '\0';
            }
          }
          canon_result_free(kid_result);
        }
        CHECK(composite[0] != '\0');
        if (composite[0] != '\0') {
          snprintf(
              envelope, sizeof(envelope),
              "{\"pq_profile\":\"durga-pquip-agentic-v1\",\"suite_id\":"
              "\"HYBRID-ED25519-MLDSA65-SHAKE256\",\"policy_epoch\":1,"
              "\"policy_manifest_sha256\":\"00\",\"invoker_pq_kid\":\"%s\","
              "\"hop_chain_digests\":[],\"effective_scope\":[],"
              "\"clean_context_root\":\"sha256:00\",\"iat\":100,\"exp\":200,"
              "\"nonce\":\"n1\"}",
              composite);
          {
            canon_result *canonical = canon_pq_delegation_canonical_bytes(
                envelope, strlen(envelope));
            size_t clen = 0;
            const char *cdata =
                ok_data(canonical, &clen, "pq canonical bytes");
            if (cdata != NULL) {
              CHECK(clen > 2 && cdata[0] == '{');
            }
            canon_result_free(canonical);
          }
          {
            canon_result *pre =
                canon_pq_delegation_preimage(envelope, strlen(envelope));
            size_t plen = 0;
            const char *pdata = ok_data(pre, &plen, "pq preimage");
            if (pdata != NULL) {
              CHECK(plen >= sizeof(domain));
              if (plen >= sizeof(domain)) {
                CHECK(memcmp(pdata, domain, sizeof(domain) - 1) == 0);
                CHECK((unsigned char)pdata[sizeof(domain) - 1] == 0);
              }
            }
            canon_result_free(pre);
          }
          expect_ok_contains(
              canon_pq_delegation_preimage_hex(envelope, strlen(envelope)),
              preimage_hex_needles, 1, "pq preimage hex");
          {
            canon_result *signed_env = canon_pq_delegation_sign(
                envelope, strlen(envelope), private_key, strlen(private_key),
                ml_priv, strlen(ml_priv), backend);
            size_t slen = 0;
            const char *sdata = ok_data(signed_env, &slen, "pq sign");
            if (sdata != NULL) {
              char signed_copy[8192];
              CHECK(slen < sizeof(signed_copy));
              if (slen < sizeof(signed_copy)) {
                memcpy(signed_copy, sdata, slen);
                signed_copy[slen] = '\0';
                expect_ok_str(
                    canon_pq_delegation_verify(
                        signed_copy, slen, ed_pub_hex, strlen(ed_pub_hex),
                        ml_pub_hex, strlen(ml_pub_hex), 150, backend),
                    "VALID", "pq verify valid");
                expect_ok_str(
                    canon_pq_delegation_verify(
                        signed_copy, slen, ed_pub_hex, strlen(ed_pub_hex),
                        ml_pub_hex, strlen(ml_pub_hex), 300, backend),
                    "EXPIRED", "pq verify expired");
              }
            }
            canon_result_free(signed_env);
          }
        }
      }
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
