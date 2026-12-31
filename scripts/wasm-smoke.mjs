// The wasm-face conformance smoke (canon-rs): drives every row of the
// shared conformance corpus through the wasm-bindgen bundle — the same
// rows the Rust suite asserts against (and the Ruby gem reproduces
// through scripts/cross_runtime_identity.rb). A missing row, a wrong
// byte or a wrong answer fails the bundle build.
//
// YAML is the exception: the bundle ships without the yeptris engine
// (see the `wasm` feature in Cargo.toml), so every YAML row is pinned
// as an explicit refusal instead.
import { readFile } from "node:fs/promises";
import {
  initSync,
  version,
  canonical_form,
  canonical_bytes,
  canonical_digest,
  ruby_canonical_form,
  ruby_canonical_digest,
  jcs_canonicalize,
  equivalent,
  equivalent_options,
  diff,
  diff_options,
  semantic_diff,
  semantic_diff_options,
  semantic_equivalent,
  patch_generate,
  patch_apply,
  merge_patch,
  merge_generate,
  xml_excl_c14n,
  xml_c14n_subset,
  DigestStream,
  CanonicalStream,
} from "../pkg/canon_rs.js";

const pkgDir = new URL("../pkg/", import.meta.url);
initSync({ module: await readFile(new URL("canon_rs_bg.wasm", pkgDir)) });
const fixtures = new URL("../tests/fixtures/", import.meta.url);
const corpus = JSON.parse(await readFile(new URL("conformance.json", fixtures), "utf8"));
const html = JSON.parse(await readFile(new URL("html_conformance.json", fixtures), "utf8"));

let fail = 0;
let total = 0;

function check(label, got, want) {
  total++;
  if (got !== want) {
    fail++;
    console.log(`${label}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
  }
}

function checkThrows(label, fn) {
  total++;
  try {
    fn();
  } catch {
    return;
  }
  fail++;
  console.log(`${label}: expected a refusal, none raised`);
}

check("version", typeof version(), "string");

for (const [name, c] of Object.entries(corpus.xml_c14n)) {
  const label = `xml_c14n/${name}`;
  if (c.error || typeof c.canonical === "object") {
    checkThrows(label, () => canonical_form("xml", c.input, false));
    continue;
  }
  check(label, canonical_form("xml", c.input, c.with_comments ?? false), c.canonical);
  if (c.digest) check(`${label} digest`, canonical_digest("xml", c.input), c.digest);
}

for (const [name, c] of Object.entries(corpus.xml_excl_c14n ?? {})) {
  const label = `xml_excl_c14n/${name}`;
  const run = () =>
    xml_excl_c14n(
      c.input,
      c.with_comments ?? false,
      c.inclusive_ns_prefixes ?? [],
      c.xpath ?? undefined,
    );
  if (c.error || typeof c.canonical === "object") {
    checkThrows(label, run);
    continue;
  }
  check(label, run(), c.canonical);
}

for (const [name, c] of Object.entries(corpus.xml_c14n_subset ?? {})) {
  const label = `xml_c14n_subset/${name}`;
  const run = () => xml_c14n_subset(c.input, c.xpath, c.with_comments ?? false);
  if (c.error || typeof c.canonical === "object") {
    checkThrows(label, run);
    continue;
  }
  check(label, run(), c.canonical);
}

for (const [format, c] of Object.entries(corpus.digest_stability)) {
  if (format === "yaml") {
    checkThrows(`digest_stability/${format} (no YAML in wasm)`, () => canonical_digest(format, c.doc));
    continue;
  }
  const digest = format === "json" ? ruby_canonical_digest : canonical_digest;
  check(`digest_stability/${format}`, digest(format, c.doc), c.digest);
}

for (const [name, c] of Object.entries(corpus.jcs)) {
  if (typeof c.canonical === "string") {
    check(`jcs/${name}`, jcs_canonicalize(c.input), c.canonical);
  } else {
    checkThrows(`jcs/${name}`, () => jcs_canonicalize(c.input));
  }
}

for (const [name, c] of Object.entries(corpus.json_formatter)) {
  check(`json_formatter/${name}`, ruby_canonical_form("json", c.input), c.form);
  check(`json_formatter/${name} digest`, ruby_canonical_digest("json", c.input), c.digest);
}

function refusesToml(label, fn) {
  total++;
  try {
    fn();
  } catch (error) {
    const message = String(error);
    if (!message.includes("toml is not available in the wasm bundle")) {
      fail++;
      console.log(`${label}: wrong refusal: ${message}`);
    }
    return;
  }
  fail++;
  console.log(`${label}: expected the no-TOML-in-wasm refusal, none raised`);
}

for (const name of Object.keys(corpus.toml_canonical ?? {})) {
  refusesToml(`toml_canonical/${name}`, () => canonical_form("toml", "a = 1\n", false));
}

function refusesYaml(label, fn) {
  total++;
  try {
    fn();
  } catch (error) {
    const message = String(error);
    if (!message.includes("yaml is not available in the wasm bundle")) {
      fail++;
      console.log(`${label}: wrong refusal: ${message}`);
    }
    return;
  }
  fail++;
  console.log(`${label}: expected the no-YAML-in-wasm refusal, none raised`);
}

for (const name of Object.keys(corpus.yaml_canon)) {
  refusesYaml(`yaml_canon/${name}`, () => canonical_form("yaml", "a: 1\n", false));
}

const formats = {
  xml_equivalence: "xml",
  yaml_equivalence: "yaml",
  json_equivalence: "json",
};
for (const [section, format] of Object.entries(formats)) {
  for (const [name, c] of Object.entries(corpus[section])) {
    for (const [profile, expected] of Object.entries(c.results)) {
      if (format === "yaml") {
        refusesYaml(`${section}/${name}/${profile}`, () => equivalent(format, c.a, c.b, profile));
        refusesYaml(`${section}/${name}/${profile} (options)`, () =>
          equivalent_options(format, c.a, c.b, JSON.stringify({ profile })),
        );
        continue;
      }
      check(`${section}/${name}/${profile}`, equivalent(format, c.a, c.b, profile), expected);
      check(
        `${section}/${name}/${profile} (equivalent_options)`,
        equivalent_options(format, c.a, c.b, JSON.stringify({ profile })),
        expected,
      );
    }
  }
}

for (const section of ["json_diffs", "yaml_diffs"]) {
  const format = section.split("_")[0];
  for (const [name, c] of Object.entries(corpus[section])) {
    if (format === "yaml") {
      refusesYaml(`${section}/${name}`, () => diff(format, c.a, c.b, c.profile));
      refusesYaml(`${section}/${name} (options)`, () =>
        diff_options(format, c.a, c.b, JSON.stringify({ profile: c.profile })),
      );
      continue;
    }
    const result = JSON.parse(diff(format, c.a, c.b, c.profile));
    check(`${section}/${name} equivalent`, result.equivalent, c.equivalent);
    const pairs = result.differences.map((d) => [d.path, d.code]);
    check(
      `${section}/${name} differences`,
      JSON.stringify(pairs),
      JSON.stringify(c.differences.map((d) => [d.path, d.code])),
    );
    // A profile-only options object must produce the exact same JSON
    // text as the profile-only export.
    check(
      `${section}/${name} diff_options`,
      diff_options(format, c.a, c.b, JSON.stringify({ profile: c.profile })),
      diff(format, c.a, c.b, c.profile),
    );
  }
}

// diff_options / equivalent_options: the custom per-dimension match
// options (the options JSON schema documented in the README).
{
  const commentsA = "<root><!-- a --><x/></root>";
  const commentsB = "<root><!-- b --><x/></root>";
  check(
    "diff_options/xml default comments strict",
    equivalent_options("xml", commentsA, commentsB, "{}"),
    false,
  );
  check(
    "diff_options/xml comments ignored",
    equivalent_options(
      "xml",
      commentsA,
      commentsB,
      JSON.stringify({ match: { comments: "ignore" } }),
    ),
    true,
  );

  const orderedA = '<r a="1" b="2"/>';
  const orderedB = '<r b="2" a="1"/>';
  check(
    "diff_options/xml attribute order default",
    equivalent_options("xml", orderedA, orderedB, "{}"),
    true,
  );
  check(
    "diff_options/xml attribute order strict",
    equivalent_options(
      "xml",
      orderedA,
      orderedB,
      JSON.stringify({ match: { attribute_order: "strict" } }),
    ),
    false,
  );

  const textA = "<r>alpha   beta</r>";
  const textB = "<r>alpha beta</r>";
  check(
    "diff_options/xml text normalized",
    equivalent_options(
      "xml",
      textA,
      textB,
      JSON.stringify({ match: { text_content: "normalize" } }),
    ),
    true,
  );
  check(
    "diff_options/xml attribute values normalized",
    equivalent_options(
      "xml",
      '<r a="alpha   beta"/>',
      '<r a="alpha beta"/>',
      JSON.stringify({ match: { attribute_values: "normalize" } }),
    ),
    true,
  );
  check(
    "diff_options/xml element position ignored",
    equivalent_options(
      "xml",
      "<r><a/><b/></r>",
      "<r><b/><a/></r>",
      JSON.stringify({ match: { element_position: "ignore" } }),
    ),
    true,
  );
  check(
    "diff_options/xml namespace prefix ignored",
    equivalent_options(
      "xml",
      '<a:r xmlns:a="urn:x"><a:c/></a:r>',
      '<b:r xmlns:b="urn:x"><b:c/></b:r>',
      JSON.stringify({ match: { namespace_prefix: "ignore" } }),
    ),
    true,
  );
  check(
    "diff_options/xml canonicalize first",
    equivalent_options(
      "xml",
      "<r><!-- c --><a/></r>",
      "<r><a/></r>",
      JSON.stringify({ match: { canonicalize_first: true } }),
    ),
    true,
  );

  check(
    "diff_options/json key order default",
    equivalent_options("json", '{"a":1,"b":2}', '{"b":2,"a":1}', "{}"),
    true,
  );
  check(
    "diff_options/json key order strict",
    equivalent_options(
      "json",
      '{"a":1,"b":2}',
      '{"b":2,"a":1}',
      JSON.stringify({ match: { key_order: "strict" } }),
    ),
    false,
  );
  const strictDiff = JSON.parse(
    diff_options(
      "json",
      '{"a":1,"b":2}',
      '{"b":2,"a":1}',
      JSON.stringify({ profile: "strict", match: { key_order: "strict" } }),
    ),
  );
  check("diff_options/json strict diff equivalent", strictDiff.equivalent, false);
  check("diff_options/json strict diff profile", strictDiff.profile, "strict");
  check("diff_options/json strict diff code", strictDiff.differences[0].code, "unequal_hash_key_order");

  refusesYaml("diff_options/yaml refused", () =>
    diff_options("yaml", "a: 1\n", "a: 1\n", "{}"),
  );
  refusesYaml("equivalent_options/yaml refused", () =>
    equivalent_options("yaml", "a: 1\n", "a: 1\n", "{}"),
  );
  checkThrows("diff_options/invalid JSON", () => diff_options("json", "{}", "{}", "{"));
  checkThrows("diff_options/unknown match option", () =>
    equivalent_options("xml", "<r/>", "<r/>", JSON.stringify({ match: { bogus: "ignore" } })),
  );
  checkThrows("diff_options/key_order on xml", () =>
    equivalent_options("xml", "<r/>", "<r/>", JSON.stringify({ match: { key_order: "strict" } })),
  );
}

for (const [name, c] of Object.entries(corpus.semantic_diff ?? {})) {
  const label = `semantic_diff/${name}`;
  if (c.format === "yaml") {
    refusesYaml(label, () =>
      semantic_diff_options("yaml", c.a, c.b, JSON.stringify({ profile: c.profile ?? "default" })),
    );
    continue;
  }
  const options = { profile: c.profile ?? "default" };
  if (c.match && Object.keys(c.match).length > 0) options.match = c.match;
  const result = JSON.parse(
    Object.keys(options).length > 1 || options.profile !== "default"
      ? semantic_diff_options(c.format, c.a, c.b, JSON.stringify(options))
      : semantic_diff(c.format, c.a, c.b, options.profile),
  );
  check(`${label} equivalent`, result.equivalent, c.equivalent);
  if (!c.match || Object.keys(c.match).length === 0) {
    check(
      `${label} equivalent (semantic_equivalent)`,
      semantic_equivalent(c.format, c.a, c.b, options.profile),
      c.equivalent,
    );
  }
  checkJsonText(`${label} operations`, JSON.stringify(result.operations), c.operations);
  checkJsonText(`${label} differences`, JSON.stringify(result.differences), c.differences);
  const codeUnitCompare = (left, right) =>
    left < right ? -1 : left > right ? 1 : 0;
  const sorted = (matches) =>
    [...matches].sort((left, right) => {
      const prime = codeUnitCompare(String(left.a), String(right.a));
      return prime !== 0 ? prime : codeUnitCompare(String(left.b), String(right.b));
    });
  checkJsonText(`${label} matches`, JSON.stringify(sorted(result.matches)), sorted(c.matches));
  for (const key of [
    "tree1_nodes",
    "tree2_nodes",
    "hash_matches",
    "similarity_matches",
    "propagation_matches",
    "total_matches",
  ]) {
    check(`${label} statistics.${key}`, result.statistics[key], c.statistics[key]);
  }
}

function normalizeJson(value) {
  if (Array.isArray(value)) return value.map(normalizeJson);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = normalizeJson(value[key]);
    return out;
  }
  return value;
}

function checkJsonText(label, got, want) {
  check(
    label,
    JSON.stringify(normalizeJson(JSON.parse(got))),
    JSON.stringify(normalizeJson(want)),
  );
}

const patchCorpus = corpus.patch ?? {};
for (const [name, c] of Object.entries(patchCorpus.patch_generate ?? {})) {
  const label = `patch_generate/${name}`;
  if (c.format === "yaml") {
    refusesYaml(label, () => patch_generate("yaml", c.from, c.to));
    continue;
  }
  if (c.error) {
    checkThrows(label, () => patch_generate(c.format, c.from, c.to));
    continue;
  }
  const got = patch_generate(c.format, c.from, c.to);
  if (c.format === "xml") check(label, got, c.patch);
  else checkJsonText(label, got, c.patch);
}

for (const [name, c] of Object.entries(patchCorpus.patch_apply ?? {})) {
  const label = `patch_apply/${name}`;
  const patchText = typeof c.patch === "string" ? c.patch : JSON.stringify(c.patch);
  if (c.format === "yaml") {
    refusesYaml(label, () => patch_apply("yaml", c.document, patchText));
    continue;
  }
  if (c.error) {
    checkThrows(label, () => patch_apply(c.format, c.document, patchText));
    continue;
  }
  check(label, patch_apply(c.format, c.document, patchText), c.result);
}

for (const [name, c] of Object.entries(patchCorpus.merge_apply ?? {})) {
  const label = `merge_apply/${name}`;
  if (c.format === "yaml") {
    refusesYaml(label, () => merge_patch("yaml", c.target, JSON.stringify(c.patch)));
    continue;
  }
  check(label, merge_patch(c.format, c.target, JSON.stringify(c.patch)), c.result);
}

for (const [name, c] of Object.entries(patchCorpus.merge_generate ?? {})) {
  const label = `merge_generate/${name}`;
  if (c.format === "yaml") {
    refusesYaml(label, () => merge_generate("yaml", c.from, c.to));
    continue;
  }
  if (c.error) {
    checkThrows(label, () => merge_generate(c.format, c.from, c.to));
    continue;
  }
  checkJsonText(label, merge_generate(c.format, c.from, c.to), c.patch);
}

for (const [name, c] of Object.entries(html.html_canon)) {  check(`html_canon/${name}`, canonical_form("html", c.input, false), c.form);
  check(
    `html_canon/${name} ruby`,
    ruby_canonical_form("html", c.input),
    c.form,
  );
}

for (const [name, c] of Object.entries(html.html_equivalence)) {
  for (const [profile, expected] of Object.entries(c.results)) {
    check(`html_equivalence/${name}/${profile}`, equivalent("html", c.a, c.b, profile), expected);
  }
}

// The streaming face (moxml/canon-rs#18): every streaming_digests row
// is driven through chunked DigestStream / CanonicalStream instances,
// split into small feeds so markup and multi-byte sequences straddle
// chunk boundaries.
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function streamDigest(format, input, chunk) {
  const bytes = encoder.encode(input);
  const stream = new DigestStream(format);
  for (let at = 0; at < bytes.length; at += chunk) {
    stream.update(bytes.subarray(at, at + chunk));
  }
  return stream.finish();
}

function streamCanonical(format, input, chunk, withComments = false) {
  const bytes = encoder.encode(input);
  const stream = withComments
    ? CanonicalStream.with_comments(format)
    : new CanonicalStream(format);
  const parts = [];
  for (let at = 0; at < bytes.length; at += chunk) {
    parts.push(stream.update(bytes.subarray(at, at + chunk)));
  }
  parts.push(stream.finish());
  const size = parts.reduce((n, part) => n + part.length, 0);
  const out = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return decoder.decode(out);
}

for (const [name, c] of Object.entries(corpus.streaming_digests ?? {})) {
  const label = `streaming_digests/${name}`;
  if (c.format === "yaml") {
    refusesYaml(`${label} DigestStream`, () => new DigestStream("yaml"));
    refusesYaml(`${label} CanonicalStream`, () => new CanonicalStream("yaml"));
    continue;
  }
  check(`${label} digest`, streamDigest(c.format, c.input, 7), c.digest);
  check(
    `${label} canonical`,
    streamCanonical(c.format, c.input, 5),
    canonical_form(c.format, c.input, false),
  );
}

checkThrows("DigestStream refuses String", () => new DigestStream("string"));
checkThrows("CanonicalStream refuses String", () => new CanonicalStream("string"));
check(
  "CanonicalStream with_comments",
  streamCanonical("xml", "<root><!-- c --><a/></root>", 3, true),
  canonical_form("xml", "<root><!-- c --><a/></root>", true),
);
{
  const stream = new DigestStream("xml");
  stream.update(encoder.encode("<r/>"));
  const digest = stream.finish();
  check("DigestStream digest shape", /^[0-9a-f]{64}$/.test(digest), true);
  checkThrows("DigestStream update after finish", () => stream.update(encoder.encode(" ")));
  checkThrows("DigestStream finish twice", () => stream.finish());
}
checkThrows("streaming JSON duplicate key", () => {
  const stream = new DigestStream("json");
  stream.update(encoder.encode('{"a":1,"a":2}'));
  stream.finish();
});

check("canonical_bytes", new TextDecoder().decode(canonical_bytes("xml", "<r/>")), "<r></r>");
checkThrows("unknown format", () => canonical_form("ini", "a = 1", false));
checkThrows("unknown profile", () => equivalent("xml", "<r/>", "<r/>", "lenient"));
checkThrows("jcs duplicate key", () => jcs_canonicalize('{"a":1,"a":2}'));

if (fail) {
  console.log(`wasm smoke: ${fail}/${total} FAILED`);
  process.exit(1);
}
console.log(`wasm smoke: ${total} rows OK`);
