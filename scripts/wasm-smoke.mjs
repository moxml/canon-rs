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
import { createHash } from "node:crypto";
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
  cose_sig_structure,
  cose_protected_header_encode,
  cose_sign1_create,
  cose_sign1_verify,
  cose_sign1_verify_detached,
  c2pa_claim_cbor,
  c2pa_claim_digest,
  c2pa_sig_structure,
  c2pa_sign_claim,
  c2pa_verify_claim,
  scitt_inclusion_proof_content,
  scitt_consistency_proof_content,
  scitt_signed_statement_sig_structure,
  scitt_signed_statement,
  scitt_verify_signed_statement,
  scitt_verify_signed_statement_detached,
  scitt_inclusion_receipt,
  scitt_verify_receipt_detached,
  data_integrity_proof_configuration,
  data_integrity_transformed_document,
  data_integrity_hash_data_hex,
  data_integrity_create_proof,
  data_integrity_verify_proof,
  jws_encode_protected_header,
  jws_decode_protected_header,
  jws_signing_input,
  jws_signing_input_bytes,
  jws_sign,
  jws_sign_bytes,
  jws_verify,
  jws_verify_bytes,
  agent_card_canonical_payload,
  agent_card_sign,
  agent_card_verify,
  signed_receipt_content_id,
  signed_receipt_signature_preimage,
  signed_receipt_sign,
  signed_receipt_verify,
  pq_delegation_canonical_bytes,
  pq_delegation_preimage,
  pq_delegation_preimage_hex,
  pq_delegation_composite_kid,
  pq_delegation_sign,
  pq_delegation_verify,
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

// TOML rides teptris's freestanding `wasm` feature (teptris 0.4.14):
// the bundle ships the full TOML canonical/digest surface, so the
// corpus rows are asserted like the JSON/XML rows — only malformed
// inputs refuse.
for (const [name, c] of Object.entries(corpus.toml_canonical ?? {})) {
  const label = `toml_canonical/${name}`;
  if (c.error) {
    checkThrows(label, () => canonical_form("toml", c.input, false));
    continue;
  }
  check(label, canonical_form("toml", c.input, false), c.canonical);
  if (c.digest) check(`${label} digest`, canonical_digest("toml", c.input), c.digest);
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


// -- wave-2 signing preimages (moxml/canon-rs#64, #65, #66) ---------------
// Mirrors the TestBackend public-key derivation (src/signing.rs) so the
// create/verify round-trips exercise the wasm face end to end.
function testBackendKey(algorithm, privateKey, length) {
  const marker = Buffer.from("private");
  const chunks = [];
  let total = 0;
  for (let counter = 0; total < length; counter++) {
    const hash = createHash("sha512");
    hash.update("canon-test-backend-v1");
    hash.update(algorithm);
    const counterBytes = Buffer.alloc(8);
    counterBytes.writeBigUInt64LE(BigInt(counter));
    hash.update(counterBytes);
    const markerLength = Buffer.alloc(8);
    markerLength.writeBigUInt64LE(BigInt(marker.length));
    hash.update(markerLength);
    hash.update(marker);
    const keyLength = Buffer.alloc(8);
    keyLength.writeBigUInt64LE(BigInt(privateKey.length));
    hash.update(keyLength);
    hash.update(privateKey);
    const digest = hash.digest();
    chunks.push(digest);
    total += digest.length;
  }
  return new Uint8Array(Buffer.concat(chunks).subarray(0, length));
}

function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

{
  const smokeKey = encoder.encode("smoke-cose-key");
  const pqMlKey = encoder.encode("smoke-pq-key");
  const edPublic = testBackendKey("ed25519", smokeKey, 32);
  const mlPublic = testBackendKey("mldsa65", pqMlKey, 1952);
  const edHex = Buffer.from(edPublic).toString("hex");
  const mlHex = Buffer.from(mlPublic).toString("hex");
  check(
    "test backend ed25519 public key",
    edHex,
    "71cb7794ea13ab2b6ac6aceb20766f06c82999526862a80c3d049684ef07e209",
  );

  // COSE (#64).
  const protectedEd = new Uint8Array([0xa1, 0x01, 0x27]);
  const protectedWg = new Uint8Array([0xa2, 0x01, 0x27, 0x03, 0x00]);
  const cosePayload = encoder.encode("This is the content.");
  check(
    "cose protected header encode",
    toHex(cose_protected_header_encode(protectedEd)),
    "a10127",
  );
  check(
    "cose sig_structure vector",
    toHex(cose_sig_structure(cosePayload, protectedWg, new Uint8Array())),
    "846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e",
  );
  {
    const message = cose_sign1_create(
      cosePayload,
      protectedWg,
      smokeKey,
      new Uint8Array(),
      new Uint8Array(),
      false,
      true,
      "test",
    );
    let result = JSON.parse(cose_sign1_verify(message, edPublic, new Uint8Array(), "test"));
    check("cose sign1 verify", result.valid, true);
    check("cose sign1 verify reason", result.reason, null);
    const tampered = new Uint8Array(message);
    tampered[tampered.length - 1] ^= 0x01;
    result = JSON.parse(cose_sign1_verify(tampered, edPublic, new Uint8Array(), "test"));
    check("cose sign1 tamper", result.valid, false);
    check("cose sign1 tamper reason", result.reason, "invalid_signature");
  }
  {
    const detached = cose_sign1_create(
      cosePayload,
      protectedWg,
      smokeKey,
      new Uint8Array(),
      new Uint8Array(),
      true,
      true,
      "test",
    );
    let result = JSON.parse(cose_sign1_verify(detached, edPublic, new Uint8Array(), "test"));
    check("cose detached missing payload", result.reason, "missing_payload");
    result = JSON.parse(
      cose_sign1_verify_detached(detached, edPublic, cosePayload, new Uint8Array(), "test"),
    );
    check("cose verify detached", result.valid, true);
  }

  // C2PA (#64).
  const claim = new Uint8Array([0xa1, 0x61, 0x61, 0x01]);
  const alteredClaim = new Uint8Array([0xa1, 0x61, 0x62, 0x01]);
  check("c2pa claim cbor", toHex(c2pa_claim_cbor(claim)), "a1616101");
  check(
    "c2pa claim digest",
    c2pa_claim_digest(claim),
    "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926",
  );
  check(
    "c2pa sig_structure",
    toHex(c2pa_sig_structure(claim, protectedEd)),
    "846a5369676e61747572653143a101274044a1616101",
  );
  {
    const signature = c2pa_sign_claim(claim, protectedEd, smokeKey, new Uint8Array(), "test");
    let result = JSON.parse(c2pa_verify_claim(claim, signature, edPublic, "test"));
    check("c2pa verify claim", result.valid, true);
    result = JSON.parse(c2pa_verify_claim(alteredClaim, signature, edPublic, "test"));
    check("c2pa verify altered claim", result.valid, false);
    check("c2pa verify altered claim reason", result.reason, "invalid_signature");
  }

  // SCITT (#64).
  const hash1 = "02".repeat(32);
  const hash2 = "03".repeat(32);
  check(
    "scitt inclusion proof content",
    toHex(scitt_inclusion_proof_content(8, 7, [hash1, hash2])),
    `830807825820${hash1}5820${hash2}`,
  );
  check(
    "scitt consistency proof content",
    toHex(scitt_consistency_proof_content(4, 8, [hash1])),
    `830408815820${hash1}`,
  );
  const scittProtected = new Uint8Array([
    0xa2, 0x01, 0x27, 0x04, 0x45, 0x6b, 0x65, 0x79, 0x2d, 0x31,
  ]);
  const issuer = "https://issuer.example";
  const subject = "https://subject.example";
  const statementPayload = encoder.encode("statement payload");
  {
    const preimage = scitt_signed_statement_sig_structure(
      statementPayload,
      issuer,
      subject,
      scittProtected,
      new Uint8Array(),
      new Uint8Array(),
    );
    check(
      "scitt statement sig_structure prefix",
      toHex(preimage.slice(0, 12)),
      "846a5369676e617475726531",
    );
    const statement = scitt_signed_statement(
      statementPayload,
      issuer,
      subject,
      scittProtected,
      smokeKey,
      new Uint8Array(),
      false,
      new Uint8Array(),
      "test",
    );
    let result = JSON.parse(
      scitt_verify_signed_statement(statement, edPublic, new Uint8Array(), "test"),
    );
    check("scitt verify signed statement", result.valid, true);
    const detached = scitt_signed_statement(
      statementPayload,
      issuer,
      subject,
      scittProtected,
      smokeKey,
      new Uint8Array(),
      true,
      new Uint8Array(),
      "test",
    );
    result = JSON.parse(
      scitt_verify_signed_statement_detached(
        detached,
        edPublic,
        statementPayload,
        new Uint8Array(),
        "test",
      ),
    );
    check("scitt verify detached statement", result.valid, true);
  }
  {
    const root = new Uint8Array(32).fill(7);
    const wrongRoot = new Uint8Array(32).fill(9);
    const receipt = scitt_inclusion_receipt(
      root,
      issuer,
      subject,
      scittProtected,
      smokeKey,
      8,
      7,
      [hash1, hash2],
      new Uint8Array(),
      true,
      new Uint8Array(),
      "test",
    );
    let result = JSON.parse(
      scitt_verify_receipt_detached(receipt, edPublic, root, new Uint8Array(), "test"),
    );
    check("scitt verify inclusion receipt", result.valid, true);
    result = JSON.parse(
      scitt_verify_receipt_detached(receipt, edPublic, wrongRoot, new Uint8Array(), "test"),
    );
    check("scitt wrong-root receipt", result.valid, false);
    check("scitt wrong-root receipt reason", result.reason, "invalid_signature");
  }

  // Data Integrity (#65).
  {
    const document =
      '{"@context":{"@vocab":"https://example.org/"},"id":"urn:example:doc","description":"hello"}';
    const options =
      '{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2023-02-24T23:38:38Z","verificationMethod":"did:example:1#key-1","proofPurpose":"assertionMethod"}';
    const config = data_integrity_proof_configuration(document, options, "", "{}");
    check(
      "data integrity proof configuration cryptosuite",
      config.includes('"cryptosuite":"eddsa-jcs-2022"'),
      true,
    );
    check(
      "data integrity transformed document",
      data_integrity_transformed_document(document, "eddsa-jcs-2022", "{}").startsWith(
        '{"@context":',
      ),
      true,
    );
    check(
      "data integrity hash data hex length",
      data_integrity_hash_data_hex(document, options, "", "{}").length,
      128,
    );
    const proof = JSON.parse(
      data_integrity_create_proof(document, options, smokeKey, "", "{}", "test"),
    );
    check("data integrity proofValue multibase", proof.proofValue.startsWith("z"), true);
    const signed = { ...JSON.parse(document), proof };
    let result = JSON.parse(
      data_integrity_verify_proof(JSON.stringify(signed), edPublic, "{}", "test"),
    );
    check("data integrity verify proof", result.verified, true);
    const tampered = { ...signed, description: "goodbye" };
    result = JSON.parse(
      data_integrity_verify_proof(JSON.stringify(tampered), edPublic, "{}", "test"),
    );
    check("data integrity tampered proof", result.verified, false);
    check("data integrity tampered reason", result.reason, "verification_failed");
  }

  // JWS (#66).
  {
    const header = '{"alg":"EdDSA","kid":"key-1"}';
    const payload = '{"b":1,"a":[true,null]}';
    const encodedExpected = "eyJhbGciOiJFZERTQSIsImtpZCI6ImtleS0xIn0";
    check("jws encode protected header", jws_encode_protected_header(header), encodedExpected);
    check("jws decode protected header", jws_decode_protected_header(encodedExpected), header);
    check(
      "jws signing input",
      jws_signing_input(header, payload),
      `${encodedExpected}.eyJhIjpbdHJ1ZSxudWxsXSwiYiI6MX0`,
    );
    check(
      "jws signing input bytes",
      jws_signing_input_bytes(header, encoder.encode("raw")),
      `${encodedExpected}.cmF3`,
    );
    const signed = JSON.parse(jws_sign(header, payload, smokeKey, "test", ""));
    check("jws protected", signed.protected, encodedExpected);
    check("jws verify", jws_verify(signed.protected, payload, signed.signature, edPublic, "test"), true);
    check(
      "jws verify tampered",
      jws_verify(signed.protected, '{"a":[false],"b":1}', signed.signature, edPublic, "test"),
      false,
    );
    const rawSigned = JSON.parse(
      jws_sign_bytes(header, encoder.encode("raw"), smokeKey, "test", ""),
    );
    check(
      "jws verify bytes",
      jws_verify_bytes(
        rawSigned.protected,
        encoder.encode("raw"),
        rawSigned.signature,
        edPublic,
        "test",
      ),
      true,
    );
    check(
      "jws verify bytes tampered",
      jws_verify_bytes(
        rawSigned.protected,
        encoder.encode("rax"),
        rawSigned.signature,
        edPublic,
        "test",
      ),
      false,
    );
  }

  // A2A Agent Card (#66).
  {
    const card = '{"name":"Agent","description":"Planner","version":"1.0"}';
    check(
      "agent card canonical payload",
      agent_card_canonical_payload(card),
      '{"description":"Planner","name":"Agent","version":"1.0"}',
    );
    const header = '{"alg":"EdDSA","typ":"JOSE","kid":"did:web:issuer.example#key-1"}';
    const signature = agent_card_sign(card, header, smokeKey, "", "test", "");
    check("agent card verify", agent_card_verify(card, signature, edPublic, "test"), true);
    check(
      "agent card tampered",
      agent_card_verify(
        '{"name":"Other","description":"Planner","version":"1.0"}',
        signature,
        edPublic,
        "test",
      ),
      false,
    );
  }

  // A2A signed receipt (#66).
  {
    const body =
      '{"schema":"a2a.signed-receipt/0.1","issuer":"did:web:issuer.example","task_id":"task-1","claims":[],"issued_at":"2026-09-28T00:00:00Z"}';
    const kid = "did:web:issuer.example#key-1";
    const sealed = signed_receipt_sign(body, smokeKey, kid, "", "Ed25519", "test");
    const sealedJson = JSON.parse(sealed);
    check("signed receipt content id", signed_receipt_content_id(sealed), sealedJson.content_id);
    check(
      "signed receipt signature preimage",
      signed_receipt_signature_preimage(sealed).startsWith("{"),
      true,
    );
    const didDocuments = {
      "did:web:issuer.example": {
        id: "did:web:issuer.example",
        verificationMethod: [
          {
            id: kid,
            type: "JsonWebKey2020",
            publicKeyHex: edHex,
          },
        ],
      },
    };
    const result = JSON.parse(
      signed_receipt_verify(sealed, JSON.stringify(didDocuments), "[]", "test"),
    );
    check("signed receipt verify code", result.code, "VALID");
    check("signed receipt verify reason", result.reason, "key_resolved");
  }

  // PQ hybrid delegation (#66).
  {
    const composite = pq_delegation_composite_kid(edHex, mlHex);
    check("pq composite kid prefix", composite.startsWith("shake256:"), true);
    const envelope = JSON.stringify({
      pq_profile: "durga-pquip-agentic-v1",
      suite_id: "HYBRID-ED25519-MLDSA65-SHAKE256",
      policy_epoch: 1,
      policy_manifest_sha256: "00",
      invoker_pq_kid: composite,
      hop_chain_digests: [],
      effective_scope: [],
      clean_context_root: "sha256:00",
      iat: 100,
      exp: 200,
      nonce: "n1",
    });
    check("pq canonical bytes", pq_delegation_canonical_bytes(envelope).startsWith("{"), true);
    const preimage = pq_delegation_preimage(envelope);
    const prefix = Buffer.from("PQ-AGENTIC-DELEGATION-V1\0", "binary");
    check(
      "pq preimage prefix",
      Buffer.from(preimage).subarray(0, prefix.length).equals(prefix),
      true,
    );
    check("pq preimage hex", pq_delegation_preimage_hex(envelope), Buffer.from(preimage).toString("hex"));
    const signed = pq_delegation_sign(envelope, smokeKey, pqMlKey, "test");
    check("pq verify valid", pq_delegation_verify(signed, edHex, mlHex, 150, "test"), "VALID");
    check("pq verify expired", pq_delegation_verify(signed, edHex, mlHex, 300, "test"), "EXPIRED");
  }
}

if (fail) {
  console.log(`wasm smoke: ${fail}/${total} FAILED`);
  process.exit(1);
}
console.log(`wasm smoke: ${total} rows OK`);
