# frozen_string_literal: true

# Cross-runtime canonical identity check (canon#351).
#
# The shared conformance corpus (tests/fixtures/conformance.json) was
# generated from the Ruby canon gem, and the Rust canon-rs conformance
# suite asserts canon-rs against that same corpus. Re-deriving every
# corpus section from the Ruby gem here means a green run of this script
# plus a green `cargo test` pins Rust == Ruby == corpus: identical
# canonical bytes, digests, and equivalence answers.

require "json"
require "canon"

ROOT = File.expand_path("..", __dir__)
CORPUS = File.join(ROOT, "tests", "fixtures", "conformance.json")
BOOLEAN_RESULTS = [true, false].freeze
HTML_CORPUS = File.join(ROOT, "tests", "fixtures", "html_conformance.json")

def failures
  @failures ||= []
end

def compare(label, expected, actual)
  return if expected == actual

  failures << "#{label}: expected #{expected.inspect}, got #{actual.inspect}"
end

def expect_error(label)
  yield
  failures << "#{label}: expected an error, none raised"
rescue StandardError
  nil
end

def expect_patch_error(label, kind, message)
  yield
  failures << "#{label}: expected an error, none raised"
rescue StandardError => e
  klass = kind == "unrepresentable" ? Canon::PatchUnrepresentableError : Canon::PatchError
  unless e.is_a?(klass)
    failures << "#{label}: expected #{klass}, got #{e.class}: #{e.message}"
    return
  end
  unless e.message.include?(message)
    failures << "#{label}: error #{e.message.inspect} lacks #{message.inspect}"
  end
end

corpus = JSON.parse(File.read(CORPUS))

corpus.fetch("xml_c14n").each do |name, c|
  input = c.fetch("input")
  with_comments = c.fetch("with_comments", false)
  if c.key?("error") || c["canonical"].is_a?(Hash)
    expect_error("xml_c14n/#{name}") do
      Canon::Xml::C14n.canonicalize(input, with_comments: with_comments)
    end
    next
  end
  actual = Canon::Xml::C14n.canonicalize(input, with_comments: with_comments)
  compare("xml_c14n/#{name}", c["canonical"], actual)
  if (digest = c["digest"]) && !with_comments
    compare("xml_c14n/#{name} digest", digest, Canon.digest_xml(input))
  end
end

# Exclusive C14N (W3C REC xml-exc-c14n) and C14N subset
# canonicalization (moxml/canon-rs#15): the released gem's
# ExclusiveC14n / canonicalize_subset re-derive every row.
corpus.fetch("xml_excl_c14n", {}).each do |name, c|
  input = c.fetch("input")
  with_comments = c.fetch("with_comments", false)
  inclusive_ns_prefixes = c.fetch("inclusive_ns_prefixes", [])
  xpath = c["xpath"]
  if c.key?("error") || c["canonical"].is_a?(Hash)
    expect_error("xml_excl_c14n/#{name}") do
      Canon::Xml::ExclusiveC14n.canonicalize(
        input,
        with_comments: with_comments,
        inclusive_ns_prefixes: inclusive_ns_prefixes,
        xpath: xpath
      )
    end
    next
  end
  actual = Canon::Xml::ExclusiveC14n.canonicalize(
    input,
    with_comments: with_comments,
    inclusive_ns_prefixes: inclusive_ns_prefixes,
    xpath: xpath
  )
  compare("xml_excl_c14n/#{name}", c.fetch("canonical"), actual)
end

corpus.fetch("xml_c14n_subset", {}).each do |name, c|
  input = c.fetch("input")
  xpath = c.fetch("xpath")
  with_comments = c.fetch("with_comments", false)
  if c.key?("error") || c["canonical"].is_a?(Hash)
    expect_error("xml_c14n_subset/#{name}") do
      Canon::Xml::C14n.canonicalize_subset(input, xpath,
                                           with_comments: with_comments)
    end
    next
  end
  actual = Canon::Xml::C14n.canonicalize_subset(input, xpath,
                                                with_comments: with_comments)
  compare("xml_c14n_subset/#{name}", c.fetch("canonical"), actual)
end

corpus.fetch("yaml_canon").each do |name, c|
  input = c.fetch("input")
  if c.key?("error") || c["form"].is_a?(Hash)
    expect_error("yaml_canon/#{name}") { Canon.format_yaml(input) }
    next
  end
  compare("yaml_canon/#{name}", c["form"], Canon.format_yaml(input))
  compare("yaml_canon/#{name} digest", c["digest"], Canon.digest(input, :yaml)) if c["digest"]
end

corpus.fetch("digest_stability").each do |format, c|
  compare("digest_stability/#{format}", c["digest"], Canon.digest(c["doc"], format.to_sym))
end

# The canonical digest identity section (moxml/canon-rs#6): one digest
# per (format, input). `lane` names the canonical form digested: the
# omitted/ruby lane is the format's canonical formatter form
# (Canon.digest — what canon-py/canon-ts call ruby_canonical_digest);
# the jcs lane is RFC 8785 over the JCS canonical text.
require "openssl"
corpus.fetch("digests", {}).each do |name, c|
  input = c.fetch("input")
  actual = if c["lane"] == "jcs"
             OpenSSL::Digest.new("SHA256")
               .hexdigest(Canon::Json::JCS.canonicalize(input))
           else
             Canon.digest(input, c.fetch("format").to_sym)
           end
  compare("digests/#{name}", c.fetch("digest"), actual)
end

# The streaming digest identity section (moxml/canon-rs#18): the
# released gem's Canon::Digest.digest_io re-derives every streaming
# row — the digests the Rust streaming lane produces. `lane` names the
# canonical form digested as in `digests`: the jcs lane is RFC 8785
# over the JCS canonical text; XML, YAML and HTML ride the format's
# streaming canonical writer (HTML falls back to the in-memory form).
require "stringio"
corpus.fetch("streaming_digests", {}).each do |name, c|
  input = c.fetch("input")
  actual = if c["lane"] == "jcs"
             OpenSSL::Digest.new("SHA256")
               .hexdigest(Canon::Json::JCS.canonicalize(input))
           else
             Canon::Digest.digest_io(StringIO.new(input),
                                     c.fetch("format").to_sym)
           end
  compare("streaming_digests/#{name}", c.fetch("digest"), actual)
end

corpus.fetch("patch", {}).each do |section, rows|
  rows.each do |name, c|
    label = "patch/#{section}/#{name}"
    format = c.fetch("format").to_sym
    case section
    when "patch_generate"
      if c.key?("error")
        expect_patch_error(label, c["error_kind"], c["error"]) do
          Canon::Patch.generate(c["from"], c["to"], format: format)
        end
      else
        compare(label, c["patch"],
                Canon::Patch.generate(c["from"], c["to"], format: format))
      end
    when "patch_apply"
      if c.key?("error")
        expect_patch_error(label, c["error_kind"], c["error"]) do
          Canon::Patch.apply(c["document"], c["patch"], format: format)
        end
      elsif format == :xml
        actual = Canon::Xml::C14n.canonicalize(
          Canon::Patch.apply(c["document"], c["patch"], format: :xml),
          with_comments: true,
        )
        compare(label, c["result"], actual)
      else
        compare(label, c["result"],
                Canon::Patch.apply(c["document"], c["patch"], format: format))
      end
    when "merge_apply"
      compare(label, c["result"],
              Canon::Patch.merge_patch(c["target"], c["patch"], format: format))
    when "merge_generate"
      if c.key?("error")
        expect_patch_error(label, c["error_kind"], c["error"]) do
          Canon::Patch.merge_generate(c["from"], c["to"], format: format)
        end
      else
        compare(label, c["patch"],
                Canon::Patch.merge_generate(c["from"], c["to"], format: format))
      end
    else
      failures << "#{label}: unknown patch section #{section.inspect}"
    end
  end
end

corpus.fetch("jcs").each do |name, c|
  input = c.fetch("input")
  if c["canonical"].is_a?(String)
    compare("jcs/#{name}", c["canonical"], Canon::Json::JCS.canonicalize(input))
  else
    expect_error("jcs/#{name}") { Canon::Json::JCS.canonicalize(input) }
  end
end

# The dual JCS conformance vector set (RFC 8785 + OSTERA TS 1000 v1.0,
# moxml/canon#481): the same fixture the Rust suite (tests/jcs_vectors.rs)
# and the Ruby spec (spec/canon/json/jcs_vectors_spec.rb) drive. The
# released gem may predate the single Canon::Json::JCS::Error refusal
# class, so refusals accept any StandardError while the vectors pin the
# canonical bytes and that a refusal occurs.
jcs_vectors_path = File.join(ROOT, "tests", "fixtures", "jcs_vectors",
                             "vectors.json")
if File.exist?(jcs_vectors_path)
  jcs_vectors = JSON.parse(File.read(jcs_vectors_path, encoding: "UTF-8"))
  jcs_vectors.fetch("cases").each do |c|
    id = c.fetch("id")
    case c.fetch("kind")
    when "canonicalize"
      actual = Canon::Json::JCS.canonicalize(c.fetch("input"))
      compare("jcs_vectors/#{id}", c.fetch("expected"), actual)
      if (hex = c["expected_hex"])
        compare("jcs_vectors/#{id} bytes", hex, actual.b.unpack1("H*"))
      end
    when "canonicalize_number"
      value = [c.fetch("bits")].pack("H*").unpack1("G")
      compare("jcs_vectors/#{id}", c.fetch("expected"),
              Canon::Json::JCS.serialize(value))
    when "refuse_json"
      expect_error("jcs_vectors/#{id}") do
        Canon::Json::JCS.canonicalize(c.fetch("input"))
      end
    when "refuse_number"
      value = [c.fetch("bits")].pack("H*").unpack1("G")
      expect_error("jcs_vectors/#{id}") { Canon::Json::JCS.serialize(value) }
    when "refuse_bytes"
      bytes = [c.fetch("input_hex")].pack("H*")
      expect_error("jcs_vectors/#{id}") { Canon::Json::JCS.canonicalize(bytes) }
    else
      failures << "jcs_vectors/#{id}: unknown kind #{c.fetch('kind').inspect}"
    end
  end
end

corpus.fetch("json_formatter").each do |name, c|
  input = c.fetch("input")
  compare("json_formatter/#{name}", c["form"], Canon.format_json(input)) if c["form"]
  compare("json_formatter/#{name} digest", c["digest"], Canon.digest(input, :json)) if c["digest"]
end

{
  "xml_equivalence" => :xml,
  "yaml_equivalence" => :yaml,
  "json_equivalence" => :json,
}.each do |section, format|
  corpus.fetch(section).each do |name, c|
    c.fetch("results").each do |profile, expected|
      opts = { format: format }
      opts[:match_profile] = profile.to_sym unless profile == "default"
      label = "#{section}/#{name}/#{profile}"
      if BOOLEAN_RESULTS.include?(expected)
        actual = begin
          Canon::Comparison.equivalent?(c["a"], c["b"], opts)
        rescue StandardError => e
          failures << "#{label}: raised #{e.class}: #{e.message}"
          next
        end
        compare(label, expected, actual)
      else
        expect_error(label) { Canon::Comparison.equivalent?(c["a"], c["b"], opts) }
      end
    end
  end
end

if File.exist?(HTML_CORPUS)
  html = JSON.parse(File.read(HTML_CORPUS))
  html.fetch("html_canon").each do |name, c|
    compare("html_canon/#{name}", c["form"], Canon.format_html(c["input"]))
  end
  html.fetch("html_equivalence").each do |name, c|
    c.fetch("results").each do |profile, expected|
      opts = { format: :html }
      opts[:match_profile] = profile.to_sym unless profile == "default"
      label = "html_equivalence/#{name}/#{profile}"
      if BOOLEAN_RESULTS.include?(expected)
        actual = begin
          Canon::Comparison.equivalent?(c["a"], c["b"], opts)
        rescue StandardError => e
          failures << "#{label}: raised #{e.class}: #{e.message}"
          next
        end
        compare(label, expected, actual)
      else
        expect_error(label) { Canon::Comparison.equivalent?(c["a"], c["b"], opts) }
      end
    end
  end
end


# Semantic tree diff corpus (moxml/canon-rs#19): one row per document
# pair with the operation stream, DiffNode fields, matching pair list
# and Ruby statistics the Rust runtime reproduces.
module SemanticProjection
  module_function

  def node_ref(node)
    return nil if node.nil?

    {
      "label" => node.label.to_s,
      "value" => node.value,
      "attributes" => node.attributes,
      "path" => node.xpath,
    }
  end

  def operation(op)
    out = { "type" => op.type.to_s }
    meta = op.metadata
    case op.type
    when :insert, :delete
      out["node"] = node_ref(meta[:node])
      out["parent"] = node_ref(meta[:parent]) unless meta[:parent].nil?
      out["position"] = meta[:position]
      out["path"] = meta[:path]
      out["content"] = meta[:content]
    when :update
      out["node1"] = node_ref(meta[:node1])
      out["node2"] = node_ref(meta[:node2])
      changes = meta[:changes].is_a?(Hash) ? meta[:changes] : {}
      mapped = {}
      if changes.key?(:label)
        mapped["label"] = {
          "old" => changes[:label][:old], "new" => changes[:label][:new]
        }
      end
      if changes.key?(:value)
        mapped["value"] = {
          "old" => changes[:value][:old], "new" => changes[:value][:new]
        }
      end
      if changes.key?(:attributes)
        mapped["attributes"] = {
          "old" => changes[:attributes][:old].transform_keys(&:to_s),
          "new" => changes[:attributes][:new].transform_keys(&:to_s),
        }
      end
      if changes.key?(:attribute_order)
        mapped["attribute_order"] = {
          "old" => changes[:attribute_order][:old],
          "new" => changes[:attribute_order][:new],
        }
      end
      out["changes"] = mapped
      out["path"] = meta[:path]
      out["old_content"] = meta[:old_content]
      out["new_content"] = meta[:new_content]
    when :move
      out["node1"] = node_ref(meta[:node1])
      out["node2"] = node_ref(meta[:node2])
      out["old_parent"] = node_ref(meta[:old_parent]) unless meta[:old_parent].nil?
      out["new_parent"] = node_ref(meta[:new_parent]) unless meta[:new_parent].nil?
      out["old_position"] = meta[:old_position] unless meta[:old_position].nil?
      out["new_position"] = meta[:new_position] unless meta[:new_position].nil?
      out["old_path"] = meta[:old_path]
      out["new_path"] = meta[:new_path]
    when :merge
      out["source_nodes"] = (meta[:source_nodes] || []).map { |n| node_ref(n) }
      out["target_node"] = node_ref(meta[:target_node]) unless meta[:target_node].nil?
      out["merged_from"] = meta[:merged_from] || []
    when :split
      out["source_node"] = node_ref(meta[:source_node]) unless meta[:source_node].nil?
      out["target_nodes"] = (meta[:target_nodes] || []).map { |n| node_ref(n) }
      out["split_into"] = meta[:split_into] || []
    when :upgrade, :downgrade
      out["node1"] = node_ref(meta[:node1])
      out["node2"] = node_ref(meta[:node2])
      out["from_depth"] = meta[:from_depth]
      out["to_depth"] = meta[:to_depth]
      out["promoted_by"] = meta[:promoted_by] if meta.key?(:promoted_by)
      out["demoted_by"] = meta[:demoted_by] if meta.key?(:demoted_by)
    end
    out
  end

  def project(result)
    stats = result.match_options[:tree_diff_statistics] || {}
    matching = result.match_options[:tree_diff_matching]
    matches = if matching
                matching.pairs.map do |a, b|
                  {
                    "a" => a.xpath, "b" => b.xpath,
                    "a_label" => a.label.to_s, "b_label" => b.label.to_s
                  }
                end.sort_by { |h| [h["a"], h["b"]] }
              else
                []
              end
    {
      "equivalent" => result.equivalent?,
      "operations" => result.operations.map { |op| operation(op) },
      "differences" => result.differences.map do |d|
        {
          "path" => d.path,
          "dimension" => d.dimension.to_s,
          "reason" => d.reason,
          "normative" => d.normative,
          "serialized_before" => d.serialized_before,
          "serialized_after" => d.serialized_after,
          "attributes_before" => d.attributes_before,
          "attributes_after" => d.attributes_after,
        }
      end,
      "statistics" => {
        "tree1_nodes" => stats[:tree1_nodes],
        "tree2_nodes" => stats[:tree2_nodes],
        "hash_matches" => stats[:hash_matches],
        "similarity_matches" => stats[:similarity_matches],
        "propagation_matches" => stats[:propagation_matches],
        "total_matches" => stats[:total_matches],
        "match_ratio_tree1" => stats[:match_ratio_tree1],
        "match_ratio_tree2" => stats[:match_ratio_tree2],
        "phases_executed" => (stats[:phases_executed] || []).map(&:to_s),
      },
      "matches" => matches,
    }
  end

  def run(c)
    opts = {
      verbose: true, diff_algorithm: :semantic,
      format: c.fetch("format").to_sym
    }
    profile = c["profile"]
    opts[:match_profile] = profile.to_sym if profile && profile != "default"
    match = c["match"]
    if match.is_a?(Hash) && !match.empty?
      opts[:match] = match.each_with_object({}) do |(key, value), acc|
        acc[key.to_sym] = value.is_a?(String) ? value.to_sym : value
      end
    end
    project(Canon::Comparison.equivalent?(c.fetch("a"), c.fetch("b"), opts))
  end
end

corpus.fetch("semantic_diff", {}).each do |name, c|
  actual = SemanticProjection.run(c)
  %w[equivalent operations differences statistics matches].each do |key|
    compare("semantic_diff/#{name}/#{key}", c[key], actual[key])
  end
end

# Deterministic CBOR (RFC 8949 Section 4.2.1) identity section. JSON
# has no byte strings, so `input_hex` and `canonical_hex` are lowercase
# hexadecimal; `digest` is the SHA-256 hex of the canonical bytes.
corpus.fetch("cbor_canonical", {}).each do |name, c|
  input = [c.fetch("input_hex")].pack("H*")
  canonical = Canon::Cbor.canonical_form(input)
  compare("cbor_canonical/#{name}", c.fetch("canonical_hex"),
          canonical.unpack1("H*"))
  compare("cbor_canonical/#{name} digest", c.fetch("digest"),
          Canon::Cbor.canonical_digest(input))
end

# RDFC-1.0 identity section: canonical N-Quads and its SHA-256 digest;
# error rows (the W3C poison-clique negative test) must be refused.
corpus.fetch("rdfc_canonical", {}).each do |name, c|
  input = c.fetch("input")
  if c.key?("error")
    expect_error("rdfc_canonical/#{name}") { Canon::Rdfc.canonicalize(input) }
    next
  end
  compare("rdfc_canonical/#{name}", c.fetch("canonical"),
          Canon::Rdfc.canonicalize(input))
  compare("rdfc_canonical/#{name} digest", c.fetch("digest"),
          Canon::Rdfc.canonical_digest(input))
end

# TOML identity section (moxml/canon#444): canonical TOML and its
# SHA-256 digest; error rows must be refused. Canon::Toml requires the
# teptris engine gem (not a gemspec dependency yet) and ships from the
# canon gem release that carries TOML support; the section is skipped
# with a notice when the released gem or the binding lacks it, so the
# gate stays honest until that release lands.
if !defined?(Canon::Toml) || !Canon::Toml.available?
  warn "cross-runtime identity: TOML section skipped " \
       "(Canon::Toml or the teptris engine is not available)"
elsif corpus.key?("toml_canonical")
  corpus.fetch("toml_canonical").each do |name, c|
    input = c.fetch("input")
    if c.key?("error")
      expect_error("toml_canonical/#{name}") { Canon::Toml.canonical_form(input) }
      next
    end
    compare("toml_canonical/#{name}", c.fetch("canonical"),
            Canon::Toml.canonical_form(input))
    compare("toml_canonical/#{name} digest", c.fetch("digest"),
            Canon::Toml.canonical_digest(input))
  end
end

if failures.empty?
  puts "cross-runtime identity: OK (Ruby canon reproduces the shared corpus)"
else
  warn "cross-runtime identity: #{failures.length} mismatch(es)"
  failures.each { |failure| warn "  #{failure}" }
  exit 1
end
