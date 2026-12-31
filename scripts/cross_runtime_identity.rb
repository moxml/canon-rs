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

if failures.empty?
  puts "cross-runtime identity: OK (Ruby canon reproduces the shared corpus)"
else
  warn "cross-runtime identity: #{failures.length} mismatch(es)"
  failures.each { |failure| warn "  #{failure}" }
  exit 1
end
