#!/usr/bin/env ruby
# frozen_string_literal: true

# Same-run field-board competitor baselines for the canon-rs bench harness.
#
# Usage: ruby scripts/field_board_competitors.rb <lane> <document-path>
#
# Lanes: nokogiri-c14n (libxml2 C14N 1.1 via Nokogiri, the expression the
# canon field board runs for xml/c14n) and nokogiri-digest (the canonical
# bytes hashed with OpenSSL SHA-256, the field board's digest baseline).
# Every lane is timed with process CPU time, best of consecutive samples,
# matching the Rust harness's CLOCK_PROCESS_CPUTIME_ID methodology.
#
# Prints one tab-separated line: lane, best_ms, output_bytes, check.
# Exits 3 when nokogiri is not installed.

require "digest"
require "openssl"

MIN_SAMPLES = 3
MAX_SAMPLES = 9
BUDGET_SECONDS = 1.2

def best_cpu_seconds
  yield # warm-up
  best = nil
  total = 0.0
  samples = 0
  while samples < MAX_SAMPLES && (samples < MIN_SAMPLES || total < BUDGET_SECONDS)
    start = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    yield
    elapsed = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - start
    best = best.nil? ? elapsed : [best, elapsed].min
    total += elapsed
    samples += 1
  end
  best
end

def nokogiri_c14n(xml)
  doc = Nokogiri::XML(xml, &:noblanks)
  doc.canonicalize(Nokogiri::XML::XML_C14N_1_1, nil, false)
end

lane, path = ARGV
abort "usage: field_board_competitors.rb <lane> <document-path>" unless lane && path

begin
  require "nokogiri"
rescue LoadError => e
  warn e.message
  exit 3
end

xml = File.read(path)
run =
  case lane
  when "nokogiri-c14n"
    -> { nokogiri_c14n(xml).b }
  when "nokogiri-digest"
    -> { OpenSSL::Digest.new("SHA256").hexdigest(nokogiri_c14n(xml)).b }
  else
    abort "unknown lane: #{lane}"
  end

output = run.call
best = best_cpu_seconds { run.call }
check = Digest::SHA256.hexdigest(output)[0, 16]
puts "#{lane}\t#{format('%.6f', best * 1000)}\t#{output.bytesize}\t#{check}"
