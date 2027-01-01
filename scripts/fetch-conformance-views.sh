#!/usr/bin/env bash
# Fetch the legacy conformance ledger views (tests/fixtures/conformance.json
# and tests/fixtures/html_conformance.json) and the W3C C14N example
# fixtures (tests/fixtures/c14n/) derived from the pinned moxml/conformance
# corpus (moxml/conformance#2).
#
# The corpus is the single source of truth: tools/export_legacy_views.py
# reconstructs the legacy JSON views and c14n fixtures from the manifests
# and vectors at CONFORMANCE_REF, and the resulting views are verified
# against pinned SHA-256 digests. All outputs are gitignored; the
# hand-maintained copies are gone and must not be committed again.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
CONFORMANCE_REF="${CONFORMANCE_REF:-e4b9895e5ff141adb0cdfefe66f39f139f126d13}"
LEGACY_CONFORMANCE_SHA256="${LEGACY_CONFORMANCE_SHA256:-c896ebe436c8cc17cd4247679e685764b36c4883cf3308347359cb777d47a0ca}"
LEGACY_HTML_SHA256="${LEGACY_HTML_SHA256:-c5c9e4dd6f50a02f7367e02e168cfa5e3bdc7ccc82bc26db821e0e761c1f63bf}"
fixtures="$here/tests/fixtures"
pin="$fixtures/.pin-legacy-views.json"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

if [ -f "$pin" ] && [ "$(cat "$pin")" = "$CONFORMANCE_REF" ] \
  && [ -f "$fixtures/conformance.json" ] \
  && [ -f "$fixtures/html_conformance.json" ] \
  && [ -f "$fixtures/c14n/example-3.3-start-end-tags.input.xml" ] \
  && [ -f "$fixtures/c14n/example-3.3-start-end-tags.canonical.xml" ]; then
  exit 0
fi

mkdir -p "$fixtures"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/corpus"
curl -fsSL --retry 8 --retry-delay 5 --retry-all-errors --connect-timeout 20 \
  -o "$tmpdir/corpus.tar.gz" \
  "https://github.com/moxml/conformance/archive/${CONFORMANCE_REF}.tar.gz"
tar -xzf "$tmpdir/corpus.tar.gz" -C "$tmpdir/corpus" --strip-components=1
python3 "$tmpdir/corpus/tools/export_legacy_views.py" \
  --corpus "$tmpdir/corpus" --out-dir "$fixtures" --c14n-dir "$fixtures/c14n"
actual="$(sha256_of "$fixtures/conformance.json")"
if [ "$actual" != "$LEGACY_CONFORMANCE_SHA256" ]; then
  echo "checksum mismatch for conformance.json: expected ${LEGACY_CONFORMANCE_SHA256}, got ${actual}" >&2
  exit 1
fi
actual="$(sha256_of "$fixtures/html_conformance.json")"
if [ "$actual" != "$LEGACY_HTML_SHA256" ]; then
  echo "checksum mismatch for html_conformance.json: expected ${LEGACY_HTML_SHA256}, got ${actual}" >&2
  exit 1
fi
printf '%s\n' "$CONFORMANCE_REF" > "$pin"
echo "tests/fixtures/{conformance,html_conformance}.json and c14n/ derived from moxml/conformance at $CONFORMANCE_REF"
