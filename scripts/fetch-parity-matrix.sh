#!/usr/bin/env bash
# Fetch the generated cross-runtime parity matrix from moxml/conformance
# (registry/parity-matrix.json + registry/versions.json, moxml/conformance#3)
# at the pinned CONFORMANCE_REF with a sha256 pin.
#
# The generated manifest lands in tests/fixtures/parity_matrix.json
# (gitignored); the hand-maintained copy is gone and must not be committed
# again. The canonical pin values are listed in moxml/conformance
# dist/pins.json.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
CONFORMANCE_REF="${CONFORMANCE_REF:-e4b9895e5ff141adb0cdfefe66f39f139f126d13}"
PARITY_MATRIX_SHA256="${PARITY_MATRIX_SHA256:-b4816705c552bdd366a6559885b25c30d32ee8869f42dad1aefe8b2375d78e60}"
target="$here/tests/fixtures/parity_matrix.json"
pin="$here/tests/fixtures/.pin-parity_matrix.json"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

if [ -f "$pin" ] && [ "$(cat "$pin")" = "$CONFORMANCE_REF" ] && [ -f "$target" ]; then
  exit 0
fi

mkdir -p "$here/tests/fixtures"
tmp="$(mktemp)"
curl -fsSL --retry 8 --retry-delay 5 --retry-all-errors --connect-timeout 20 -o "$tmp" \
  "https://raw.githubusercontent.com/moxml/conformance/${CONFORMANCE_REF}/dist/parity-matrix.json"
actual="$(sha256_of "$tmp")"
if [ "$actual" != "$PARITY_MATRIX_SHA256" ]; then
  echo "checksum mismatch for parity-matrix.json: expected ${PARITY_MATRIX_SHA256}, got ${actual}" >&2
  rm -f "$tmp"
  exit 1
fi
mv "$tmp" "$target"
printf '%s\n' "$CONFORMANCE_REF" > "$pin"
echo "tests/fixtures/parity_matrix.json fetched from moxml/conformance at $CONFORMANCE_REF"
