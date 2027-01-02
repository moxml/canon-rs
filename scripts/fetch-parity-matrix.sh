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
CONFORMANCE_REF="${CONFORMANCE_REF:-c260220490df450f05d5379a3f0995c0564f5fd5}"
PARITY_MATRIX_SHA256="${PARITY_MATRIX_SHA256:-5988ca13c9d219912c77bebe9fe11c64f931f2a86a83cf0c857402dfcfaa2659}"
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
