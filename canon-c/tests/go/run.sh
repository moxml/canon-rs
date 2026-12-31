#!/usr/bin/env bash
# Build libcanon (vendored engines), then compile and run the Go cgo smoke
# test against include/canon.h and the shared library.
#
# Usage: canon-c/tests/go/run.sh [--no-build]
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
crate_dir="$(cd "${script_dir}/../.." && pwd)"

build=1
for arg in "$@"; do
  case "${arg}" in
    --no-build) build=0 ;;
    *)
      echo "unknown argument: ${arg}" >&2
      exit 2
      ;;
  esac
done

if [ "${build}" -eq 1 ]; then
  (cd "${crate_dir}" && cargo build --release --features vendored)
fi

cd "${script_dir}"
go run .
