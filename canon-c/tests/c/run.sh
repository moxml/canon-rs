#!/usr/bin/env bash
# Build libcanon (vendored engines), compile the C smoke test against
# include/canon.h, link the shared library, and run it.
#
# Usage: canon-c/tests/c/run.sh [--no-build]
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
crate_dir="$(cd "${script_dir}/../.." && pwd)"
cd "${crate_dir}"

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
  cargo build --release --features vendored
fi

lib_dir="${crate_dir}/target/release"
out_dir="${crate_dir}/target/c-smoke"
mkdir -p "${out_dir}"

cc -std=c11 -Wall -Wextra -Werror -I "${crate_dir}/include" \
  "${script_dir}/smoke.c" \
  -L "${lib_dir}" -lcanon \
  -Wl,-rpath,"${lib_dir}" \
  -o "${out_dir}/smoke"

"${out_dir}/smoke"
