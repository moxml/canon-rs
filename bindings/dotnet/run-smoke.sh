#!/usr/bin/env bash
# Build the .NET binding and run its smoke test against libcanon.
#
# Usage:
#   bindings/dotnet/run-smoke.sh [--library FILE] [--library-dir DIR] [--no-build-canon-c]
#
# libcanon resolution:
#   --library FILE       explicit shared library file
#   --library-dir DIR    directory containing libcanon.so / libcanon.dylib / canon.dll
#   (default)            canon-c/target/release, built with
#                        `cargo build --release --features vendored` when missing
#                        (pass --no-build-canon-c to fail instead of building)
#
# On macOS the build sets CARGO_PROFILE_RELEASE_STRIP=none: stripping the
# release binary triggers rust-lang/rust#157750 misaligned LINKEDIT on
# macOS 27 + Rust 1.95.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
# shellcheck source=dotnet.sh
source "${script_dir}/dotnet.sh"

library_file=""
library_dir=""
build_canon_c=1
while [ $# -gt 0 ]; do
  case "$1" in
    --library)
      library_file="$2"
      shift 2
      ;;
    --library-dir)
      library_dir="$2"
      shift 2
      ;;
    --no-build-canon-c)
      build_canon_c=0
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

host_os="$(uname -s)"
case "${host_os}" in
  Darwin) library_name="libcanon.dylib" ;;
  MINGW* | MSYS* | CYGWIN*) library_name="canon.dll" ;;
  *) library_name="libcanon.so" ;;
esac

if [ -z "${library_file}" ]; then
  if [ -z "${library_dir}" ]; then
    library_dir="${repo_root}/canon-c/target/release"
  fi
  candidate="${library_dir}/${library_name}"
  if [ ! -f "${candidate}" ] && [ "${build_canon_c}" -eq 1 ]; then
    echo "building canon-c (vendored engines) into ${library_dir}..."
    (cd "${repo_root}/canon-c" && CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --features vendored)
  fi
  if [ ! -f "${candidate}" ]; then
    echo "error: ${candidate} not found; pass --library FILE or --library-dir DIR" >&2
    exit 1
  fi
  library_file="${candidate}"
fi
if [ ! -f "${library_file}" ]; then
  echo "error: ${library_file} not found" >&2
  exit 1
fi
# Resolve the library path before changing directory for the smoke run.
library_file="$(cd "$(dirname "${library_file}")" && pwd)/$(basename "${library_file}")"

case "${host_os}" in
  MINGW* | MSYS* | CYGWIN*) library_native="$(cygpath -w "${library_file}")" ;;
  *) library_native="${library_file}" ;;
esac

dotnet="$(require_dotnet)"
dotnet_env
export CANON_LIBRARY="${library_native}"

cd "${script_dir}"
"${dotnet}" run \
  --project smoke/Moxml.Canon.Smoke/Moxml.Canon.Smoke.csproj \
  -c Release
