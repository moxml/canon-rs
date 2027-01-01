#!/usr/bin/env bash
# Build the Java binding and run its smoke test against libcanon.
#
# Usage:
#   bindings/java/run-smoke.sh [--library FILE] [--library-dir DIR] [--no-build-canon-c]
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
# shellcheck source=jdk.sh
source "${script_dir}/jdk.sh"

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

javac="$(require_jdk_tool javac)"
java="$(require_jdk_tool java)"

"${script_dir}/build.sh"

# Run from the binding directory with relative paths so the same script works
# under Git Bash on Windows (JVM tools there do not understand MSYS paths in
# @argfiles or -cp).
cd "${script_dir}"
mkdir -p build/smoke-classes
smoke_sources="build/smoke-sources.txt"
find src/smoke/java -name '*.java' | sort > "${smoke_sources}"

"${javac}" --release 22 -encoding UTF-8 -Xlint:all -Werror \
  -cp build/classes -d build/smoke-classes @"${smoke_sources}"

case "${host_os}" in
  MINGW* | MSYS* | CYGWIN*)
    library_native="$(cygpath -m "${library_file}")"
    cp_sep=';'
    ;;
  *)
    library_native="${library_file}"
    cp_sep=':'
    ;;
esac

"${java}" --enable-native-access=ALL-UNNAMED \
  -Dcanon.library.path="${library_native}" \
  -cp "build/classes${cp_sep}build/smoke-classes" \
  org.moxml.canon.smoke.Smoke
