#!/usr/bin/env bash
# Build the canon Java binding jar (org.moxml.canon) with plain javac + jar.
#
# Usage: bindings/java/build.sh [--version X.Y.Z]
#
# Requires JDK 22+ (Foreign Function & Memory API, final in JDK 22).
# The jar version defaults to the canon-c crate version in canon-c/Cargo.toml.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
# shellcheck source=jdk.sh
source "${script_dir}/jdk.sh"

version=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      version="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done
if [ -z "${version}" ]; then
  version="$(canon_c_version "${repo_root}")"
fi

javac="$(require_jdk_tool javac)"
jar="$(require_jdk_tool jar)"

# Run from the binding directory with relative paths so the same script works
# under Git Bash on Windows (JVM tools there do not understand MSYS paths in
# @argfiles or -cp).
cd "${script_dir}"
mkdir -p build/classes

sources_file="build/sources.txt"
find src/main/java -name '*.java' | sort > "${sources_file}"

"${javac}" --release 22 -encoding UTF-8 -Xlint:all -Werror \
  -d build/classes @"${sources_file}"

manifest="build/MANIFEST.MF"
{
  printf 'Manifest-Version: 1.0\n'
  printf 'Implementation-Title: org.moxml.canon\n'
  printf 'Implementation-Version: %s\n' "${version}"
  printf 'Automatic-Module-Name: org.moxml.canon\n'
} > "${manifest}"

jar_file="build/canon-java-${version}.jar"
"${jar}" --create --file "${jar_file}" --manifest "${manifest}" \
  -C build/classes .

echo "built ${script_dir}/${jar_file}"
