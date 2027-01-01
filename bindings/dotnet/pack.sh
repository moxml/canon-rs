#!/usr/bin/env bash
# Pack the Moxml.Canon NuGet package (library + per-platform native libcanon)
# into bindings/dotnet/build/nupkg.
#
# Usage:
#   bindings/dotnet/pack.sh [--version X.Y.Z] [--no-natives] [--canon-c-version V]
#
# By default the three released canon-c archives for canon-c version V
# (default: canon-c/Cargo.toml) are downloaded and staged under the NuGet
# runtimes/<rid>/native layout:
#   runtimes/linux-x64/native/libcanon.so
#   runtimes/osx-arm64/native/libcanon.dylib
#   runtimes/win-x64/native/canon.dll
# Pass --no-natives for a managed-only package that relies on a
# system-provided libcanon (CANON_LIBRARY or the application directory).
#
# Publishing to NuGet requires owner authorization; this script never pushes.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
# shellcheck source=dotnet.sh
source "${script_dir}/dotnet.sh"

version=""
package_version=""
with_natives=1
while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      package_version="$2"
      shift 2
      ;;
    --canon-c-version)
      version="$2"
      shift 2
      ;;
    --no-natives)
      with_natives=0
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done
canon_c_version="${version:-$(canon_c_version "${repo_root}")}"
package_version="${package_version:-${canon_c_version}}"

dotnet="$(require_dotnet)"
dotnet_env

build_dir="${script_dir}/build"
mkdir -p "${build_dir}"
releases_base="https://github.com/moxml/canon-rs/releases/download/v${canon_c_version}"
pack_args=(-c Release -o "${build_dir}/nupkg" -p:Version="${package_version}")

if [ "${with_natives}" -eq 1 ]; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required to download canon-c archives; pass --no-natives to skip" >&2
    exit 1
  fi
  if ! command -v unzip >/dev/null 2>&1; then
    echo "error: unzip is required to extract the Windows canon-c zip; pass --no-natives to skip" >&2
    exit 1
  fi
  stage="${build_dir}/native-stage"
  mkdir -p \
    "${stage}/linux-x64/native" \
    "${stage}/osx-arm64/native" \
    "${stage}/win-x64/native"

  extract_dir="$(mktemp -d "${build_dir}/extract.XXXXXX")"

  linux_archive="${build_dir}/canon-c-${canon_c_version}-x86_64-unknown-linux-gnu.tar.gz"
  curl -fsSL -o "${linux_archive}" \
    "${releases_base}/canon-c-${canon_c_version}-x86_64-unknown-linux-gnu.tar.gz"
  tar -xzf "${linux_archive}" -C "${extract_dir}" ./libcanon.so
  cp "${extract_dir}/libcanon.so" "${stage}/linux-x64/native/libcanon.so"

  macos_archive="${build_dir}/canon-c-${canon_c_version}-aarch64-apple-darwin.tar.gz"
  curl -fsSL -o "${macos_archive}" \
    "${releases_base}/canon-c-${canon_c_version}-aarch64-apple-darwin.tar.gz"
  tar -xzf "${macos_archive}" -C "${extract_dir}" ./libcanon.dylib
  cp "${extract_dir}/libcanon.dylib" "${stage}/osx-arm64/native/libcanon.dylib"

  windows_archive="${build_dir}/canon-c-${canon_c_version}-x86_64-pc-windows-msvc.zip"
  curl -fsSL -o "${windows_archive}" \
    "${releases_base}/canon-c-${canon_c_version}-x86_64-pc-windows-msvc.zip"
  unzip -o -q "${windows_archive}" canon.dll -d "${extract_dir}"
  cp "${extract_dir}/canon.dll" "${stage}/win-x64/native/canon.dll"

  pack_args+=(-p:CanonRuntimesDir="${stage}")
fi

echo "packing Moxml.Canon ${package_version} (canon-c ${canon_c_version})..."
"${dotnet}" pack "${script_dir}/src/Moxml.Canon/Moxml.Canon.csproj" "${pack_args[@]}"

echo "packed:"
ls -l "${build_dir}/nupkg"
