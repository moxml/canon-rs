#!/usr/bin/env bash
# Shared JDK tool discovery for the Java binding scripts.

jdk_tool_probe() {
  local tool="$1" candidate="$2"
  case "${tool}" in
    jar) "${candidate}" --version >/dev/null 2>&1 ;;
    *) "${candidate}" -version >/dev/null 2>&1 ;;
  esac
}

find_jdk_tool() {
  local tool="$1"
  local candidate
  local java_home="${JAVA_HOME:-}"
  if [ -n "${java_home}" ] && command -v cygpath >/dev/null 2>&1; then
    java_home="$(cygpath -u "${java_home}" 2>/dev/null || printf '%s' "${java_home}")"
  fi
  if [ -n "${java_home}" ] && [ -x "${java_home}/bin/${tool}" ] \
    && jdk_tool_probe "${tool}" "${java_home}/bin/${tool}"; then
    printf '%s\n' "${java_home}/bin/${tool}"
    return 0
  fi
  # Standard JDK installs come before PATH: macOS ships /usr/bin/{java,javac,jar}
  # stubs that fail unless a system JDK is installed.
  for candidate in \
    /opt/homebrew/opt/openjdk/bin/${tool} \
    /usr/local/opt/openjdk/bin/${tool} \
    /opt/homebrew/opt/openjdk@22/bin/${tool} \
    /opt/homebrew/opt/openjdk@25/bin/${tool} \
    /usr/lib/jvm/default-java/bin/${tool}; do
    if [ -x "${candidate}" ] && jdk_tool_probe "${tool}" "${candidate}"; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  if candidate="$(command -v "${tool}" 2>/dev/null)" \
    && jdk_tool_probe "${tool}" "${candidate}"; then
    printf '%s\n' "${candidate}"
    return 0
  fi
  return 1
}

require_jdk_tool() {
  local tool="$1"
  local found
  if ! found="$(find_jdk_tool "${tool}")"; then
    echo "error: ${tool} not found; install JDK 22+ or set JAVA_HOME" >&2
    exit 1
  fi
  printf '%s\n' "${found}"
}

canon_c_version() {
  local repo_root="$1"
  local version=""
  if [ -f "${repo_root}/canon-c/Cargo.toml" ]; then
    version="$(sed -n 's/^version = "\(.*\)"/\1/p' "${repo_root}/canon-c/Cargo.toml" | head -1)"
  fi
  printf '%s\n' "${version:-0.1.13}"
}
