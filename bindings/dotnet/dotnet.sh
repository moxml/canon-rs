#!/usr/bin/env bash
# Shared dotnet tool discovery and version helpers for the .NET binding scripts.

find_dotnet() {
  local candidate
  if [ -n "${DOTNET:-}" ] && [ -x "${DOTNET}" ] && "${DOTNET}" --version >/dev/null 2>&1; then
    printf '%s\n' "${DOTNET}"
    return 0
  fi
  if candidate="$(command -v dotnet 2>/dev/null)" \
    && [ -x "${candidate}" ] && "${candidate}" --version >/dev/null 2>&1; then
    printf '%s\n' "${candidate}"
    return 0
  fi
  for candidate in "${HOME}/.dotnet/dotnet" /usr/local/share/dotnet/dotnet /usr/share/dotnet/dotnet; do
    if [ -x "${candidate}" ] && "${candidate}" --version >/dev/null 2>&1; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  return 1
}

require_dotnet() {
  local found
  if ! found="$(find_dotnet)"; then
    echo "error: dotnet SDK not found; install .NET 8+ or set DOTNET=/path/to/dotnet" >&2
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

dotnet_env() {
  export DOTNET_CLI_TELEMETRY_OPTOUT=1
  export DOTNET_NOLOGO=1
  export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
}
