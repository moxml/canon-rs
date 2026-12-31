#!/usr/bin/env bash
# Smoke test a canon-wasi build (wasm32-wasip1) under wasmtime.
#
# Usage: canon-wasi/tests/smoke.sh <path/to/canon-wasi.wasm>
#
# WASMTIME overrides the runtime command (default: wasmtime). The
# deterministic expectations are the same conformance-corpus goldens the
# C ABI smoke test (canon-c/tests/c/smoke.c) asserts, so a passing run
# pins the WASI build to the corpus.
set -euo pipefail

wasm="${1:?usage: smoke.sh <path/to/canon-wasi.wasm>}"
wasm="$(cd "$(dirname "$wasm")" && pwd)/$(basename "$wasm")"
wasmtime="${WASMTIME:-wasmtime}"
tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# Runs the module with stdin from the caller and the temp directory
# preopened at the same guest path.
run_in_dir() {
  (cd "${tmpdir}" && "${wasmtime}" run --dir="${tmpdir}" "${wasm}" "$@")
}

# expect_output <label> <expected_stdout> <expected_exit> <args...>
expect_output() {
  local label="$1" expected="$2" expected_code="$3"
  shift 3
  local out rc
  set +e
  out="$(run_in_dir "$@" 2>/dev/null)"
  rc=$?
  set -e
  if [ "${rc}" -ne "${expected_code}" ]; then
    fail "${label}: expected exit ${expected_code}, got ${rc}"
  fi
  if [ "${out}" != "${expected}" ]; then
    fail "${label}: expected '${expected}', got '${out}'"
  fi
}

# expect_output_stdin <label> <input> <expected_stdout> <expected_exit> <args...>
expect_output_stdin() {
  local label="$1" input="$2" expected="$3" expected_code="$4"
  shift 4
  local out rc
  set +e
  out="$(printf '%s' "${input}" | run_in_dir "$@" 2>/dev/null)"
  rc=$?
  set -e
  if [ "${rc}" -ne "${expected_code}" ]; then
    fail "${label}: expected exit ${expected_code}, got ${rc}"
  fi
  if [ "${out}" != "${expected}" ]; then
    fail "${label}: expected '${expected}', got '${out}'"
  fi
}

# expect_contains <label> <needle> <stdout>
expect_contains() {
  local label="$1" needle="$2" text="$3"
  case "${text}" in
    *"${needle}"*) ;;
    *) fail "${label}: missing '${needle}' in '${text}'" ;;
  esac
}

# expect_error <label> <stdin> <needle> <args...>
expect_error() {
  local label="$1" input="$2" needle="$3"
  shift 3
  local err rc
  set +e
  err="$(printf '%s' "${input}" | run_in_dir "$@" 2>&1 >/dev/null)"
  rc=$?
  set -e
  if [ "${rc}" -ne 2 ]; then
    fail "${label}: expected exit 2, got ${rc}"
  fi
  expect_contains "${label}" "canon-wasi:" "${err}"
  expect_contains "${label}" "${needle}" "${err}"
}

printf '<r b="2" a="1"/>' > "${tmpdir}/attr.xml"
printf '<r a="1" b="2"/>' > "${tmpdir}/attr2.xml"
printf '{"b": 2, "a": [1, true, null]}' > "${tmpdir}/doc.json"
printf '{"b":2,"a":1}' > "${tmpdir}/a.json"
printf '{"a":1,"b":2}' > "${tmpdir}/b.json"
printf '{"key":"value1"}' > "${tmpdir}/first.json"
printf '{"key":"value2"}' > "${tmpdir}/second.json"
printf '<root><item>Test</item></root>' > "${tmpdir}/item.xml"
printf '<root><other>Test</other></root>' > "${tmpdir}/other.xml"

# -- canonicalize -----------------------------------------------------------
expect_output_stdin "xml canonical form (stdin)" '<r b="2" a="1"/>' \
  '<r a="1" b="2"></r>' 0 canonicalize xml -
expect_output "xml canonical form (file)" '<r a="1" b="2"></r>' 0 \
  canonicalize xml "${tmpdir}/attr.xml"
expect_output "json canonical form (file)" '{"a":[1,true,null],"b":2}' 0 \
  canonicalize json "${tmpdir}/doc.json"
expect_output_stdin "html canonical form (stdin)" '<p>hi</p>' \
  '<html><head></head><body><p>hi</p></body></html>' 0 canonicalize html -

# -- digest -----------------------------------------------------------------
expect_output_stdin "xml digest (stdin)" '<r b="2" a="1"/>' \
  'c26e858d13007de4510422bd23a80bd7fd6bababd661a242586896ab2fae7023' 0 digest xml -
expect_output "json digest (file)" \
  'd5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd' 0 \
  digest json "${tmpdir}/doc.json"
expect_output_stdin "html digest (stdin)" '<p>hi</p>' \
  '4e6536be746d833c4309428adae5fd624126ffd370b0fc3fff5d89dde87188cb' 0 digest html -

# -- equivalent -------------------------------------------------------------
expect_output "json reordered keys equivalent" 'true' 0 \
  equivalent json "${tmpdir}/a.json" "${tmpdir}/b.json"
expect_output "xml element diff not equivalent" 'false' 1 \
  equivalent xml "${tmpdir}/item.xml" "${tmpdir}/other.xml"
expect_output "xml reordered attributes equivalent" 'true' 0 \
  equivalent xml "${tmpdir}/attr.xml" "${tmpdir}/attr2.xml"
expect_output "xml strict rejects reordered attributes" 'false' 1 \
  equivalent --profile strict xml "${tmpdir}/attr.xml" "${tmpdir}/attr2.xml"

# -- diff -------------------------------------------------------------------
set +e
diff_out="$(run_in_dir diff json "${tmpdir}/first.json" "${tmpdir}/second.json" 2>/dev/null)"
diff_rc=$?
set -e
if [ "${diff_rc}" -ne 0 ]; then
  fail "json diff: expected exit 0, got ${diff_rc}"
fi
expect_contains "json diff" '"equivalent":false' "${diff_out}"
expect_contains "json diff" '"format":"json"' "${diff_out}"
expect_contains "json diff" '"profile":"default"' "${diff_out}"
expect_contains "json diff" '"path":"key"' "${diff_out}"
expect_contains "json diff" '"code":"unequal_primitives"' "${diff_out}"
expect_contains "json diff" '"value_a":"value1"' "${diff_out}"
expect_contains "json diff" '"value_b":"value2"' "${diff_out}"
expect_contains "json diff" '"normative":true' "${diff_out}"

# -- refusals ---------------------------------------------------------------
expect_error "malformed xml" '<r>' 'XML parse error' canonicalize xml -
expect_error "unknown format" 'x' 'Unsupported format' canonicalize toml -
expect_error "yaml refused in wasm32" 'a: 1' 'yaml is not available' digest yaml -
expect_error "unknown command" '' 'unknown command' frobnicate
expect_error "unknown profile" '{}' 'unknown profile' equivalent --profile nope json - -

# -- version ----------------------------------------------------------------
set +e
version_out="$(run_in_dir version 2>/dev/null)"
version_rc=$?
set -e
if [ "${version_rc}" -ne 0 ]; then
  fail "version: expected exit 0, got ${version_rc}"
fi
expect_contains "version" 'canon-wasi ' "${version_out}"

if [ "${failures}" -gt 0 ]; then
  echo "${failures} WASI smoke check(s) failed" >&2
  exit 1
fi
echo "canon-wasi smoke: OK"
