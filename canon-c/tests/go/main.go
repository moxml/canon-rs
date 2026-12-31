// Go cgo smoke test for the canon C ABI (include/canon.h + libcanon).
//
// The deterministic expectations below are the same conformance-corpus
// goldens the C smoke program (tests/c/smoke.c) asserts, so a passing run
// pins the cgo binding path to the shared conformance corpus:
//
//	canonical form/digest  xml attribute-order, json-jcs, html-simple
//	equivalence            json key order, xml element diff, xml strict
//	diff                   json_diffs/value
//	error surface          parse, unsupported format/profile, NULL inputs
//
// Build and run via tests/go/run.sh (builds canon-c with --features
// vendored, then `go run .` with cgo linking the shared library).
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: -L${SRCDIR}/../../target/release -lcanon -Wl,-rpath,${SRCDIR}/../../target/release
#include "canon.h"
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"os"
	"strings"
	"unsafe"
)

var failures int

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL "+format+"\n", args...)
	failures++
}

func check(condition bool, format string, args ...any) {
	if !condition {
		fail(format, args...)
	}
}

// cstr allocates a NUL-terminated copy of text and returns it with its
// byte length (the explicit length the ABI takes). The caller frees it.
func cstr(text string) (*C.char, C.size_t) {
	return C.CString(text), C.size_t(len(text))
}

// resultText checks an OK canon_result, reads its payload and frees the
// handle. It reports a failure and returns false on any status other
// than CANON_OK.
func resultText(result *C.canon_result, label string) (string, bool) {
	if result == nil {
		fail("%s: NULL result", label)
		return "", false
	}
	defer C.canon_result_free(result)
	status := C.canon_result_status(result)
	var length C.size_t
	data := C.canon_result_data(result, &length)
	if status != C.CANON_OK {
		fail("%s: expected CANON_OK, got status %d: %s", label, int(status),
			C.GoStringN(data, C.int(length)))
		return "", false
	}
	if data == nil {
		fail("%s: NULL payload", label)
		return "", false
	}
	if C.canon_result_len(result) != length {
		fail("%s: canon_result_len disagrees with out_len", label)
	}
	if *(*byte)(unsafe.Add(unsafe.Pointer(data), uintptr(length))) != 0 {
		fail("%s: payload is not NUL-terminated at len", label)
	}
	return C.GoStringN(data, C.int(length)), true
}

// errorResult checks that result carries the expected status and a
// non-empty NUL-terminated message, then frees the handle.
func errorResult(result *C.canon_result, expected C.canon_status, label string) {
	if result == nil {
		fail("%s: NULL result", label)
		return
	}
	defer C.canon_result_free(result)
	status := C.canon_result_status(result)
	if status != expected {
		var length C.size_t
		data := C.canon_result_data(result, &length)
		fail("%s: expected status %d, got %d (%s)", label, int(expected),
			int(status), C.GoStringN(data, C.int(length)))
	}
	var length C.size_t
	data := C.canon_result_data(result, &length)
	if data == nil || length == 0 {
		fail("%s: error result carries no message", label)
	} else if C.canon_result_len(result) != length {
		fail("%s: error message length contract broken", label)
	}
}

func expectEqual(got, expected, label string) {
	if got != expected {
		fail("%s: expected %q, got %q", label, expected, got)
	}
}

func expectContains(text string, needles []string, label string) {
	for _, needle := range needles {
		if !strings.Contains(text, needle) {
			fail("%s: missing %q in %q", label, needle, text)
		}
	}
}

func canonicalForm(format, input, label string) string {
	cf := C.CString(format)
	defer C.free(unsafe.Pointer(cf))
	ci, n := cstr(input)
	defer C.free(unsafe.Pointer(ci))
	text, ok := resultText(C.canon_canonical_form(cf, ci, n), label)
	if !ok {
		return ""
	}
	return text
}

func canonicalDigest(format, input, label string) string {
	cf := C.CString(format)
	defer C.free(unsafe.Pointer(cf))
	ci, n := cstr(input)
	defer C.free(unsafe.Pointer(ci))
	text, ok := resultText(C.canon_canonical_digest(cf, ci, n), label)
	if !ok {
		return ""
	}
	return text
}

func equivalent(format, first, second, profile string) (C.canon_status, C.int) {
	cf := C.CString(format)
	defer C.free(unsafe.Pointer(cf))
	c1, n1 := cstr(first)
	defer C.free(unsafe.Pointer(c1))
	c2, n2 := cstr(second)
	defer C.free(unsafe.Pointer(c2))
	var prof *C.char
	if profile != "" {
		prof = C.CString(profile)
		defer C.free(unsafe.Pointer(prof))
	}
	equal := C.int(-1)
	status := C.canon_equivalent(cf, c1, n1, c2, n2, prof, &equal)
	return status, equal
}

func lastError() string {
	text := C.canon_last_error()
	if text == nil {
		return ""
	}
	defer C.canon_string_free(text)
	return C.GoString(text)
}

func main() {
	check(C.canon_abi_version() == C.CANON_ABI_VERSION,
		"ABI mismatch: header %d, library %d", int(C.CANON_ABI_VERSION),
		int(C.canon_abi_version()))
	check(C.canon_version() != nil && C.GoString(C.canon_version()) != "",
		"canon_version() is empty")
	check(C.canon_last_error() == nil, "last-error slot is not empty at start")

	// -- canonical form and digest -----------------------------------------
	xmlIn := `<r b="2" a="1"/>`
	expectEqual(canonicalForm("xml", xmlIn, "xml canonical form"),
		`<r a="1" b="2"></r>`, "xml canonical form")
	expectEqual(canonicalDigest("xml", xmlIn, "xml canonical digest"),
		"c26e858d13007de4510422bd23a80bd7fd6bababd661a242586896ab2fae7023",
		"xml canonical digest")

	jsonIn := `{"b": 2, "a": [1, true, null]}`
	expectEqual(canonicalForm("json", jsonIn, "json canonical form"),
		`{"a":[1,true,null],"b":2}`, "json canonical form")
	expectEqual(canonicalDigest("json", jsonIn, "json canonical digest"),
		"d5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd",
		"json canonical digest")

	htmlIn := `<p>hi</p>`
	expectEqual(canonicalForm("html", htmlIn, "html canonical form"),
		`<html><head></head><body><p>hi</p></body></html>`, "html canonical form")
	expectEqual(canonicalDigest("html", htmlIn, "html canonical digest"),
		"4e6536be746d833c4309428adae5fd624126ffd370b0fc3fff5d89dde87188cb",
		"html canonical digest")

	// -- equivalence --------------------------------------------------------
	status, equal := equivalent("json", `{"b":2,"a":1}`, `{"a":1,"b":2}`, "")
	check(status == C.CANON_OK && equal == 1, "json reordered keys equivalent")
	status, equal = equivalent("xml", "<root><item>Test</item></root>",
		"<root><other>Test</other></root>", "")
	check(status == C.CANON_OK && equal == 0, "xml element diff not equivalent")
	status, equal = equivalent("xml", xmlIn, `<r a="1" b="2"/>`, "")
	check(status == C.CANON_OK && equal == 1, "xml attribute order equivalent")
	status, equal = equivalent("xml", xmlIn, `<r a="1" b="2"/>`, "strict")
	check(status == C.CANON_OK && equal == 0, "xml strict rejects reordered attributes")

	// -- structured diff (JSON text) ---------------------------------------
	{
		first := C.CString(`{"key":"value1"}`)
		defer C.free(unsafe.Pointer(first))
		second := C.CString(`{"key":"value2"}`)
		defer C.free(unsafe.Pointer(second))
		cf := C.CString("json")
		defer C.free(unsafe.Pointer(cf))
		diff, ok := resultText(C.canon_diff(cf, first, C.size_t(len(`{"key":"value1"}`)),
			second, C.size_t(len(`{"key":"value2"}`)), nil), "json diff")
		if ok {
			expectContains(diff, []string{
				`"equivalent":false`,
				`"format":"json"`,
				`"profile":"default"`,
				`"path":"key"`,
				`"code":"unequal_primitives"`,
				`"value_a":"value1"`,
				`"value_b":"value2"`,
				`"normative":true`,
			}, "json diff")
		}
		same, ok := resultText(C.canon_diff(cf, first, C.size_t(len(`{"key":"value1"}`)),
			first, C.size_t(len(`{"key":"value1"}`)), nil), "json diff equivalent")
		if ok {
			expectContains(same, []string{
				`"differences":[]`,
				`"equivalent":true`,
				`"summary":"Equivalent"`,
			}, "json diff equivalent")
		}
	}

	// -- error paths and last-error lifecycle ------------------------------
	{
		bad := C.CString("<r>")
		defer C.free(unsafe.Pointer(bad))
		cf := C.CString("xml")
		defer C.free(unsafe.Pointer(cf))
		errorResult(C.canon_canonical_form(cf, bad, 3), C.CANON_ERROR_PARSE,
			"malformed xml")
		check(strings.Contains(lastError(), "XML parse error"),
			"malformed xml last-error message")

		expectEqual(canonicalForm("xml", "<r/>", "xml empty element"),
			"<r></r>", "xml empty element")
		check(C.canon_last_error() == nil, "successful call clears the last error")

		unsupported := C.CString("toml")
		defer C.free(unsafe.Pointer(unsupported))
		x := C.CString("x")
		defer C.free(unsafe.Pointer(x))
		errorResult(C.canon_canonical_form(unsupported, x, 1),
			C.CANON_ERROR_UNSUPPORTED, "unsupported format")
		check(strings.Contains(lastError(), "Unsupported format"),
			"unsupported format last-error message")

		status, equal = equivalent("json", "{}", "{}", "nope")
		check(status == C.CANON_ERROR_UNSUPPORTED && equal == -1,
			"unknown profile -> CANON_ERROR_UNSUPPORTED")
		check(strings.Contains(lastError(), "unknown profile"),
			"unknown profile last-error message")

		errorResult(C.canon_canonical_form(nil, x, 2),
			C.CANON_ERROR_INVALID_ARGUMENT, "null format")
		errorResult(C.canon_canonical_form(cf, nil, 5),
			C.CANON_ERROR_INVALID_ARGUMENT, "null input with non-zero length")
		errorResult(C.canon_canonical_form(cf, nil, 0),
			C.CANON_ERROR_PARSE, "empty xml document")
	}

	if failures > 0 {
		fmt.Fprintf(os.Stderr, "%d Go cgo smoke check(s) failed\n", failures)
		os.Exit(1)
	}
	fmt.Println("canon-c Go cgo smoke: OK")
}
