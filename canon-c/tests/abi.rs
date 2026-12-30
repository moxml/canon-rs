//! Rust-side coverage of the C ABI entry points: status codes, memory
//! ownership, last-error lifecycle, thread isolation and the JSON shapes.
//! The consumer-facing gate is the C smoke program in `tests/c/smoke.c`,
//! compiled against `include/canon.h` and linked to the shared library.

use std::ffi::{c_int, CStr, CString};
use std::ptr;

use canon::{
    canon_abi_version, canon_canonical_bytes, canon_canonical_digest, canon_canonical_form,
    canon_diff, canon_equivalent, canon_jcs_canonicalize, canon_last_error, canon_merge,
    canon_merge_generate, canon_merge_patch, canon_patch_apply, canon_patch_generate,
    canon_result_data, canon_result_free, canon_result_len, canon_result_status,
    canon_ruby_canonical_digest, canon_ruby_canonical_form, canon_string_free, canon_version,
    CanonResult, CanonStatus, ABI_VERSION,
};

fn cstr(text: &str) -> CString {
    CString::new(text).expect("test string contains no NUL")
}

fn ptr_of(text: &str) -> *const std::ffi::c_char {
    text.as_ptr().cast()
}

fn result_text(result: *mut CanonResult) -> String {
    assert!(!result.is_null(), "result handle is NULL");
    assert_eq!(canon_result_status(result), CanonStatus::Ok);
    let mut len = 0usize;
    let data = canon_result_data(result, &mut len);
    assert!(!data.is_null());
    assert_eq!(canon_result_len(result), len);
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) };
    let text = String::from_utf8(bytes.to_vec()).expect("payload is UTF-8");
    let terminator = unsafe { *data.add(len) };
    assert_eq!(terminator, 0, "payload is NUL-terminated at len");
    canon_result_free(result);
    text
}

fn result_error(result: *mut CanonResult) -> (CanonStatus, String) {
    assert!(!result.is_null(), "result handle is NULL");
    let status = canon_result_status(result);
    assert_ne!(status, CanonStatus::Ok);
    let mut len = 0usize;
    let data = canon_result_data(result, &mut len);
    assert!(!data.is_null());
    assert_eq!(canon_result_len(result), len);
    assert!(len > 0, "error result carries a message");
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) };
    let message = String::from_utf8(bytes.to_vec()).expect("message is UTF-8");
    assert_eq!(unsafe { *data.add(len) }, 0);
    canon_result_free(result);
    (status, message)
}

#[test]
fn version_and_abi() {
    assert_eq!(ABI_VERSION, 1);
    assert_eq!(canon_abi_version(), ABI_VERSION);
    let version = unsafe { CStr::from_ptr(canon_version()) }
        .to_str()
        .expect("version is UTF-8");
    assert!(!version.is_empty());
    assert_eq!(version, canon_rs::VERSION);
}

#[test]
fn canonical_forms_and_digests() {
    let xml = "<r b=\"2\" a=\"1\"/>";
    let format = cstr("xml");
    let result = canon_canonical_form(format.as_ptr(), ptr_of(xml), xml.len());
    assert_eq!(result_text(result), "<r a=\"1\" b=\"2\"></r>");

    let result = canon_canonical_bytes(format.as_ptr(), ptr_of(xml), xml.len());
    assert_eq!(result_text(result), "<r a=\"1\" b=\"2\"></r>");

    let result = canon_canonical_digest(format.as_ptr(), ptr_of(xml), xml.len());
    assert_eq!(
        result_text(result),
        "c26e858d13007de4510422bd23a80bd7fd6bababd661a242586896ab2fae7023"
    );

    let json = "{\"b\": 2, \"a\": [1, true, null]}";
    let json_format = cstr("json");
    let result = canon_jcs_canonicalize(ptr_of(json), json.len());
    assert_eq!(result_text(result), "{\"a\":[1,true,null],\"b\":2}");
    let result = canon_canonical_form(json_format.as_ptr(), ptr_of(json), json.len());
    assert_eq!(result_text(result), "{\"a\":[1,true,null],\"b\":2}");
    let result = canon_canonical_digest(json_format.as_ptr(), ptr_of(json), json.len());
    assert_eq!(
        result_text(result),
        "d5138eba6545bfd591d7ac0cd424287d99ea070d60c623eabee2fc82697500bd"
    );

    let formatter_input = "{\"b\":2,\"a\":1}";
    let result = canon_ruby_canonical_form(
        json_format.as_ptr(),
        ptr_of(formatter_input),
        formatter_input.len(),
    );
    assert_eq!(result_text(result), "{\n  \"a\": 1,\n  \"b\": 2\n}");
    let result = canon_ruby_canonical_digest(
        json_format.as_ptr(),
        ptr_of(formatter_input),
        formatter_input.len(),
    );
    assert_eq!(
        result_text(result),
        "c81ded0f93b4c797225630516d7e3e02ada5e65cd20b7e91736767d4496793d3"
    );

    let yaml = "b: 2\na: 1\n";
    let yaml_format = cstr("yaml");
    let result = canon_canonical_form(yaml_format.as_ptr(), ptr_of(yaml), yaml.len());
    assert_eq!(result_text(result), "---\na: 1\nb: 2\n");

    let html = "<p>hi</p>";
    let html_format = cstr("html");
    let result = canon_canonical_form(html_format.as_ptr(), ptr_of(html), html.len());
    assert_eq!(
        result_text(result),
        "<html><head></head><body><p>hi</p></body></html>"
    );
}

#[test]
fn equivalence_profiles() {
    let format = cstr("xml");
    let attr_a = "<r b=\"2\" a=\"1\"/>";
    let attr_b = "<r a=\"1\" b=\"2\"/>";

    let mut equal: c_int = -1;
    let status = canon_equivalent(
        format.as_ptr(),
        ptr_of(attr_a),
        attr_a.len(),
        ptr_of(attr_b),
        attr_b.len(),
        ptr::null(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);

    let strict = cstr("strict");
    let status = canon_equivalent(
        format.as_ptr(),
        ptr_of(attr_a),
        attr_a.len(),
        ptr_of(attr_b),
        attr_b.len(),
        strict.as_ptr(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 0);

    let empty = cstr("");
    equal = -1;
    let status = canon_equivalent(
        format.as_ptr(),
        ptr_of(attr_a),
        attr_a.len(),
        ptr_of(attr_b),
        attr_b.len(),
        empty.as_ptr(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);

    let json_a = "{\"b\":2,\"a\":1}";
    let json_b = "{\"a\":1,\"b\":2}";
    let json = cstr("json");
    equal = -1;
    let status = canon_equivalent(
        json.as_ptr(),
        ptr_of(json_a),
        json_a.len(),
        ptr_of(json_b),
        json_b.len(),
        ptr::null(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);

    let xml_a = "<root><item>Test</item></root>";
    let xml_b = "<root><other>Test</other></root>";
    equal = -1;
    let status = canon_equivalent(
        format.as_ptr(),
        ptr_of(xml_a),
        xml_a.len(),
        ptr_of(xml_b),
        xml_b.len(),
        ptr::null(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 0);
}

#[test]
fn diff_json_shape() {
    let format = cstr("json");
    let first = "{\"key\":\"value1\"}";
    let second = "{\"key\":\"value2\"}";
    let result = canon_diff(
        format.as_ptr(),
        ptr_of(first),
        first.len(),
        ptr_of(second),
        second.len(),
        ptr::null(),
    );
    let value: serde_json::Value =
        serde_json::from_str(&result_text(result)).expect("diff is JSON");
    assert_eq!(value["format"], "json");
    assert_eq!(value["profile"], "default");
    assert_eq!(value["equivalent"], false);
    assert!(value["profile_definition"].is_null());
    assert_eq!(value["differences"][0]["path"], "key");
    assert_eq!(value["differences"][0]["code"], "unequal_primitives");
    assert_eq!(value["differences"][0]["dimension"], "value");
    assert_eq!(value["differences"][0]["value_a"], "value1");
    assert_eq!(value["differences"][0]["value_b"], "value2");
    assert_eq!(value["differences"][0]["normative"], true);
}

#[test]
fn merge_json_shape() {
    let format = cstr("json");
    let base = "{\"a\":1,\"b\":{\"c\":2,\"d\":3}}";
    let ours = "{\"a\":1,\"b\":{\"c\":9,\"d\":3}}";
    let theirs = "{\"a\":1,\"b\":{\"c\":2,\"d\":4}}";
    let result = canon_merge(
        format.as_ptr(),
        ptr_of(base),
        base.len(),
        ptr_of(ours),
        ours.len(),
        ptr_of(theirs),
        theirs.len(),
    );
    let value: serde_json::Value =
        serde_json::from_str(&result_text(result)).expect("merge is JSON");
    assert_eq!(value["clean"], true);
    assert_eq!(value["merged"], "{\"a\":1,\"b\":{\"c\":9,\"d\":4}}");
    assert_eq!(value["conflicts"], serde_json::json!([]));

    let base = "{\"a\":1}";
    let ours = "{\"a\":2}";
    let theirs = "{\"a\":3}";
    let result = canon_merge(
        format.as_ptr(),
        ptr_of(base),
        base.len(),
        ptr_of(ours),
        ours.len(),
        ptr_of(theirs),
        theirs.len(),
    );
    let value: serde_json::Value =
        serde_json::from_str(&result_text(result)).expect("merge is JSON");
    assert_eq!(value["clean"], false);
    assert_eq!(value["merged"], "{\"a\":2}");
    assert_eq!(value["conflicts"][0]["path"], "/a");
    assert_eq!(value["conflicts"][0]["reason"], "value");
    assert_eq!(value["conflicts"][0]["base"], 1);
    assert_eq!(value["conflicts"][0]["ours"], 2);
    assert_eq!(value["conflicts"][0]["theirs"], 3);
}

#[test]
fn patch_and_merge_patch_surface() {
    let json = cstr("json");
    let from = "{\"a\":1,\"b\":2}";
    let to = "{\"a\":1,\"b\":3}";
    let result = canon_patch_generate(
        json.as_ptr(),
        ptr_of(from),
        from.len(),
        ptr_of(to),
        to.len(),
    );
    let patch = result_text(result);
    assert_eq!(patch, "[{\"op\":\"replace\",\"path\":\"/b\",\"value\":3}]");

    // Applying the generated patch to `from` yields Ruby canon's sorted
    // pretty JSON form (the JSON patch renderer's output shape).
    let result = canon_patch_apply(
        json.as_ptr(),
        ptr_of(from),
        from.len(),
        ptr_of(&patch),
        patch.len(),
    );
    assert_eq!(result_text(result), "{\n  \"a\": 1,\n  \"b\": 3\n}");

    let target = "a: 1\nb: 2\n";
    let merge_patch = "{\"b\":null,\"c\":3}";
    let yaml = cstr("yaml");
    let result = canon_merge_patch(
        yaml.as_ptr(),
        ptr_of(target),
        target.len(),
        ptr_of(merge_patch),
        merge_patch.len(),
    );
    assert_eq!(result_text(result), "---\na: 1\nc: 3\n");

    let merge_from = "{\"a\":1,\"b\":2}";
    let merge_to = "{\"a\":1,\"c\":3}";
    let result = canon_merge_generate(
        json.as_ptr(),
        ptr_of(merge_from),
        merge_from.len(),
        ptr_of(merge_to),
        merge_to.len(),
    );
    let value: serde_json::Value =
        serde_json::from_str(&result_text(result)).expect("merge patch is JSON");
    assert_eq!(value["b"], serde_json::Value::Null);
    assert_eq!(value["a"], 1);
    assert_eq!(value["c"], 3);

    let xml = cstr("xml");
    let xml_from = "<r><a/></r>";
    let xml_to = "<r><a>1</a></r>";
    let result = canon_patch_generate(
        xml.as_ptr(),
        ptr_of(xml_from),
        xml_from.len(),
        ptr_of(xml_to),
        xml_to.len(),
    );
    let diff = result_text(result);
    assert!(diff.contains("<diff>"), "xml patch is RFC 5261: {diff}");
    let result = canon_patch_apply(
        xml.as_ptr(),
        ptr_of(xml_from),
        xml_from.len(),
        ptr_of(&diff),
        diff.len(),
    );
    assert_eq!(result_text(result), "<r><a>1</a></r>");
}

#[test]
fn error_statuses_and_messages() {
    let xml = cstr("xml");
    let result = canon_canonical_form(xml.as_ptr(), ptr_of("<r>"), 3);
    let (status, message) = result_error(result);
    assert_eq!(status, CanonStatus::Parse);
    assert!(message.contains("XML parse error"), "{message}");

    let toml = cstr("toml");
    let result = canon_canonical_form(toml.as_ptr(), ptr_of("x"), 1);
    let (status, message) = result_error(result);
    assert_eq!(status, CanonStatus::Unsupported);
    assert!(message.contains("Unsupported format"), "{message}");

    let json = cstr("json");
    let mut equal: c_int = -1;
    let unknown = cstr("bogus");
    let status = canon_equivalent(
        json.as_ptr(),
        ptr_of("{}"),
        2,
        ptr_of("{}"),
        2,
        unknown.as_ptr(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Unsupported);
    assert_eq!(equal, -1);

    let rendered = cstr("rendered");
    let status = canon_equivalent(
        json.as_ptr(),
        ptr_of("{\"a\":1}"),
        7,
        ptr_of("{\"a\":1}"),
        7,
        rendered.as_ptr(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Unsupported);

    let result = canon_canonical_form(ptr::null(), ptr_of("{}"), 2);
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);

    let result = canon_canonical_form(json.as_ptr(), ptr::null(), 5);
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);

    let status = canon_equivalent(
        json.as_ptr(),
        ptr_of("{}"),
        2,
        ptr_of("{}"),
        2,
        ptr::null(),
        ptr::null_mut(),
    );
    assert_eq!(status, CanonStatus::InvalidArgument);

    // NULL with zero length is the empty document.
    let result = canon_canonical_form(xml.as_ptr(), ptr::null(), 0);
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    let invalid_utf8 = [0xffu8, 0xfe];
    let result = canon_canonical_form(
        json.as_ptr(),
        invalid_utf8.as_ptr().cast(),
        invalid_utf8.len(),
    );
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);

    let result = canon_merge(
        xml.as_ptr(),
        ptr_of("<r/>"),
        4,
        ptr_of("<r/>"),
        4,
        ptr_of("<r/>"),
        4,
    );
    assert_eq!(result_error(result).0, CanonStatus::Unsupported);

    let html = cstr("html");
    let result = canon_patch_generate(html.as_ptr(), ptr_of("<p>a</p>"), 8, ptr_of("<p>b</p>"), 8);
    assert_eq!(result_error(result).0, CanonStatus::Unsupported);

    let bad_patch = "[{\"op\":\"replace\",\"path\":\"/nope\",\"value\":1}]";
    let result = canon_patch_apply(
        json.as_ptr(),
        ptr_of("{\"a\":1}"),
        7,
        ptr_of(bad_patch),
        bad_patch.len(),
    );
    let (status, message) = result_error(result);
    assert_eq!(status, CanonStatus::Patch);
    assert!(message.contains("/nope"), "{message}");

    let result = canon_jcs_canonicalize(ptr_of("[9007199254740993]"), 18);
    assert_eq!(result_error(result).0, CanonStatus::Parse);
}

#[test]
fn last_error_lifecycle_and_thread_locality() {
    let format = cstr("toml");
    let result = canon_canonical_form(format.as_ptr(), ptr_of("x"), 1);
    assert_eq!(result_error(result).0, CanonStatus::Unsupported);

    let error = canon_last_error();
    assert!(!error.is_null());
    let message = unsafe { CStr::from_ptr(error) }
        .to_str()
        .unwrap()
        .to_string();
    assert!(message.contains("Unsupported format"), "{message}");
    canon_string_free(error);

    // canon_last_error copies without clearing the slot.
    let copy = canon_last_error();
    assert!(!copy.is_null());
    canon_string_free(copy);
    let still = canon_last_error();
    assert!(!still.is_null());
    canon_string_free(still);

    // A fresh thread starts with no error and cannot see this thread's slot.
    std::thread::spawn(|| {
        assert!(canon_last_error().is_null());
        let xml = cstr("xml");
        let result = canon_canonical_form(xml.as_ptr(), ptr_of("<r/>"), 4);
        assert_eq!(canon_result_status(result), CanonStatus::Ok);
        canon_result_free(result);
        assert!(canon_last_error().is_null());

        let toml = cstr("toml");
        let result = canon_canonical_form(toml.as_ptr(), ptr_of("x"), 1);
        assert_eq!(canon_result_status(result), CanonStatus::Unsupported);
        canon_result_free(result);
        let error = canon_last_error();
        assert!(!error.is_null());
        canon_string_free(error);
    })
    .join()
    .expect("worker thread completes");

    // This thread's error is untouched by the other thread and persists
    // until the next data-producing or comparison call.
    let error = canon_last_error();
    assert!(!error.is_null());
    canon_string_free(error);

    let xml = cstr("xml");
    let result = canon_canonical_form(xml.as_ptr(), ptr_of("<r/>"), 4);
    assert_eq!(result_text(result), "<r></r>");
    assert!(canon_last_error().is_null());

    // A status-only call also clears the slot on success.
    let toml = cstr("toml");
    let result = canon_canonical_form(toml.as_ptr(), ptr_of("x"), 1);
    assert_eq!(result_error(result).0, CanonStatus::Unsupported);
    let json = cstr("json");
    let mut equal: c_int = -1;
    let status = canon_equivalent(
        json.as_ptr(),
        ptr_of("{}"),
        2,
        ptr_of("{}"),
        2,
        ptr::null(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);
    assert!(canon_last_error().is_null());
}

#[test]
fn null_result_accessors_and_frees() {
    assert_eq!(
        canon_result_status(ptr::null()),
        CanonStatus::InvalidArgument
    );
    assert_eq!(canon_result_len(ptr::null()), 0);
    let mut len = 99usize;
    assert!(canon_result_data(ptr::null(), &mut len).is_null());
    assert_eq!(len, 0);
    assert!(canon_result_data(ptr::null(), ptr::null_mut()).is_null());
    canon_result_free(ptr::null_mut());
    canon_string_free(ptr::null_mut());
}
