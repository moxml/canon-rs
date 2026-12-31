//! Rust-side coverage of the C ABI entry points: status codes, memory
//! ownership, last-error lifecycle, thread isolation and the JSON shapes.
//! The consumer-facing gate is the C smoke program in `tests/c/smoke.c`,
//! compiled against `include/canon.h` and linked to the shared library.

use std::ffi::{c_int, CStr, CString};
use std::ptr;

use canon::{
    canon_abi_version, canon_canonical_bytes, canon_canonical_digest, canon_canonical_form,
    canon_cbor_canonical_digest, canon_cbor_canonical_form, canon_cbor_diff, canon_cbor_equivalent,
    canon_diff, canon_equivalent, canon_jcs_canonicalize, canon_jsonld_canonical_digest,
    canon_jsonld_canonical_rdf, canon_jsonld_equivalent, canon_jsonl_canonical_digest,
    canon_jsonl_canonical_form, canon_jsonl_digests, canon_jsonl_equivalent, canon_last_error,
    canon_merge, canon_merge_generate, canon_merge_options, canon_merge_patch, canon_patch_apply,
    canon_patch_generate, canon_rdfc_canonical_digest, canon_rdfc_canonicalize, canon_rdfc_diff,
    canon_rdfc_equivalent,
    canon_result_data, canon_result_free, canon_result_len, canon_result_status,
    canon_ruby_canonical_digest, canon_ruby_canonical_form, canon_string_free, canon_version,
    canon_yaml_multidoc_canonical_digest, canon_yaml_multidoc_canonical_form,
    canon_yaml_multidoc_digests, canon_yaml_multidoc_equivalent, CanonResult, CanonStatus,
    ABI_VERSION,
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

    let toml = "b = 2\na = 1\n";
    let toml_format = cstr("toml");
    let result = canon_canonical_form(toml_format.as_ptr(), ptr_of(toml), toml.len());
    assert_eq!(result_text(result), "a = 1\nb = 2\n");
    let result = canon_canonical_digest(toml_format.as_ptr(), ptr_of(toml), toml.len());
    assert_eq!(
        result_text(result),
        "fe9c2dadb34bee2ae03fc8fe25e26c64ce2f572a53a127db5d6e73899b64fc11"
    );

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
fn merge_xml_and_html_shape() {
    let format = cstr("xml");
    let base = "<doc><item xml:id=\"a\" status=\"old\">1</item><item xml:id=\"b\">2</item></doc>";
    let ours = "<doc><item xml:id=\"a\" status=\"new\">1</item><item xml:id=\"b\">2</item></doc>";
    let theirs = "<doc><item xml:id=\"a\" status=\"old\">1</item><item xml:id=\"b\">20</item></doc>";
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
        serde_json::from_str(&result_text(result)).expect("xml merge is JSON");
    assert_eq!(value["clean"], true);
    assert_eq!(
        value["merged"],
        "<doc><item status=\"new\" xml:id=\"a\">1</item><item xml:id=\"b\">20</item></doc>"
    );
    assert_eq!(value["conflicts"], serde_json::json!([]));

    let base = "<doc><a x=\"1\"/></doc>";
    let ours = "<doc><a x=\"2\"/></doc>";
    let theirs = "<doc><a x=\"3\"/></doc>";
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
        serde_json::from_str(&result_text(result)).expect("xml merge is JSON");
    assert_eq!(value["clean"], false);
    assert_eq!(value["merged"], "<doc><a x=\"2\"></a></doc>");
    assert_eq!(value["conflicts"][0]["path"], "doc/a/@x");
    assert_eq!(value["conflicts"][0]["reason"], "value");
    assert_eq!(value["conflicts"][0]["base"], "1");
    assert_eq!(value["conflicts"][0]["ours"], "2");
    assert_eq!(value["conflicts"][0]["theirs"], "3");

    // canon_merge_options: caller-supplied identity attribute.
    let id_base = "<doc><item id=\"a\">1</item><item id=\"b\">2</item></doc>";
    let id_ours = "<doc><item id=\"b\">2</item><item id=\"a\">1</item></doc>";
    let id_theirs = "<doc><item id=\"a\">10</item><item id=\"b\">2</item></doc>";
    let identity = cstr("id");
    let result = canon_merge_options(
        format.as_ptr(),
        ptr_of(id_base),
        id_base.len(),
        ptr_of(id_ours),
        id_ours.len(),
        ptr_of(id_theirs),
        id_theirs.len(),
        identity.as_ptr(),
    );
    let value: serde_json::Value =
        serde_json::from_str(&result_text(result)).expect("xml merge options is JSON");
    assert_eq!(value["clean"], true);
    assert_eq!(
        value["merged"],
        "<doc><item id=\"b\">2</item><item id=\"a\">10</item></doc>"
    );

    // NULL identity_attribute selects the format default.
    let result = canon_merge_options(
        format.as_ptr(),
        ptr_of(base),
        base.len(),
        ptr_of(ours),
        ours.len(),
        ptr_of(theirs),
        theirs.len(),
        ptr::null(),
    );
    let value: serde_json::Value =
        serde_json::from_str(&result_text(result)).expect("xml merge options is JSON");
    assert_eq!(value["clean"], false);

    // HTML.
    let html = cstr("html");
    let base = "<div><p id=\"a\">one</p><p id=\"b\">two</p></div>";
    let ours = "<div><p id=\"a\">one</p><p id=\"b\">TWO</p></div>";
    let theirs = "<div><p id=\"a\" class=\"x\">one</p><p id=\"b\">two</p></div>";
    let result = canon_merge(
        html.as_ptr(),
        ptr_of(base),
        base.len(),
        ptr_of(ours),
        ours.len(),
        ptr_of(theirs),
        theirs.len(),
    );
    let value: serde_json::Value =
        serde_json::from_str(&result_text(result)).expect("html merge is JSON");
    assert_eq!(value["clean"], true);
    let merged = value["merged"].as_str().expect("merged HTML is a string");
    assert!(merged.contains("class=\"x\""), "{merged}");
    assert!(merged.contains("TWO"), "{merged}");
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

    let ini = cstr("ini");
    let result = canon_canonical_form(ini.as_ptr(), ptr_of("x"), 1);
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

    let string = cstr("string");
    let result = canon_merge(
        string.as_ptr(),
        ptr_of("a"),
        1,
        ptr_of("b"),
        1,
        ptr_of("c"),
        1,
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
    let format = cstr("ini");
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

        let ini = cstr("ini");
        let result = canon_canonical_form(ini.as_ptr(), ptr_of("x"), 1);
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
    let ini = cstr("ini");
    let result = canon_canonical_form(ini.as_ptr(), ptr_of("x"), 1);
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

fn result_bytes(result: *mut CanonResult) -> Vec<u8> {
    assert!(!result.is_null(), "result handle is NULL");
    assert_eq!(canon_result_status(result), CanonStatus::Ok);
    let mut len = 0usize;
    let data = canon_result_data(result, &mut len);
    assert!(!data.is_null());
    assert_eq!(canon_result_len(result), len);
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) }.to_vec();
    assert_eq!(
        unsafe { *data.add(len) },
        0,
        "payload is NUL-terminated at len"
    );
    canon_result_free(result);
    bytes
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len() / 2)
        .map(|index| u8::from_str_radix(&clean[index * 2..index * 2 + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn cbor_deterministic_surface() {
    // RFC 8949 Appendix A: {_ "Fun": true, "Amt": -2} ->
    // { "Amt": -2, "Fun": true } in bytewise key order.
    let indefinite = hex_bytes("bf6346756ef563416d7421ff");
    let canonical = hex_bytes("a263416d74216346756ef5");

    let form = canon_cbor_canonical_form(
        indefinite.as_ptr().cast::<std::ffi::c_char>(),
        indefinite.len(),
    );
    assert_eq!(result_bytes(form), canonical);

    // The canonical bytes are a fixed point.
    let fixed = canon_cbor_canonical_form(
        canonical.as_ptr().cast::<std::ffi::c_char>(),
        canonical.len(),
    );
    assert_eq!(result_bytes(fixed), canonical);

    // Digest of the canonical bytes matches the canonical digest.
    let digest_a = canon_cbor_canonical_digest(
        indefinite.as_ptr().cast::<std::ffi::c_char>(),
        indefinite.len(),
    );
    let digest_b = canon_cbor_canonical_digest(
        canonical.as_ptr().cast::<std::ffi::c_char>(),
        canonical.len(),
    );
    let digest = String::from_utf8(result_bytes(digest_a)).expect("hex digest");
    assert_eq!(
        digest,
        String::from_utf8(result_bytes(digest_b)).expect("hex")
    );
    assert_eq!(digest.len(), 64);
    assert!(digest
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // Equivalence over the data model: order-insensitive map, distinct
    // integer and float types.
    let mut equal: c_int = -1;
    let status = canon_cbor_equivalent(
        indefinite.as_ptr().cast::<std::ffi::c_char>(),
        indefinite.len(),
        canonical.as_ptr().cast::<std::ffi::c_char>(),
        canonical.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);

    let int_one = [0x01u8];
    let float_one = hex_bytes("f93c00");
    equal = -1;
    let status = canon_cbor_equivalent(
        int_one.as_ptr().cast::<std::ffi::c_char>(),
        int_one.len(),
        float_one.as_ptr().cast::<std::ffi::c_char>(),
        float_one.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 0);

    // Structured diff JSON.
    let first = hex_bytes("a26161820102616203");
    let second = hex_bytes("a26161830104056163f5");
    let diff = canon_cbor_diff(
        first.as_ptr().cast::<std::ffi::c_char>(),
        first.len(),
        second.as_ptr().cast::<std::ffi::c_char>(),
        second.len(),
    );
    let diff_text = String::from_utf8(result_bytes(diff)).expect("JSON text");
    let parsed: serde_json::Value = serde_json::from_str(&diff_text).expect("diff JSON");
    assert_eq!(parsed["equivalent"], serde_json::Value::Bool(false));
    let kinds: Vec<&str> = parsed["differences"]
        .as_array()
        .expect("differences array")
        .iter()
        .map(|entry| entry["kind"].as_str().expect("kind"))
        .collect();
    assert_eq!(
        kinds,
        vec!["value_mismatch", "extra_node", "missing_node", "extra_node"]
    );
    assert_eq!(parsed["differences"][0]["path"], "/a/1");

    // Binary payloads pass through untouched (embedded NUL bytes included).
    let binary = hex_bytes("4400010203");
    let form = canon_cbor_canonical_form(binary.as_ptr().cast::<std::ffi::c_char>(), binary.len());
    assert_eq!(result_bytes(form), binary);
}

#[test]
fn cbor_refusals_and_argument_checks() {
    // Malformed CBOR is a parse error.
    let break_only = [0xffu8];
    let result = canon_cbor_canonical_form(break_only.as_ptr().cast(), break_only.len());
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    // Empty input (NULL with length 0) is malformed CBOR.
    let result = canon_cbor_canonical_form(ptr::null(), 0);
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    // Duplicate map keys and hazard-limit depth are parse errors.
    let duplicate = hex_bytes("a201010102");
    let result = canon_cbor_canonical_form(duplicate.as_ptr().cast(), duplicate.len());
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    let mut deep = vec![0x81u8; canon_rs::cbor::MAX_DEPTH + 1];
    deep.push(0x00);
    let result = canon_cbor_canonical_form(deep.as_ptr().cast(), deep.len());
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    // NULL with non-zero length is an invalid argument.
    let result = canon_cbor_canonical_form(ptr::null(), 1);
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);

    let mut equal: c_int = -1;
    let status = canon_cbor_equivalent(ptr::null(), 0, ptr::null(), 0, &mut equal);
    assert_eq!(status, CanonStatus::Parse);
    let status = canon_cbor_equivalent(ptr::null(), 1, ptr::null(), 0, &mut equal);
    assert_eq!(status, CanonStatus::InvalidArgument);
    let one = [0x00u8];
    let status = canon_cbor_equivalent(
        one.as_ptr().cast(),
        1,
        one.as_ptr().cast(),
        1,
        ptr::null_mut(),
    );
    assert_eq!(status, CanonStatus::InvalidArgument);

    let result = canon_cbor_diff(ptr::null(), 1, ptr::null(), 0);
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);
}

#[test]
fn rdfc_canonical_nquads_surface() {
    // W3C RDFC-1.0 Recommendation, Section 4.4.2 Example 2 (unique
    // hashes): _:e0 hashes below _:e1 so e0 -> c14n0, e1 -> c14n1.
    let input = concat!(
        "<http://example.com/#p> <http://example.com/#q> _:e0 .\n",
        "<http://example.com/#p> <http://example.com/#r> _:e1 .\n",
        "_:e0 <http://example.com/#s> <http://example.com/#u> .\n",
        "_:e1 <http://example.com/#t> <http://example.com/#u> .\n",
    );
    let expected = concat!(
        "<http://example.com/#p> <http://example.com/#q> _:c14n0 .\n",
        "<http://example.com/#p> <http://example.com/#r> _:c14n1 .\n",
        "_:c14n0 <http://example.com/#s> <http://example.com/#u> .\n",
        "_:c14n1 <http://example.com/#t> <http://example.com/#u> .\n",
    );
    let result = canon_rdfc_canonicalize(ptr_of(input), input.len());
    assert_eq!(result_text(result), expected);

    // The canonical form is a fixed point.
    let result = canon_rdfc_canonicalize(ptr_of(expected), expected.len());
    assert_eq!(result_text(result), expected);

    // Digest: SHA-256 of the canonical N-Quads, identical for both.
    let digest_input = String::from_utf8(result_bytes(canon_rdfc_canonical_digest(
        ptr_of(input),
        input.len(),
    )))
    .expect("hex digest");
    let digest_canonical = String::from_utf8(result_bytes(canon_rdfc_canonical_digest(
        ptr_of(expected),
        expected.len(),
    )))
    .expect("hex digest");
    assert_eq!(digest_input, digest_canonical);
    assert_eq!(digest_input.len(), 64);
    assert!(digest_input
        .chars()
        .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
    let empty = String::from_utf8(result_bytes(canon_rdfc_canonical_digest(ptr::null(), 0)))
        .expect("empty digest");
    assert_eq!(
        empty,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // Blank node relabeling does not change dataset equivalence.
    let relabeled = concat!(
        "_:zz1 <http://example.com/#s> <http://example.com/#u> .\n",
        "_:zz2 <http://example.com/#t> <http://example.com/#u> .\n",
        "<http://example.com/#p> <http://example.com/#r> _:zz2 .\n",
        "<http://example.com/#p> <http://example.com/#q> _:zz1 .\n",
    );
    let mut equal: c_int = -1;
    let status = canon_rdfc_equivalent(
        ptr_of(input),
        input.len(),
        ptr_of(relabeled),
        relabeled.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);
    equal = -1;
    let status = canon_rdfc_equivalent(
        ptr_of(input),
        input.len(),
        ptr_of(expected),
        expected.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);

    // A changed literal is a different dataset.
    let changed = "<urn:s> <urn:p> \"b\" .\n";
    let original = "<urn:s> <urn:p> \"a\" .\n";
    equal = -1;
    let status = canon_rdfc_equivalent(
        ptr_of(original),
        original.len(),
        ptr_of(changed),
        changed.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 0);

    // Structured diff JSON: statement-level, grouped by graph.
    let diff = canon_rdfc_diff(
        ptr_of(original),
        original.len(),
        ptr_of(changed),
        changed.len(),
    );
    let diff_text = result_text(diff);
    let parsed: serde_json::Value = serde_json::from_str(&diff_text).expect("diff JSON");
    assert_eq!(parsed["equivalent"], serde_json::Value::Bool(false));
    let differences = parsed["differences"].as_array().expect("differences array");
    assert_eq!(differences.len(), 2);
    assert_eq!(differences[0]["kind"], "missing_quad");
    assert_eq!(differences[0]["graph"], "");
    assert_eq!(differences[0]["statement"], "<urn:s> <urn:p> \"a\" .");
    assert_eq!(differences[1]["kind"], "extra_quad");
    assert_eq!(differences[1]["statement"], "<urn:s> <urn:p> \"b\" .");
}

#[test]
fn rdfc_refusals_and_argument_checks() {
    // Malformed N-Quads is a parse error.
    let malformed = "<urn:s> <urn:p> <urn:o>\n";
    let result = canon_rdfc_canonicalize(ptr_of(malformed), malformed.len());
    assert_eq!(result_error(result).0, CanonStatus::Parse);
    let relative_iri = "<urn:s> <urn:p> <relative> .\n";
    let result = canon_rdfc_canonicalize(ptr_of(relative_iri), relative_iri.len());
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    // Empty input (NULL with length 0) is a valid empty dataset.
    let result = canon_rdfc_canonicalize(ptr::null(), 0);
    assert_eq!(result_text(result), "");

    // Invalid UTF-8 input is an invalid argument.
    let invalid_utf8 = [0xffu8];
    let result = canon_rdfc_canonicalize(invalid_utf8.as_ptr().cast(), invalid_utf8.len());
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);

    // NULL with non-zero length is an invalid argument.
    let result = canon_rdfc_canonicalize(ptr::null(), 1);
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);

    let mut equal: c_int = -1;
    let status = canon_rdfc_equivalent(ptr::null(), 0, ptr::null(), 0, &mut equal);
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);
    let status = canon_rdfc_equivalent(ptr::null(), 1, ptr::null(), 0, &mut equal);
    assert_eq!(status, CanonStatus::InvalidArgument);
    let bad = "<urn:s>\n";
    let status = canon_rdfc_equivalent(ptr::null(), 0, ptr_of(bad), bad.len(), &mut equal);
    assert_eq!(status, CanonStatus::Parse);
    let good = "<urn:s> <urn:p> <urn:o> .\n";
    let status = canon_rdfc_equivalent(
        ptr_of(good),
        good.len(),
        ptr_of(good),
        good.len(),
        ptr::null_mut(),
    );
    assert_eq!(status, CanonStatus::InvalidArgument);

    let result = canon_rdfc_diff(ptr::null(), 1, ptr::null(), 0);
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);
    let result = canon_rdfc_diff(ptr_of(bad), bad.len(), ptr::null(), 0);
    assert_eq!(result_error(result).0, CanonStatus::Parse);
}

#[test]
fn multidoc_streams_surface() {
    // YAML multi-document stream.
    let yaml_input = "b: 2\na: 1\n---\nc: 3\n";
    let form = canon_yaml_multidoc_canonical_form(ptr_of(yaml_input), yaml_input.len());
    assert_eq!(result_text(form), "---\na: 1\nb: 2\n---\nc: 3\n");
    let digest = result_text(canon_yaml_multidoc_canonical_digest(
        ptr_of(yaml_input),
        yaml_input.len(),
    ));
    assert_eq!(digest.len(), 64);
    let digests = result_text(canon_yaml_multidoc_digests(
        ptr_of(yaml_input),
        yaml_input.len(),
    ));
    let parsed: serde_json::Value = serde_json::from_str(&digests).expect("digest list JSON");
    assert_eq!(parsed.as_array().expect("array").len(), 2);

    let mut equal: c_int = -1;
    let status = canon_yaml_multidoc_equivalent(
        ptr_of(yaml_input),
        yaml_input.len(),
        ptr_of(yaml_input),
        yaml_input.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);

    // Document-count-aware: one document is not equivalent to two.
    let one = "a: 1\n";
    let two = "a: 1\n---\n";
    equal = -1;
    let status =
        canon_yaml_multidoc_equivalent(ptr_of(one), one.len(), ptr_of(two), two.len(), &mut equal);
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 0);

    // Empty streams: zero documents / zero records.
    let form = canon_yaml_multidoc_canonical_form(ptr::null(), 0);
    assert_eq!(result_text(form), "");
    let form = canon_jsonl_canonical_form(ptr::null(), 0, 0);
    assert_eq!(result_text(form), "");

    // JSON Lines.
    let jsonl = "{\"b\":1,\"a\":2}\n{\"a\":3}\n";
    let form = canon_jsonl_canonical_form(ptr_of(jsonl), jsonl.len(), 0);
    assert_eq!(result_text(form), "{\"a\":2,\"b\":1}\n{\"a\":3}\n");

    // A one-record stream has the single-document JSON canonical digest.
    let line = "{\"b\":1,\"a\":2}";
    let digest = result_text(canon_jsonl_canonical_digest(ptr_of(line), line.len(), 0));
    let format = cstr("json");
    let single = result_text(canon_canonical_digest(
        format.as_ptr(),
        ptr_of(line),
        line.len(),
    ));
    assert_eq!(digest, single);

    let digests = result_text(canon_jsonl_digests(ptr_of(jsonl), jsonl.len()));
    let parsed: serde_json::Value = serde_json::from_str(&digests).expect("digest list JSON");
    assert_eq!(parsed.as_array().expect("array").len(), 2);

    // Sorted-set mode.
    let order_a = "2\n1\n";
    let order_b = "1\n2\n";
    let form = canon_jsonl_canonical_form(ptr_of(order_a), order_a.len(), 1);
    assert_eq!(result_text(form), order_b);
    let digest_a = result_text(canon_jsonl_canonical_digest(
        ptr_of(order_a),
        order_a.len(),
        1,
    ));
    let digest_b = result_text(canon_jsonl_canonical_digest(
        ptr_of(order_b),
        order_b.len(),
        1,
    ));
    assert_eq!(digest_a, digest_b);

    // Equivalence: order-sensitive by default, sorted when requested.
    let mut equal: c_int = -1;
    let status = canon_jsonl_equivalent(
        ptr_of(order_a),
        order_a.len(),
        ptr_of(order_b),
        order_b.len(),
        0,
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 0);
    let status = canon_jsonl_equivalent(
        ptr_of(order_a),
        order_a.len(),
        ptr_of(order_b),
        order_b.len(),
        1,
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);
}

#[test]
fn multidoc_refusals_and_argument_checks() {
    // Malformed JSON Lines record: parse status, message carries the line.
    let bad = "{\"a\":1}\nnope\n";
    let (status, message) = result_error(canon_jsonl_canonical_form(ptr_of(bad), bad.len(), 0));
    assert_eq!(status, CanonStatus::Parse);
    assert!(message.contains("line 2"), "{message}");

    // Malformed YAML document: parse status.
    let bad_yaml = "a: [\n";
    let (status, _) = result_error(canon_yaml_multidoc_canonical_form(
        ptr_of(bad_yaml),
        bad_yaml.len(),
    ));
    assert_eq!(status, CanonStatus::Parse);

    // NULL with non-zero length is an invalid argument.
    let (status, _) = result_error(canon_yaml_multidoc_canonical_form(ptr::null(), 1));
    assert_eq!(status, CanonStatus::InvalidArgument);

    // NULL out_equivalent is rejected before parsing.
    let status = canon_yaml_multidoc_equivalent(ptr::null(), 0, ptr::null(), 0, ptr::null_mut());
    assert_eq!(status, CanonStatus::InvalidArgument);
    let status = canon_jsonl_equivalent(ptr::null(), 0, ptr::null(), 0, 0, ptr::null_mut());
    assert_eq!(status, CanonStatus::InvalidArgument);

    // Empty YAML streams are zero documents: equivalent.
    let mut equal: c_int = -1;
    let status = canon_yaml_multidoc_equivalent(ptr::null(), 0, ptr::null(), 0, &mut equal);
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);
}

#[test]
fn jsonld_canonical_surface() {
    let input = r#"{"@context":{"ex":"http://example.org/"},"@id":"http://example.org/a","ex:name":"Alice"}"#;
    let expected = "<http://example.org/a> <http://example.org/name> \"Alice\" .\n";
    let result = canon_jsonld_canonical_rdf(ptr_of(input), input.len());
    assert_eq!(result_text(result), expected);

    // Digest: SHA-256 hex of the canonical N-Quads.
    let digest = String::from_utf8(result_bytes(canon_jsonld_canonical_digest(
        ptr_of(input),
        input.len(),
    )))
    .expect("hex digest");
    assert_eq!(
        digest,
        "25004c257c0e7f52a66392c785deafc1d8e8826dfda0cc3796df1bce05b6cf00"
    );

    // Blank node relabeling and property reordering preserve equivalence.
    let first = r#"{"@context":{"ex":"http://example.org/"},"ex:knows":{"@id":"_:a"},"ex:owner":{"ex:name":"Alice"}}"#;
    let second = r#"{"ex:owner":{"ex:name":"Alice"},"ex:knows":{"@id":"_:z"},"@context":{"ex":"http://example.org/"}}"#;
    let mut equal: c_int = -1;
    let status = canon_jsonld_equivalent(
        ptr_of(first),
        first.len(),
        ptr_of(second),
        second.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);

    let changed = r#"{"@context":{"ex":"http://example.org/"},"ex:knows":{"@id":"_:a"},"ex:owner":{"ex:name":"Bob"}}"#;
    equal = -1;
    let status = canon_jsonld_equivalent(
        ptr_of(first),
        first.len(),
        ptr_of(changed),
        changed.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 0);
}

#[test]
fn jsonld_refusals_and_argument_checks() {
    // Malformed JSON and invalid JSON-LD are parse-level refusals.
    let malformed = "{not json";
    let result = canon_jsonld_canonical_rdf(ptr_of(malformed), malformed.len());
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    let invalid = r#"{"@context":{"ex":"http://example.org/"},"ex:bad":{"@value":"x","@id":"http://example.org/i"}}"#;
    let result = canon_jsonld_canonical_rdf(ptr_of(invalid), invalid.len());
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    // Remote contexts are refused: the C ABI has no context loader.
    let remote = r#"{"@context":"https://example.org/ctx.jsonld","@id":"http://example.org/a"}"#;
    let result = canon_jsonld_canonical_rdf(ptr_of(remote), remote.len());
    let (status, message) = result_error(result);
    assert_eq!(status, CanonStatus::Parse);
    assert!(message.contains("remote context refused"), "{message}");

    // Empty input (NULL with length 0) is the empty text: not a JSON
    // document, so the JSON parser refuses it like any malformed input.
    let result = canon_jsonld_canonical_rdf(ptr::null(), 0);
    assert_eq!(result_error(result).0, CanonStatus::Parse);
    let result = canon_jsonld_canonical_digest(ptr::null(), 0);
    assert_eq!(result_error(result).0, CanonStatus::Parse);

    let invalid_utf8 = [0xffu8];
    let result = canon_jsonld_canonical_rdf(invalid_utf8.as_ptr().cast(), invalid_utf8.len());
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);
    let result = canon_jsonld_canonical_rdf(ptr::null(), 1);
    assert_eq!(result_error(result).0, CanonStatus::InvalidArgument);

    let good = r#"{"@id":"http://example.org/a"}"#;
    let mut equal: c_int = -1;
    let status = canon_jsonld_equivalent(
        ptr_of(good),
        good.len(),
        ptr_of(good),
        good.len(),
        ptr::null_mut(),
    );
    assert_eq!(status, CanonStatus::InvalidArgument);
    let status = canon_jsonld_equivalent(ptr::null(), 1, ptr::null(), 0, &mut equal);
    assert_eq!(status, CanonStatus::InvalidArgument);
    let empty_doc = "{}";
    let status = canon_jsonld_equivalent(
        ptr::null(),
        0,
        ptr_of(empty_doc),
        empty_doc.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Parse);
    let status = canon_jsonld_equivalent(
        ptr_of(empty_doc),
        empty_doc.len(),
        ptr_of(empty_doc),
        empty_doc.len(),
        &mut equal,
    );
    assert_eq!(status, CanonStatus::Ok);
    assert_eq!(equal, 1);
}
