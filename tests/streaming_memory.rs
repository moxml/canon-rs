//! Bounded-memory proof for the streaming digest lane.
//!
//! A counting global allocator watches a generated document that never
//! exists in memory: the reader synthesizes XML items / JSON objects
//! into a fixed 32 KiB buffer on demand. The measurable property is
//! that the extra memory held while hashing a 32 MiB document stays
//! under a small constant — the same bound as for an 8 MiB document —
//! where the in-memory lane allocates with the document size.
//!
//! YAML is not covered here: the yeptris chunked recorder steps
//! document-at-a-time (its pending buffer holds the current document
//! until the closing marker), so the YAML lane is bounded by one
//! document rather than constant.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::io::{self, Read, Write as _};
use std::sync::atomic::{AtomicUsize, Ordering};

use canon_rs::{canonical_digest, digest_io, Format};

struct CountingAllocator;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards every call to the system allocator and only adds
// relaxed atomic accounting (no reentrancy, no allocation here).
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let current = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(current, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            let current = CURRENT.fetch_add(new_size, Ordering::Relaxed) + new_size;
            PEAK.fetch_max(current, Ordering::Relaxed);
            CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Runs `f`, returning `(result, extra peak bytes above the baseline)`.
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let baseline = CURRENT.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    let result = f();
    let peak = PEAK.load(Ordering::Relaxed);
    (result, peak.saturating_sub(baseline))
}

const BUFFER_CHUNK: usize = 32 * 1024;

/// Synthesizes `<root><item id="N"><name>value N</name></item>…</root>`
/// into a fixed buffer; the document never exists in memory.
struct XmlGenerator {
    count: usize,
    index: usize,
    buffer: Vec<u8>,
    offset: usize,
    header_done: bool,
    footer_done: bool,
}

impl XmlGenerator {
    fn new(count: usize) -> Self {
        XmlGenerator {
            count,
            index: 0,
            buffer: Vec::with_capacity(BUFFER_CHUNK + 64),
            offset: 0,
            header_done: false,
            footer_done: false,
        }
    }

    fn fill(&mut self) {
        self.buffer.clear();
        self.offset = 0;
        if !self.header_done {
            self.buffer.extend_from_slice(b"<root>");
            self.header_done = true;
        }
        while self.buffer.len() < BUFFER_CHUNK && self.index < self.count {
            let _ = write!(
                self.buffer,
                "<item id=\"{0}\"><name>value {0}</name></item>",
                self.index
            );
            self.index += 1;
        }
        if self.index >= self.count && !self.footer_done {
            self.buffer.extend_from_slice(b"</root>");
            self.footer_done = true;
        }
    }
}

impl Read for XmlGenerator {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.buffer.len() {
            self.fill();
            if self.offset >= self.buffer.len() {
                return Ok(0);
            }
        }
        let n = out.len().min(self.buffer.len() - self.offset);
        out[..n].copy_from_slice(&self.buffer[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

/// Synthesizes `[{"id":N,"name":"value N"},…]` into a fixed buffer.
struct JsonGenerator {
    count: usize,
    index: usize,
    buffer: Vec<u8>,
    offset: usize,
    header_done: bool,
    footer_done: bool,
}

impl JsonGenerator {
    fn new(count: usize) -> Self {
        JsonGenerator {
            count,
            index: 0,
            buffer: Vec::with_capacity(BUFFER_CHUNK + 64),
            offset: 0,
            header_done: false,
            footer_done: false,
        }
    }

    fn fill(&mut self) {
        self.buffer.clear();
        self.offset = 0;
        if !self.header_done {
            self.buffer.push(b'[');
            self.header_done = true;
        }
        while self.buffer.len() < BUFFER_CHUNK && self.index < self.count {
            if self.index > 0 {
                self.buffer.push(b',');
            }
            let _ = write!(
                self.buffer,
                "{{\"id\":{0},\"name\":\"value {0}\"}}",
                self.index
            );
            self.index += 1;
        }
        if self.index >= self.count && !self.footer_done {
            self.buffer.push(b']');
            self.footer_done = true;
        }
    }
}

impl Read for JsonGenerator {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.buffer.len() {
            self.fill();
            if self.offset >= self.buffer.len() {
                return Ok(0);
            }
        }
        let n = out.len().min(self.buffer.len() - self.offset);
        out[..n].copy_from_slice(&self.buffer[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

/// Documents of `count` XML items: the per-item text is ~38 bytes.
const XML_ITEM_BYTES: usize = 38;

#[test]
fn streaming_digest_holds_constant_memory() {
    // 1. Correctness on a materialized document small enough to hash in
    //    memory: the generated stream equals the in-memory digest.
    let mut materialized = String::from("<root>");
    for index in 0..2000 {
        let _ = write!(
            materialized,
            "<item id=\"{index}\"><name>value {index}</name></item>"
        );
    }
    materialized.push_str("</root>");
    assert_eq!(
        digest_io(XmlGenerator::new(2000), Format::Xml).unwrap(),
        canonical_digest(Format::Xml, &materialized).unwrap()
    );
    drop(materialized);

    // 2. The memory bound: an 8 MiB and a 32 MiB document both hash
    //    within a small constant of the baseline, and the peak does not
    //    grow with the document size.
    const BOUND: usize = 1024 * 1024;
    let mut xml_peaks = Vec::new();
    for (count, label) in [
        (8 * 1024 * 1024 / XML_ITEM_BYTES, "8 MiB"),
        (32 * 1024 * 1024 / XML_ITEM_BYTES, "32 MiB"),
    ] {
        let (digest, peak) = measure(|| digest_io(XmlGenerator::new(count), Format::Xml));
        let digest = digest.unwrap_or_else(|error| panic!("xml {label}: {error}"));
        assert_eq!(digest.len(), 64, "xml {label}: digest shape");
        assert!(
            peak < BOUND,
            "xml {label}: streaming digest peaked at {peak} bytes (bound {BOUND})"
        );
        xml_peaks.push(peak);
    }
    assert!(
        xml_peaks[1] <= xml_peaks[0] + 64 * 1024,
        "xml peak grew with the document: {xml_peaks:?}"
    );

    // 3. The same bound holds for JSON (root array of small objects;
    //    arrays stream and each object is small).
    let mut json_small = String::from("[");
    for index in 0..2000 {
        if index > 0 {
            json_small.push(',');
        }
        let _ = write!(json_small, "{{\"id\":{index},\"name\":\"value {index}\"}}");
    }
    json_small.push(']');
    assert_eq!(
        digest_io(JsonGenerator::new(2000), Format::Json).unwrap(),
        canonical_digest(Format::Json, &json_small).unwrap()
    );
    drop(json_small);
    let mut json_peaks = Vec::new();
    for (count, label) in [(100_000, "~3 MiB"), (400_000, "~13 MiB")] {
        let (digest, peak) = measure(|| digest_io(JsonGenerator::new(count), Format::Json));
        let digest = digest.unwrap_or_else(|error| panic!("json {label}: {error}"));
        assert_eq!(digest.len(), 64, "json {label}: digest shape");
        assert!(
            peak < BOUND,
            "json {label}: streaming digest peaked at {peak} bytes (bound {BOUND})"
        );
        json_peaks.push(peak);
    }
    assert!(
        json_peaks[1] <= json_peaks[0] + 256 * 1024,
        "json peak grew with the document: {json_peaks:?}"
    );

    // 4. Contrast: the in-memory lane allocates with the document — a
    //    2 MiB document's in-memory canonicalization peaks well above
    //    the streaming bound.
    let count = 2 * 1024 * 1024 / XML_ITEM_BYTES;
    let mut document = String::from("<root>");
    for index in 0..count {
        let _ = write!(
            document,
            "<item id=\"{index}\"><name>value {index}</name></item>"
        );
    }
    document.push_str("</root>");
    let (digest, peak) = measure(|| canonical_digest(Format::Xml, &document));
    assert_eq!(digest.unwrap().len(), 64);
    assert!(
        peak > 2 * 1024 * 1024,
        "in-memory canonicalization should scale with the document (peaked at {peak})"
    );
}
