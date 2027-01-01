//! Chunked event readers over the engines' recorder C ABI.
//!
//! The published `leptris` and `yeptris` Rust crates pin their parse
//! entry points to whole slices (`leptris::sax::parse(&[u8], ..)`,
//! `yeptris::event::Puller::new(&[u8])`); in the versions canon-rs
//! depends on, neither wraps the engines' own chunked event recorders.
//! Those recorders ship in the exact engine sources the crates compile
//! and link (`libleptris`'s `sax/recorder.c`, `libyeptris`'s
//! `events/recorder.c`), and their record layouts are the engines'
//! ABI-pinned public contract ("fixed layout — FFI mirrors this" /
//! "44B — the bindings mirror this layout"). Binding them directly is
//! what lets [`crate::digest_io`] and [`crate::canonicalize_io`] feed
//! constant-size chunks instead of holding the document.
//!
//! The `unsafe` in this module is exactly that boundary: declare the
//! C symbols, hold the opaque handle for the recorder's lifetime, and
//! view the record/arena buffers the engine returns for the duration
//! of the current chunk (the engine's documented validity window).

#![allow(unsafe_code)]

use std::ffi::{c_char, c_int, c_void};

use crate::error::{Error, Result};

// ---------------------------------------------------------------------------
// leptris SAX event recorder (libleptris sax.h / types.h)
// ---------------------------------------------------------------------------

/// `LeptrisSaxEventKind` (types.h) values the writer consumes.
pub(crate) const SAX_START_ELEMENT: u8 = 2;
pub(crate) const SAX_END_ELEMENT: u8 = 3;
pub(crate) const SAX_CHARACTERS: u8 = 4;
pub(crate) const SAX_COMMENT: u8 = 5;
pub(crate) const SAX_CDATA: u8 = 6;
pub(crate) const SAX_PI: u8 = 7;
pub(crate) const SAX_ERROR: u8 = 10;

/// `LeptrisSaxEventRecord` (types.h): fixed 40-byte layout, strings
/// sliced out of the recorder arena by offset and length.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LeptrisSaxEventRecord {
    pub(crate) kind: u8,
    pub(crate) reserved: [u8; 7],
    pub(crate) name_off: u32,
    pub(crate) name_len: u32,
    pub(crate) text_off: u32,
    pub(crate) text_len: u32,
    pub(crate) attrs_off: u32,
    pub(crate) attr_count: u32,
    pub(crate) line: u32,
    pub(crate) column: u32,
}

const _: () = assert!(std::mem::size_of::<LeptrisSaxEventRecord>() == 40);

fn arena_slice(arena: &[u8], off: u32, len: u32) -> &[u8] {
    let start = off as usize;
    let end = start.saturating_add(len as usize);
    if end > arena.len() {
        return &[];
    }
    &arena[start..end]
}

impl LeptrisSaxEventRecord {
    /// The event's name / PI target bytes.
    pub(crate) fn name<'a>(&self, arena: &'a [u8]) -> &'a [u8] {
        arena_slice(arena, self.name_off, self.name_len)
    }

    /// The event's text / PI data / error message bytes.
    pub(crate) fn text<'a>(&self, arena: &'a [u8]) -> &'a [u8] {
        arena_slice(arena, self.text_off, self.text_len)
    }

    /// The start-element attribute pairs in source order, namespace
    /// declarations inline (the recorder packs `name\0value\0…`),
    /// appended to a caller-owned vector so repeated elements reuse
    /// one allocation.
    pub(crate) fn attributes<'a>(&self, arena: &'a [u8], out: &mut Vec<(&'a [u8], &'a [u8])>) {
        out.clear();
        if self.attr_count == 0 {
            return;
        }
        out.reserve(self.attr_count as usize);
        let mut pos = self.attrs_off as usize;
        for _ in 0..self.attr_count {
            let Some(name) = next_arena_string(arena, &mut pos) else {
                break;
            };
            let Some(value) = next_arena_string(arena, &mut pos) else {
                break;
            };
            out.push((name, value));
        }
    }
}

fn next_arena_string<'a>(arena: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos >= arena.len() {
        return None;
    }
    let rest = &arena[*pos..];
    let end = rest.iter().position(|&b| b == 0)?;
    let value = &rest[..end];
    *pos += end + 1;
    Some(value)
}

extern "C" {
    fn leptris_sax_recorder_new() -> *mut c_void;
    fn leptris_sax_recorder_feed(
        recorder: *mut c_void,
        xml: *const c_char,
        len: usize,
        is_final: c_int,
    ) -> c_int;
    fn leptris_sax_recorder_records(
        recorder: *mut c_void,
        count: *mut usize,
    ) -> *const LeptrisSaxEventRecord;
    fn leptris_sax_recorder_arena(recorder: *mut c_void, len: *mut usize) -> *const c_char;
    fn leptris_sax_recorder_free(recorder: *mut c_void);
}

/// One chunked SAX feed (`leptris_sax_recorder_*`). The recorder rides
/// the engine's streaming state machine: events emit per chunk and
/// memory stays bounded by the parser's depth and one chunk's events.
pub(crate) struct LeptrisRecorder {
    raw: *mut c_void,
}

impl LeptrisRecorder {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: `leptris_sax_recorder_new` returns a fresh handle or
        // NULL; the handle is owned by this struct and freed on drop.
        let raw = unsafe { leptris_sax_recorder_new() };
        if raw.is_null() {
            return Err(Error::C14n(
                "leptris SAX recorder allocation failed".to_string(),
            ));
        }
        Ok(LeptrisRecorder { raw })
    }

    /// Feeds one chunk; `last` finalizes the document. Returns the
    /// engine's status (0 = ok). Records for the chunk are drained
    /// with [`LeptrisRecorder::records`] immediately after the call.
    pub(crate) fn feed(&mut self, chunk: &[u8], last: bool) -> bool {
        // The C entry rejects a NULL chunk pointer even with len 0;
        // `&[]`'s dangling pointer is non-null, and an explicit buffer
        // keeps the call obviously valid.
        static EMPTY: [u8; 1] = [0];
        let (ptr, len) = if chunk.is_empty() {
            (EMPTY.as_ptr(), 0usize)
        } else {
            (chunk.as_ptr(), chunk.len())
        };
        // SAFETY: ptr/len describe a live buffer for the call; the
        // handle is valid until drop.
        let rc = unsafe {
            leptris_sax_recorder_feed(self.raw, ptr as *const c_char, len, c_int::from(last))
        };
        rc == 0
    }

    /// The records and packed string arena of the most recent feed,
    /// valid until the next feed or drop.
    pub(crate) fn records(&self) -> (&[LeptrisSaxEventRecord], &[u8]) {
        let mut count = 0usize;
        let mut arena_len = 0usize;
        // SAFETY: both accessors return pointers into recorder-owned
        // buffers valid until the next feed (the documented window);
        // the slices are borrowed for `&self`, which cannot overlap
        // the `&mut self` of the next feed.
        unsafe {
            let recs = leptris_sax_recorder_records(self.raw, &mut count);
            let arena = leptris_sax_recorder_arena(self.raw, &mut arena_len);
            let recs = if count == 0 || recs.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(recs, count)
            };
            let arena = if arena_len == 0 || arena.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(arena as *const u8, arena_len)
            };
            (recs, arena)
        }
    }
}

impl Drop for LeptrisRecorder {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this struct and freed once.
        unsafe { leptris_sax_recorder_free(self.raw) };
    }
}

// SAFETY: a recorder owns a self-contained parser instance (the
// streaming state machine keeps all state in the handle — no
// thread-local or global parse state), and `&mut self` on `feed`
// guarantees a single thread uses it at a time; moving it between
// threads is sound.
unsafe impl Send for LeptrisRecorder {}

// ---------------------------------------------------------------------------
// yeptris event recorder (libyeptris events.h / types.h)
// ---------------------------------------------------------------------------

/// `YeptrisEventType` (events.h).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_DOCUMENT_START: u8 = 3;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_DOCUMENT_END: u8 = 4;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_SEQUENCE_START: u8 = 5;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_SEQUENCE_END: u8 = 6;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_MAPPING_START: u8 = 7;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_MAPPING_END: u8 = 8;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_SCALAR: u8 = 9;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_EV_ALIAS: u8 = 10;

/// `YeptrisStatus` (error.h) values the streaming lane distinguishes.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const YEPTRIS_ERROR_ENCODING: i32 = 4;

/// `YeptrisEventRecord` (events.h): the ABI-pinned 44-byte record,
/// strings sliced out of the recorder arena as byte offsets.
#[cfg(not(target_arch = "wasm32"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct YeptrisEventRecord {
    pub(crate) type_: u8,
    pub(crate) style: u8,
    pub(crate) flags: u8,
    pub(crate) tag_id: u8,
    pub(crate) line: u32,
    pub(crate) col: u32,
    pub(crate) end_line: u32,
    pub(crate) end_col: u32,
    pub(crate) value_off: u32,
    pub(crate) value_len: u32,
    pub(crate) anchor_off: u32,
    pub(crate) anchor_len: u32,
    pub(crate) tag_off: u32,
    pub(crate) tag_len: u32,
}

#[cfg(not(target_arch = "wasm32"))]
const _: () = assert!(std::mem::size_of::<YeptrisEventRecord>() == 44);

#[cfg(not(target_arch = "wasm32"))]
impl YeptrisEventRecord {
    /// The scalar content or alias name.
    pub(crate) fn value<'a>(&self, arena: &'a [u8]) -> &'a [u8] {
        arena_slice(arena, self.value_off, self.value_len)
    }

    /// The node's anchor, when one was present.
    pub(crate) fn anchor<'a>(&self, arena: &'a [u8]) -> Option<&'a [u8]> {
        self.anchor_len()
            .map(|len| arena_slice(arena, self.anchor_off, len))
    }

    fn anchor_len(&self) -> Option<u32> {
        (self.anchor_len > 0).then_some(self.anchor_len)
    }

    /// The node's resolved explicit tag, when one was present.
    pub(crate) fn tag<'a>(&self, arena: &'a [u8]) -> Option<&'a [u8]> {
        (self.tag_len > 0).then(|| arena_slice(arena, self.tag_off, self.tag_len))
    }
}

#[cfg(not(target_arch = "wasm32"))]
extern "C" {
    fn yeptris_recorder_new() -> *mut c_void;
    fn yeptris_recorder_feed(
        recorder: *mut c_void,
        chunk: *const c_char,
        len: usize,
        last: c_int,
    ) -> c_int;
    fn yeptris_recorder_records(
        recorder: *mut c_void,
        count: *mut usize,
    ) -> *const YeptrisEventRecord;
    fn yeptris_recorder_arena(recorder: *mut c_void, len: *mut usize) -> *const c_char;
    fn yeptris_recorder_status(recorder: *mut c_void, line: *mut u32, col: *mut u32) -> c_int;
    fn yeptris_recorder_free(recorder: *mut c_void);
}

/// One chunked event feed (`yeptris_recorder_*`). The engine steps the
/// parse per feed, advancing on each completed document.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct YeptrisRecorder {
    raw: *mut c_void,
}

#[cfg(not(target_arch = "wasm32"))]
impl YeptrisRecorder {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: returns a fresh handle or NULL; owned and freed here.
        let raw = unsafe { yeptris_recorder_new() };
        if raw.is_null() {
            return Err(Error::YamlParse(
                "yeptris recorder allocation failed".to_string(),
            ));
        }
        Ok(YeptrisRecorder { raw })
    }

    /// Feeds one chunk; `last` flushes the trailing document. Returns
    /// the engine's status code (0 = ok).
    pub(crate) fn feed(&mut self, chunk: &[u8], last: bool) -> i32 {
        static EMPTY: [u8; 1] = [0];
        let (ptr, len) = if chunk.is_empty() {
            (EMPTY.as_ptr(), 0usize)
        } else {
            (chunk.as_ptr(), chunk.len())
        };
        // SAFETY: ptr/len describe a live buffer for the call; the
        // handle is valid until drop.
        unsafe { yeptris_recorder_feed(self.raw, ptr as *const c_char, len, c_int::from(last)) }
    }

    /// The records and string arena of the most recent feed, valid
    /// until the next feed or drop.
    pub(crate) fn records(&self) -> (&[YeptrisEventRecord], &[u8]) {
        let mut count = 0usize;
        let mut arena_len = 0usize;
        // SAFETY: pointers into recorder-owned buffers valid until the
        // next feed; the borrow ties them to `&self`.
        unsafe {
            let recs = yeptris_recorder_records(self.raw, &mut count);
            let arena = yeptris_recorder_arena(self.raw, &mut arena_len);
            let recs = if count == 0 || recs.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(recs, count)
            };
            let arena = if arena_len == 0 || arena.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(arena as *const u8, arena_len)
            };
            (recs, arena)
        }
    }

    /// The last feed's 1-based error position (0 when unknown).
    pub(crate) fn error_position(&self) -> (u32, u32) {
        let mut line = 0u32;
        let mut col = 0u32;
        // SAFETY: out-pointers are valid locals; the handle is live.
        unsafe { yeptris_recorder_status(self.raw, &mut line, &mut col) };
        (line, col)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for YeptrisRecorder {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this struct and freed once.
        unsafe { yeptris_recorder_free(self.raw) };
    }
}

// SAFETY: as `LeptrisRecorder` — the recorder owns a self-contained
// engine (per-instance allocator and state, no thread-local state) and
// `&mut self` serializes access; moving it between threads is sound.
#[cfg(not(target_arch = "wasm32"))]
unsafe impl Send for YeptrisRecorder {}
