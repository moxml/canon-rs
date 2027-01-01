//! Mutable processing state for one CBOR-LD encode/decode run.
//!
//! Mirrors the `state` map threaded through the specification's
//! algorithms: the registry entry, the type tables (and reverse
//! tables), the processing model, the context loader's term-codec map,
//! the initial active context and the types encoded as bytes.

use std::collections::BTreeMap;

use super::active_context::{ActiveContext, TermDef};
use super::codecs::CodecId;
use super::context::ContextLoader;
use super::registry::TypeTables;
use super::value::Value;

/// The conversion strategy selected by the encoding/decoding algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strategy {
    /// JSON-LD → CBOR-LD.
    Compression,
    /// CBOR-LD → JSON-LD.
    Decompression,
}

/// A term entry's metadata during one conversion step.
#[derive(Debug, Clone)]
pub(crate) struct TermInfo {
    pub term: String,
    pub definition: TermDef,
    pub term_id: Value,
    pub plural: bool,
}

pub(crate) struct State<'a> {
    pub type_table: TypeTables,
    pub reverse_type_table: BTreeMap<String, BTreeMap<u64, super::registry::TableKey>>,
    pub semantic_compression: bool,
    pub encoders: BTreeMap<String, CodecId>,
    pub decoders: BTreeMap<String, CodecId>,
    pub strategy: Strategy,
    context_loader: Option<ContextLoader<'a>>,
    pub initial_active_context: ActiveContext,
}

impl<'a> State<'a> {
    pub(crate) fn new(
        type_table: TypeTables,
        reverse_type_table: BTreeMap<String, BTreeMap<u64, super::registry::TableKey>>,
    ) -> Self {
        State {
            type_table,
            reverse_type_table,
            semantic_compression: true,
            encoders: BTreeMap::new(),
            decoders: BTreeMap::new(),
            strategy: Strategy::Compression,
            context_loader: None,
            initial_active_context: ActiveContext::new(BTreeMap::new(), None),
        }
    }

    pub(crate) fn set_context_loader(&mut self, loader: ContextLoader<'a>) {
        self.context_loader = Some(loader);
    }

    pub(crate) fn loader(&self) -> &ContextLoader<'a> {
        self.context_loader
            .as_ref()
            .expect("context loader is initialized before conversion")
    }

    pub(crate) fn loader_mut(&mut self) -> &mut ContextLoader<'a> {
        self.context_loader
            .as_mut()
            .expect("context loader is initialized before conversion")
    }

    /// The codec bound to `type_name` for encoding, or `None`.
    pub(crate) fn type_encoder(&self, type_name: &str) -> Option<CodecId> {
        self.encoders.get(type_name).copied()
    }

    /// The codec bound to `type_name` for decoding, or `None`.
    pub(crate) fn type_decoder(&self, type_name: &str) -> Option<CodecId> {
        self.decoders.get(type_name).copied()
    }
}
