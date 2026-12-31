//! XML canonicalization (C14N 1.1 via leptris) and comparison.

mod c14n;
mod compare;
mod model;
mod render;
mod selection;

pub use c14n::{
    canonicalize, canonicalize_exclusive, canonicalize_exclusive_with, canonicalize_subset,
    ExclusiveC14nOptions,
};
pub(crate) use c14n::{parse_document, validate_namespaces};
pub(crate) use compare::compare_documents;
pub use compare::{compare_with, compare_with_options, XmlComparison};
pub(crate) use model::XML_NAMESPACE_URI;
