//! Facts about a program, which rules match against.
//!
//! The fact schema in `schema/facts.toml` defines the predicates. This
//! crate extracts facts from a loaded file and its recovered code, keeps
//! them in a [`Facts`] set, and saves and reads them as snapshots. It also
//! identifies library functions from symbols and signatures.

mod aarch64;
mod db;
mod extract;
mod signatures;
mod snapshot;

pub use db::{
    Argument, FactError, Facts, ORIGINAL, PredicateDef, Schema, SchemaError, SourceDef, Term, Type,
    check, is_extension_name, is_identifier, parse_schema, schema,
};
pub use extract::{extract, extract_with_signatures};
pub use signatures::{
    DEFAULT_MIN_SIZE, LibraryFunction, Signature, SignatureError, Signatures, function_hash,
    identify, make_signatures, parse_signatures, write_signatures,
};
pub use snapshot::{
    Metadata, SnapshotError, parse_fact, parse_term, read_snapshot, write_snapshot,
};
