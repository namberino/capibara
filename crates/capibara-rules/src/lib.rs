//! The rule language: parsing, checking, compiling, and running rules, and
//! the rule packs that hold them.

mod capa;
mod compile;
mod index;
mod pack;
mod redundancy;
mod run;
mod signing;
mod store;
mod syntax;

pub use capa::{CapaFile, ComKind, ComNames, Imported, import_capa, import_capa_with};
pub use compile::{
    Compiled, CompiledQuery, CompiledRule, DerivedPredicate, Diagnostic, PackSource, QUERY_FILE,
    Scope, Severity, check_redundancy, compile, compile_query, derived_predicates,
};
pub use index::{DEFAULT_INDEX, INDEX_FORMAT, Index, IndexEntry};
pub use pack::{
    Dependency, MAX_MODULE_SIZE, Manifest, Pack, PackError, PackTest, Plugin, PluginFact,
    is_pack_name, load_pack, load_tests, parse_manifest,
};
pub use run::{
    DEFAULT_BUDGET, Explained, Match, QueryResults, Run, explain, explain_tree, run,
    run_on_sources, run_query,
};
pub use signing::{
    NAMESPACE, PackDigest, SIGNATURE_FILE, Signer, SigningError, TrustedKeys, digest, fingerprint,
    openssh, parse_public_key, sign, verify, verify_text,
};
pub use ssh_key::PublicKey;
pub use store::{
    Config, Installed, LockEntry, Policy, SignatureStatus, Store, StoreError, Verified,
};
pub use syntax::{
    Atom, Clause, Comparison, Literal, MetaValue, Position, RuleDef, RuleFile, SyntaxError, Term,
    parse, parse_query,
};
