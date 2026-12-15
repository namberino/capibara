//! The rule language: parsing, checking, compiling, and running rules, and
//! the rule packs that hold them.

mod capa;
mod compile;
mod pack;
mod redundancy;
mod run;
mod store;
mod syntax;

pub use capa::{CapaFile, ComKind, ComNames, Imported, import_capa, import_capa_with};
pub use compile::{
    Compiled, CompiledQuery, CompiledRule, DerivedPredicate, Diagnostic, PackSource, QUERY_FILE,
    Scope, Severity, check_redundancy, compile, compile_query, derived_predicates,
};
pub use pack::{
    Dependency, Manifest, Pack, PackError, PackTest, is_pack_name, load_pack, load_tests,
    parse_manifest,
};
pub use run::{
    DEFAULT_BUDGET, Explained, Match, QueryResults, Run, explain, explain_tree, run,
    run_on_sources, run_query,
};
pub use store::{LockEntry, Store, StoreError};
pub use syntax::{
    Atom, Clause, Comparison, Literal, MetaValue, Position, RuleDef, RuleFile, SyntaxError, Term,
    parse, parse_query,
};
