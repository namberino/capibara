//! Capibara as a library: the analysis of a file, its report, ad hoc
//! queries, explanations of matches, and the fact cache.
//!
//! The `capibara` command, its MCP server, and other programs use this
//! crate, so they all analyze files the same way.
//!
//! ```no_run
//! use capibara::{FactCache, Profile, RuleSet, load_facts};
//! use capibara_rules::{DEFAULT_BUDGET, Store};
//!
//! # fn main() -> anyhow::Result<()> {
//! let rules = RuleSet::load(&Store::open(Store::default_root()), &[], true)?;
//! let data = std::fs::read("sample.exe")?;
//! let cache = FactCache::from_env()?;
//! let facts = load_facts(&data, None, Profile::Default, &rules.signatures, cache.as_ref())?;
//! let query = capibara::compile_query(&rules, r#"call_api(S, _, "VirtualAlloc")"#)?;
//! let results = capibara::run_query(&query, &facts.facts, DEFAULT_BUDGET)?;
//! println!("{}", capibara::results_text(&results, None));
//! # Ok(())
//! # }
//! ```

mod cache;
mod explain;
mod hidden;
mod pipeline;
mod query;
mod report;
mod rules;
mod schemas;

pub use cache::{
    CacheEntry, DEFAULT_LIMIT_MB, FactCache, FactKey, LoadedFacts, add_plugin_facts, load_facts,
    sha256, snapshot_metadata,
};
pub use capibara_plugins::Plugins;
pub use explain::{ExplainedFact, ExplainedMatch, Explanation, explain_rule, find_rule};
pub use pipeline::{Analyzed, Profile, Raw, analyze, load};
pub use query::{compile_query, results_json, results_summary, results_text, run_query};
pub use report::build_report;
pub use rules::{RuleSet, SignatureSet, gather_packs, run_plugins};
pub use schemas::{fact_schema_json, fact_schema_text, report_json_schema};
