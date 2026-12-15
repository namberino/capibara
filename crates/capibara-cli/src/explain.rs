//! The `explain` and `query` commands.

use anyhow::{Context, Result};
use capibara::{
    Profile, add_plugin_facts, compile_query, explain_rule, find_rule, load_facts, results_json,
    results_summary, results_text, run_query,
};

use crate::analyze::{load_rules, open_cache, raw_options, read_file, write_output};
use crate::{ExplainArgs, QueryArgs};

pub(crate) fn explain_command(args: &ExplainArgs) -> Result<()> {
    let rules = load_rules(args.home.as_deref(), &args.pack, !args.no_installed)?;
    // Check the rule's name before analyzing the file.
    find_rule(&rules, &args.rule)?;
    let data = read_file(&args.file)?;
    let profile = if args.no_normalize {
        Profile::Fast
    } else {
        Profile::Default
    };
    let cache = open_cache(args.no_cache)?;
    let raw = raw_options(args.raw, args.base, args.os);
    let mut loaded = load_facts(&data, raw, profile, &rules.signatures, cache.as_ref())
        .with_context(|| format!("can't analyze {}", args.file.display()))?;
    if let Some(error) = &loaded.cache_error {
        eprintln!("warning: {error}");
    }
    for message in add_plugin_facts(&data, raw, &rules, &mut loaded.facts)? {
        eprintln!("warning: {message}");
    }
    let explanation = explain_rule(&rules, &loaded.facts, &args.rule, args.at, args.budget)?;
    let text = if args.json {
        let mut text = serde_json::to_string_pretty(&explanation.to_json(None))?;
        text.push('\n');
        text
    } else {
        explanation.to_text()
    };
    write_output(None, &text).context("can't write the explanation")
}

pub(crate) fn query_command(args: &QueryArgs) -> Result<()> {
    let rules = load_rules(args.home.as_deref(), &args.pack, !args.no_installed)?;
    // Check the query before analyzing the file.
    let query = compile_query(&rules, &args.query)?;
    let data = read_file(&args.file)?;
    let cache = open_cache(args.no_cache)?;
    let raw = raw_options(args.raw, args.base, args.os);
    let mut loaded = load_facts(
        &data,
        raw,
        args.profile.into(),
        &rules.signatures,
        cache.as_ref(),
    )
    .with_context(|| format!("can't analyze {}", args.file.display()))?;
    if let Some(error) = &loaded.cache_error {
        eprintln!("warning: {error}");
    }
    for message in add_plugin_facts(&data, raw, &rules, &mut loaded.facts)? {
        eprintln!("warning: {message}");
    }
    let results = run_query(&query, &loaded.facts, args.budget)?;
    if args.json {
        let mut text = serde_json::to_string_pretty(&results_json(&results, args.limit))?;
        text.push('\n');
        write_output(None, &text)?;
    } else {
        write_output(None, &results_text(&results, args.limit))?;
        eprintln!("{}", results_summary(&results, args.limit));
    }
    if results.partial && args.json {
        eprintln!("warning: evaluation ran out of budget, so rows may be missing");
    }
    Ok(())
}
