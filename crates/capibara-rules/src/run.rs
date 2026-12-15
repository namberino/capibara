//! Runs compiled rules over facts.

use capibara_engine::{Derivation, EvalError, Outcome, RelationId, Value, evaluate};
use capibara_facts::{Facts, Term, Type};

use crate::compile::{Compiled, CompiledQuery};

/// A match of a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    /// The index of the rule in [`Compiled::rules`].
    pub rule: usize,
    /// Where the rule matched: the address of the function, block, or
    /// instruction, or 0 for a file rule.
    pub location: u64,
}

/// The result of running rules.
#[derive(Clone, Debug)]
pub struct Run {
    /// The matches, by rule and then by location.
    pub matches: Vec<Match>,
    /// The engine's result, for explanations.
    pub outcome: Outcome,
}

/// The default budget of join steps.
pub const DEFAULT_BUDGET: u64 = 2_000_000_000;

/// Runs compiled rules over facts, within a budget of join steps.
pub fn run(compiled: &Compiled, facts: &Facts, budget: u64) -> Result<Run, EvalError> {
    run_on_sources(compiled, facts, budget, None)
}

/// Runs compiled rules over the facts of some sources only, or of all
/// sources if `sources` is None, within a budget of join steps.
pub fn run_on_sources(
    compiled: &Compiled,
    facts: &Facts,
    budget: u64,
    sources: Option<&[&str]>,
) -> Result<Run, EvalError> {
    let mut database = compiled.database.clone();
    // Only the relations that some clause reads need facts, which matters
    // for programs narrowed to a few rules.
    let mut read = Vec::new();
    for rule in &compiled.program.rules {
        for literal in &rule.body {
            literal.dependencies(&mut read);
        }
    }
    let read: std::collections::HashSet<RelationId> =
        read.into_iter().map(|(relation, _)| relation).collect();
    for predicate in facts.predicates() {
        let Some(relation) = compiled.inputs.get(predicate) else {
            continue;
        };
        let restricted: Vec<(&[String], RelationId)> = compiled
            .restricted_inputs
            .range((predicate.to_string(), Vec::new())..)
            .take_while(|((name, _), _)| name == predicate)
            .filter(|(_, relation)| read.contains(relation))
            .map(|((_, sources), &relation)| (sources.as_slice(), relation))
            .collect();
        let whole = read.contains(relation);
        if !whole && restricted.is_empty() {
            continue;
        }
        // The schema checks the facts it describes, but a snapshot can hold
        // facts of a plugin with the wrong number of arguments, which the
        // engine can't take.
        let arity = compiled.program.relations[relation.0 as usize].arity;
        for (terms, source) in facts.relation_with_sources(predicate) {
            if sources.is_some_and(|sources| !sources.contains(&source)) || terms.len() != arity {
                continue;
            }
            let values: Vec<Value> = terms
                .iter()
                .map(|term| match term {
                    Term::Int(value) => Value::Int(*value),
                    Term::Str(text) => database.intern(text),
                })
                .collect();
            if whole {
                database.insert(relation.0 as usize, &values);
            }
            for (sources, relation) in &restricted {
                if sources.iter().any(|name| name == source) {
                    database.insert(relation.0 as usize, &values);
                }
            }
        }
    }
    let outcome = evaluate(&compiled.program, database, budget)?;
    let mut matches = Vec::new();
    for (index, rule) in compiled.rules.iter().enumerate() {
        let mut locations: Vec<u64> = outcome
            .database
            .relation(rule.relation.0 as usize)
            .rows()
            .filter_map(|row| match row[0] {
                Value::Int(location) => Some(location),
                Value::Sym(_) => None,
            })
            .collect();
        locations.sort_unstable();
        matches.extend(locations.into_iter().map(|location| Match {
            rule: index,
            location,
        }));
    }
    Ok(Run { matches, outcome })
}

/// The results of an ad hoc query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryResults {
    /// The variables of the query, which name the columns.
    pub columns: Vec<String>,
    /// The type of each column: from the predicates that bind it, or from
    /// its values, or int if neither says.
    pub types: Vec<Type>,
    /// The distinct rows of values of the variables, sorted. A query
    /// without variables that holds has one empty row.
    pub rows: Vec<Vec<Term>>,
    /// The join steps that evaluation took.
    pub steps: u64,
    /// True if evaluation ran out of budget, so rows may be missing.
    pub partial: bool,
}

/// Runs an ad hoc query over facts, within a budget of join steps.
pub fn run_query(
    query: &CompiledQuery,
    facts: &Facts,
    budget: u64,
) -> Result<QueryResults, EvalError> {
    let run = run(&query.compiled, facts, budget)?;
    let database = &run.outcome.database;
    let mut rows: Vec<Vec<Term>> = database
        .relation(query.relation.0 as usize)
        .rows()
        .map(|row| {
            row.iter()
                .map(|value| match value {
                    Value::Int(number) => Term::Int(*number),
                    Value::Sym(_) => Term::str(database.text(value).unwrap_or("")),
                })
                .collect()
        })
        .collect();
    rows.sort();
    rows.dedup();
    let types = query
        .types
        .iter()
        .enumerate()
        .map(|(column, kind)| {
            kind.or_else(|| rows.first().map(|row| row[column].kind()))
                .unwrap_or(Type::Int)
        })
        .collect();
    Ok(QueryResults {
        columns: query.columns.clone(),
        types,
        rows,
        steps: run.outcome.steps,
        partial: run.outcome.partial,
    })
}

/// A fact in the explanation of a match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explained {
    /// How deep the fact is in the derivation: 0 for the match.
    pub depth: usize,
    /// The predicate, or `rule:` and the rule name for matches of rules.
    pub predicate: String,
    /// The arguments.
    pub terms: Vec<Term>,
    /// The label of the clause that derived the fact, for derived facts
    /// whose derivation the engine recorded.
    pub clause: Option<String>,
}

/// The deepest derivation that explanations show.
const MAX_DEPTH: usize = 64;

/// Returns the derivation of a match: the match, the clause that derived
/// it, and the facts that matched the clause's body, each followed by its
/// own derivation when the engine recorded one. Facts of the relations that
/// goal-directed evaluation adds, which only say what a rule asked about,
/// are left out.
pub fn explain_tree(compiled: &Compiled, run: &Run, found: &Match) -> Vec<Explained> {
    let relation = compiled.rules[found.rule].relation;
    let mut facts = Vec::new();
    let row = run
        .outcome
        .database
        .relation(relation.0 as usize)
        .find(&[Value::Int(found.location)]);
    if let Some(row) = row {
        explain_fact(compiled, run, relation, row, 0, &mut facts);
    }
    facts
}

/// Returns the derivation of a match as indented lines: the rule clause,
/// then the facts that matched its body, with the derivations of matches of
/// other rules nested below them.
pub fn explain(compiled: &Compiled, run: &Run, found: &Match) -> Vec<String> {
    let mut lines = Vec::new();
    for fact in explain_tree(compiled, run, found) {
        let indent = "  ".repeat(fact.depth);
        let terms: Vec<String> = fact.terms.iter().map(Term::to_string).collect();
        lines.push(format!("{indent}{}({})", fact.predicate, terms.join(", ")));
        if let Some(clause) = fact.clause {
            lines.push(format!("{indent}  by {clause}"));
        }
    }
    lines
}

fn explain_fact(
    compiled: &Compiled,
    run: &Run,
    relation: RelationId,
    row: u32,
    depth: usize,
    facts: &mut Vec<Explained>,
) {
    let database = &run.outcome.database;
    let terms: Vec<Term> = database
        .relation(relation.0 as usize)
        .row(row)
        .iter()
        .map(|value| match value {
            Value::Int(number) => Term::Int(*number),
            Value::Sym(_) => Term::str(database.text(value).unwrap_or("")),
        })
        .collect();
    // Relations of facts restricted to sources have the predicate and the
    // sources in their names.
    let name = &compiled.program.info(relation).name;
    let predicate = name
        .split_once(" from ")
        .map_or(name.as_str(), |(predicate, _)| predicate)
        .to_string();
    let derivation = (depth <= MAX_DEPTH)
        .then(|| run.outcome.derivations.get(&(relation, row)))
        .flatten();
    facts.push(Explained {
        depth,
        predicate,
        terms,
        clause: derivation.map(|derivation| {
            // Goal-directed evaluation names the demand that a copy of a
            // clause serves, which explanations don't need.
            let label = &compiled.program.rules[derivation.rule].label;
            match label.find(" for magic:") {
                Some(end) => label[..end].to_string(),
                None => label.clone(),
            }
        }),
    });
    if let Some(Derivation { premises, .. }) = derivation {
        for &(premise, premise_row) in premises {
            if compiled.program.info(premise).name.starts_with("magic:") {
                continue;
            }
            explain_fact(compiled, run, premise, premise_row, depth + 2, facts);
        }
    }
}
