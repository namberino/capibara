//! Checks rules and compiles them for the engine.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use capibara_engine::{self as engine, Database, Program, RelationId, RelationInfo};
use capibara_facts::{Type, schema};

use crate::redundancy::{self, Logic, LogicClause, LogicLiteral, LogicRule, Pred, Resolved};
use crate::syntax::{
    Atom, Clause, Comparison, Literal, MetaValue, Position, RuleDef, RuleFile, Term, parse,
    parse_query,
};

/// How serious a problem in a rule is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Information about a rule that may help its author.
    Note,
    /// The rule works, but may not do what its author meant.
    Warning,
    /// The rule can't be used.
    Error,
}

/// A problem in a rule file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// How serious the problem is.
    pub severity: Severity,
    /// The file, as the caller named it.
    pub file: String,
    /// Where the problem is.
    pub position: Position,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let severity = match self.severity {
            Severity::Note => "note",
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        write!(
            f,
            "{}:{}: {severity}: {}",
            self.file, self.position, self.message
        )
    }
}

/// The scope of a rule: what it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The whole file.
    File,
    /// A function.
    Function,
    /// A basic block.
    Block,
    /// An instruction.
    Instruction,
}

impl Scope {
    fn parse(text: &str) -> Option<Scope> {
        Some(match text {
            "file" => Scope::File,
            "function" => Scope::Function,
            "block" => Scope::Block,
            "instruction" => Scope::Instruction,
            _ => return None,
        })
    }

    /// Returns the name of the scope.
    pub fn name(self) -> &'static str {
        match self {
            Scope::File => "file",
            Scope::Function => "function",
            Scope::Block => "block",
            Scope::Instruction => "instruction",
        }
    }
}

/// The rules of one pack, before checking.
#[derive(Clone, Debug, Default)]
pub struct PackSource {
    /// The pack name.
    pub name: String,
    /// The rule files, by the name to use in messages.
    pub files: Vec<(String, String)>,
    /// The facts that the pack's plugins add: their predicates' names and
    /// the types of their arguments. The pack's rules use them as they are,
    /// and the fact database names them with the pack's name in front.
    pub facts: Vec<(String, Vec<Type>)>,
}

/// A rule after compilation.
#[derive(Clone, Debug)]
pub struct CompiledRule {
    /// The full name, with the pack name.
    pub name: String,
    /// The pack.
    pub pack: String,
    /// The scope.
    pub scope: Scope,
    /// The metadata.
    pub meta: Vec<(String, MetaValue)>,
    /// The relation that holds its matches.
    pub relation: RelationId,
}

impl CompiledRule {
    /// Returns the strings of a metadata value, or nothing.
    pub fn meta_strings(&self, key: &str) -> Vec<String> {
        self.meta
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.strings())
            .unwrap_or_default()
    }

    /// Returns true for library rules, with `lib = true`, which other rules
    /// build on and which reports don't list.
    pub fn is_library(&self) -> bool {
        self.meta.iter().any(|(name, value)| {
            name == "lib" && matches!(value, MetaValue::Identifier(flag) if flag == "true")
        })
    }
}

/// Rules compiled for the engine.
#[derive(Clone, Debug)]
pub struct Compiled {
    /// The program.
    pub program: Program,
    /// An empty database with the program's relations, and the strings of
    /// the rules interned.
    pub database: Database,
    /// The rules, in the order of the packs and files.
    pub rules: Vec<CompiledRule>,
    /// The input relations, by predicate name.
    pub inputs: BTreeMap<String, RelationId>,
    /// The input relations that hold only the facts of some sources, by
    /// predicate name and the sorted names of the sources.
    pub restricted_inputs: BTreeMap<(String, Vec<String>), RelationId>,
    /// The names of the derived predicates of the schema, such as within
    /// and flows.
    pub derived: BTreeSet<String>,
}

impl Compiled {
    /// Returns the relations that the given rules, by index, depend on,
    /// with the rules' own relations.
    fn needed(&self, rules: &[usize]) -> HashSet<RelationId> {
        self.needed_by(rules.iter().map(|&index| self.rules[index].relation))
    }

    /// Returns the relations that the given relations depend on, with the
    /// relations themselves.
    fn needed_by(&self, relations: impl IntoIterator<Item = RelationId>) -> HashSet<RelationId> {
        let mut needed: HashSet<RelationId> = relations.into_iter().collect();
        loop {
            let before = needed.len();
            let mut dependencies = Vec::new();
            for rule in self
                .program
                .rules
                .iter()
                .filter(|rule| needed.contains(&rule.head))
            {
                for literal in &rule.body {
                    literal.dependencies(&mut dependencies);
                }
            }
            needed.extend(dependencies.into_iter().map(|(relation, _)| relation));
            if needed.len() == before {
                break;
            }
        }
        needed
    }

    /// Returns a copy that evaluates only what the given rules, by index,
    /// need. Other rules have no matches in its runs.
    pub fn narrowed(&self, rules: &[usize]) -> Compiled {
        let needed = self.needed(rules);
        let mut copy = self.clone();
        copy.program
            .rules
            .retain(|rule| needed.contains(&rule.head));
        copy
    }

    /// Returns true if a rule, by index, depends on a derived predicate of
    /// the schema, which can relate facts of different functions.
    pub fn uses_derived(&self, rule: usize) -> bool {
        self.needed(&[rule])
            .iter()
            .any(|relation| self.derived.contains(&self.program.info(*relation).name))
    }

    /// Returns the rules, by index, that depend on facts of any of the
    /// given schema predicates.
    pub fn rules_reading(&self, predicates: &BTreeSet<String>) -> Vec<usize> {
        let inputs: HashSet<RelationId> = self
            .inputs
            .iter()
            .filter(|(name, _)| predicates.contains(*name))
            .map(|(_, &relation)| relation)
            .chain(
                self.restricted_inputs
                    .iter()
                    .filter(|((name, _), _)| predicates.contains(name))
                    .map(|(_, &relation)| relation),
            )
            .collect();
        (0..self.rules.len())
            .filter(|&index| !self.needed(&[index]).is_disjoint(&inputs))
            .collect()
    }

    /// Returns a copy that evaluates only what the given rules, by index,
    /// need, and records how every derived fact was derived, not only the
    /// matches of rules. Explanations then show why derived predicates such
    /// as flows and reaches hold. Recording derivations costs memory, which
    /// limiting the rules keeps small.
    pub fn for_explaining(&self, rules: &[usize]) -> Compiled {
        let mut copy = self.narrowed(rules);
        let derived: HashSet<RelationId> =
            copy.program.rules.iter().map(|rule| rule.head).collect();
        for (index, relation) in copy.program.relations.iter_mut().enumerate() {
            if derived.contains(&RelationId(index as u32)) && !relation.name.starts_with("magic:") {
                relation.tracked = true;
            }
        }
        copy
    }
}

/// An ad hoc query, compiled with the rules of packs.
#[derive(Clone, Debug)]
pub struct CompiledQuery {
    /// The program, which evaluates only what the query needs.
    pub compiled: Compiled,
    /// The variables of the query, in the order they first appear, which
    /// name the columns of its results.
    pub columns: Vec<String>,
    /// The type of each column, where the predicates that bind it say.
    pub types: Vec<Option<Type>>,
    /// The relation that holds the results.
    pub relation: RelationId,
}

/// The name of the query in diagnostics.
pub const QUERY_FILE: &str = "query";

/// Checks and compiles an ad hoc query: the literals of a clause body, in
/// the rule language. The query can use the predicates of the fact schema,
/// the derived predicates, the built-in tests, the matches of the packs'
/// rules through `capability`, and the helper predicates of the packs that
/// no other pack also defines. Returns the compiled query if there are no
/// errors, and every diagnostic, those of the packs included.
pub fn compile_query(
    packs: &[PackSource],
    query: &str,
) -> (Option<CompiledQuery>, Vec<Diagnostic>) {
    let body = match parse_query(query) {
        Ok(body) => body,
        Err(syntax) => {
            return (
                None,
                vec![Diagnostic {
                    severity: Severity::Error,
                    file: QUERY_FILE.into(),
                    position: syntax.position,
                    message: syntax.message,
                }],
            );
        }
    };
    let columns = query_columns(&body);
    let clause = Clause {
        head: Atom {
            predicate: "query".into(),
            terms: columns.iter().cloned().map(Term::Variable).collect(),
            sources: Vec::new(),
            position: body.first().map(Literal::position).unwrap_or_default(),
        },
        body,
    };
    let (compiled, diagnostics) = compile_with(packs, Some(&clause), None);
    let compiled = compiled.map(|(compiled, relation)| {
        let (relation, types) = relation.expect("a query has a relation");
        let needed = compiled.needed_by([relation]);
        let mut narrowed = compiled;
        narrowed
            .program
            .rules
            .retain(|rule| needed.contains(&rule.head));
        CompiledQuery {
            compiled: narrowed,
            columns,
            types,
            relation,
        }
    });
    (compiled, diagnostics)
}

/// Returns the variables of a query that bind values, in the order they
/// first appear: those outside negations and counts.
fn query_columns(body: &[Literal]) -> Vec<String> {
    let mut columns: Vec<String> = Vec::new();
    let mut add = |term: &Term| {
        if let Term::Variable(name) = term
            && !columns.contains(name)
        {
            columns.push(name.clone());
        }
    };
    for literal in body {
        match literal {
            Literal::Positive(atom) => atom.terms.iter().for_each(&mut add),
            Literal::Compare { left, right, .. } => {
                add(left);
                add(right);
            }
            Literal::Negative(_) | Literal::Count { .. } => {}
        }
    }
    columns
}

/// The built-in string tests and their arities.
const BUILTINS: &[(&str, usize)] = &[
    ("prefix", 2),
    ("suffix", 2),
    ("contains", 2),
    ("iequal", 2),
    ("regex", 2),
];

/// The metadata keys that rules may use.
const META_KEYS: &[&str] = &[
    "name",
    "scope",
    "description",
    "authors",
    "attack",
    "mbc",
    "references",
    "examples",
    "status",
    "source",
    "namespace",
    "lib",
];

/// Where a predicate's facts come from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    /// The fact schema.
    Input,
    /// A derived predicate of the schema.
    Derived,
    /// A helper predicate of a pack.
    Helper,
    /// A fact that a plugin of a pack adds.
    Plugin,
    /// The matches of a rule.
    Rule,
}

struct PredicateEntry {
    relation: RelationId,
    kind: Kind,
    types: Vec<Option<Type>>,
}

/// The source of the derived predicates.
const DERIVED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/derived.rules"
));

/// A derived predicate of the fact schema, which every rule and query can
/// use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedPredicate {
    /// The name.
    pub name: String,
    /// The variables of the head of its first clause, which its
    /// description names.
    pub arguments: Vec<String>,
    /// What a fact of the predicate means, from the comment before its
    /// first clause.
    pub description: String,
}

/// Returns the derived predicates of the fact schema, in the order they
/// are defined.
pub fn derived_predicates() -> Vec<DerivedPredicate> {
    let parsed = parse(DERIVED).expect("the derived predicates parse");
    let mut predicates: Vec<DerivedPredicate> = Vec::new();
    // The comment before a clause, as the lines of text before its first
    // line.
    let lines: Vec<&str> = DERIVED.lines().collect();
    for clause in &parsed.clauses {
        let name = &clause.head.predicate;
        if predicates.iter().any(|known| known.name == *name) {
            continue;
        }
        let mut comment: Vec<&str> = Vec::new();
        let mut line = clause.head.position.line - 1;
        while line > 0 {
            match lines[line - 1].trim().strip_prefix('#') {
                Some(text) => comment.push(text.trim()),
                None => break,
            }
            line -= 1;
        }
        comment.reverse();
        predicates.push(DerivedPredicate {
            name: name.clone(),
            arguments: clause.head.terms.iter().map(Term::to_string).collect(),
            description: comment.join(" "),
        });
    }
    predicates
}

/// A clause to compile, with where it is and what it belongs to.
struct Unit<'a> {
    clause: &'a Clause,
    file: &'a str,
    pack: &'a str,
    /// The rule that the clause belongs to, by index into the rule list.
    rule: Option<usize>,
    /// The relation that the head derives.
    head: RelationId,
    label: String,
    /// True for the clause of an ad hoc query.
    query: bool,
}

/// The key of the relation of an ad hoc query, which no pack can define.
const QUERY_KEY: &str = "::query";

/// Checks and compiles the rules of a set of packs. Returns the compiled
/// rules if there are no errors, and every diagnostic.
pub fn compile(packs: &[PackSource]) -> (Option<Compiled>, Vec<Diagnostic>) {
    let (compiled, diagnostics) = compile_with(packs, None, None);
    (compiled.map(|(compiled, _)| compiled), diagnostics)
}

/// Checks the rules of the packs named in `report` for redundancy, against
/// each other and against the rules of the other packs: rules that match
/// exactly where another rule matches, clauses that another clause of the
/// same rule or helper predicate covers, conditions that the other
/// conditions of their clause imply, and clauses that can never match.
/// These are warnings. With `subsumed`, also returns notes for rules that
/// match only where another rule matches, unless they build on it.
///
/// The check is sound: what it reports is redundant. It treats recursive
/// predicates and the derived predicates of the schema by name, so it can
/// miss redundancy that involves them. It returns nothing if the rules
/// have errors, which [`compile`] reports.
pub fn check_redundancy(packs: &[PackSource], report: &[&str], subsumed: bool) -> Vec<Diagnostic> {
    let mut logic = Logic::default();
    let (compiled, _) = compile_with(packs, None, Some(&mut logic));
    if compiled.is_none() {
        return Vec::new();
    }
    let report = report.iter().map(|name| name.to_string()).collect();
    let mut diagnostics = redundancy::analyze(&logic, &report, subsumed);
    diagnostics
        .sort_by(|a, b| (&a.file, a.position, &a.message).cmp(&(&b.file, b.position, &b.message)));
    diagnostics.dedup();
    diagnostics
}

/// The relation of an ad hoc query and the types of its arguments.
type QueryRelation = (RelationId, Vec<Option<Type>>);

/// Checks and compiles the rules of a set of packs and, if given, the
/// clause of an ad hoc query, whose relation it also returns.
fn compile_with(
    packs: &[PackSource],
    query: Option<&Clause>,
    logic: Option<&mut Logic>,
) -> (Option<(Compiled, Option<QueryRelation>)>, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let error = |file: &str, position: Position, message: String| Diagnostic {
        severity: Severity::Error,
        file: file.to_string(),
        position,
        message,
    };

    // Parse.
    let derived = parse(DERIVED).expect("the derived predicates parse");
    let mut parsed: Vec<(&str, &str, RuleFile)> = Vec::new();
    for pack in packs {
        for (file, text) in &pack.files {
            match parse(text) {
                Ok(rules) => parsed.push((&pack.name, file, rules)),
                Err(syntax) => diagnostics.push(error(file, syntax.position, syntax.message)),
            }
        }
    }

    // Declare relations: inputs, derived predicates, helpers, and rules.
    let mut relations: Vec<RelationInfo> = Vec::new();
    let mut predicates: HashMap<String, PredicateEntry> = HashMap::new();
    let mut inputs = BTreeMap::new();
    for predicate in &schema().predicates {
        let types = predicate
            .arguments
            .iter()
            .map(|argument| Some(argument.kind))
            .collect();
        let relation = declare(
            &mut relations,
            &mut predicates,
            predicate.name.clone(),
            predicate.arguments.len(),
            Kind::Input,
            types,
            false,
        );
        inputs.insert(predicate.name.clone(), relation);
    }
    // The facts of plugins are inputs of their packs, in the database
    // under the pack's name and theirs.
    for pack in packs {
        for (name, types) in &pack.facts {
            let relation = declare(
                &mut relations,
                &mut predicates,
                format!("{}::{name}", pack.name),
                types.len(),
                Kind::Plugin,
                types.iter().copied().map(Some).collect(),
                false,
            );
            inputs.insert(format!("{}.{name}", pack.name), relation);
        }
    }
    // Atoms that name sources read relations that hold only the facts of
    // those sources, one for each predicate and set of sources.
    let mut restricted_inputs = BTreeMap::new();
    let mut all_clauses: Vec<(&str, &Clause)> = Vec::new();
    for (_, file, contents) in &parsed {
        let clauses = contents
            .clauses
            .iter()
            .chain(contents.rules.iter().flat_map(|rule| rule.clauses.iter()));
        all_clauses.extend(clauses.map(|clause| (*file, clause)));
    }
    all_clauses.extend(query.map(|clause| (QUERY_FILE, clause)));
    for (file, clause) in all_clauses {
        if !clause.head.sources.is_empty() {
            diagnostics.push(error(
                file,
                clause.head.position,
                "only atoms in the body of a clause can name sources".to_string(),
            ));
        }
        let mut atoms = Vec::new();
        collect_atoms(&clause.body, &mut atoms);
        for atom in atoms.into_iter().filter(|atom| !atom.sources.is_empty()) {
            let Some(predicate) = schema().predicate(&atom.predicate) else {
                diagnostics.push(error(
                    file,
                    atom.position,
                    format!(
                        "{} isn't a predicate of the fact schema, so it can't name sources",
                        atom.predicate
                    ),
                ));
                continue;
            };
            let unknown: Vec<&String> = atom
                .sources
                .iter()
                .filter(|source| schema().source(source).is_none())
                .collect();
            if !unknown.is_empty() {
                let known: Vec<&str> = schema()
                    .sources
                    .iter()
                    .map(|source| source.name.as_str())
                    .collect();
                diagnostics.push(error(
                    file,
                    atom.position,
                    format!(
                        "unknown source {}; the sources are {}",
                        unknown[0],
                        known.join(", ")
                    ),
                ));
                continue;
            }
            let key = (atom.predicate.clone(), atom.sources.clone());
            if restricted_inputs.contains_key(&key) {
                continue;
            }
            let types = predicate
                .arguments
                .iter()
                .map(|argument| Some(argument.kind))
                .collect();
            let relation = declare(
                &mut relations,
                &mut predicates,
                format!("{} from {}", atom.predicate, atom.sources.join(", ")),
                predicate.arguments.len(),
                Kind::Input,
                types,
                false,
            );
            restricted_inputs.insert(key, relation);
        }
    }
    for clause in &derived.clauses {
        let name = &clause.head.predicate;
        if !predicates.contains_key(name) {
            declare(
                &mut relations,
                &mut predicates,
                name.clone(),
                clause.head.terms.len(),
                Kind::Derived,
                vec![None; clause.head.terms.len()],
                false,
            );
        }
    }
    let mut rules: Vec<CompiledRule> = Vec::new();
    let mut rule_definitions: Vec<(&str, &RuleDef)> = Vec::new();
    for (pack, file, contents) in &parsed {
        for clause in &contents.clauses {
            let name = &clause.head.predicate;
            let key = format!("{pack}::{name}");
            if predicates.contains_key(name)
                || BUILTINS.iter().any(|(builtin, _)| builtin == name)
                || name == "capability"
                || name == "match"
            {
                diagnostics.push(error(file, clause.head.position, format!("{name} is a predicate of the schema or the language, so a pack can't define it")));
                continue;
            }
            match predicates.get(&key) {
                Some(entry) if entry.kind == Kind::Plugin => {
                    diagnostics.push(error(
                        file,
                        clause.head.position,
                        format!("{name} is a fact that a plugin of the pack adds, so clauses can't define it"),
                    ));
                }
                Some(entry)
                    if relations[entry.relation.0 as usize].arity != clause.head.terms.len() =>
                {
                    diagnostics.push(error(
                        file,
                        clause.head.position,
                        format!("{name} is defined with different numbers of arguments"),
                    ));
                }
                Some(_) => {}
                None => {
                    declare(
                        &mut relations,
                        &mut predicates,
                        key,
                        clause.head.terms.len(),
                        Kind::Helper,
                        vec![None; clause.head.terms.len()],
                        false,
                    );
                }
            }
        }
        for rule in &contents.rules {
            let full = format!("{pack}.{}", rule.name);
            if rules.iter().any(|existing| existing.name == full) {
                diagnostics.push(error(
                    file,
                    rule.position,
                    format!("rule {full} is defined twice"),
                ));
                continue;
            }
            let scope = match rule.meta("scope") {
                Some(MetaValue::Identifier(scope)) => {
                    match Scope::parse(scope) {
                        Some(scope) => scope,
                        None => {
                            diagnostics.push(error(file, rule.position, format!("unknown scope {scope}; use file, function, block, or instruction")));
                            continue;
                        }
                    }
                }
                _ => {
                    diagnostics.push(error(
                        file,
                        rule.position,
                        format!("rule {full} needs scope = file, function, block, or instruction"),
                    ));
                    continue;
                }
            };
            if !matches!(rule.meta("name"), Some(MetaValue::String(_))) {
                diagnostics.push(error(
                    file,
                    rule.position,
                    format!("rule {full} needs name = \"...\", which describes the capability"),
                ));
            }
            for (key, _) in &rule.meta {
                if !META_KEYS.contains(&key.as_str()) {
                    diagnostics.push(Diagnostic {
                        severity: Severity::Warning,
                        file: file.to_string(),
                        position: rule.position,
                        message: format!("unknown metadata key {key}"),
                    });
                }
            }
            if rule.clauses.is_empty() {
                diagnostics.push(error(
                    file,
                    rule.position,
                    format!("rule {full} has no clauses"),
                ));
            }
            let relation = declare(
                &mut relations,
                &mut predicates,
                format!("rule:{full}"),
                1,
                Kind::Rule,
                vec![Some(Type::Int)],
                true,
            );
            rules.push(CompiledRule {
                name: full,
                pack: pack.to_string(),
                scope,
                meta: rule.meta.clone(),
                relation,
            });
            rule_definitions.push((file, rule));
        }
    }

    // Gather the clauses to compile.
    let mut units: Vec<Unit> = Vec::new();
    let mut clause_numbers: HashMap<&str, usize> = HashMap::new();
    for clause in &derived.clauses {
        let head = predicates[&clause.head.predicate].relation;
        let number = clause_numbers
            .entry(clause.head.predicate.as_str())
            .or_default();
        *number += 1;
        units.push(Unit {
            clause,
            file: "derived.rules",
            pack: "",
            rule: None,
            head,
            label: format!("{} clause {number}", clause.head.predicate),
            query: false,
        });
    }
    for (pack, file, contents) in &parsed {
        for clause in &contents.clauses {
            if let Some(entry) = predicates.get(&format!("{pack}::{}", clause.head.predicate)) {
                units.push(Unit {
                    clause,
                    file,
                    pack,
                    rule: None,
                    head: entry.relation,
                    label: format!("{pack}::{}", clause.head.predicate),
                    query: false,
                });
            }
        }
    }
    for (index, rule) in rules.iter().enumerate() {
        let (file, definition) = rule_definitions[index];
        for (position, clause) in definition.clauses.iter().enumerate() {
            if clause.head.predicate != "match" {
                diagnostics.push(error(
                    file,
                    clause.head.position,
                    format!(
                        "clauses of a rule define match, not {}",
                        clause.head.predicate
                    ),
                ));
                continue;
            }
            let arity = if rule.scope == Scope::File { 0 } else { 1 };
            if clause.head.terms.len() != arity {
                diagnostics.push(error(
                    file,
                    clause.head.position,
                    format!(
                        "match of a {} rule takes {arity} arguments",
                        rule.scope.name()
                    ),
                ));
                continue;
            }
            units.push(Unit {
                clause,
                file,
                pack: &rule.pack,
                rule: Some(index),
                head: rule.relation,
                label: format!("{} clause {}", rule.name, position + 1),
                query: false,
            });
        }
    }

    let query_relation = query.map(|clause| {
        let head = declare(
            &mut relations,
            &mut predicates,
            QUERY_KEY.into(),
            clause.head.terms.len(),
            Kind::Helper,
            vec![None; clause.head.terms.len()],
            false,
        );
        units.push(Unit {
            clause,
            file: QUERY_FILE,
            pack: "",
            rule: None,
            head,
            label: "query".into(),
            query: true,
        });
        head
    });

    // Infer the argument types of derived and helper predicates from the
    // clauses that define them, until nothing changes.
    for _ in 0..32 {
        let mut updates = Vec::new();
        {
            let resolver = Resolver {
                predicates: &predicates,
                rules: &rules,
                restricted_inputs: &restricted_inputs,
            };
            for unit in units.iter().filter(|unit| unit.rule.is_none()) {
                let Some(key) = predicate_key(unit, &predicates) else {
                    continue;
                };
                let variables = resolver.variable_types(unit, &mut Vec::new());
                for (position, term) in unit.clause.head.terms.iter().enumerate() {
                    let kind = match term {
                        Term::Variable(name) => variables.get(name).copied(),
                        Term::Integer(_) => Some(Type::Int),
                        Term::String(_) => Some(Type::String),
                        _ => None,
                    };
                    if let Some(kind) = kind
                        && predicates[&key].types[position].is_none()
                    {
                        updates.push((key.clone(), position, kind));
                    }
                }
            }
        }
        if updates.is_empty() {
            break;
        }
        for (key, position, kind) in updates {
            predicates.get_mut(&key).unwrap().types[position] = Some(kind);
        }
    }

    // Check and compile each clause.
    let mut database = Database::new(relations.iter().map(|relation| relation.arity));
    let mut compiled_rules = Vec::new();
    let resolver = Resolver {
        predicates: &predicates,
        rules: &rules,
        restricted_inputs: &restricted_inputs,
    };
    for unit in &units {
        let mut problems = Vec::new();
        resolver.variable_types(unit, &mut problems);
        diagnostics.extend(
            problems
                .into_iter()
                .map(|(position, message)| error(unit.file, position, message)),
        );
        match resolver.compile_clause(unit, &mut database) {
            Ok((rule, warnings)) => {
                compiled_rules.push(rule);
                diagnostics.extend(warnings.into_iter().map(|(position, message)| Diagnostic {
                    severity: Severity::Warning,
                    file: unit.file.to_string(),
                    position,
                    message,
                }));
            }
            Err(problems) => diagnostics.extend(
                problems
                    .into_iter()
                    .map(|(position, message)| error(unit.file, position, message)),
            ),
        }
    }
    let mut program = Program {
        relations,
        rules: compiled_rules,
    };
    if let Err(relation) = engine::strata(&program) {
        diagnostics.push(error(
            "",
            Position::default(),
            format!(
                "{relation} depends on itself through negation or counting, which has no meaning"
            ),
        ));
    }
    // Keep only the clauses that some rule needs. Derived predicates such
    // as within can hold billions of facts for a large file, so computing
    // them when no rule uses them would waste the budget and the memory.
    // The clauses are still checked above, including for cycles through
    // negation.
    let mut needed: HashSet<RelationId> = rules
        .iter()
        .map(|rule| rule.relation)
        .chain(query_relation)
        .collect();
    loop {
        let before = needed.len();
        let mut dependencies = Vec::new();
        for rule in program
            .rules
            .iter()
            .filter(|rule| needed.contains(&rule.head))
        {
            for literal in &rule.body {
                literal.dependencies(&mut dependencies);
            }
        }
        needed.extend(dependencies.into_iter().map(|(relation, _)| relation));
        if needed.len() == before {
            break;
        }
    }
    program.rules.retain(|rule| needed.contains(&rule.head));
    // Compute the derived predicates only for the arguments that rules ask
    // about.
    let demand: BTreeSet<RelationId> = predicates
        .values()
        .filter(|entry| entry.kind == Kind::Derived)
        .map(|entry| entry.relation)
        .collect();
    let program = engine::magic_sets(&program, &demand);
    for relation in &program.relations[database.relation_count()..] {
        database.add_relation(relation.arity);
    }
    diagnostics
        .sort_by(|a, b| (&a.file, a.position, &a.message).cmp(&(&b.file, b.position, &b.message)));
    diagnostics.dedup();
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Error)
    {
        return (None, diagnostics);
    }
    if let Some(logic) = logic {
        *logic = build_logic(&units, &resolver, &rules, &rule_definitions, &predicates);
    }
    (
        Some((
            Compiled {
                program,
                database,
                rules,
                inputs,
                restricted_inputs,
                derived: predicates
                    .iter()
                    .filter(|(_, entry)| entry.kind == Kind::Derived)
                    .map(|(name, _)| name.clone())
                    .collect(),
            },
            query_relation.map(|relation| (relation, predicates[QUERY_KEY].types.clone())),
        )),
        diagnostics,
    )
}

/// Resolves the clauses of helper predicates and rules for the redundancy
/// check.
fn build_logic(
    units: &[Unit],
    resolver: &Resolver,
    rules: &[CompiledRule],
    definitions: &[(&str, &RuleDef)],
    predicates: &HashMap<String, PredicateEntry>,
) -> Logic {
    let mut logic = Logic {
        defined: predicates
            .values()
            .filter(|entry| matches!(entry.kind, Kind::Helper | Kind::Rule))
            .map(|entry| entry.relation)
            .collect(),
        ..Logic::default()
    };
    for (rule, (file, definition)) in rules.iter().zip(definitions) {
        logic.rules.push(LogicRule {
            name: rule.name.clone(),
            pack: rule.pack.clone(),
            scope: rule.scope,
            relation: rule.relation,
            file: file.to_string(),
            position: definition.position,
        });
    }
    let mut numbers: HashMap<RelationId, usize> = HashMap::new();
    for unit in units
        .iter()
        .filter(|unit| !unit.query && !unit.pack.is_empty())
    {
        let number = numbers.entry(unit.head).or_default();
        *number += 1;
        let Some(body) = resolve_body(resolver, unit, &unit.clause.body) else {
            continue;
        };
        logic.clauses.push(LogicClause {
            head: unit.head,
            // The engine gives the matches of a file rule the location 0.
            head_terms: if unit.rule.is_some() && unit.clause.head.terms.is_empty() {
                vec![Term::Integer(0)]
            } else {
                unit.clause.head.terms.clone()
            },
            body,
            file: unit.file.to_string(),
            position: unit.clause.head.position,
            pack: unit.pack.to_string(),
            owner: match unit.rule {
                Some(index) => format!("rule {}", rules[index].name),
                None => unit.clause.head.predicate.clone(),
            },
            number: *number,
        });
    }
    logic
}

fn resolve_body(resolver: &Resolver, unit: &Unit, body: &[Literal]) -> Option<Vec<LogicLiteral>> {
    body.iter()
        .map(|literal| {
            let resolved = match literal {
                Literal::Positive(atom) | Literal::Negative(atom) => {
                    let (target, skip) = resolver.resolve(unit, atom).ok()?;
                    Resolved::Atom {
                        pred: match target {
                            Target::Relation(relation, _) => Pred::Relation(relation),
                            Target::Builtin(name) => Pred::Builtin(name),
                        },
                        terms: atom.terms[skip..].to_vec(),
                        negated: matches!(literal, Literal::Negative(_)),
                    }
                }
                Literal::Compare {
                    left, op, right, ..
                } => Resolved::Compare {
                    left: left.clone(),
                    op: *op,
                    right: right.clone(),
                },
                Literal::Count {
                    variables,
                    body,
                    op,
                    bound,
                    ..
                } => Resolved::Count {
                    counted: variables.clone(),
                    body: resolve_body(resolver, unit, body)?,
                    op: *op,
                    bound: bound.clone(),
                },
            };
            Some(LogicLiteral {
                literal: resolved,
                position: literal.position(),
                text: literal.to_string(),
            })
        })
        .collect()
}

/// Adds a relation for a predicate.
fn declare(
    relations: &mut Vec<RelationInfo>,
    predicates: &mut HashMap<String, PredicateEntry>,
    name: String,
    arity: usize,
    kind: Kind,
    types: Vec<Option<Type>>,
    tracked: bool,
) -> RelationId {
    let relation = RelationId(relations.len() as u32);
    relations.push(RelationInfo {
        name: name.clone(),
        arity,
        tracked,
    });
    predicates.insert(
        name,
        PredicateEntry {
            relation,
            kind,
            types,
        },
    );
    relation
}

/// Returns the key of the predicate that a non-rule unit defines.
fn predicate_key(unit: &Unit, predicates: &HashMap<String, PredicateEntry>) -> Option<String> {
    let name = &unit.clause.head.predicate;
    let helper = format!("{}::{name}", unit.pack);
    if predicates.contains_key(&helper) {
        Some(helper)
    } else if predicates.contains_key(name) {
        Some(name.clone())
    } else {
        None
    }
}

/// What an atom in a body refers to.
enum Target {
    Relation(RelationId, Vec<Option<Type>>),
    Builtin(&'static str),
}

struct Resolver<'a> {
    predicates: &'a HashMap<String, PredicateEntry>,
    rules: &'a [CompiledRule],
    restricted_inputs: &'a BTreeMap<(String, Vec<String>), RelationId>,
}

type Problems = Vec<(Position, String)>;

impl Resolver<'_> {
    /// Finds what an atom refers to: a rule through `capability`, a
    /// built-in test, a helper of the pack, a derived predicate, or a
    /// schema predicate.
    fn resolve(&self, unit: &Unit, atom: &Atom) -> Result<(Target, usize), String> {
        let name = atom.predicate.as_str();
        if !atom.sources.is_empty() {
            let key = (atom.predicate.clone(), atom.sources.clone());
            let relation = *self
                .restricted_inputs
                .get(&key)
                .ok_or_else(|| format!("{name} can't name sources"))?;
            let types: Vec<Option<Type>> = schema()
                .predicate(name)
                .map(|predicate| {
                    predicate
                        .arguments
                        .iter()
                        .map(|argument| Some(argument.kind))
                        .collect()
                })
                .unwrap_or_default();
            if types.len() != atom.terms.len() {
                return Err(format!(
                    "{name} takes {} arguments, not {}",
                    types.len(),
                    atom.terms.len()
                ));
            }
            return Ok((Target::Relation(relation, types), 0));
        }
        if name == "capability" {
            let Some(Term::Name(rule)) = atom.terms.first() else {
                return Err("capability takes a rule name and a location, such as capability(host.process.create, F)".into());
            };
            if atom.terms.len() != 2 {
                return Err("capability takes a rule name and a location".into());
            }
            let local = format!("{}.{rule}", unit.pack);
            let found = self
                .rules
                .iter()
                .find(|candidate| candidate.name == local)
                .or_else(|| self.rules.iter().find(|candidate| candidate.name == *rule))
                .ok_or_else(|| format!("unknown rule {rule}"))?;
            return Ok((
                Target::Relation(found.relation, vec![None, Some(Type::Int)]),
                1,
            ));
        }
        if name == "match" {
            return match unit.rule {
                Some(index) => Ok((
                    Target::Relation(self.rules[index].relation, vec![Some(Type::Int)]),
                    0,
                )),
                None => Err("match is only defined inside a rule".into()),
            };
        }
        if let Some((builtin, arity)) = BUILTINS.iter().find(|(builtin, _)| *builtin == name) {
            if atom.terms.len() != *arity {
                return Err(format!("{name} takes {arity} arguments"));
            }
            return Ok((Target::Builtin(builtin), 0));
        }
        let helper = format!("{}::{name}", unit.pack);
        let entry = match self.predicates.get(&helper).or_else(|| {
            self.predicates
                .get(name)
                .filter(|entry| entry.kind != Kind::Helper)
        }) {
            Some(entry) => entry,
            // A query sees the helpers of every pack, when only one pack
            // defines the name.
            None if unit.query => {
                let suffix = format!("::{name}");
                let mut found = self.predicates.iter().filter(|(key, entry)| {
                    matches!(entry.kind, Kind::Helper | Kind::Plugin)
                        && key.ends_with(&suffix)
                        && *key != QUERY_KEY
                });
                match (found.next(), found.next()) {
                    (Some((_, entry)), None) => entry,
                    (Some(_), Some(_)) => {
                        return Err(format!(
                            "{name} is a helper predicate of more than one pack"
                        ));
                    }
                    _ => return Err(format!("unknown predicate {name}")),
                }
            }
            None => return Err(format!("unknown predicate {name}")),
        };
        if entry.types.len() != atom.terms.len() {
            return Err(format!(
                "{name} takes {} arguments, not {}",
                entry.types.len(),
                atom.terms.len()
            ));
        }
        Ok((Target::Relation(entry.relation, entry.types.clone()), 0))
    }

    /// Infers the type of each variable of a clause from the predicates
    /// that use it, and reports conflicts.
    fn variable_types(&self, unit: &Unit, problems: &mut Problems) -> HashMap<String, Type> {
        let mut types: HashMap<String, Type> = HashMap::new();
        let mut atoms: Vec<&Atom> = Vec::new();
        collect_atoms(&unit.clause.body, &mut atoms);
        for atom in atoms {
            let Ok((target, skip)) = self.resolve(unit, atom) else {
                continue;
            };
            let expected: Vec<Option<Type>> = match target {
                Target::Relation(_, types) => types,
                Target::Builtin(_) => vec![Some(Type::String), Some(Type::String)],
            };
            for (term, kind) in atom.terms.iter().zip(expected).skip(skip) {
                let Some(kind) = kind else { continue };
                match term {
                    Term::Variable(name) => match types.get(name) {
                        Some(existing) if *existing != kind => problems.push((
                            atom.position,
                            format!("{name} is used as both {existing} and {kind}"),
                        )),
                        Some(_) => {}
                        None => {
                            types.insert(name.clone(), kind);
                        }
                    },
                    Term::Integer(_) if kind != Type::Int => problems.push((
                        atom.position,
                        format!("{} expects {kind} where {term} is given", atom.predicate),
                    )),
                    Term::String(_) if kind != Type::String => problems.push((
                        atom.position,
                        format!("{} expects {kind} where {term} is given", atom.predicate),
                    )),
                    _ => {}
                }
            }
        }
        types
    }

    /// Checks a clause for safety and compiles it, ordering its body for
    /// joining.
    fn compile_clause(
        &self,
        unit: &Unit,
        database: &mut Database,
    ) -> Result<(engine::Rule, Problems), Problems> {
        let clause = unit.clause;
        let mut problems = Vec::new();
        let mut warnings = Vec::new();
        let mut variables: BTreeMap<String, usize> = BTreeMap::new();
        let mut uses: BTreeMap<String, usize> = BTreeMap::new();
        count_uses(&clause.head.terms, &clause.body, &mut uses);
        for (name, count) in &uses {
            if *count == 1 && !name.starts_with('_') {
                warnings.push((
                    clause.head.position,
                    format!("variable {name} appears only once; write _ if that is intended"),
                ));
            }
        }

        // Variables that positive atoms bind, and equalities propagate.
        let mut bound: BTreeSet<String> = BTreeSet::new();
        for literal in &clause.body {
            if let Literal::Positive(atom) = literal {
                bound.extend(atom.terms.iter().filter_map(variable_name));
            }
        }
        loop {
            let before = bound.len();
            for literal in &clause.body {
                if let Literal::Compare {
                    left,
                    op: Comparison::Eq,
                    right,
                    ..
                } = literal
                {
                    let known = |term: &Term| match term {
                        Term::Variable(name) => bound.contains(name),
                        Term::Integer(_) | Term::String(_) => true,
                        _ => false,
                    };
                    if known(left)
                        && let Some(name) = variable_name(right)
                    {
                        bound.insert(name);
                    } else if known(right)
                        && let Some(name) = variable_name(left)
                    {
                        bound.insert(name);
                    }
                }
            }
            if bound.len() == before {
                break;
            }
        }
        for term in &clause.head.terms {
            match term {
                Term::Variable(name) if !bound.contains(name) => problems.push((
                    clause.head.position,
                    format!("{name} in the head must appear in a positive literal of the body"),
                )),
                Term::Wildcard => {
                    problems.push((clause.head.position, "the head can't have _".into()))
                }
                Term::Name(name) => problems.push((
                    clause.head.position,
                    format!("unexpected name {name} in the head"),
                )),
                _ => {}
            }
        }
        check_literals(&clause.body, &bound, &mut problems);

        // Build the engine literals in a join order: filters as soon as
        // their variables are bound, then the positive atom with the most
        // bound terms, and counts after every positive atom.
        let mut compiled = Vec::new();
        let mut ordered_bound = BTreeSet::new();
        let mut pending: Vec<&Literal> = clause.body.iter().collect();
        loop {
            while let Some(position) = pending
                .iter()
                .position(|literal| ready(literal, &ordered_bound))
            {
                let literal = pending.remove(position);
                self.compile_literal(
                    unit,
                    literal,
                    &mut variables,
                    &mut ordered_bound,
                    database,
                    &mut compiled,
                    &mut problems,
                );
            }
            let best = pending
                .iter()
                .enumerate()
                .filter_map(|(position, literal)| match literal {
                    Literal::Positive(atom) if !is_builtin(&atom.predicate) => Some((
                        position,
                        atom.terms
                            .iter()
                            .filter(|term| match term {
                                Term::Variable(name) => ordered_bound.contains(name),
                                Term::Wildcard => false,
                                _ => true,
                            })
                            .count(),
                    )),
                    _ => None,
                })
                .max_by_key(|&(position, bound)| (bound, std::cmp::Reverse(position)));
            let Some((position, _)) = best else {
                break;
            };
            let literal = pending.remove(position);
            self.compile_literal(
                unit,
                literal,
                &mut variables,
                &mut ordered_bound,
                database,
                &mut compiled,
                &mut problems,
            );
        }
        // Counts, and filters whose variables no atom binds, which safety
        // already reported.
        for literal in pending {
            self.compile_literal(
                unit,
                literal,
                &mut variables,
                &mut ordered_bound,
                database,
                &mut compiled,
                &mut problems,
            );
        }

        // Positive atoms that share no variable with the others make a
        // cross product.
        let atoms: Vec<BTreeSet<String>> = clause
            .body
            .iter()
            .filter_map(|literal| match literal {
                Literal::Positive(atom) if atom.predicate != "match" => Some(
                    atom.terms
                        .iter()
                        .filter_map(variable_name)
                        .collect::<BTreeSet<_>>(),
                ),
                _ => None,
            })
            .filter(|names: &BTreeSet<String>| !names.is_empty())
            .collect();
        if components(&atoms) > 1 {
            warnings.push((clause.head.position, "some literals share no variable with the others, so the clause matches every combination of their facts".into()));
        }

        let head_terms: Vec<engine::Term> = if unit.rule.is_some() && clause.head.terms.is_empty() {
            vec![engine::Term::Const(engine::Value::Int(0))]
        } else {
            clause
                .head
                .terms
                .iter()
                .map(|term| compile_term(term, &mut variables, database))
                .collect()
        };
        if !problems.is_empty() {
            return Err(problems);
        }
        Ok((
            engine::Rule {
                head: unit.head,
                head_terms,
                body: compiled,
                variables: variables.len(),
                label: unit.label.clone(),
            },
            warnings,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_literal(
        &self,
        unit: &Unit,
        literal: &Literal,
        variables: &mut BTreeMap<String, usize>,
        bound: &mut BTreeSet<String>,
        database: &mut Database,
        out: &mut Vec<engine::Literal>,
        problems: &mut Problems,
    ) {
        match literal {
            Literal::Positive(atom) | Literal::Negative(atom) => {
                let negated = matches!(literal, Literal::Negative(_));
                let (target, skip) = match self.resolve(unit, atom) {
                    Ok(found) => found,
                    Err(message) => {
                        problems.push((atom.position, message));
                        return;
                    }
                };
                match target {
                    Target::Relation(relation, _) => {
                        let terms: Vec<engine::Term> = atom
                            .terms
                            .iter()
                            .skip(skip)
                            .map(|term| compile_term(term, variables, database))
                            .collect();
                        if !negated {
                            bound.extend(atom.terms.iter().filter_map(variable_name));
                        }
                        out.push(engine::Literal::Atom {
                            relation,
                            terms,
                            negated,
                        });
                    }
                    Target::Builtin(name) => {
                        if negated {
                            problems.push((atom.position, format!("{name} can't be negated")));
                            return;
                        }
                        let builtin = match name {
                            "prefix" => engine::Builtin::Prefix,
                            "suffix" => engine::Builtin::Suffix,
                            "contains" => engine::Builtin::Contains,
                            "iequal" => engine::Builtin::IEqual,
                            _ => match &atom.terms[1] {
                                Term::String(pattern) => match regex::Regex::new(pattern) {
                                    Ok(regex) => engine::Builtin::Regex(regex),
                                    Err(error) => {
                                        problems.push((
                                            atom.position,
                                            format!("bad regular expression: {error}"),
                                        ));
                                        return;
                                    }
                                },
                                _ => {
                                    problems.push((
                                        atom.position,
                                        "the pattern of regex must be a string".into(),
                                    ));
                                    return;
                                }
                            },
                        };
                        let terms = [
                            compile_term(&atom.terms[0], variables, database),
                            compile_term(&atom.terms[1], variables, database),
                        ];
                        out.push(engine::Literal::Builtin { builtin, terms });
                    }
                }
            }
            Literal::Compare {
                left, op, right, ..
            } => {
                if *op == Comparison::Eq {
                    bound.extend([left, right].into_iter().filter_map(variable_name));
                }
                out.push(engine::Literal::Compare {
                    left: compile_term(left, variables, database),
                    op: compare(*op),
                    right: compile_term(right, variables, database),
                });
            }
            Literal::Count {
                variables: counted,
                body,
                op,
                bound: limit,
                ..
            } => {
                let mut inner = Vec::new();
                let mut inner_bound = bound.clone();
                let mut pending: Vec<&Literal> = body.iter().collect();
                while !pending.is_empty() {
                    let position = pending
                        .iter()
                        .position(|literal| ready(literal, &inner_bound))
                        .or_else(|| {
                            pending.iter().position(|literal| {
                                matches!(literal, Literal::Positive(atom) if !is_builtin(&atom.predicate))
                            })
                        })
                        .unwrap_or(0);
                    let literal = pending.remove(position);
                    self.compile_literal(
                        unit,
                        literal,
                        variables,
                        &mut inner_bound,
                        database,
                        &mut inner,
                        problems,
                    );
                }
                let counted = counted
                    .iter()
                    .map(|name| variable(name, variables))
                    .collect();
                out.push(engine::Literal::Count {
                    counted,
                    body: inner,
                    op: compare(*op),
                    bound: compile_term(limit, variables, database),
                });
            }
        }
    }
}

/// Returns true if `name` is a built-in test.
fn is_builtin(name: &str) -> bool {
    BUILTINS.iter().any(|(builtin, _)| *builtin == name)
}

/// Returns true if a filter literal has every variable it needs bound.
/// Positive atoms and counts are never filters.
fn ready(literal: &Literal, bound: &BTreeSet<String>) -> bool {
    let all_bound = |terms: &[&Term]| {
        terms
            .iter()
            .all(|term| variable_name(term).is_none_or(|name| bound.contains(&name)))
    };
    match literal {
        Literal::Positive(atom) if is_builtin(&atom.predicate) => {
            all_bound(&atom.terms.iter().collect::<Vec<_>>())
        }
        Literal::Positive(_) | Literal::Count { .. } => false,
        Literal::Negative(atom) => all_bound(&atom.terms.iter().collect::<Vec<_>>()),
        Literal::Compare {
            left, op, right, ..
        } => {
            all_bound(&[left, right])
                || (*op == Comparison::Eq && (all_bound(&[left]) || all_bound(&[right])))
        }
    }
}

/// Checks that every variable that a filter needs is bound by a positive
/// literal.
fn check_literals(body: &[Literal], bound: &BTreeSet<String>, problems: &mut Problems) {
    for literal in body {
        match literal {
            Literal::Negative(atom) => {
                for name in atom.terms.iter().filter_map(variable_name) {
                    if !bound.contains(&name) {
                        problems.push((
                            atom.position,
                            format!(
                                "{name} in a negated literal must appear in a positive literal"
                            ),
                        ));
                    }
                }
            }
            Literal::Positive(atom) if BUILTINS.iter().any(|(name, _)| *name == atom.predicate) => {
                for name in atom.terms.iter().filter_map(variable_name) {
                    if !bound.contains(&name) {
                        problems.push((
                            atom.position,
                            format!(
                                "{name} in {} must appear in a positive literal",
                                atom.predicate
                            ),
                        ));
                    }
                }
            }
            Literal::Positive(_) => {}
            Literal::Compare {
                left,
                right,
                position,
                ..
            } => {
                for name in [left, right].into_iter().filter_map(variable_name) {
                    if !bound.contains(&name) {
                        problems.push((
                            *position,
                            format!("{name} in a comparison must appear in a positive literal"),
                        ));
                    }
                }
            }
            Literal::Count {
                variables,
                body,
                bound: limit,
                position,
                ..
            } => {
                let mut inner = bound.clone();
                for literal in body {
                    if let Literal::Positive(atom) = literal {
                        inner.extend(atom.terms.iter().filter_map(variable_name));
                    }
                }
                for name in variables {
                    if !inner.contains(name) {
                        problems.push((*position, format!("counted variable {name} must appear in a positive literal of the count")));
                    }
                }
                if let Some(name) = variable_name(limit)
                    && !bound.contains(&name)
                {
                    problems.push((
                        *position,
                        format!("{name} must appear in a positive literal"),
                    ));
                }
                check_literals(body, &inner, problems);
            }
        }
    }
}

fn collect_atoms<'a>(body: &'a [Literal], out: &mut Vec<&'a Atom>) {
    for literal in body {
        match literal {
            Literal::Positive(atom) | Literal::Negative(atom) => out.push(atom),
            Literal::Count { body, .. } => collect_atoms(body, out),
            Literal::Compare { .. } => {}
        }
    }
}

fn count_uses(head: &[Term], body: &[Literal], uses: &mut BTreeMap<String, usize>) {
    fn add(uses: &mut BTreeMap<String, usize>, term: &Term) {
        if let Some(name) = variable_name(term) {
            *uses.entry(name).or_default() += 1;
        }
    }
    for term in head {
        add(uses, term);
    }
    for literal in body {
        match literal {
            Literal::Positive(atom) | Literal::Negative(atom) => {
                for term in &atom.terms {
                    add(uses, term);
                }
            }
            Literal::Compare { left, right, .. } => {
                add(uses, left);
                add(uses, right);
            }
            Literal::Count {
                variables,
                body,
                bound,
                ..
            } => {
                for name in variables {
                    *uses.entry(name.clone()).or_default() += 1;
                }
                add(uses, bound);
                count_uses(&[], body, uses);
            }
        }
    }
}

fn variable_name(term: &Term) -> Option<String> {
    match term {
        Term::Variable(name) => Some(name.clone()),
        _ => None,
    }
}

fn variable(name: &str, variables: &mut BTreeMap<String, usize>) -> usize {
    let next = variables.len();
    *variables.entry(name.to_string()).or_insert(next)
}

fn compile_term(
    term: &Term,
    variables: &mut BTreeMap<String, usize>,
    database: &mut Database,
) -> engine::Term {
    match term {
        Term::Variable(name) => engine::Term::Var(variable(name, variables)),
        Term::Wildcard => engine::Term::Any,
        Term::Integer(value) => engine::Term::Const(engine::Value::Int(*value)),
        Term::String(text) | Term::Name(text) => engine::Term::Const(database.intern(text)),
    }
}

fn compare(op: Comparison) -> engine::Compare {
    match op {
        Comparison::Eq => engine::Compare::Eq,
        Comparison::Ne => engine::Compare::Ne,
        Comparison::Lt => engine::Compare::Lt,
        Comparison::Le => engine::Compare::Le,
        Comparison::Gt => engine::Compare::Gt,
        Comparison::Ge => engine::Compare::Ge,
    }
}

/// Returns the number of groups of variable sets that share variables.
fn components(sets: &[BTreeSet<String>]) -> usize {
    let mut groups: Vec<BTreeSet<String>> = Vec::new();
    for set in sets {
        let mut merged = set.clone();
        groups.retain(|group| {
            if group.is_disjoint(&merged) {
                true
            } else {
                merged.extend(group.iter().cloned());
                false
            }
        });
        groups.push(merged);
    }
    groups.len()
}
