//! The redundancy check of `capibara pack lint`: rules that match exactly
//! where other rules match, clauses that other clauses cover, and
//! conditions that the other conditions of their clause imply.
//!
//! A clause is contained in another when every match of the first is a
//! match of the second. For clauses without recursion, containment is
//! decidable: a clause A is contained in a clause B exactly when there is a
//! homomorphism from B to A, a mapping of the variables of B to the terms
//! of A that maps the head of B onto the head of A and every condition of
//! B onto a condition of A (Chandra and Merlin, 1977). A relation with
//! several clauses is contained in another when each of its clauses is
//! contained in some clause of the other (Sagiv and Yannakakis, 1980).
//!
//! Rules also use negation, comparisons, string tests, counts, helper
//! predicates, and other rules. The check handles them soundly: it maps a
//! negation, a comparison, or a test of B to one of A that implies it, or
//! evaluates it when the mapping makes its terms constants, and it decides
//! containment of helper predicates and rules from their clauses.
//! Recursive relations and the derived predicates of the schema compare
//! only by name. So every redundancy that the check reports is real, but
//! the check can miss some.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use capibara_engine::RelationId;
use regex::Regex;

use crate::compile::{Diagnostic, Scope, Severity};
use crate::syntax::{Comparison, Position, Term};

/// What an atom refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Pred {
    /// A relation: of the schema, a helper predicate, or a rule.
    Relation(RelationId),
    /// A built-in test on strings, by name.
    Builtin(&'static str),
}

/// A literal with its atoms resolved.
#[derive(Clone, Debug)]
pub(crate) enum Resolved {
    /// An atom, which must hold, or with `negated`, must not.
    Atom {
        pred: Pred,
        terms: Vec<Term>,
        negated: bool,
    },
    /// A comparison.
    Compare {
        left: Term,
        op: Comparison,
        right: Term,
    },
    /// A count.
    Count {
        counted: Vec<String>,
        body: Vec<LogicLiteral>,
        op: Comparison,
        bound: Term,
    },
}

/// A resolved literal, with where it is and its text.
#[derive(Clone, Debug)]
pub(crate) struct LogicLiteral {
    pub(crate) literal: Resolved,
    pub(crate) position: Position,
    pub(crate) text: String,
}

/// A clause of a helper predicate or a rule, resolved.
#[derive(Clone, Debug)]
pub(crate) struct LogicClause {
    pub(crate) head: RelationId,
    pub(crate) head_terms: Vec<Term>,
    pub(crate) body: Vec<LogicLiteral>,
    pub(crate) file: String,
    pub(crate) position: Position,
    pub(crate) pack: String,
    /// What the clause defines, for messages, such as `rule net.download`.
    pub(crate) owner: String,
    /// The number of the clause among those of its owner, from 1.
    pub(crate) number: usize,
}

/// A rule, for the redundancy check.
#[derive(Clone, Debug)]
pub(crate) struct LogicRule {
    pub(crate) name: String,
    pub(crate) pack: String,
    pub(crate) scope: Scope,
    pub(crate) relation: RelationId,
    pub(crate) file: String,
    pub(crate) position: Position,
}

/// The rules and helper predicates of a set of packs, resolved.
#[derive(Clone, Debug, Default)]
pub(crate) struct Logic {
    pub(crate) clauses: Vec<LogicClause>,
    pub(crate) rules: Vec<LogicRule>,
    /// The relations of helper predicates and rules, which clauses define.
    pub(crate) defined: HashSet<RelationId>,
}

/// A term of a prepared clause. Variables are numbered, and equalities
/// are already applied.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum T {
    Var(u32),
    Int(u64),
    Str(String),
    /// A wildcard in a negated atom: no fact has any value there.
    Any,
}

impl T {
    fn is_constant(&self) -> bool {
        matches!(self, T::Int(_) | T::Str(_))
    }
}

/// A literal of a count, after preparation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Inner {
    Atom {
        pred: Pred,
        terms: Vec<T>,
        negated: bool,
    },
    Compare {
        left: T,
        op: Comparison,
        right: T,
    },
    /// A count inside a count, which the check doesn't compare.
    Nested,
}

/// A condition of a prepared clause that filters the matches of its
/// atoms.
#[derive(Clone, Debug)]
enum Filter {
    Builtin {
        name: &'static str,
        terms: [T; 2],
    },
    Compare {
        left: T,
        op: Comparison,
        right: T,
    },
    Negated {
        pred: Pred,
        terms: Vec<T>,
    },
    Count {
        counted: Vec<u32>,
        body: Vec<Inner>,
        op: Comparison,
        bound: T,
        /// The variables that appear only in the count.
        local: BTreeSet<u32>,
    },
}

/// A clause prepared for the check.
#[derive(Clone, Debug, Default)]
struct Prepared {
    head: Vec<T>,
    /// The positive atoms of relations.
    atoms: Vec<(RelationId, Vec<T>)>,
    filters: Vec<Filter>,
    /// Why the clause can never match, if it can't.
    never: Option<String>,
    variables: u32,
}

/// A union-find of variables, each class of which may equal a constant.
struct Classes {
    parent: Vec<u32>,
    constant: Vec<Option<T>>,
}

impl Classes {
    fn find(&mut self, variable: u32) -> u32 {
        let mut root = variable;
        while self.parent[root as usize] != root {
            root = self.parent[root as usize];
        }
        let mut current = variable;
        while self.parent[current as usize] != root {
            let next = self.parent[current as usize];
            self.parent[current as usize] = root;
            current = next;
        }
        root
    }

    /// Records that a variable equals a constant. Returns false if its
    /// class already equals another constant.
    fn bind(&mut self, variable: u32, value: T) -> bool {
        let root = self.find(variable) as usize;
        match &self.constant[root] {
            Some(existing) => *existing == value,
            None => {
                self.constant[root] = Some(value);
                true
            }
        }
    }

    /// Records that two variables are equal. Returns false if their
    /// classes equal different constants.
    fn union(&mut self, a: u32, b: u32) -> bool {
        let (a, b) = (self.find(a), self.find(b));
        if a == b {
            return true;
        }
        let merged = match (
            self.constant[a as usize].take(),
            self.constant[b as usize].take(),
        ) {
            (Some(x), Some(y)) if x != y => return false,
            (x, y) => x.or(y),
        };
        let (low, high) = (a.min(b), a.max(b));
        self.parent[high as usize] = low;
        self.constant[low as usize] = merged;
        true
    }
}

/// Returns the constant that a term is. The compiler makes a name, such as
/// `alpha`, a string constant.
fn constant(term: &Term) -> Option<T> {
    match term {
        Term::Integer(value) => Some(T::Int(*value)),
        Term::String(text) | Term::Name(text) => Some(T::Str(text.clone())),
        _ => None,
    }
}

/// Collects the names of the variables of literals, in order.
fn literal_variables(literal: &Resolved, out: &mut Vec<String>) {
    let mut add = |term: &Term| {
        if let Term::Variable(name) = term {
            out.push(name.clone());
        }
    };
    match literal {
        Resolved::Atom { terms, .. } => terms.iter().for_each(&mut add),
        Resolved::Compare { left, right, .. } => {
            add(left);
            add(right);
        }
        Resolved::Count {
            counted,
            body,
            bound,
            ..
        } => {
            add(bound);
            out.extend(counted.iter().cloned());
            for inner in body {
                literal_variables(&inner.literal, out);
            }
        }
    }
}

/// Prepares a clause for the check, without the literals in `skip`:
/// numbers its variables, applies its equalities, and evaluates the
/// conditions that are constant.
fn prepare(clause: &LogicClause, skip: &BTreeSet<usize>) -> Prepared {
    let body: Vec<&LogicLiteral> = clause
        .body
        .iter()
        .enumerate()
        .filter(|(index, _)| !skip.contains(index))
        .map(|(_, literal)| literal)
        .collect();
    let mut numbers: BTreeMap<String, u32> = BTreeMap::new();
    let number = |name: &str, numbers: &mut BTreeMap<String, u32>| {
        let next = numbers.len() as u32;
        *numbers.entry(name.to_string()).or_insert(next)
    };
    let mut names = Vec::new();
    for term in &clause.head_terms {
        if let Term::Variable(name) = term {
            names.push(name.clone());
        }
    }
    for literal in &body {
        literal_variables(&literal.literal, &mut names);
    }
    for name in &names {
        number(name, &mut numbers);
    }
    let count = numbers.len() as u32;
    let mut classes = Classes {
        parent: (0..count).collect(),
        constant: vec![None; count as usize],
    };
    let mut prepared = Prepared::default();
    let never = |prepared: &mut Prepared, reason: String| {
        if prepared.never.is_none() {
            prepared.never = Some(reason);
        }
    };

    // Equalities.
    for literal in &body {
        if let Resolved::Compare {
            left,
            op: Comparison::Eq,
            right,
        } = &literal.literal
        {
            let ok = match (left, right) {
                (Term::Variable(a), Term::Variable(b)) => {
                    classes.union(numbers[a.as_str()], numbers[b.as_str()])
                }
                (Term::Variable(name), other) | (other, Term::Variable(name)) => {
                    match constant(other) {
                        Some(value) => classes.bind(numbers[name.as_str()], value),
                        None => true,
                    }
                }
                (a, b) => match (constant(a), constant(b)) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                },
            };
            if !ok {
                never(
                    &mut prepared,
                    format!("{} contradicts its other equalities", literal.text),
                );
            }
        }
    }

    // Variables that appear outside counts, to tell which are local to a
    // count.
    let mut outside: BTreeSet<String> = BTreeSet::new();
    for term in &clause.head_terms {
        if let Term::Variable(name) = term {
            outside.insert(name.clone());
        }
    }
    for literal in &body {
        if !matches!(literal.literal, Resolved::Count { .. }) {
            let mut found = Vec::new();
            literal_variables(&literal.literal, &mut found);
            outside.extend(found);
        }
    }

    let mut fresh = count;
    let term = |term: &Term, wildcard: bool, classes: &mut Classes, fresh: &mut u32| -> T {
        match term {
            Term::Variable(name) => {
                let root = classes.find(numbers[name.as_str()]);
                match &classes.constant[root as usize] {
                    Some(value) => value.clone(),
                    None => T::Var(root),
                }
            }
            Term::Integer(value) => T::Int(*value),
            Term::String(text) | Term::Name(text) => T::Str(text.clone()),
            Term::Wildcard if wildcard => {
                *fresh += 1;
                T::Var(*fresh - 1)
            }
            Term::Wildcard => T::Any,
        }
    };

    prepared.head = clause
        .head_terms
        .iter()
        .map(|item| term(item, false, &mut classes, &mut fresh))
        .collect();
    for literal in &body {
        match &literal.literal {
            Resolved::Atom {
                pred: Pred::Relation(relation),
                terms,
                negated: false,
            } => {
                let terms = terms
                    .iter()
                    .map(|item| term(item, true, &mut classes, &mut fresh))
                    .collect();
                prepared.atoms.push((*relation, terms));
            }
            Resolved::Atom {
                pred: Pred::Builtin(name),
                terms,
                ..
            } => {
                let terms = [
                    term(&terms[0], false, &mut classes, &mut fresh),
                    term(&terms[1], false, &mut classes, &mut fresh),
                ];
                match evaluate_builtin(name, &terms[0], &terms[1]) {
                    Some(true) => {}
                    Some(false) => {
                        never(&mut prepared, format!("{} is always false", literal.text))
                    }
                    None => prepared.filters.push(Filter::Builtin { name, terms }),
                }
            }
            Resolved::Atom { pred, terms, .. } => {
                let terms = terms
                    .iter()
                    .map(|item| term(item, false, &mut classes, &mut fresh))
                    .collect();
                prepared
                    .filters
                    .push(Filter::Negated { pred: *pred, terms });
            }
            Resolved::Compare {
                op: Comparison::Eq, ..
            } => {}
            Resolved::Compare { left, op, right } => {
                let left = term(left, false, &mut classes, &mut fresh);
                let right = term(right, false, &mut classes, &mut fresh);
                match evaluate(*op, &left, &right) {
                    Some(true) => {}
                    Some(false) => {
                        never(&mut prepared, format!("{} is always false", literal.text))
                    }
                    None => prepared.filters.push(Filter::Compare {
                        left,
                        op: *op,
                        right,
                    }),
                }
            }
            Resolved::Count {
                counted,
                body: inner,
                op,
                bound,
            } => {
                let mut local = BTreeSet::new();
                let mut found = Vec::new();
                literal_variables(&literal.literal, &mut found);
                for name in found {
                    if !outside.contains(&name) {
                        local.insert(classes.find(numbers[name.as_str()]));
                    }
                }
                let body = inner
                    .iter()
                    .map(|literal| match &literal.literal {
                        Resolved::Atom {
                            pred,
                            terms,
                            negated,
                        } => Inner::Atom {
                            pred: *pred,
                            terms: terms
                                .iter()
                                .map(|item| term(item, false, &mut classes, &mut fresh))
                                .collect(),
                            negated: *negated,
                        },
                        Resolved::Compare { left, op, right } => Inner::Compare {
                            left: term(left, false, &mut classes, &mut fresh),
                            op: *op,
                            right: term(right, false, &mut classes, &mut fresh),
                        },
                        Resolved::Count { .. } => Inner::Nested,
                    })
                    .collect();
                let counted = counted
                    .iter()
                    .map(|name| classes.find(numbers[name.as_str()]))
                    .collect();
                prepared.filters.push(Filter::Count {
                    counted,
                    body,
                    op: *op,
                    bound: term(bound, false, &mut classes, &mut fresh),
                    local,
                });
            }
        }
    }
    prepared.variables = fresh;
    prepared
}

/// Returns true if every variable of a prepared clause's head and filters
/// appears in one of its atoms, so that the clause has a meaning.
fn is_safe(prepared: &Prepared) -> bool {
    let mut bound: HashSet<u32> = HashSet::new();
    for (_, terms) in &prepared.atoms {
        for term in terms {
            if let T::Var(variable) = term {
                bound.insert(*variable);
            }
        }
    }
    let ok = |term: &T| !matches!(term, T::Var(variable) if !bound.contains(variable));
    prepared.head.iter().all(ok)
        && prepared.filters.iter().all(|filter| match filter {
            Filter::Builtin { terms, .. } => terms.iter().all(ok),
            Filter::Compare { left, right, .. } => ok(left) && ok(right),
            Filter::Negated { terms, .. } => terms.iter().all(ok),
            Filter::Count {
                bound: limit,
                body,
                local,
                ..
            } => {
                ok(limit)
                    && body.iter().all(|inner| {
                        let terms: Vec<&T> = match inner {
                            Inner::Atom { terms, .. } => terms.iter().collect(),
                            Inner::Compare { left, right, .. } => vec![left, right],
                            Inner::Nested => Vec::new(),
                        };
                        terms.into_iter().all(|term| match term {
                            T::Var(variable) => {
                                local.contains(variable) || bound.contains(variable)
                            }
                            _ => true,
                        })
                    })
            }
        })
}

/// Compares two constants as the engine does: integers by value, strings
/// by text, and an integer and a string are neither equal nor ordered.
/// Returns nothing unless both terms are constants.
fn evaluate(op: Comparison, left: &T, right: &T) -> Option<bool> {
    use std::cmp::Ordering;
    let ordering: Option<Ordering> = match (left, right) {
        (T::Int(a), T::Int(b)) => Some(a.cmp(b)),
        (T::Str(a), T::Str(b)) => Some(a.cmp(b)),
        (T::Int(_), T::Str(_)) | (T::Str(_), T::Int(_)) => None,
        _ => return None,
    };
    Some(match (op, ordering) {
        (Comparison::Ne, None) => true,
        (_, None) => false,
        (Comparison::Eq, Some(order)) => order == Ordering::Equal,
        (Comparison::Ne, Some(order)) => order != Ordering::Equal,
        (Comparison::Lt, Some(order)) => order == Ordering::Less,
        (Comparison::Le, Some(order)) => order != Ordering::Greater,
        (Comparison::Gt, Some(order)) => order == Ordering::Greater,
        (Comparison::Ge, Some(order)) => order != Ordering::Less,
    })
}

/// Applies a built-in test to constants, as the engine does. Returns
/// nothing unless both terms are constants.
fn evaluate_builtin(name: &str, value: &T, pattern: &T) -> Option<bool> {
    if !value.is_constant() || !pattern.is_constant() {
        return None;
    }
    let (T::Str(value), T::Str(pattern)) = (value, pattern) else {
        return Some(false);
    };
    Some(match name {
        "prefix" => value.starts_with(pattern.as_str()),
        "suffix" => value.ends_with(pattern.as_str()),
        "contains" => value.contains(pattern.as_str()),
        "iequal" => value.eq_ignore_ascii_case(pattern),
        "regex" => return Regex::new(pattern).ok().map(|regex| regex.is_match(value)),
        _ => return None,
    })
}

/// Returns true if a test on a string, which the clause A applies,
/// implies a test of B on the same string.
fn builtin_implies(a: &str, a_pattern: &T, b: &str, b_pattern: &T) -> bool {
    let (T::Str(a_pattern), T::Str(b_pattern)) = (a_pattern, b_pattern) else {
        return false;
    };
    match (a, b) {
        (a, b) if a == b && a_pattern == b_pattern => true,
        ("prefix", "prefix") => a_pattern.starts_with(b_pattern.as_str()),
        ("suffix", "suffix") => a_pattern.ends_with(b_pattern.as_str()),
        ("prefix" | "suffix" | "contains", "contains") => a_pattern.contains(b_pattern.as_str()),
        ("iequal", "iequal") => a_pattern.eq_ignore_ascii_case(b_pattern),
        _ => false,
    }
}

fn flip(op: Comparison) -> Comparison {
    match op {
        Comparison::Lt => Comparison::Gt,
        Comparison::Le => Comparison::Ge,
        Comparison::Gt => Comparison::Lt,
        Comparison::Ge => Comparison::Le,
        other => other,
    }
}

/// The items of a signature: a relation that every match needs, with a
/// constant at one of its positions or without one.
type Item = (RelationId, Option<(usize, T)>);

/// The items that every match of a relation or a clause needs, or nothing
/// for one that never matches, which needs everything.
type Signature = Option<Rc<BTreeSet<Item>>>;

/// Returns true if everything that `a` needs, `b` needs too.
fn needs_less(a: &Signature, b: &Signature) -> bool {
    match (a, b) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(a), Some(b)) => a.is_subset(b),
    }
}

fn intersect(a: Signature, b: Signature) -> Signature {
    match (a, b) {
        (None, other) | (other, None) => other,
        (Some(a), Some(b)) => Some(Rc::new(a.intersection(&b).cloned().collect())),
    }
}

/// What memoization knows about the containment of two relations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Known {
    Working,
    Yes,
    No,
}

/// The most steps that one containment test may take, so that rules with
/// many similar conditions can't make the check slow. A test that runs
/// out finds no containment, which keeps the check sound.
const STEPS: u64 = 200_000;

/// The most clauses that unfolding a relation or a clause may make. The
/// check compares relations with more by their clauses instead.
const UNFOLDED: usize = 64;

/// Renames the variables of a prepared clause, and evaluates the
/// conditions that the renaming makes constant.
fn rename(clause: &Prepared, variables: u32, map: &dyn Fn(u32) -> T) -> Prepared {
    let term = |term: &T| match term {
        T::Var(variable) => map(*variable),
        other => other.clone(),
    };
    let variable = |variable: &u32| match map(*variable) {
        T::Var(renamed) => renamed,
        _ => *variable,
    };
    let mut renamed = Prepared {
        head: clause.head.iter().map(term).collect(),
        atoms: clause
            .atoms
            .iter()
            .map(|(relation, terms)| (*relation, terms.iter().map(term).collect()))
            .collect(),
        filters: Vec::new(),
        never: clause.never.clone(),
        variables,
    };
    for filter in &clause.filters {
        match filter {
            Filter::Builtin { name, terms } => {
                let terms = [term(&terms[0]), term(&terms[1])];
                match evaluate_builtin(name, &terms[0], &terms[1]) {
                    Some(true) => {}
                    Some(false) => {
                        renamed
                            .never
                            .get_or_insert_with(|| format!("{name} is always false"));
                    }
                    None => renamed.filters.push(Filter::Builtin { name, terms }),
                }
            }
            Filter::Compare { left, op, right } => {
                let (left, right) = (term(left), term(right));
                match evaluate(*op, &left, &right) {
                    Some(true) => {}
                    Some(false) => {
                        renamed.never.get_or_insert_with(|| {
                            format!("{left:?} {op} {right:?} is always false")
                        });
                    }
                    None => renamed.filters.push(Filter::Compare {
                        left,
                        op: *op,
                        right,
                    }),
                }
            }
            Filter::Negated { pred, terms } => renamed.filters.push(Filter::Negated {
                pred: *pred,
                terms: terms.iter().map(term).collect(),
            }),
            Filter::Count {
                counted,
                body,
                op,
                bound,
                local,
            } => renamed.filters.push(Filter::Count {
                counted: counted.iter().map(variable).collect(),
                body: body
                    .iter()
                    .map(|inner| match inner {
                        Inner::Atom {
                            pred,
                            terms,
                            negated,
                        } => Inner::Atom {
                            pred: *pred,
                            terms: terms.iter().map(term).collect(),
                            negated: *negated,
                        },
                        Inner::Compare { left, op, right } => Inner::Compare {
                            left: term(left),
                            op: *op,
                            right: term(right),
                        },
                        Inner::Nested => Inner::Nested,
                    })
                    .collect(),
                op: *op,
                bound: term(bound),
                local: local.iter().map(variable).collect(),
            }),
        }
    }
    renamed
}

/// Replaces the atom at `position` of `caller` with the body of a clause of
/// its relation: renames the clause's variables apart, unifies its head
/// with the atom, and joins the two bodies.
fn splice(caller: &Prepared, position: usize, callee: &Prepared) -> Prepared {
    let offset = caller.variables;
    let total = offset + callee.variables;
    let mut classes = Classes {
        parent: (0..total).collect(),
        constant: vec![None; total as usize],
    };
    let mut unified = true;
    for (callee_term, caller_term) in callee.head.iter().zip(&caller.atoms[position].1) {
        let callee_term = match callee_term {
            T::Var(variable) => T::Var(variable + offset),
            other => other.clone(),
        };
        unified &= match (&callee_term, caller_term) {
            (T::Var(a), T::Var(b)) => classes.union(*a, *b),
            (T::Var(variable), value) | (value, T::Var(variable)) => {
                classes.bind(*variable, value.clone())
            }
            (a, b) => a == b,
        };
    }
    let mut map: Vec<T> = Vec::with_capacity(total as usize);
    for variable in 0..total {
        let root = classes.find(variable);
        map.push(match &classes.constant[root as usize] {
            Some(value) => value.clone(),
            None => T::Var(root),
        });
    }
    let shifted = rename(callee, callee.variables, &|variable| {
        T::Var(variable + offset)
    });
    let mut joined = caller.clone();
    joined.atoms.remove(position);
    joined.atoms.extend(shifted.atoms);
    joined.filters.extend(shifted.filters);
    if joined.never.is_none() {
        joined.never = shifted.never;
    }
    let mut result = rename(&joined, total, &|variable| map[variable as usize].clone());
    if !unified && result.never.is_none() {
        result.never = Some("its atoms can't hold together".into());
    }
    result
}

struct Checker {
    /// The clauses of each relation that the check unfolds, by index.
    clauses: BTreeMap<RelationId, Vec<usize>>,
    prepared: Vec<Rc<Prepared>>,
    memo: RefCell<HashMap<(RelationId, RelationId), Known>>,
    signatures: RefCell<HashMap<RelationId, Signature>>,
    unfolded: RefCell<HashMap<RelationId, Option<Rc<Vec<Prepared>>>>>,
    /// The unfoldings of the clauses of the logic, by index.
    unfolded_clauses: RefCell<HashMap<usize, Option<Rc<Vec<Prepared>>>>>,
    steps: Cell<u64>,
}

impl Checker {
    fn new(logic: &Logic) -> Checker {
        let mut clauses: BTreeMap<RelationId, Vec<usize>> = BTreeMap::new();
        for (index, clause) in logic.clauses.iter().enumerate() {
            clauses.entry(clause.head).or_default().push(index);
        }
        // Relations on cycles compare only by name.
        let recursive = recursive_relations(logic, &clauses);
        clauses.retain(|relation, _| {
            logic.defined.contains(relation) && !recursive.contains(relation)
        });
        let prepared = logic
            .clauses
            .iter()
            .map(|clause| Rc::new(prepare(clause, &BTreeSet::new())))
            .collect();
        Checker {
            clauses,
            prepared,
            memo: RefCell::new(HashMap::new()),
            signatures: RefCell::new(HashMap::new()),
            unfolded: RefCell::new(HashMap::new()),
            unfolded_clauses: RefCell::new(HashMap::new()),
            steps: Cell::new(0),
        }
    }

    fn unfolds(&self, relation: RelationId) -> bool {
        self.clauses.contains_key(&relation)
    }

    /// Returns the clauses of a relation with the helper predicates and
    /// rules that they use replaced by their clauses, or nothing if that
    /// makes too many clauses. Clauses that can never match are left out.
    fn unfold_relation(&self, relation: RelationId) -> Option<Rc<Vec<Prepared>>> {
        if !self.unfolds(relation) {
            return None;
        }
        if let Some(known) = self.unfolded.borrow().get(&relation) {
            return known.clone();
        }
        let mut all = Vec::new();
        let mut fits = true;
        for &index in &self.clauses[&relation] {
            match self.unfold_clause(&self.prepared[index]) {
                Some(clauses) if all.len() + clauses.len() <= UNFOLDED => all.extend(clauses),
                _ => {
                    fits = false;
                    break;
                }
            }
        }
        let result = fits.then(|| Rc::new(all));
        self.unfolded.borrow_mut().insert(relation, result.clone());
        result
    }

    /// Returns a clause with the atoms of helper predicates and rules
    /// replaced by their clauses, as a union of clauses, or nothing if that
    /// makes too many clauses. Atoms of relations that unfold into too
    /// many clauses stay.
    fn unfold_clause(&self, clause: &Prepared) -> Option<Vec<Prepared>> {
        let mut done = Vec::new();
        let mut work = vec![(clause.clone(), 0usize)];
        while let Some((current, start)) = work.pop() {
            if current.never.is_some() {
                continue;
            }
            let found = (start..current.atoms.len()).find_map(|position| {
                self.unfold_relation(current.atoms[position].0)
                    .map(|callees| (position, callees))
            });
            match found {
                None => done.push(current),
                Some((position, callees)) => {
                    for callee in callees.iter() {
                        work.push((splice(&current, position, callee), position));
                    }
                }
            }
            if done.len() + work.len() > UNFOLDED {
                return None;
            }
        }
        Some(done)
    }

    /// Returns the items that every match of a relation needs.
    fn signature(&self, relation: RelationId) -> Signature {
        if let Some(known) = self.signatures.borrow().get(&relation) {
            return known.clone();
        }
        let signature = if !self.unfolds(relation) {
            Some(Rc::new(BTreeSet::from([(relation, None)])))
        } else if let Some(unfolded) = self.unfold_relation(relation) {
            unfolded
                .iter()
                .map(|clause| self.clause_signature(clause))
                .fold(None, |all, items| match all {
                    None => Some(items),
                    Some(known) => Some(intersect(known, items)),
                })
                .unwrap_or(None)
        } else {
            self.clauses[&relation]
                .iter()
                .map(|&index| self.clause_signature(&self.prepared[index]))
                .fold(None, |all, items| match all {
                    None => Some(items),
                    Some(known) => Some(intersect(known, items)),
                })
                .unwrap_or(None)
        };
        self.signatures
            .borrow_mut()
            .insert(relation, signature.clone());
        signature
    }

    fn clause_signature(&self, prepared: &Prepared) -> Signature {
        if prepared.never.is_some() {
            return None;
        }
        let mut items = BTreeSet::new();
        for (relation, terms) in &prepared.atoms {
            if self.unfolds(*relation) {
                items.extend(self.signature(*relation)?.iter().cloned());
            } else {
                items.insert((*relation, None));
                for (position, term) in terms.iter().enumerate() {
                    if term.is_constant() {
                        items.insert((*relation, Some((position, term.clone()))));
                    }
                }
            }
        }
        Some(Rc::new(items))
    }

    /// Starts a new test, with a fresh budget of steps.
    fn start(&self) {
        self.steps.set(0);
    }

    /// Returns true if every fact of relation `a` is a fact of relation
    /// `b`.
    fn relation_contained(&self, a: RelationId, b: RelationId) -> bool {
        if a == b {
            return true;
        }
        if !self.unfolds(a) || !self.unfolds(b) {
            return false;
        }
        if let Some(known) = self.memo.borrow().get(&(a, b)) {
            return *known == Known::Yes;
        }
        if !needs_less(&self.signature(b), &self.signature(a)) {
            self.memo.borrow_mut().insert((a, b), Known::No);
            return false;
        }
        self.memo.borrow_mut().insert((a, b), Known::Working);
        let result = match (self.unfold_relation(a), self.unfold_relation(b)) {
            (Some(a_clauses), Some(b_clauses)) => a_clauses.iter().all(|clause| {
                b_clauses
                    .iter()
                    .any(|candidate| self.clause_contained(clause, candidate))
            }),
            _ => self.clauses[&a].iter().all(|&index| {
                self.clauses[&b]
                    .iter()
                    .any(|&other| self.contained_index(index, other))
            }),
        };
        // A result that relied on a test in progress, or on a budget that
        // ran out, may be a miss; misses are safe to remember.
        self.memo
            .borrow_mut()
            .insert((a, b), if result { Known::Yes } else { Known::No });
        result
    }

    /// Returns the unfolding of a clause of the logic, by index.
    fn unfold_index(&self, index: usize) -> Option<Rc<Vec<Prepared>>> {
        if let Some(known) = self.unfolded_clauses.borrow().get(&index) {
            return known.clone();
        }
        let unfolded = self.unfold_clause(&self.prepared[index]).map(Rc::new);
        self.unfolded_clauses
            .borrow_mut()
            .insert(index, unfolded.clone());
        unfolded
    }

    /// Returns true if every match of clause `a` is a match of clause `b`,
    /// after unfolding the helper predicates and rules of both. `b_index`
    /// is the index of `b` in the logic.
    fn contained(&self, a: &Prepared, b: &Prepared, b_index: usize) -> bool {
        match (self.unfold_clause(a), self.unfold_index(b_index)) {
            (Some(a_clauses), Some(b_clauses)) => a_clauses.iter().all(|clause| {
                b_clauses
                    .iter()
                    .any(|candidate| self.clause_contained(clause, candidate))
            }),
            _ => self.clause_contained(a, b),
        }
    }

    /// Returns true if every match of one clause of the logic is a match
    /// of another, by index.
    fn contained_index(&self, a: usize, b: usize) -> bool {
        match (self.unfold_index(a), self.unfold_index(b)) {
            (Some(a_clauses), Some(b_clauses)) => a_clauses.iter().all(|clause| {
                b_clauses
                    .iter()
                    .any(|candidate| self.clause_contained(clause, candidate))
            }),
            _ => self.clause_contained(&self.prepared[a], &self.prepared[b]),
        }
    }

    /// Returns true if every match of clause `a` is a match of clause `b`:
    /// if there is a homomorphism from `b` to `a`.
    fn clause_contained(&self, a: &Prepared, b: &Prepared) -> bool {
        if a.never.is_some() {
            return true;
        }
        if b.never.is_some() || a.head.len() != b.head.len() {
            return false;
        }
        let mut mapping: Vec<Option<T>> = vec![None; b.variables as usize];
        for (b_term, a_term) in b.head.iter().zip(&a.head) {
            if !unify(b_term, a_term, &mut mapping) {
                return false;
            }
        }
        // The atoms of A that each atom of B can map to.
        let mut candidates: Vec<(usize, Vec<usize>)> = Vec::new();
        for (index, (b_relation, b_terms)) in b.atoms.iter().enumerate() {
            let found: Vec<usize> = a
                .atoms
                .iter()
                .enumerate()
                .filter(|(_, (a_relation, a_terms))| {
                    a_terms.len() == b_terms.len()
                        && b_terms
                            .iter()
                            .zip(a_terms)
                            .all(|(b_term, a_term)| !b_term.is_constant() || b_term == a_term)
                        && self.relation_contained(*a_relation, *b_relation)
                })
                .map(|(position, _)| position)
                .collect();
            if found.is_empty() {
                return false;
            }
            candidates.push((index, found));
        }
        candidates.sort_by_key(|(_, found)| found.len());
        self.search(a, b, &candidates, 0, &mut mapping)
    }

    fn search(
        &self,
        a: &Prepared,
        b: &Prepared,
        candidates: &[(usize, Vec<usize>)],
        depth: usize,
        mapping: &mut Vec<Option<T>>,
    ) -> bool {
        self.steps.set(self.steps.get() + 1);
        if self.steps.get() > STEPS {
            return false;
        }
        let Some((b_index, found)) = candidates.get(depth) else {
            return self.filters_hold(a, b, mapping);
        };
        let b_terms = &b.atoms[*b_index].1;
        for &a_index in found {
            let a_terms = &a.atoms[a_index].1;
            let saved = mapping.clone();
            if b_terms
                .iter()
                .zip(a_terms)
                .all(|(b_term, a_term)| unify(b_term, a_term, mapping))
                && self.search(a, b, candidates, depth + 1, mapping)
            {
                return true;
            }
            *mapping = saved;
        }
        false
    }

    /// Returns true if, under the mapping, the filters of A imply each
    /// filter of B.
    fn filters_hold(&self, a: &Prepared, b: &Prepared, mapping: &[Option<T>]) -> bool {
        b.filters
            .iter()
            .all(|filter| self.filter_holds(a, filter, mapping))
    }

    fn filter_holds(&self, a: &Prepared, filter: &Filter, mapping: &[Option<T>]) -> bool {
        match filter {
            Filter::Builtin { name, terms } => {
                let (Some(value), Some(pattern)) =
                    (apply(&terms[0], mapping), apply(&terms[1], mapping))
                else {
                    return false;
                };
                if let Some(result) = evaluate_builtin(name, &value, &pattern) {
                    return result;
                }
                a.filters.iter().any(|candidate| match candidate {
                    Filter::Builtin {
                        name: a_name,
                        terms: a_terms,
                    } => {
                        a_terms[0] == value && builtin_implies(a_name, &a_terms[1], name, &pattern)
                    }
                    _ => false,
                })
            }
            Filter::Compare { left, op, right } => {
                let (Some(left), Some(right)) = (apply(left, mapping), apply(right, mapping))
                else {
                    return false;
                };
                if let Some(result) = evaluate(*op, &left, &right) {
                    return result;
                }
                let syntactic = a.filters.iter().any(|candidate| match candidate {
                    Filter::Compare {
                        left: a_left,
                        op: a_op,
                        right: a_right,
                    } => {
                        (*a_left == left && *a_op == *op && *a_right == right)
                            || (*a_left == right && flip(*a_op) == *op && *a_right == left)
                    }
                    _ => false,
                });
                syntactic
                    || match (&left, &right) {
                        (T::Var(variable), T::Int(value)) => {
                            bounds_imply(a, *variable, *op, *value)
                        }
                        (T::Int(value), T::Var(variable)) => {
                            bounds_imply(a, *variable, flip(*op), *value)
                        }
                        _ => false,
                    }
            }
            Filter::Negated { pred, terms } => {
                let Some(terms): Option<Vec<T>> = terms
                    .iter()
                    .map(|term| match term {
                        T::Any => Some(T::Any),
                        other => apply(other, mapping),
                    })
                    .collect()
                else {
                    return false;
                };
                a.filters.iter().any(|candidate| match candidate {
                    Filter::Negated {
                        pred: a_pred,
                        terms: a_terms,
                    } => {
                        a_terms.len() == terms.len()
                            && a_terms
                                .iter()
                                .zip(&terms)
                                .all(|(a_term, b_term)| *a_term == T::Any || a_term == b_term)
                            && match (pred, a_pred) {
                                // A negation of a larger relation implies a
                                // negation of a smaller one.
                                (Pred::Relation(b_relation), Pred::Relation(a_relation)) => {
                                    self.relation_contained(*b_relation, *a_relation)
                                }
                                (b_pred, a_pred) => b_pred == a_pred,
                            }
                    }
                    _ => false,
                })
            }
            Filter::Count {
                counted,
                body,
                op,
                bound,
                local,
            } => {
                let Some(bound) = apply(bound, mapping) else {
                    return false;
                };
                a.filters.iter().any(|candidate| match candidate {
                    Filter::Count {
                        counted: a_counted,
                        body: a_body,
                        op: a_op,
                        bound: a_bound,
                        local: a_local,
                    } => {
                        *a_op == *op
                            && *a_bound == bound
                            && count_matches(
                                (counted, body, local),
                                (a_counted, a_body, a_local),
                                mapping,
                            )
                    }
                    _ => false,
                })
            }
        }
    }
}

/// Maps a term of B by the mapping. Returns nothing for a variable that
/// the mapping doesn't cover.
fn apply(term: &T, mapping: &[Option<T>]) -> Option<T> {
    match term {
        T::Var(variable) => mapping.get(*variable as usize).cloned().flatten(),
        other => Some(other.clone()),
    }
}

/// Extends the mapping so that a term of B maps to a term of A. Returns
/// false if it can't.
fn unify(b_term: &T, a_term: &T, mapping: &mut [Option<T>]) -> bool {
    match b_term {
        T::Any => true,
        T::Var(variable) => match &mapping[*variable as usize] {
            Some(known) => known == a_term,
            None => {
                mapping[*variable as usize] = Some(a_term.clone());
                true
            }
        },
        constant => constant == a_term,
    }
}

/// Returns true if the comparisons of the clause A with integers bound a
/// variable so that `variable op value` always holds.
fn bounds_imply(a: &Prepared, variable: u32, op: Comparison, value: u64) -> bool {
    let (mut low, mut high) = (0u64, u64::MAX);
    let mut excluded: Vec<u64> = Vec::new();
    // Only an ordering with an integer makes the variable an integer: a
    // string is neither less nor greater than any integer.
    let mut ordered = false;
    for filter in &a.filters {
        let Filter::Compare { left, op, right } = filter else {
            continue;
        };
        let (a_op, a_value) = match (left, right) {
            (T::Var(found), T::Int(found_value)) if *found == variable => (*op, *found_value),
            (T::Int(found_value), T::Var(found)) if *found == variable => (flip(*op), *found_value),
            _ => continue,
        };
        ordered |= !matches!(a_op, Comparison::Ne | Comparison::Eq);
        match a_op {
            Comparison::Lt => high = high.min(a_value.saturating_sub(1)),
            Comparison::Le => high = high.min(a_value),
            Comparison::Gt => low = low.max(a_value.saturating_add(1)),
            Comparison::Ge => low = low.max(a_value),
            Comparison::Ne => excluded.push(a_value),
            Comparison::Eq => {}
        }
    }
    match op {
        Comparison::Ne => excluded.contains(&value) || (ordered && (value < low || value > high)),
        _ if !ordered => false,
        Comparison::Lt => high < value,
        Comparison::Le => high <= value,
        Comparison::Gt => low > value,
        Comparison::Ge => low >= value,
        Comparison::Eq => low == value && high == value,
    }
}

/// Returns true if a count of B and a count of A count the same thing
/// under the mapping: their bodies are the same, literal by literal, up to
/// a renaming of their local variables.
fn count_matches(
    b: (&Vec<u32>, &Vec<Inner>, &BTreeSet<u32>),
    a: (&Vec<u32>, &Vec<Inner>, &BTreeSet<u32>),
    mapping: &[Option<T>],
) -> bool {
    let (b_counted, b_body, b_local) = b;
    let (a_counted, a_body, a_local) = a;
    if b_body.len() != a_body.len() || b_counted.len() != a_counted.len() {
        return false;
    }
    let mut renaming: HashMap<u32, u32> = HashMap::new();
    let mut used: HashSet<u32> = HashSet::new();
    let mut term_matches = |b_term: &T, a_term: &T| -> bool {
        match b_term {
            T::Var(variable) if b_local.contains(variable) => {
                let T::Var(target) = a_term else {
                    return false;
                };
                if !a_local.contains(target) {
                    return false;
                }
                match renaming.get(variable) {
                    Some(known) => known == target,
                    None => {
                        if !used.insert(*target) {
                            return false;
                        }
                        renaming.insert(*variable, *target);
                        true
                    }
                }
            }
            other => apply(other, mapping).as_ref() == Some(a_term),
        }
    };
    for (b_literal, a_literal) in b_body.iter().zip(a_body) {
        let ok = match (b_literal, a_literal) {
            (
                Inner::Atom {
                    pred,
                    terms,
                    negated,
                },
                Inner::Atom {
                    pred: a_pred,
                    terms: a_terms,
                    negated: a_negated,
                },
            ) => {
                pred == a_pred
                    && negated == a_negated
                    && terms.len() == a_terms.len()
                    && terms
                        .iter()
                        .zip(a_terms)
                        .all(|(b_term, a_term)| term_matches(b_term, a_term))
            }
            (
                Inner::Compare { left, op, right },
                Inner::Compare {
                    left: a_left,
                    op: a_op,
                    right: a_right,
                },
            ) => op == a_op && term_matches(left, a_left) && term_matches(right, a_right),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    b_counted
        .iter()
        .zip(a_counted)
        .all(|(b_variable, a_variable)| match renaming.get(b_variable) {
            Some(target) => target == a_variable,
            None => apply(&T::Var(*b_variable), mapping) == Some(T::Var(*a_variable)),
        })
}

/// Returns the relations that depend on themselves.
fn recursive_relations(
    logic: &Logic,
    clauses: &BTreeMap<RelationId, Vec<usize>>,
) -> HashSet<RelationId> {
    let mut edges: BTreeMap<RelationId, BTreeSet<RelationId>> = BTreeMap::new();
    for clause in &logic.clauses {
        let entry = edges.entry(clause.head).or_default();
        for literal in &clause.body {
            relations_of(&literal.literal, entry);
        }
    }
    let mut recursive = HashSet::new();
    for &start in clauses.keys() {
        // Depth-first search for a path back to the start.
        let mut seen: HashSet<RelationId> = HashSet::new();
        let mut stack: Vec<RelationId> = edges
            .get(&start)
            .map(|next| next.iter().copied().collect())
            .unwrap_or_default();
        while let Some(relation) = stack.pop() {
            if relation == start {
                recursive.insert(start);
                break;
            }
            if seen.insert(relation)
                && let Some(next) = edges.get(&relation)
            {
                stack.extend(next.iter().copied());
            }
        }
    }
    recursive
}

fn relations_of(literal: &Resolved, out: &mut BTreeSet<RelationId>) {
    match literal {
        Resolved::Atom {
            pred: Pred::Relation(relation),
            ..
        } => {
            out.insert(*relation);
        }
        Resolved::Count { body, .. } => {
            for inner in body {
                relations_of(&inner.literal, out);
            }
        }
        _ => {}
    }
}

/// Checks the rules and helper predicates of the packs named in `report`
/// for redundancy, against each other and against the rules of the other
/// packs. Returns warnings for rules that duplicate other rules, clauses
/// that other clauses cover, conditions that other conditions imply, and
/// clauses that can never match. With `subsumed`, also returns notes for
/// rules that match only where another rule matches.
pub(crate) fn analyze(logic: &Logic, report: &BTreeSet<String>, subsumed: bool) -> Vec<Diagnostic> {
    let checker = Checker::new(logic);
    let mut diagnostics = Vec::new();
    let warning = |file: &str, position: Position, message: String| Diagnostic {
        severity: Severity::Warning,
        file: file.to_string(),
        position,
        message,
    };

    // Clauses that can never match, and conditions that the others imply.
    for (index, clause) in logic.clauses.iter().enumerate() {
        if !report.contains(&clause.pack) {
            continue;
        }
        let full = &checker.prepared[index];
        if let Some(reason) = &full.never {
            diagnostics.push(warning(
                &clause.file,
                clause.position,
                format!(
                    "clause {} of {} can never match: {reason}",
                    clause.number, clause.owner
                ),
            ));
            continue;
        }
        let mut removed: BTreeSet<usize> = BTreeSet::new();
        for (position, literal) in clause.body.iter().enumerate() {
            if matches!(literal.literal, Resolved::Count { .. }) {
                continue;
            }
            let mut without = removed.clone();
            without.insert(position);
            let smaller = prepare(clause, &without);
            if smaller.never.is_some() || !is_safe(&smaller) {
                continue;
            }
            checker.start();
            if checker.contained(&smaller, full, index) {
                removed.insert(position);
                diagnostics.push(warning(
                    &clause.file,
                    literal.position,
                    format!(
                        "the condition {} is redundant: the other conditions of the clause imply it",
                        literal.text
                    ),
                ));
            }
        }
    }

    // Clauses that another clause of the same relation covers. Later
    // clauses are checked first, so that of two equal clauses, the later
    // one is reported.
    for indexes in checker.clauses.values() {
        if indexes.len() < 2 || !report.contains(&logic.clauses[indexes[0]].pack) {
            continue;
        }
        let mut removed: BTreeSet<usize> = BTreeSet::new();
        for &index in indexes.iter().rev() {
            let clause = &logic.clauses[index];
            if checker.prepared[index].never.is_some() {
                continue;
            }
            let covering = indexes.iter().find(|&&other| {
                other != index && !removed.contains(&other) && {
                    checker.start();
                    checker.contained_index(index, other)
                }
            });
            if let Some(&other) = covering {
                removed.insert(index);
                diagnostics.push(warning(
                    &clause.file,
                    clause.position,
                    format!(
                        "clause {} of {} is redundant: clause {} matches wherever it does",
                        clause.number, clause.owner, logic.clauses[other].number
                    ),
                ));
            }
        }
    }

    // Rules that match where other rules match. Rules that match exactly
    // where each other match need the same items, so without subsumed,
    // only rules with equal signatures are compared.
    let mut groups: HashMap<(Scope, Signature), Vec<usize>> = HashMap::new();
    let mut signatures: Vec<Signature> = Vec::with_capacity(logic.rules.len());
    for (index, rule) in logic.rules.iter().enumerate() {
        let signature = checker
            .unfolds(rule.relation)
            .then(|| checker.signature(rule.relation));
        if let Some(signature) = &signature {
            groups
                .entry((rule.scope, signature.clone()))
                .or_default()
                .push(index);
        }
        signatures.push(signature.flatten());
    }
    let mut depends: HashMap<RelationId, HashSet<RelationId>> = HashMap::new();
    for (index, rule) in logic.rules.iter().enumerate() {
        if !report.contains(&rule.pack) || !checker.unfolds(rule.relation) {
            continue;
        }
        let signature = &signatures[index];
        let others: Vec<usize> = if subsumed {
            (0..logic.rules.len())
                .filter(|&other| {
                    logic.rules[other].scope == rule.scope
                        && checker.unfolds(logic.rules[other].relation)
                        && needs_less(&signatures[other], signature)
                })
                .collect()
        } else {
            groups[&(rule.scope, signature.clone())].clone()
        };
        for other_index in others {
            let other = &logic.rules[other_index];
            if other_index == index {
                continue;
            }
            checker.start();
            if !checker.relation_contained(rule.relation, other.relation) {
                continue;
            }
            checker.start();
            let equal = needs_less(signature, &signatures[other_index])
                && checker.relation_contained(other.relation, rule.relation);
            if equal {
                // Of two reported rules, report the later one.
                if report.contains(&other.pack) && other_index > index {
                    continue;
                }
                diagnostics.push(warning(
                    &rule.file,
                    rule.position,
                    format!(
                        "rule {} matches exactly where rule {} matches, so one of them is redundant",
                        rule.name, other.name
                    ),
                ));
            } else if subsumed
                && !depends
                    .entry(rule.relation)
                    .or_insert_with(|| dependencies(logic, rule.relation))
                    .contains(&other.relation)
            {
                diagnostics.push(Diagnostic {
                    severity: Severity::Note,
                    file: rule.file.clone(),
                    position: rule.position,
                    message: format!(
                        "rule {} matches only where rule {} matches",
                        rule.name, other.name
                    ),
                });
            }
        }
    }
    diagnostics
}

/// Returns the relations that a relation depends on, directly or
/// through others.
fn dependencies(logic: &Logic, relation: RelationId) -> HashSet<RelationId> {
    let mut found = HashSet::new();
    let mut stack = vec![relation];
    while let Some(current) = stack.pop() {
        for clause in logic.clauses.iter().filter(|clause| clause.head == current) {
            let mut used = BTreeSet::new();
            for literal in &clause.body {
                relations_of(&literal.literal, &mut used);
            }
            for next in used {
                if found.insert(next) {
                    stack.push(next);
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use crate::compile::{PackSource, Severity, check_redundancy};

    fn pack(name: &str, text: &str) -> PackSource {
        PackSource {
            name: name.into(),
            files: vec![(format!("{name}.rule"), text.into())],
            facts: Vec::new(),
        }
    }

    /// Returns the messages of the check for the first pack, with their
    /// lines.
    fn check(packs: &[PackSource], subsumed: bool) -> Vec<String> {
        let (compiled, diagnostics) = crate::compile::compile(packs);
        assert!(compiled.is_some(), "{diagnostics:?}");
        check_redundancy(packs, &[packs[0].name.as_str()], subsumed)
            .into_iter()
            .map(|diagnostic| {
                let severity = match diagnostic.severity {
                    Severity::Note => "note",
                    Severity::Warning => "warning",
                    Severity::Error => "error",
                };
                format!(
                    "{}: {severity}: {}",
                    diagnostic.position.line, diagnostic.message
                )
            })
            .collect()
    }

    fn rule(name: &str, scope: &str, clauses: &str) -> String {
        format!(
            "rule {name} {{\n  meta {{\n    name = \"{name}\"\n    scope = {scope}\n  }}\n{clauses}\n}}\n"
        )
    }

    #[test]
    fn finds_duplicate_rules() {
        // The same rule with other names for its variables and its
        // conditions in another order.
        let text = rule(
            "a",
            "function",
            "  match(F) :- call_api(S, _, \"CreateProcessW\"), in_function(S, F).",
        ) + &rule(
            "b",
            "function",
            "  match(G) :- in_function(Site, G), call_api(Site, _, \"CreateProcessW\").",
        );
        assert_eq!(
            check(&[pack("p", &text)], false),
            [
                "8: warning: rule p.b matches exactly where rule p.a matches, so one of them is redundant"
            ]
        );
    }

    #[test]
    fn finds_duplicates_through_helpers() {
        // Alternatives as clauses of the rule, and as a helper predicate
        // with another name, in another order.
        let text = rule(
            "a",
            "block",
            "  match(B) :- call_api(S, _, \"send\"), in_block(S, B).\n  match(B) :- call_api(S, _, \"sendto\"), in_block(S, B).",
        ) + "sends(S) :- call_api(S, _, \"sendto\").\nsends(S) :- call_api(S, _, \"send\").\n"
            + &rule("b", "block", "  match(B) :- in_block(S, B), sends(S).");
        assert_eq!(
            check(&[pack("p", &text)], false),
            [
                "11: warning: rule p.b matches exactly where rule p.a matches, so one of them is redundant"
            ]
        );
    }

    #[test]
    fn tells_different_rules_apart() {
        // Other constants, other scopes, and a rule that needs more than
        // the other.
        let text = rule(
            "a",
            "function",
            "  match(F) :- call_api(S, _, \"send\"), in_function(S, F).",
        ) + &rule(
            "b",
            "function",
            "  match(F) :- call_api(S, _, \"recv\"), in_function(S, F).",
        ) + &rule(
            "c",
            "block",
            "  match(B) :- call_api(S, _, \"send\"), in_block(S, B).",
        ) + &rule(
            "d",
            "function",
            "  match(F) :- call_api(S, _, \"send\"), in_function(S, F), arg(S, 2, V), const(V, 0).",
        );
        assert!(check(&[pack("p", &text)], false).is_empty());
        // With subsumed, d is noted as matching only where a matches.
        assert_eq!(
            check(&[pack("p", &text)], true),
            ["22: note: rule p.d matches only where rule p.a matches"]
        );
    }

    #[test]
    fn notes_rules_that_others_imply() {
        let text = rule(
            "big",
            "instruction",
            "  match(S) :- operand_number(S, _, N), N > 0x1000.",
        ) + &rule(
            "bigger",
            "instruction",
            "  match(S) :- operand_number(S, 1, N), N >= 0x10000, N != 0x15000.",
        ) + &rule(
            "named",
            "instruction",
            "  match(S) :- call_api(S, _, N), prefix(N, \"Create\").",
        ) + &rule(
            "create_file",
            "instruction",
            "  match(S) :- call_api(S, \"kernel32.dll\", \"CreateFileW\").",
        ) + &rule(
            "quiet",
            "instruction",
            "  match(S) :- call_api(S, _, \"CreateFileW\"), not tail_call(S).",
        ) + &rule(
            "builds_on",
            "instruction",
            "  match(S) :- capability(named, S), arg(S, 1, _).",
        );
        let messages = check(&[pack("p", &text)], true);
        assert_eq!(
            messages,
            [
                "8: note: rule p.bigger matches only where rule p.big matches",
                "22: note: rule p.create_file matches only where rule p.named matches",
                "29: note: rule p.quiet matches only where rule p.named matches",
            ]
        );
    }

    #[test]
    fn finds_redundant_clauses_and_conditions() {
        let text = rule(
            "a",
            "function",
            "  match(F) :- call_api(S, _, \"send\"), in_function(S, F).\n  match(F) :- call_api(S, \"ws2_32.dll\", \"send\"), in_function(S, F).\n  match(F) :- call_api(S, _, \"send\"), in_function(S, F).",
        ) + &rule(
            "b",
            "function",
            "  match(F) :- call_api(S, L, \"recv\"), in_function(S, F), call_api(S, L, _).",
        ) + &rule(
            "c",
            "instruction",
            "  match(S) :- operand_number(S, _, N), N > 5, N > 3.",
        );
        assert_eq!(
            check(&[pack("p", &text)], false),
            [
                "7: warning: clause 2 of rule p.a is redundant: clause 1 matches wherever it does",
                "8: warning: clause 3 of rule p.a is redundant: clause 1 matches wherever it does",
                "15: warning: the condition call_api(S, L, _) is redundant: the other conditions of the clause imply it",
                "22: warning: the condition N > 3 is redundant: the other conditions of the clause imply it",
            ]
        );
    }

    #[test]
    fn finds_clauses_that_never_match() {
        let text = rule(
            "a",
            "instruction",
            "  match(S) :- operand_number(S, _, N), N = 1, N = 2.\n  match(S) :- operand_number(S, _, N), N = 3.",
        );
        assert_eq!(
            check(&[pack("p", &text)], false),
            [
                "6: warning: clause 1 of rule p.a can never match: N = 2 contradicts its other equalities"
            ]
        );
    }

    #[test]
    fn negation_only_implies_negation() {
        // A rule without the negation matches more, not less.
        let text = rule(
            "plain",
            "instruction",
            "  match(S) :- call_api(S, _, \"send\").",
        ) + &rule(
            "quiet",
            "instruction",
            "  match(S) :- call_api(S, _, \"send\"), not tail_call(S).",
        );
        assert_eq!(
            check(&[pack("p", &text)], true),
            ["8: note: rule p.quiet matches only where rule p.plain matches"]
        );
    }

    #[test]
    fn reports_only_the_packs_asked_about() {
        let base = rule(
            "send",
            "function",
            "  match(F) :- call_api(S, _, \"send\"), in_function(S, F).",
        );
        let copy = rule(
            "send_data",
            "function",
            "  match(F) :- call_api(S, _, \"send\"), in_function(S, F).",
        );
        let packs = [pack("mine", &copy), pack("theirs", &base)];
        assert_eq!(
            check(&packs, false),
            [
                "1: warning: rule mine.send_data matches exactly where rule theirs.send matches, so one of them is redundant"
            ]
        );
    }

    #[test]
    fn compares_recursive_predicates_by_name() {
        let text = "reaches_call(F, G) :- calls(F, G).\nreaches_call(F, H) :- reaches_call(F, G), calls(G, H).\n".to_string()
            + &rule("a", "function", "  match(F) :- reaches_call(F, G), function_name(G, \"exit\").")
            + &rule("b", "function", "  match(F) :- function_name(G, \"exit\"), reaches_call(F, G).");
        assert_eq!(
            check(&[pack("p", &text)], false),
            [
                "10: warning: rule p.b matches exactly where rule p.a matches, so one of them is redundant"
            ]
        );
    }

    #[test]
    fn names_are_string_constants() {
        // The compiler makes a bare name a string constant, so alpha and
        // beta differ, and an equality with a name is a condition.
        let text = rule("a", "instruction", "  match(S) :- callother(S, alpha).")
            + &rule("b", "instruction", "  match(S) :- callother(S, beta).")
            + &rule(
                "c",
                "instruction",
                "  match(S) :- callother(S, X), X = cpuid.",
            );
        assert!(check(&[pack("p", &text)], false).is_empty());
    }

    #[test]
    fn file_rules_match_at_zero() {
        // capability of a file rule holds only at 0, so the second clause
        // doesn't cover the first.
        let text = rule(
            "fx",
            "file",
            "  match() :- call_api(_, _, \"CreateFileW\").",
        ) + &rule(
            "r",
            "function",
            "  match(F) :- function(F), call_api(S, _, \"CreateFileW\"), in_function(S, F).\n  match(F) :- function(F), capability(fx, F).",
        );
        assert!(check(&[pack("p", &text)], false).is_empty());
    }

    #[test]
    fn bounds_need_an_integer() {
        // A string is neither at least 0 nor at most the largest integer.
        let text = rule("a", "instruction", "  match(S) :- string(S, T, _), T >= 0.");
        assert!(check(&[pack("p", &text)], false).is_empty());
    }

    #[test]
    fn compares_counts() {
        let text = rule(
            "a",
            "function",
            "  match(F) :- function(F), count(S; in_function(S, F), insn(S, \"xor\")) >= 10.",
        ) + &rule(
            "b",
            "function",
            "  match(G) :- function(G), count(T; in_function(T, G), insn(T, \"xor\")) >= 10.",
        ) + &rule(
            "c",
            "function",
            "  match(G) :- function(G), count(T; in_function(T, G), insn(T, \"xor\")) >= 11.",
        );
        assert_eq!(
            check(&[pack("p", &text)], false),
            [
                "8: warning: rule p.b matches exactly where rule p.a matches, so one of them is redundant"
            ]
        );
    }
}
