//! The fact database and the fact schema.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use serde::Deserialize;
use thiserror::Error;

/// A value in a fact.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Term {
    /// An unsigned 64-bit integer, such as an address.
    Int(u64),
    /// Text.
    Str(Arc<str>),
}

impl Term {
    /// Creates a string term.
    pub fn str(text: &str) -> Term {
        Term::Str(Arc::from(text))
    }

    /// Returns the type of the term.
    pub fn kind(&self) -> Type {
        match self {
            Term::Int(_) => Type::Int,
            Term::Str(_) => Type::String,
        }
    }

    /// Returns the integer, if the term is one.
    pub fn as_int(&self) -> Option<u64> {
        match self {
            Term::Int(value) => Some(*value),
            Term::Str(_) => None,
        }
    }

    /// Returns the text, if the term is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Term::Str(text) => Some(text),
            Term::Int(_) => None,
        }
    }
}

impl From<u64> for Term {
    fn from(value: u64) -> Term {
        Term::Int(value)
    }
}

impl From<&str> for Term {
    fn from(text: &str) -> Term {
        Term::str(text)
    }
}

impl From<String> for Term {
    fn from(text: String) -> Term {
        Term::Str(Arc::from(text))
    }
}

impl fmt::Display for Term {
    /// Writes the term as the rule language and snapshots write it:
    /// integers below 4096 in decimal and others in hexadecimal, and strings
    /// in double quotes with escapes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Term::Int(value) if *value < 4096 => write!(f, "{value}"),
            Term::Int(value) => write!(f, "{value:#x}"),
            Term::Str(text) => {
                f.write_str("\"")?;
                for character in text.chars() {
                    match character {
                        '"' => f.write_str("\\\"")?,
                        '\\' => f.write_str("\\\\")?,
                        '\n' => f.write_str("\\n")?,
                        '\r' => f.write_str("\\r")?,
                        '\t' => f.write_str("\\t")?,
                        c if c.is_control() => write!(f, "\\u{{{:x}}}", c as u32)?,
                        c => write!(f, "{c}")?,
                    }
                }
                f.write_str("\"")
            }
        }
    }
}

/// The type of an argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    /// An unsigned 64-bit integer.
    Int,
    /// Text.
    String,
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Type::Int => "int",
            Type::String => "string",
        })
    }
}

/// An argument of a predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argument {
    /// The name, for documentation and error messages.
    pub name: String,
    /// The type.
    pub kind: Type,
}

/// A predicate of the fact schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PredicateDef {
    /// The name.
    pub name: String,
    /// The arguments.
    pub arguments: Vec<Argument>,
    /// What a fact of this predicate means.
    pub description: String,
}

/// A source of facts: the stage of the analysis that found them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceDef {
    /// The name, such as `original` or `api_hashing`.
    pub name: String,
    /// What facts from this source are.
    pub description: String,
}

/// The fact schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    /// The version, such as `0.1.0`.
    pub version: String,
    /// The sources of facts. The first is the source of facts that
    /// extraction finds before normalization.
    pub sources: Vec<SourceDef>,
    /// The predicates, in the order of the schema file.
    pub predicates: Vec<PredicateDef>,
}

impl Schema {
    /// Returns the index of a source by name.
    pub fn source(&self, name: &str) -> Option<usize> {
        self.sources.iter().position(|source| source.name == name)
    }

    /// Returns the predicate with the given name.
    pub fn predicate(&self, name: &str) -> Option<&PredicateDef> {
        self.predicates
            .iter()
            .find(|predicate| predicate.name == name)
    }
}

/// An error in a schema file.
#[derive(Debug, Error)]
#[error("invalid fact schema: {0}")]
pub struct SchemaError(String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaFile {
    version: String,
    #[serde(default)]
    source: Vec<SourceFile>,
    predicate: Vec<PredicateFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceFile {
    name: String,
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PredicateFile {
    name: String,
    arguments: Vec<String>,
    description: String,
}

/// Parses a schema file.
pub fn parse_schema(text: &str) -> Result<Schema, SchemaError> {
    let file: SchemaFile = toml::from_str(text).map_err(|error| SchemaError(error.to_string()))?;
    let mut sources = Vec::new();
    for source in file.source {
        if !is_identifier(&source.name) {
            return Err(SchemaError(format!("bad source name {:?}", source.name)));
        }
        if sources
            .iter()
            .any(|known: &SourceDef| known.name == source.name)
        {
            return Err(SchemaError(format!("source {} appears twice", source.name)));
        }
        sources.push(SourceDef {
            name: source.name,
            description: source.description,
        });
    }
    if sources.is_empty() {
        sources.push(SourceDef {
            name: ORIGINAL.to_string(),
            description: "Extraction from the file.".to_string(),
        });
    }
    if sources.len() > usize::from(u8::MAX) {
        return Err(SchemaError("too many sources".into()));
    }
    let mut predicates = Vec::new();
    let mut names = BTreeSet::new();
    for predicate in file.predicate {
        if !names.insert(predicate.name.clone()) {
            return Err(SchemaError(format!(
                "predicate {} appears twice",
                predicate.name
            )));
        }
        if !is_identifier(&predicate.name) {
            return Err(SchemaError(format!(
                "bad predicate name {:?}",
                predicate.name
            )));
        }
        let mut arguments = Vec::new();
        for argument in predicate.arguments {
            let (name, kind) = argument
                .split_once(':')
                .ok_or_else(|| SchemaError(format!("argument {argument:?} has no type")))?;
            let kind = match kind.trim() {
                "int" => Type::Int,
                "string" => Type::String,
                other => return Err(SchemaError(format!("unknown type {other:?}"))),
            };
            arguments.push(Argument {
                name: name.trim().to_string(),
                kind,
            });
        }
        predicates.push(PredicateDef {
            name: predicate.name,
            arguments,
            description: predicate.description,
        });
    }
    Ok(Schema {
        version: file.version,
        sources,
        predicates,
    })
}

/// Returns true if `text` is a predicate or variable name: a lowercase
/// letter, then lowercase letters, digits, and underscores.
pub fn is_identifier(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Returns true if `name` names a predicate that a rule pack's plugin
/// declares: the pack's name and the predicate's, joined by a dot, such
/// as `example_net.config_server`. The schema doesn't describe these
/// predicates; the packs that declare them do.
pub fn is_extension_name(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(pack, predicate)| is_identifier(pack) && is_identifier(predicate))
}

/// Returns the fact schema that this version of Capibara extracts.
pub fn schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        parse_schema(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schema/facts.toml"
        )))
        .expect("embedded fact schema")
    })
}

/// An error from adding a fact that doesn't fit the schema.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FactError {
    /// The predicate isn't in the schema.
    #[error("unknown predicate {0}")]
    UnknownPredicate(String),
    /// The source isn't in the schema.
    #[error("unknown source {0}")]
    UnknownSource(String),
    /// The fact has the wrong number of arguments.
    #[error("{predicate} takes {expected} arguments, not {found}")]
    Arity {
        /// The predicate.
        predicate: String,
        /// The number that the schema gives.
        expected: usize,
        /// The number that the fact has.
        found: usize,
    },
    /// An argument has the wrong type.
    #[error("argument {index} of {predicate} must be {expected}")]
    Type {
        /// The predicate.
        predicate: String,
        /// The argument index.
        index: usize,
        /// The type that the schema gives.
        expected: Type,
    },
}

/// The name of the source of facts that extraction finds before
/// normalization.
pub const ORIGINAL: &str = "original";

/// A set of facts, by predicate, each with the source that found it. Each
/// relation is sorted and has no duplicates, so that output that iterates
/// over facts is deterministic. A fact has one source: the first that
/// found it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The facts of each predicate, with the index of their source in the
    /// schema's sources.
    relations: BTreeMap<String, BTreeMap<Vec<Term>, u8>>,
}

impl Facts {
    /// Creates an empty set.
    pub fn new() -> Facts {
        Facts::default()
    }

    /// Adds a fact from the original source, after checking it against the
    /// schema.
    pub fn insert(&mut self, predicate: &str, terms: Vec<Term>) -> Result<(), FactError> {
        self.insert_from(ORIGINAL, predicate, terms)
    }

    /// Adds a fact from a source, after checking both against the schema.
    /// A fact that the set already has keeps its source.
    pub fn insert_from(
        &mut self,
        source: &str,
        predicate: &str,
        terms: Vec<Term>,
    ) -> Result<(), FactError> {
        let index = schema()
            .source(source)
            .ok_or_else(|| FactError::UnknownSource(source.to_string()))?;
        check(schema(), predicate, &terms)?;
        self.relations
            .entry(predicate.to_string())
            .or_default()
            .entry(terms)
            .or_insert(index as u8);
        Ok(())
    }

    /// Adds a fact of a predicate that a pack's plugin declares, whose
    /// name [`is_extension_name`] accepts. The pack's declaration, not the
    /// schema, gives the types of its arguments, which the caller checks.
    pub fn insert_extension(&mut self, predicate: &str, terms: Vec<Term>) -> Result<(), FactError> {
        if !is_extension_name(predicate) {
            return Err(FactError::UnknownPredicate(predicate.to_string()));
        }
        self.relations
            .entry(predicate.to_string())
            .or_default()
            .entry(terms)
            .or_insert(0);
        Ok(())
    }

    /// Adds a fact that the caller knows fits the schema. Extraction uses
    /// this; a mismatch is a bug, which tests catch.
    pub(crate) fn add(&mut self, predicate: &str, terms: Vec<Term>) {
        debug_assert_eq!(check(schema(), predicate, &terms), Ok(()));
        self.relations
            .entry(predicate.to_string())
            .or_default()
            .entry(terms)
            .or_insert(0);
    }

    /// Returns the facts of a predicate.
    pub fn relation(&self, predicate: &str) -> impl Iterator<Item = &[Term]> {
        self.relations
            .get(predicate)
            .into_iter()
            .flat_map(|facts| facts.keys().map(Vec::as_slice))
    }

    /// Returns the facts of a predicate with the names of their sources.
    pub fn relation_with_sources(&self, predicate: &str) -> impl Iterator<Item = (&[Term], &str)> {
        let sources = &schema().sources;
        self.relations
            .get(predicate)
            .into_iter()
            .flat_map(move |facts| {
                facts.iter().map(move |(terms, &source)| {
                    (terms.as_slice(), sources[usize::from(source)].name.as_str())
                })
            })
    }

    /// Returns the predicates that have facts, in order.
    pub fn predicates(&self) -> impl Iterator<Item = &str> {
        self.relations.keys().map(String::as_str)
    }

    /// Returns true if the set contains the fact.
    pub fn contains(&self, predicate: &str, terms: &[Term]) -> bool {
        self.relations
            .get(predicate)
            .is_some_and(|facts| facts.contains_key(terms))
    }

    /// Returns the source of a fact, if the set contains it.
    pub fn source_of(&self, predicate: &str, terms: &[Term]) -> Option<&'static str> {
        let index = *self.relations.get(predicate)?.get(terms)?;
        Some(schema().sources[usize::from(index)].name.as_str())
    }

    /// Returns the facts whose source is one of `sources`.
    pub fn from_sources(&self, sources: &[&str]) -> Facts {
        let wanted: Vec<u8> = sources
            .iter()
            .filter_map(|name| schema().source(name))
            .map(|index| index as u8)
            .collect();
        let relations = self
            .relations
            .iter()
            .map(|(predicate, facts)| {
                let kept: BTreeMap<Vec<Term>, u8> = facts
                    .iter()
                    .filter(|(_, source)| wanted.contains(source))
                    .map(|(terms, &source)| (terms.clone(), source))
                    .collect();
                (predicate.clone(), kept)
            })
            .filter(|(_, kept)| !kept.is_empty())
            .collect();
        Facts { relations }
    }

    /// Returns the number of facts from each source that has any, in the
    /// order of the schema.
    pub fn source_counts(&self) -> Vec<(&'static str, usize)> {
        let sources = &schema().sources;
        let mut counts = vec![0usize; sources.len()];
        for facts in self.relations.values() {
            for &source in facts.values() {
                counts[usize::from(source)] += 1;
            }
        }
        sources
            .iter()
            .zip(counts)
            .filter(|(_, count)| *count > 0)
            .map(|(source, count)| (source.name.as_str(), count))
            .collect()
    }

    /// Adds the facts of another set that this one doesn't have, from
    /// `source`, or from their own source if `source` is None.
    pub fn merge(&mut self, other: &Facts, source: Option<&str>) -> Result<(), FactError> {
        let forced = match source {
            Some(name) => Some(
                schema()
                    .source(name)
                    .ok_or_else(|| FactError::UnknownSource(name.to_string()))?
                    as u8,
            ),
            None => None,
        };
        for (predicate, facts) in &other.relations {
            let mine = self.relations.entry(predicate.clone()).or_default();
            for (terms, &own) in facts {
                mine.entry(terms.clone()).or_insert(forced.unwrap_or(own));
            }
        }
        Ok(())
    }

    /// Returns the number of facts.
    pub fn len(&self) -> usize {
        self.relations.values().map(BTreeMap::len).sum()
    }

    /// Returns true if there are no facts.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Checks a fact against a schema.
pub fn check(schema: &Schema, predicate: &str, terms: &[Term]) -> Result<(), FactError> {
    let definition = schema
        .predicate(predicate)
        .ok_or_else(|| FactError::UnknownPredicate(predicate.to_string()))?;
    if definition.arguments.len() != terms.len() {
        return Err(FactError::Arity {
            predicate: predicate.to_string(),
            expected: definition.arguments.len(),
            found: terms.len(),
        });
    }
    for (index, (argument, term)) in definition.arguments.iter().zip(terms).enumerate() {
        if argument.kind != term.kind() {
            return Err(FactError::Type {
                predicate: predicate.to_string(),
                index,
                expected: argument.kind,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_schema_parses() {
        let schema = schema();
        assert!(schema.version.starts_with("1."));
        let import = schema.predicate("import").unwrap();
        assert_eq!(import.arguments.len(), 3);
        assert_eq!(import.arguments[2].kind, Type::Int);
        assert!(schema.predicates.iter().all(|p| !p.description.is_empty()));
    }

    #[test]
    fn rejects_bad_schemas() {
        let twice = r#"
            version = "0.1.0"
            [[predicate]]
            name = "a"
            arguments = []
            description = "x"
            [[predicate]]
            name = "a"
            arguments = []
            description = "x"
        "#;
        assert!(parse_schema(twice).is_err());
        let bad_type = r#"
            version = "0.1.0"
            [[predicate]]
            name = "a"
            arguments = ["x: float"]
            description = "x"
        "#;
        assert!(parse_schema(bad_type).is_err());
        let bad_name = r#"
            version = "0.1.0"
            [[predicate]]
            name = "Bad"
            arguments = []
            description = "x"
        "#;
        assert!(parse_schema(bad_name).is_err());
    }

    #[test]
    fn facts_keep_the_first_source_that_found_them() {
        let schema = schema();
        assert_eq!(schema.sources[0].name, ORIGINAL);
        assert!(schema.source("api_hashing").is_some());
        let call = || vec![0x401000.into(), "kernel32.dll".into(), "Sleep".into()];
        let mut facts = Facts::new();
        facts
            .insert_from("api_hashing", "call_api", call())
            .unwrap();
        facts.insert("call_api", call()).unwrap();
        assert_eq!(facts.source_of("call_api", &call()), Some("api_hashing"));
        facts.insert("function", vec![0x401000.into()]).unwrap();
        assert_eq!(
            facts.source_counts(),
            vec![(ORIGINAL, 1), ("api_hashing", 1)]
        );
        let original = facts.from_sources(&[ORIGINAL]);
        assert_eq!(original.len(), 1);
        assert!(original.contains("function", &[0x401000.into()]));
        assert!(matches!(
            facts.insert_from("nowhere", "function", vec![1.into()]),
            Err(FactError::UnknownSource(_))
        ));
        // Merging keeps the facts that the set has, with their sources.
        let mut merged = original.clone();
        merged.merge(&facts, Some("recovery")).unwrap();
        assert_eq!(merged.source_of("call_api", &call()), Some("recovery"));
        assert_eq!(
            merged.source_of("function", &[0x401000.into()]),
            Some(ORIGINAL)
        );
        let mut kept = Facts::new();
        kept.merge(&facts, None).unwrap();
        assert_eq!(kept, facts);
    }

    #[test]
    fn checks_facts_against_the_schema() {
        let mut facts = Facts::new();
        facts
            .insert(
                "import",
                vec!["kernel32.dll".into(), "Sleep".into(), 0x1000.into()],
            )
            .unwrap();
        // Duplicates are kept once.
        facts
            .insert(
                "import",
                vec!["kernel32.dll".into(), "Sleep".into(), 0x1000.into()],
            )
            .unwrap();
        assert_eq!(facts.len(), 1);
        assert!(matches!(
            facts.insert("nonsense", vec![]),
            Err(FactError::UnknownPredicate(_))
        ));
        assert!(matches!(
            facts.insert("function", vec![]),
            Err(FactError::Arity { .. })
        ));
        assert!(matches!(
            facts.insert("function", vec!["main".into()]),
            Err(FactError::Type { .. })
        ));
    }

    #[test]
    fn writes_terms() {
        assert_eq!(Term::Int(16).to_string(), "16");
        assert_eq!(Term::Int(0x401000).to_string(), "0x401000");
        assert_eq!(Term::str("a\"b\\c\n").to_string(), r#""a\"b\\c\n""#);
        assert_eq!(Term::str("\u{1}").to_string(), r#""\u{1}""#);
        assert_eq!(Term::str("résumé").to_string(), "\"résumé\"");
    }
}
