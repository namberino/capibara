//! Translation of capa rules into Capibara rules.
//!
//! capa rules are YAML files with metadata and a tree of features joined by
//! `and`, `or`, `not`, `N or more`, counts, subscopes, and references to
//! other rules. Each rule becomes a Capibara rule of the same scope whose
//! clauses hold where the feature tree holds, with the features expressed
//! as facts of the fact schema. The translation follows capa's matching:
//! a feature holds in a function if it occurs anywhere in it, API names
//! match with and without their A and W suffixes, and the rules of a
//! scope see the matches of rules of smaller scopes.
//!
//! Features that the schema can't express, such as .NET and dynamic
//! features, never hold. Rules that can then never match are skipped, and
//! the importer reports why.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use capibara_facts::Term as FactTerm;
use yaml_rust2::{Yaml, YamlLoader};

use crate::compile::{PackSource, Scope, Severity, compile};

/// The most alternatives that a conjunction at the instruction scope may
/// multiply into before a part of it becomes a helper predicate.
const MAX_ALTERNATIVES: usize = 32;

/// A capa rule file to import.
#[derive(Clone, Debug)]
pub struct CapaFile {
    /// The path relative to the rules directory.
    pub path: PathBuf,
    /// The YAML text.
    pub text: String,
}

/// The result of an import.
#[derive(Clone, Debug, Default)]
pub struct Imported {
    /// The translated rule files: paths relative to the pack's rules
    /// directory, and their text.
    pub files: Vec<(PathBuf, String)>,
    /// Rules that weren't translated, by path, with the reason.
    pub skipped: Vec<(PathBuf, String)>,
    /// Parts of translated rules that can never match, by path.
    pub notes: Vec<(PathBuf, String)>,
}

/// A kind of COM name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComKind {
    /// A class, whose GUID is a CLSID.
    Class,
    /// An interface, whose GUID is an IID.
    Interface,
}

impl ComKind {
    fn name(self) -> &'static str {
        match self {
            ComKind::Class => "class",
            ComKind::Interface => "interface",
        }
    }
}

/// The GUIDs of the COM classes and interfaces that capa's rules name,
/// from capa's COM database, which is under the Apache License 2.0.
const COM_NAMES: &[(ComKind, &str, &str)] = &[
    (
        ComKind::Class,
        "CVidCapClassManager",
        "860BB310-5D01-11D0-BD3B-00A0C911CE86",
    ),
    (
        ComKind::Class,
        "CWaveinClassManager",
        "33D9A762-90C8-11D0-BD43-00A0C911CE86",
    ),
    (
        ComKind::Class,
        "SystemDeviceEnum",
        "62BE5D10-60EB-11D0-BD3B-00A0C911CE86",
    ),
    (
        ComKind::Class,
        "WbemLocator",
        "4590f811-1d3a-11d0-891f-00aa004b2e24",
    ),
    (
        ComKind::Interface,
        "ICreateDevEnum",
        "29840822-5B84-11D0-BD3B-00A0C911CE86",
    ),
    (
        ComKind::Interface,
        "IWbemLocator",
        "dc12a687-737f-11cf-884d-00aa004b2e24",
    ),
];

/// The GUIDs of COM classes and interfaces, by name, which `com/class`
/// and `com/interface` features name.
#[derive(Clone, Debug, Default)]
pub struct ComNames {
    names: BTreeMap<(ComKind, String), Vec<String>>,
}

impl ComNames {
    /// Returns the COM names that capa's rules use.
    pub fn builtin() -> ComNames {
        let mut com = ComNames::default();
        for (kind, name, guid) in COM_NAMES {
            com.add(*kind, name, guid);
        }
        com
    }

    /// Adds a GUID for a name. A name can have several.
    pub fn add(&mut self, kind: ComKind, name: &str, guid: &str) {
        let guids = self.names.entry((kind, name.to_string())).or_default();
        if !guids.iter().any(|known| known.eq_ignore_ascii_case(guid)) {
            guids.push(guid.to_string());
        }
    }

    /// Adds the names of a file of capa's COM database, such as
    /// `capa/features/com/classes.py`, which has an entry for each name in
    /// the form `"Name": ["GUID", ...],`, on one line or several. Returns how
    /// many names the file has. The file is read as text; nothing in it
    /// runs.
    pub fn add_capa_database(&mut self, kind: ComKind, text: &str) -> usize {
        let mut count = 0;
        let mut entry: Option<(String, String)> = None;
        for line in text.lines() {
            let line = line.trim();
            if entry.is_none()
                && let Some((name, rest)) = line
                    .strip_prefix('"')
                    .and_then(|line| line.split_once("\": ["))
            {
                entry = Some((name.to_string(), String::new()));
                let (_, list) = entry.as_mut().expect("just set");
                list.push_str(rest);
            } else if let Some((_, list)) = entry.as_mut() {
                list.push_str(line);
            }
            let finished = entry.as_ref().is_some_and(|(_, list)| list.contains(']'));
            if finished && let Some((name, list)) = entry.take() {
                let list = &list[..list.find(']').unwrap_or(list.len())];
                let guids: Vec<&str> = list.split('"').filter(|part| is_guid(part)).collect();
                if !guids.is_empty() {
                    for guid in guids {
                        self.add(kind, &name, guid);
                    }
                    count += 1;
                }
            }
        }
        count
    }

    /// Returns the GUIDs of a name.
    pub fn guids(&self, kind: ComKind, name: &str) -> &[String] {
        self.names
            .get(&(kind, name.to_string()))
            .map_or(&[], Vec::as_slice)
    }
}

/// Returns true for a GUID in its usual text form, such as
/// `4590f811-1d3a-11d0-891f-00aa004b2e24`.
fn is_guid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length && group.chars().all(|c| c.is_ascii_hexdigit())
        })
}

/// Returns the bytes of a GUID as they are in memory, in hexadecimal: the
/// first three groups are little-endian numbers.
fn guid_bytes(guid: &str) -> String {
    let hex: String = guid
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_lowercase();
    let pair = |index: usize| &hex[index * 2..index * 2 + 2];
    [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15]
        .iter()
        .map(|&index| pair(index))
        .collect()
}

/// How many values a count allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bound {
    Exactly(u64),
    AtLeast(u64),
    AtMost(u64),
    Range(u64, u64),
}

impl Bound {
    fn allows(self, count: u64) -> bool {
        match self {
            Bound::Exactly(value) => count == value,
            Bound::AtLeast(value) => count >= value,
            Bound::AtMost(value) => count <= value,
            Bound::Range(low, high) => (low..=high).contains(&count),
        }
    }

    /// Returns the comparisons that express the bound.
    fn comparisons(self) -> Vec<String> {
        match self {
            Bound::Exactly(value) => vec![format!("= {value}")],
            Bound::AtLeast(value) => vec![format!(">= {value}")],
            Bound::AtMost(value) => vec![format!("<= {value}")],
            Bound::Range(low, high) => vec![format!(">= {low}"), format!("<= {high}")],
        }
    }
}

/// A capa feature.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Feature {
    Api(String),
    Import(String),
    Export(String),
    Section(String),
    FunctionName(String),
    String(String),
    Substring(String),
    Regex(String),
    Bytes(String),
    Number(Option<u64>, i128),
    Offset(Option<u64>, i128),
    Mnemonic(String),
    Characteristic(String),
    Format(String),
    Os(String),
    Arch(String),
    Match(String),
}

/// A node of a capa feature tree.
#[derive(Clone, Debug)]
enum Node {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    AtLeast(u64, Vec<Node>),
    Subscope(Scope, Box<Node>),
    /// The features of one call to an API, which capa sees in dynamic
    /// analysis: its arguments are numbers and strings.
    Call(Box<Node>),
    Count(Feature, Bound),
    CountBlocks(Bound),
    Feature(Feature),
    /// A feature that the fact schema can't express, with the reason.
    Unsupported(String),
}

/// A capa rule after parsing.
#[derive(Clone, Debug)]
struct CapaRule {
    path: PathBuf,
    name: String,
    namespace: Option<String>,
    scope: Scope,
    meta: Vec<(String, String)>,
    features: Node,
}

/// Returns the string form of a scalar.
fn scalar(value: &Yaml) -> Option<String> {
    match value {
        Yaml::String(text) | Yaml::Real(text) => Some(text.clone()),
        Yaml::Integer(value) => Some(value.to_string()),
        Yaml::Boolean(value) => Some(value.to_string()),
        _ => None,
    }
}

/// Parses an integer in decimal or in hexadecimal with 0x, possibly
/// negative.
fn parse_integer(text: &str) -> Option<i128> {
    let text = text.trim();
    let (negative, magnitude) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.trim()),
        None => (false, text),
    };
    let value = match magnitude
        .strip_prefix("0x")
        .or_else(|| magnitude.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => magnitude.parse::<u64>().ok()?,
    };
    let value = i128::from(value);
    Some(if negative { -value } else { value })
}

/// Removes an inline description, written after " = ", from a value.
fn without_description(text: &str) -> &str {
    match text.split_once(" = ") {
        Some((value, _)) => value.trim(),
        None => text.trim(),
    }
}

/// Parses a count's bound: N, N or more, N or fewer, or (N, M).
fn parse_bound(value: &Yaml) -> Result<Bound, String> {
    let text = scalar(value).ok_or("a count needs a number")?;
    let text = text.trim();
    let number = |text: &str| -> Result<u64, String> {
        parse_integer(text)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| format!("bad count {text}"))
    };
    if let Some(value) = text.strip_suffix("or more") {
        return Ok(Bound::AtLeast(number(value)?));
    }
    if let Some(value) = text.strip_suffix("or fewer") {
        return Ok(Bound::AtMost(number(value)?));
    }
    if let Some(range) = text
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let (low, high) = range.split_once(',').ok_or("bad count range")?;
        return Ok(Bound::Range(number(low)?, number(high)?));
    }
    Ok(Bound::Exactly(number(text)?))
}

/// Translates a regular expression written as capa writes it, /pattern/ or
/// /pattern/i, into the syntax of the regex crate.
fn parse_regex(text: &str) -> Option<String> {
    let body = text.strip_prefix('/')?;
    let (pattern, flags) = if let Some(pattern) = body.strip_suffix("/i") {
        (pattern, "(?i)")
    } else {
        (body.strip_suffix('/')?, "")
    };
    Some(format!("{flags}{pattern}"))
}

/// Parses a feature from its key and value.
fn parse_feature(key: &str, value: &Yaml, com: &ComNames) -> Result<Node, String> {
    let text = scalar(value).ok_or_else(|| format!("feature {key} needs a value"))?;
    // capa allows an inline description after " = " in every feature but
    // strings, whose text may contain it.
    let text = if key == "string" {
        text
    } else {
        without_description(&text).to_string()
    };
    let feature = match key {
        "api" => Feature::Api(text),
        "import" => Feature::Import(text),
        "export" => Feature::Export(text),
        "section" => Feature::Section(text),
        "function-name" => Feature::FunctionName(text),
        "string" => match parse_regex(&text) {
            Some(pattern) => {
                if let Err(error) = regex::Regex::new(&pattern) {
                    return Ok(Node::Unsupported(format!(
                        "the regular expression {text} isn't supported: {}",
                        error.to_string().lines().last().unwrap_or_default()
                    )));
                }
                Feature::Regex(pattern)
            }
            None => Feature::String(text),
        },
        "substring" => Feature::Substring(text),
        "bytes" => {
            let hex: String = without_description(&text)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            if hex.is_empty()
                || !hex.len().is_multiple_of(2)
                || !hex.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(format!("bad bytes {text}"));
            }
            Feature::Bytes(hex)
        }
        "number" | "number/x32" | "number/x64" => Feature::Number(
            None,
            parse_integer(without_description(&text))
                .ok_or_else(|| format!("bad number {text}"))?,
        ),
        "offset" | "offset/x32" | "offset/x64" => Feature::Offset(
            None,
            parse_integer(without_description(&text))
                .ok_or_else(|| format!("bad offset {text}"))?,
        ),
        "mnemonic" => Feature::Mnemonic(text.trim().to_ascii_lowercase()),
        "characteristic" => Feature::Characteristic(text.trim().to_string()),
        "format" => Feature::Format(text.trim().to_string()),
        "os" => Feature::Os(text.trim().to_string()),
        "arch" => Feature::Arch(text.trim().to_string()),
        "match" => Feature::Match(text.trim().to_string()),
        "namespace" | "class" | "property" | "property/read" | "property/write" => {
            return Ok(Node::Unsupported(format!("{key} is a .NET feature")));
        }
        "com/class" | "com/interface" => {
            let kind = if key == "com/class" {
                ComKind::Class
            } else {
                ComKind::Interface
            };
            let name = text.trim();
            let guids = com.guids(kind, name);
            if guids.is_empty() {
                return Ok(Node::Unsupported(format!(
                    "the COM {} {name} isn't in the table of COM names; pass the COM database of a capa checkout",
                    kind.name()
                )));
            }
            // As capa does, a GUID appears as text or as its 16 bytes.
            let mut alternatives = Vec::new();
            for guid in guids {
                alternatives.push(Node::Feature(Feature::String(guid.clone())));
                alternatives.push(Node::Feature(Feature::Bytes(guid_bytes(guid))));
            }
            return Ok(Node::Or(alternatives));
        }
        _ => {
            // operand[N].number and operand[N].offset.
            if let Some(rest) = key.strip_prefix("operand[")
                && let Some((index, kind)) = rest.split_once("].")
                && let Ok(index) = index.parse::<u64>()
            {
                let value = parse_integer(without_description(&text))
                    .ok_or_else(|| format!("bad operand value {text}"))?;
                return Ok(Node::Feature(match kind {
                    "number" => Feature::Number(Some(index), value),
                    "offset" => Feature::Offset(Some(index), value),
                    _ => return Ok(Node::Unsupported(format!("unknown feature {key}"))),
                }));
            }
            return Ok(Node::Unsupported(format!("unknown feature {key}")));
        }
    };
    Ok(Node::Feature(feature))
}

/// Parses the children of a statement, skipping descriptions.
fn parse_children(value: &Yaml, com: &ComNames) -> Result<Vec<Node>, String> {
    match value {
        Yaml::Array(items) => items
            .iter()
            .filter(|item| !is_description(item))
            .map(|item| parse_statement(item, com))
            .collect(),
        Yaml::Hash(_) => Ok(vec![parse_statement(value, com)?]),
        _ => Err("a statement needs a list of children".into()),
    }
}

fn is_description(item: &Yaml) -> bool {
    match item {
        Yaml::Hash(hash) => {
            hash.len() == 1 && hash.keys().next().and_then(Yaml::as_str) == Some("description")
        }
        _ => false,
    }
}

/// Parses a statement or a feature.
fn parse_statement(value: &Yaml, com: &ComNames) -> Result<Node, String> {
    let Yaml::Hash(hash) = value else {
        return Err(format!("expected a statement, found {value:?}"));
    };
    let entries: Vec<(&str, &Yaml)> = hash
        .iter()
        .filter_map(|(key, value)| key.as_str().map(|key| (key, value)))
        .filter(|(key, _)| *key != "description")
        .collect();
    let [(key, value)] = entries.as_slice() else {
        return Err(format!(
            "expected one key in a statement, found {}",
            entries.len()
        ));
    };
    let (key, value) = (*key, *value);
    match key {
        "and" => Ok(Node::And(parse_children(value, com)?)),
        "or" => Ok(Node::Or(parse_children(value, com)?)),
        "not" => {
            let mut children = parse_children(value, com)?;
            if children.len() != 1 {
                return Err("not takes one child".into());
            }
            Ok(Node::Not(Box::new(children.remove(0))))
        }
        "optional" => Ok(Node::AtLeast(0, parse_children(value, com)?)),
        "basic block" => Ok(Node::Subscope(
            Scope::Block,
            Box::new(Node::And(parse_children(value, com)?)),
        )),
        "instruction" => Ok(Node::Subscope(
            Scope::Instruction,
            Box::new(Node::And(parse_children(value, com)?)),
        )),
        "function" => Ok(Node::Subscope(
            Scope::Function,
            Box::new(Node::And(parse_children(value, com)?)),
        )),
        "call" => Ok(Node::Call(Box::new(Node::And(parse_children(value, com)?)))),
        "span of calls" | "thread" | "process" => Ok(Node::Unsupported(format!(
            "{key} is a dynamic analysis scope"
        ))),
        _ => {
            if let Some(count) = key.strip_suffix(" or more")
                && let Ok(count) = count.trim().parse::<u64>()
            {
                return Ok(Node::AtLeast(count, parse_children(value, com)?));
            }
            if let Some(inner) = key
                .strip_prefix("count(")
                .and_then(|rest| rest.strip_suffix(')'))
            {
                let bound = parse_bound(value)?;
                if inner == "basic blocks" || inner == "basic block" {
                    return Ok(Node::CountBlocks(bound));
                }
                let (name, argument) = inner
                    .split_once('(')
                    .and_then(|(name, rest)| {
                        rest.strip_suffix(')').map(|argument| (name, argument))
                    })
                    .ok_or_else(|| format!("bad count {key}"))?;
                return Ok(
                    match parse_feature(name, &Yaml::String(argument.to_string()), com)? {
                        Node::Feature(feature) => Node::Count(feature, bound),
                        other => other,
                    },
                );
            }
            parse_feature(key, value, com)
        }
    }
}

/// Returns the identifier in brackets at the end of an ATT&CK or MBC entry,
/// such as T1129 in "Execution::Shared Modules [T1129]".
fn bracketed_identifier(entry: &str) -> Option<String> {
    let start = entry.rfind('[')?;
    let end = entry[start..].find(']')? + start;
    let identifier = entry[start + 1..end].trim();
    (!identifier.is_empty()).then(|| identifier.to_string())
}

fn strings(value: &Yaml) -> Vec<String> {
    match value {
        Yaml::Array(items) => items.iter().filter_map(scalar).collect(),
        other => scalar(other).into_iter().collect(),
    }
}

/// Parses a capa rule file.
fn parse_rule(file: &CapaFile, com: &ComNames) -> Result<CapaRule, String> {
    let documents = YamlLoader::load_from_str(&file.text).map_err(|error| error.to_string())?;
    let document = documents.first().ok_or("the file is empty")?;
    let rule = &document["rule"];
    let meta = &rule["meta"];
    let name = meta["name"]
        .as_str()
        .ok_or("the rule has no name")?
        .to_string();
    let scope_name = match &meta["scopes"] {
        Yaml::Hash(_) => meta["scopes"]["static"].as_str().map(str::to_string),
        _ => meta["scope"].as_str().map(str::to_string),
    }
    .ok_or("the rule has no static scope")?;
    let scope = match scope_name.as_str() {
        "file" => Scope::File,
        "function" => Scope::Function,
        "basic block" => Scope::Block,
        "instruction" => Scope::Instruction,
        "unsupported" => return Err("capa runs this rule only in dynamic analysis".into()),
        other => return Err(format!("unknown scope {other}")),
    };
    let namespace = meta["namespace"].as_str().map(str::to_string);
    let mut fields = Vec::new();
    let quote = |text: &str| FactTerm::str(text).to_string();
    let list = |items: &[String]| {
        format!(
            "[{}]",
            items
                .iter()
                .map(|item| quote(item))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    if let Some(namespace) = &namespace {
        fields.push(("namespace".to_string(), quote(namespace)));
    }
    if let Some(description) = meta["description"].as_str() {
        fields.push(("description".to_string(), quote(description.trim())));
    }
    let authors = strings(&meta["authors"]);
    if !authors.is_empty() {
        fields.push(("authors".to_string(), list(&authors)));
    }
    let attack: Vec<String> = strings(&meta["att&ck"])
        .iter()
        .filter_map(|entry| bracketed_identifier(entry))
        .collect();
    if !attack.is_empty() {
        fields.push(("attack".to_string(), list(&attack)));
    }
    let mbc: Vec<String> = strings(&meta["mbc"])
        .iter()
        .filter_map(|entry| bracketed_identifier(entry))
        .collect();
    if !mbc.is_empty() {
        fields.push(("mbc".to_string(), list(&mbc)));
    }
    let references = strings(&meta["references"]);
    if !references.is_empty() {
        fields.push(("references".to_string(), list(&references)));
    }
    let examples = strings(&meta["examples"]);
    if !examples.is_empty() {
        fields.push(("examples".to_string(), list(&examples)));
    }
    if meta["lib"].as_bool() == Some(true) {
        fields.push(("lib".to_string(), "true".to_string()));
    }
    let features = match &rule["features"] {
        Yaml::Array(items) => {
            let children: Vec<Node> = items
                .iter()
                .filter(|item| !is_description(item))
                .map(|item| parse_statement(item, com))
                .collect::<Result<_, _>>()?;
            if children.len() == 1 {
                children.into_iter().next().unwrap()
            } else {
                Node::And(children)
            }
        }
        _ => return Err("the rule has no features".into()),
    };
    Ok(CapaRule {
        path: file.path.clone(),
        name,
        namespace,
        scope,
        meta: fields,
        features,
    })
}

/// Turns text into an identifier of the rule language: lowercase letters,
/// digits, and underscores, starting with a letter.
fn identifier(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let out = out.trim_matches('_').to_string();
    if out.is_empty() {
        "rule".into()
    } else if out.starts_with(|c: char| c.is_ascii_digit())
        || matches!(
            out.as_str(),
            "rule" | "meta" | "not" | "count" | "match" | "capability"
        )
    {
        format!("r_{out}")
    } else {
        out
    }
}

/// What the translation knows about each rule.
#[derive(Clone, Debug)]
struct Known {
    /// The Capibara rule name, without the pack name.
    name: String,
    scope: Scope,
    namespace: Option<String>,
    /// False once the translation finds that the rule can never match.
    possible: bool,
}

/// A literal of a clause body.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lit {
    text: String,
    /// Negations and counts, which need their variables bound first.
    late: bool,
}

/// A conjunction of literals.
#[derive(Clone, Debug, Default)]
struct Conj {
    lits: Vec<Lit>,
    /// True if a literal binds the location variable.
    binds: bool,
}

/// A disjunction of conjunctions. Empty means never; a single empty
/// conjunction means always.
type Dnf = Vec<Conj>;

fn always() -> Dnf {
    vec![Conj::default()]
}

fn atom(text: String, binds: bool) -> Dnf {
    vec![Conj {
        lits: vec![Lit { text, late: false }],
        binds,
    }]
}

fn late(text: String) -> Dnf {
    vec![Conj {
        lits: vec![Lit { text, late: true }],
        binds: false,
    }]
}

/// Returns the conjunctions of every pair of alternatives.
fn product(left: &Dnf, right: &Dnf) -> Dnf {
    let mut result = Vec::with_capacity(left.len() * right.len());
    for a in left {
        for b in right {
            let mut lits = a.lits.clone();
            lits.extend(b.lits.iter().cloned());
            result.push(Conj {
                lits,
                binds: a.binds || b.binds,
            });
        }
    }
    result
}

fn or(parts: Vec<Dnf>) -> Dnf {
    parts.into_iter().flatten().collect()
}

fn quote(text: &str) -> String {
    FactTerm::str(text).to_string()
}

fn int(value: u64) -> String {
    FactTerm::Int(value).to_string()
}

/// The literal that a location of a scope satisfies.
fn domain(scope: Scope, location: &str) -> String {
    match scope {
        Scope::File => "file(_, _, _)".into(),
        Scope::Function => format!("function({location})"),
        Scope::Block => format!("block({location}, _)"),
        Scope::Instruction => format!("insn({location}, _)"),
    }
}

/// The values that a capa number can have as an operand: negative numbers
/// in two's complement at each operand size.
fn number_values(value: i128) -> Vec<u64> {
    if value >= 0 {
        return u64::try_from(value).into_iter().collect();
    }
    let mut values = Vec::new();
    for bits in [64u32, 32, 16, 8] {
        if value >= -(1i128 << (bits - 1)) {
            values.push(((1i128 << bits) + value) as u64);
        }
    }
    values
}

/// Returns the names that a capa API name matches: the name, and, when it
/// ends like a function with ANSI and wide versions, the name with A and
/// W appended.
fn api_names(symbol: &str) -> Vec<String> {
    let mut names = vec![symbol.to_string()];
    if symbol
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !symbol.starts_with('#')
    {
        names.push(format!("{symbol}A"));
        names.push(format!("{symbol}W"));
    }
    names
}

/// Returns the library and symbol that a capa `api` feature matches. capa
/// ignores the library of an API name, as in kernel32.CreateFile, except
/// for ordinals, as in ws2_32.#1, so the library is kept only for those.
fn split_api_feature(name: &str) -> (Option<String>, String) {
    let (library, symbol) = split_api(name);
    if symbol.starts_with('#') || name.matches('.').count() != 1 {
        (library, symbol)
    } else {
        (None, symbol)
    }
}

/// Splits a capa API or import name into its library and symbol.
fn split_api(name: &str) -> (Option<String>, String) {
    match name.split_once('.') {
        Some((library, symbol)) if !library.is_empty() && !symbol.is_empty() => {
            (Some(library.to_ascii_lowercase()), symbol.to_string())
        }
        _ => (None, name.to_string()),
    }
}

/// The library names that a capa library name matches.
fn library_names(library: &str) -> Vec<String> {
    vec![format!("{library}.dll"), library.to_string()]
}

/// The translation of one rule.
struct Translator<'a> {
    known: &'a BTreeMap<String, Known>,
    prefix: String,
    helpers: Vec<String>,
    notes: BTreeSet<String>,
    next_variable: usize,
    next_helper: usize,
    /// True inside a `call` block, where numbers and strings are the
    /// arguments of the call.
    in_call: bool,
}

impl Translator<'_> {
    fn variable(&mut self) -> String {
        self.next_variable += 1;
        format!("V{}", self.next_variable)
    }

    fn never(&mut self, reason: String) -> Dnf {
        self.notes.insert(reason);
        Vec::new()
    }

    /// Writes the body of a clause.
    fn body(conj: &Conj, scope: Scope, location: &str) -> String {
        let mut lits: Vec<&str> = conj
            .lits
            .iter()
            .filter(|lit| !lit.late)
            .map(|lit| lit.text.as_str())
            .collect();
        let domain = domain(scope, location);
        if (!conj.binds && scope != Scope::File) || conj.lits.is_empty() {
            lits.insert(0, &domain);
        }
        lits.extend(
            conj.lits
                .iter()
                .filter(|lit| lit.late)
                .map(|lit| lit.text.as_str()),
        );
        let mut unique: Vec<&str> = Vec::new();
        for lit in lits {
            if !unique.contains(&lit) {
                unique.push(lit);
            }
        }
        unique.join(",\n    ")
    }

    /// Moves a disjunction into a helper predicate of the location and
    /// returns the helper's name.
    fn helper(&mut self, dnf: &Dnf, scope: Scope, location: &str, extra: &str) -> String {
        self.next_helper += 1;
        let name = format!("{}_{}", self.prefix, self.next_helper);
        let head = match (scope, extra.is_empty()) {
            (Scope::File, true) => format!("{name}()"),
            (Scope::File, false) => format!("{name}({extra})"),
            (_, true) => format!("{name}({location})"),
            (_, false) => format!("{name}({location}, {extra})"),
        };
        for conj in dnf {
            self.helpers.push(format!(
                "{head} :-\n    {}.",
                Self::body(conj, scope, location)
            ));
        }
        name
    }

    fn call_helper(name: &str, scope: Scope, location: &str) -> String {
        match scope {
            Scope::File => format!("{name}()"),
            _ => format!("{name}({location})"),
        }
    }

    /// Joins the parts of a conjunction at one location. Parts with several
    /// alternatives become helper predicates of the location, so that the
    /// alternatives don't multiply and each clause stays short.
    fn and(&mut self, parts: Vec<Dnf>, scope: Scope, location: &str) -> Dnf {
        if parts.iter().any(Vec::is_empty) {
            return Vec::new();
        }
        let several = parts.len() > 1;
        let mut result = always();
        for mut part in parts {
            // A part with several literals usually has variables of its
            // own, such as the instruction where a feature occurs. It
            // becomes a helper of the location alone, so that the clause
            // tests that each part holds instead of joining every match of
            // one part with every match of the others.
            //
            // At the instruction scope, every part tests the same
            // instruction, so parts stay in the clause unless their
            // alternatives would multiply past the limit. Helpers there
            // would hold a fact for every instruction with a common
            // feature.
            let separate = if scope == Scope::Instruction {
                part.len() > 1 && result.len() * part.len() > MAX_ALTERNATIVES
            } else {
                part.len() > 1 || part.iter().any(|conj| conj.lits.len() > 1)
            };
            if several && separate {
                let name = self.helper(&part, scope, location, "");
                part = atom(
                    Self::call_helper(&name, scope, location),
                    scope != Scope::File,
                );
            }
            result = product(&result, &part);
        }
        result
    }

    /// Joins a part at an inner location, such as an instruction, with the
    /// literal that links it to the outer location, such as the function
    /// that holds the instruction. A part with several alternatives becomes
    /// a helper predicate of the inner location.
    fn linked(&mut self, part: Dnf, link: String) -> Dnf {
        if part.is_empty() {
            return Vec::new();
        }
        // The link binds the inner location, so the part needs no literal
        // of its own that does.
        product(&part, &atom(link, true))
    }

    /// Translates a node at a scope, where `location` names the location
    /// of the scope: a function, block, or instruction address.
    fn node(&mut self, node: &Node, scope: Scope, location: &str) -> Dnf {
        match node {
            Node::And(children) => {
                let parts: Vec<Dnf> = children
                    .iter()
                    .map(|child| self.node(child, scope, location))
                    .collect();
                self.and(parts, scope, location)
            }
            Node::Or(children) => {
                let parts = children
                    .iter()
                    .map(|child| self.node(child, scope, location))
                    .collect();
                or(parts)
            }
            Node::Not(child) => {
                let inner = self.node(child, scope, location);
                if inner.is_empty() {
                    return always();
                }
                if inner.iter().any(|conj| conj.lits.is_empty()) {
                    return Vec::new();
                }
                let name = self.helper(&inner, scope, location, "");
                late(format!("not {}", Self::call_helper(&name, scope, location)))
            }
            Node::AtLeast(count, children) => {
                if *count == 0 {
                    return always();
                }
                let parts: Vec<Dnf> = children
                    .iter()
                    .map(|child| self.node(child, scope, location))
                    .filter(|part| !part.is_empty())
                    .collect();
                if (parts.len() as u64) < *count {
                    return Vec::new();
                }
                if *count == 1 {
                    return or(parts);
                }
                // A helper of the location and the index of each child that
                // holds, counted.
                self.next_helper += 1;
                let name = format!("{}_{}", self.prefix, self.next_helper);
                for (index, part) in parts.iter().enumerate() {
                    for conj in part {
                        let head = match scope {
                            Scope::File => format!("{name}({index})"),
                            _ => format!("{name}({location}, {index})"),
                        };
                        self.helpers.push(format!(
                            "{head} :-\n    {}.",
                            Self::body(conj, scope, location)
                        ));
                    }
                }
                let index = self.variable();
                let call = match scope {
                    Scope::File => format!("{name}({index})"),
                    _ => format!("{name}({location}, {index})"),
                };
                late(format!("count({index}; {call}) >= {count}"))
            }
            Node::Subscope(inner_scope, child) => {
                self.subscope(*inner_scope, child, scope, location)
            }
            Node::Call(child) => self.call(child, scope, location),
            Node::Count(feature, bound) => self.count(feature, *bound, scope, location),
            Node::CountBlocks(bound) => {
                if scope != Scope::Function {
                    return self.never("count(basic blocks) outside a function".into());
                }
                let block = self.variable();
                let counts: Vec<Dnf> = bound
                    .comparisons()
                    .into_iter()
                    .map(|comparison| {
                        late(format!(
                            "count({block}; block({block}, {location})) {comparison}"
                        ))
                    })
                    .collect();
                self.and(counts, scope, location)
            }
            Node::Feature(feature) => self.feature(feature, scope, location),
            Node::Unsupported(reason) => self.never(reason.clone()),
        }
    }

    fn subscope(&mut self, inner_scope: Scope, child: &Node, scope: Scope, location: &str) -> Dnf {
        if inner_scope == scope {
            return self.node(child, scope, location);
        }
        let inner = self.variable();
        let link = match (scope, inner_scope) {
            (Scope::File, Scope::Function) => format!("function({inner})"),
            (Scope::File, Scope::Block) => format!("block({inner}, _)"),
            (Scope::File, Scope::Instruction) => format!("insn({inner}, _)"),
            (Scope::Function, Scope::Block) => format!("block({inner}, {location})"),
            (Scope::Function, Scope::Instruction) => format!("in_function({inner}, {location})"),
            (Scope::Block, Scope::Instruction) => format!("in_block({inner}, {location})"),
            _ => {
                return self.never(format!(
                    "a {} subscope inside a {} scope",
                    inner_scope.name(),
                    scope.name()
                ));
            }
        };
        let body = self.node(child, inner_scope, &inner);
        self.linked(body, link)
    }

    /// Translates a `call` block, which capa matches in dynamic analysis
    /// against one call to an API and its arguments. Statically, it holds
    /// at a call site whose arguments, as the data flow finds them, have
    /// the numbers and point to the strings of the block.
    fn call(&mut self, child: &Node, scope: Scope, location: &str) -> Dnf {
        if self.in_call {
            return self.node(child, scope, location);
        }
        let (site, link) = match scope {
            Scope::Instruction => (location.to_string(), None),
            Scope::Block => {
                let site = self.variable();
                let link = format!("in_block({site}, {location})");
                (site, Some(link))
            }
            Scope::Function => {
                let site = self.variable();
                let link = format!("in_function({site}, {location})");
                (site, Some(link))
            }
            Scope::File => {
                let site = self.variable();
                let link = format!("insn({site}, _)");
                (site, Some(link))
            }
        };
        self.in_call = true;
        let body = self.node(child, Scope::Instruction, &site);
        self.in_call = false;
        match link {
            Some(link) => self.linked(body, link),
            None => body,
        }
    }

    /// Translates a number or a string of a `call` block: an argument of
    /// the call at `site` with that value, or that points to a string that
    /// matches. Returns None for features that aren't arguments.
    fn call_feature(&mut self, feature: &Feature, site: &str) -> Option<Dnf> {
        let argument = |translator: &mut Translator| {
            let value = translator.variable();
            (
                value.clone(),
                Lit {
                    text: format!("arg({site}, _, {value})"),
                    late: false,
                },
            )
        };
        let lit = |text: String| Lit { text, late: false };
        let conj = |lits: Vec<Lit>| Conj { lits, binds: true };
        let dnf = match feature {
            Feature::Number(None, value) => number_values(*value)
                .into_iter()
                .map(|number| {
                    let (value, arg) = argument(self);
                    conj(vec![arg, lit(format!("const({value}, {})", int(number)))])
                })
                .collect(),
            Feature::String(_) | Feature::Substring(_) | Feature::Regex(_) => {
                let (value, arg) = argument(self);
                let address = self.variable();
                let text = self.variable();
                let test = match feature {
                    Feature::String(expected) => format!("{text} = {}", quote(expected)),
                    Feature::Substring(part) => format!("contains({text}, {})", quote(part)),
                    Feature::Regex(pattern) => format!("regex({text}, {})", quote(pattern)),
                    _ => unreachable!(),
                };
                vec![conj(vec![
                    arg,
                    lit(format!("const({value}, {address})")),
                    lit(format!("string({address}, {text}, _)")),
                    lit(test),
                ])]
            }
            Feature::Api(_) | Feature::Match(_) => return None,
            other => self.never(format!("{other:?} in a call")),
        };
        Some(dnf)
    }

    /// Translates a feature that occurs at instructions, at the instruction
    /// named by `site`.
    fn instruction_feature(&mut self, feature: &Feature, site: &str) -> Option<Dnf> {
        let dnf = match feature {
            Feature::Api(name) => {
                if name.contains("::") {
                    return Some(self.never(format!("api {name} is a .NET method")));
                }
                let (library, symbol) = split_api_feature(name);
                let mut parts = Vec::new();
                for symbol in api_names(&symbol) {
                    match &library {
                        Some(library) => {
                            for library in library_names(library) {
                                parts.push(atom(
                                    format!(
                                        "call_api({site}, {}, {})",
                                        quote(&library),
                                        quote(&symbol)
                                    ),
                                    true,
                                ));
                            }
                        }
                        None => {
                            parts.push(atom(
                                format!("call_api({site}, _, {})", quote(&symbol)),
                                true,
                            ));
                            // Calls to functions of the file with the name,
                            // as in statically linked programs.
                            let target = self.variable();
                            parts.push(vec![Conj {
                                lits: vec![
                                    Lit {
                                        text: format!(
                                            "function_name({target}, {})",
                                            quote(&symbol)
                                        ),
                                        late: false,
                                    },
                                    Lit {
                                        text: format!("call({site}, {target})"),
                                        late: false,
                                    },
                                ],
                                binds: true,
                            }]);
                        }
                    }
                }
                or(parts)
            }
            Feature::String(_) | Feature::Substring(_) | Feature::Regex(_) | Feature::Bytes(_) => {
                let mut parts = Vec::new();
                for through_pointer in [false, true] {
                    let address = self.variable();
                    let text = self.variable();
                    let data = if through_pointer {
                        self.variable()
                    } else {
                        address.clone()
                    };
                    let mut lits = match feature {
                        Feature::String(value) => {
                            vec![format!("string({data}, {}, _)", quote(value))]
                        }
                        Feature::Substring(value) => vec![
                            format!("string({data}, {text}, _)"),
                            format!("contains({text}, {})", quote(value)),
                        ],
                        Feature::Regex(pattern) => vec![
                            format!("string({data}, {text}, _)"),
                            format!("regex({text}, {})", quote(pattern)),
                        ],
                        Feature::Bytes(hex) => vec![
                            format!("bytes({data}, {text})"),
                            format!("prefix({text}, {})", quote(hex)),
                        ],
                        _ => unreachable!(),
                    };
                    if through_pointer {
                        lits.push(format!("pointer({address}, {data})"));
                    }
                    lits.push(format!("reference({site}, {address})"));
                    parts.push(vec![Conj {
                        lits: lits
                            .into_iter()
                            .map(|text| Lit { text, late: false })
                            .collect(),
                        binds: true,
                    }]);
                }
                or(parts)
            }
            Feature::Number(index, value) => {
                let index = index.map_or("_".to_string(), |index| index.to_string());
                or(number_values(*value)
                    .into_iter()
                    .map(|value| {
                        atom(
                            format!("operand_number({site}, {index}, {})", int(value)),
                            true,
                        )
                    })
                    .collect())
            }
            Feature::Offset(index, value) => {
                let index = index.map_or("_".to_string(), |index| index.to_string());
                let value = if *value < 0 {
                    ((1i128 << 64) + value) as u64
                } else {
                    u64::try_from(*value).ok()?
                };
                atom(
                    format!("operand_offset({site}, {index}, {})", int(value)),
                    true,
                )
            }
            Feature::Mnemonic(mnemonic) => atom(format!("insn({site}, {})", quote(mnemonic)), true),
            Feature::Characteristic(name) => {
                let fact = match name.as_str() {
                    "nzxor" => "nzxor",
                    "peb access" => "peb_access",
                    "fs access" => "fs_access",
                    "gs access" => "gs_access",
                    "cross section flow" => "cross_section_flow",
                    "indirect call" => "indirect_call",
                    "call $+5" => "call_next",
                    _ => return None,
                };
                atom(
                    format!("insn_characteristic({site}, {})", quote(fact)),
                    true,
                )
            }
            _ => return None,
        };
        Some(dnf)
    }

    fn feature(&mut self, feature: &Feature, scope: Scope, location: &str) -> Dnf {
        // Features of the whole file, which hold at every scope.
        match feature {
            Feature::Os(os) => {
                let os = if os == "any" {
                    return always();
                } else {
                    os.as_str()
                };
                return atom(format!("os({})", quote(os)), false);
            }
            Feature::Arch(arch) => {
                let arch = match arch.as_str() {
                    "i386" => "x86",
                    "amd64" => "x86_64",
                    "aarch64" => "aarch64",
                    "any" => return always(),
                    other => return self.never(format!("the architecture {other}")),
                };
                return atom(format!("file(_, _, {})", quote(arch)), false);
            }
            Feature::Format(format) => {
                return match format.as_str() {
                    "pe" | "elf" => atom(format!("file(_, {}, _)", quote(format)), false),
                    "dotnet" => atom("dotnet(_)".into(), false),
                    "any" => always(),
                    other => self.never(format!("the format {other}")),
                };
            }
            Feature::Match(name) => return self.reference(name, scope, location),
            _ => {}
        }
        if self.in_call
            && scope == Scope::Instruction
            && let Some(dnf) = self.call_feature(feature, location)
        {
            return dnf;
        }
        if let Some(dnf) = self.block_or_function_feature(feature, scope, location) {
            return dnf;
        }
        if scope == Scope::File {
            return self.file_feature(feature);
        }
        if let Feature::FunctionName(name) = feature {
            if scope == Scope::Function {
                return atom(format!("function_name({location}, {})", quote(name)), true);
            }
            return self.never("function-name outside a function or file".into());
        }
        if matches!(
            feature,
            Feature::Import(_) | Feature::Export(_) | Feature::Section(_)
        ) {
            return self.never(format!("{feature:?} outside the file scope"));
        }
        match scope {
            Scope::Instruction => match self.instruction_feature(feature, location) {
                Some(dnf) => dnf,
                None => self.never(format!("unknown feature {feature:?}")),
            },
            Scope::Function | Scope::Block => {
                let site = self.variable();
                let Some(dnf) = self.instruction_feature(feature, &site) else {
                    return self.never(format!("unknown feature {feature:?}"));
                };
                let link = if scope == Scope::Function {
                    "in_function"
                } else {
                    "in_block"
                };
                self.linked(dnf, format!("{link}({site}, {location})"))
            }
            Scope::File => unreachable!(),
        }
    }

    /// Translates the characteristics of blocks and functions, or returns
    /// None for other features.
    fn block_or_function_feature(
        &mut self,
        feature: &Feature,
        scope: Scope,
        location: &str,
    ) -> Option<Dnf> {
        let Feature::Characteristic(name) = feature else {
            return None;
        };
        let dnf = match name.as_str() {
            "tight loop" | "stack string" => {
                let fact = if name == "tight loop" {
                    "tight_loop"
                } else {
                    "stack_string"
                };
                match scope {
                    Scope::Block => atom(
                        format!("block_characteristic({location}, {})", quote(fact)),
                        true,
                    ),
                    Scope::Function => {
                        let block = self.variable();
                        vec![Conj {
                            lits: vec![
                                Lit {
                                    text: format!("block_characteristic({block}, {})", quote(fact)),
                                    late: false,
                                },
                                Lit {
                                    text: format!("block({block}, {location})"),
                                    late: false,
                                },
                            ],
                            binds: true,
                        }]
                    }
                    _ => self.never(format!("characteristic {name} outside a function or block")),
                }
            }
            "loop" | "recursive call" | "calls from" | "calls to" => {
                if scope != Scope::Function {
                    return Some(self.never(format!("characteristic {name} outside a function")));
                }
                let site = self.variable();
                match name.as_str() {
                    "loop" => atom(format!("loop(_, {location})"), true),
                    "recursive call" => atom(format!("calls({location}, {location})"), true),
                    "calls from" => {
                        let calls = or(vec![
                            atom(format!("call({site}, _)"), true),
                            atom(format!("call_api({site}, _, _)"), true),
                        ]);
                        let link = format!("in_function({site}, {location})");
                        self.linked(calls, link)
                    }
                    _ => atom(format!("call({site}, {location})"), true),
                }
            }
            "embedded pe" => {
                if scope != Scope::File {
                    return Some(
                        self.never("characteristic embedded pe outside the file scope".into()),
                    );
                }
                atom("file_characteristic(\"embedded_pe\")".into(), false)
            }
            "mixed mode" => atom("dotnet(\"mixed_mode\")".into(), false),
            "forwarded export" => atom("forwarded_export(_, _)".into(), false),
            _ => return None,
        };
        Some(dnf)
    }

    fn file_feature(&mut self, feature: &Feature) -> Dnf {
        match feature {
            Feature::Import(name) => {
                let (library, symbol) = split_api(name);
                let mut parts = Vec::new();
                for symbol in api_names(&symbol) {
                    match &library {
                        Some(library) => {
                            for library in library_names(library) {
                                parts.push(atom(
                                    format!("import({}, {}, _)", quote(&library), quote(&symbol)),
                                    false,
                                ));
                            }
                        }
                        None => {
                            parts.push(atom(format!("import(_, {}, _)", quote(&symbol)), false))
                        }
                    }
                }
                or(parts)
            }
            Feature::Export(name) => atom(format!("export({}, _)", quote(name)), false),
            Feature::Section(name) => atom(format!("section({}, _, _, _, _)", quote(name)), false),
            Feature::FunctionName(name) => {
                atom(format!("function_name(_, {})", quote(name)), false)
            }
            Feature::String(value) => atom(format!("file_string({}, _)", quote(value)), false),
            Feature::Substring(value) => {
                let text = self.variable();
                vec![Conj {
                    lits: vec![
                        Lit {
                            text: format!("file_string({text}, _)"),
                            late: false,
                        },
                        Lit {
                            text: format!("contains({text}, {})", quote(value)),
                            late: false,
                        },
                    ],
                    binds: false,
                }]
            }
            Feature::Regex(pattern) => {
                let text = self.variable();
                vec![Conj {
                    lits: vec![
                        Lit {
                            text: format!("file_string({text}, _)"),
                            late: false,
                        },
                        Lit {
                            text: format!("regex({text}, {})", quote(pattern)),
                            late: false,
                        },
                    ],
                    binds: false,
                }]
            }
            other => self.never(format!("{other:?} at the file scope")),
        }
    }

    /// Translates a count of a feature's occurrences in the scope.
    fn count(&mut self, feature: &Feature, bound: Bound, scope: Scope, location: &str) -> Dnf {
        if let Feature::Match(name) = feature {
            return self.count_matches(name, bound, scope, location);
        }
        // Characteristics of functions that count callers and callees.
        if let Feature::Characteristic(name) = feature
            && scope == Scope::Function
            && (name == "calls from" || name == "calls to")
        {
            let counted = self.variable();
            let site = self.variable();
            let body = if name == "calls to" {
                format!("call({counted}, {location})")
            } else {
                // Distinct callees: functions of the file and imports.
                self.next_helper += 1;
                let helper = format!("{}_{}", self.prefix, self.next_helper);
                self.helpers.push(format!(
                    "{helper}({location}, {counted}) :-\n    in_function({site}, {location}),\n    call({site}, {counted})."
                ));
                self.helpers.push(format!(
                    "{helper}({location}, {counted}) :-\n    in_function({site}, {location}),\n    call_api({site}, L, N),\n    import(L, N, {counted})."
                ));
                format!("{helper}({location}, {counted})")
            };
            let counts = bound
                .comparisons()
                .into_iter()
                .map(|comparison| late(format!("count({counted}; {body}) {comparison}")))
                .collect();
            return self.and(counts, scope, location);
        }
        if let Feature::Characteristic(name) = feature
            && (name == "tight loop" || name == "stack string")
            && scope == Scope::Function
        {
            let fact = if name == "tight loop" {
                "tight_loop"
            } else {
                "stack_string"
            };
            let block = self.variable();
            let counts = bound
                .comparisons()
                .into_iter()
                .map(|comparison| {
                    late(format!(
                        "count({block}; block({block}, {location}), block_characteristic({block}, {})) {comparison}",
                        quote(fact)
                    ))
                })
                .collect();
            return self.and(counts, scope, location);
        }
        match scope {
            Scope::Function | Scope::Block => {
                let site = self.variable();
                let Some(dnf) = self.instruction_feature(feature, &site) else {
                    return self.never(format!("count of {feature:?}"));
                };
                if dnf.is_empty() {
                    return Vec::new();
                }
                // A feature with one alternative goes in the count itself;
                // one with several becomes a helper of the instruction.
                let feature = if let [conj] = dnf.as_slice() {
                    conj.lits
                        .iter()
                        .map(|lit| lit.text.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    let helper = self.helper(&dnf, Scope::Instruction, &site, "");
                    format!("{helper}({site})")
                };
                let link = if scope == Scope::Function {
                    "in_function"
                } else {
                    "in_block"
                };
                let counts = bound
                    .comparisons()
                    .into_iter()
                    .map(|comparison| {
                        late(format!(
                            "count({site}; {link}({site}, {location}), {feature}) {comparison}"
                        ))
                    })
                    .collect();
                self.and(counts, scope, location)
            }
            Scope::Instruction => {
                // A feature occurs at most once at an instruction.
                if bound.allows(1) && !bound.allows(0) {
                    self.feature(feature, scope, location)
                } else if bound.allows(0) && !bound.allows(1) {
                    self.node(
                        &Node::Not(Box::new(Node::Feature(feature.clone()))),
                        scope,
                        location,
                    )
                } else if bound.allows(0) {
                    always()
                } else {
                    Vec::new()
                }
            }
            Scope::File => match feature {
                // A characteristic of the file, such as an embedded PE
                // file, holds at most once.
                Feature::Characteristic(_) => {
                    if bound.allows(1) && !bound.allows(0) {
                        self.feature(feature, scope, location)
                    } else if bound.allows(0) && !bound.allows(1) {
                        self.node(
                            &Node::Not(Box::new(Node::Feature(feature.clone()))),
                            scope,
                            location,
                        )
                    } else if bound.allows(0) {
                        always()
                    } else {
                        Vec::new()
                    }
                }
                Feature::String(_)
                | Feature::Substring(_)
                | Feature::Regex(_)
                | Feature::Section(_)
                | Feature::Import(_)
                | Feature::Export(_) => {
                    // At the file scope, counts of these features are rare;
                    // treat a count of at least one as presence.
                    if bound.allows(0) {
                        always()
                    } else if matches!(bound, Bound::AtLeast(1) | Bound::Exactly(1)) {
                        self.file_feature(feature)
                    } else {
                        self.never(format!("count of {feature:?} at the file scope"))
                    }
                }
                _ => self.never(format!("count of {feature:?} at the file scope")),
            },
        }
    }

    /// Returns the rules that `match` names: one rule, or every rule in a
    /// namespace.
    fn targets(&self, name: &str) -> Vec<Known> {
        match self.known.get(name) {
            Some(known) => vec![known.clone()],
            None => self
                .known
                .values()
                .filter(|known| {
                    known.namespace.as_deref().is_some_and(|namespace| {
                        namespace == name
                            || namespace
                                .strip_prefix(name)
                                .is_some_and(|rest| rest.starts_with('/'))
                    })
                })
                .cloned()
                .collect(),
        }
    }

    /// Translates a count of the places in the scope where the rules that
    /// `match` names matched.
    fn count_matches(&mut self, name: &str, bound: Bound, scope: Scope, location: &str) -> Dnf {
        let targets = self.targets(name);
        self.next_helper += 1;
        let helper = format!("{}_{}", self.prefix, self.next_helper);
        let mut clauses = Vec::new();
        for target in targets.iter().filter(|target| target.possible) {
            let rule = &target.name;
            let clause = match (scope, target.scope) {
                (Scope::File, _) => format!("{helper}(X) :-\n    capability({rule}, X)."),
                (outer, inner) if outer == inner => {
                    format!("{helper}(X, X) :-\n    capability({rule}, X).")
                }
                (Scope::Function, Scope::Block) => {
                    format!("{helper}(X, L) :-\n    capability({rule}, X),\n    block(X, L).")
                }
                (Scope::Function, Scope::Instruction) => {
                    format!("{helper}(X, L) :-\n    capability({rule}, X),\n    in_function(X, L).")
                }
                (Scope::Block, Scope::Instruction) => {
                    format!("{helper}(X, L) :-\n    capability({rule}, X),\n    in_block(X, L).")
                }
                _ => continue,
            };
            clauses.push(clause);
        }
        if clauses.is_empty() {
            return self.never(format!(
                "count of matches of {name}, which can't match at this scope"
            ));
        }
        self.helpers.extend(clauses);
        let counted = self.variable();
        let call = match scope {
            Scope::File => format!("{helper}({counted})"),
            _ => format!("{helper}({counted}, {location})"),
        };
        let counts = bound
            .comparisons()
            .into_iter()
            .map(|comparison| late(format!("count({counted}; {call}) {comparison}")))
            .collect();
        self.and(counts, scope, location)
    }

    /// Translates `match`: a reference to a rule by name, or to every rule
    /// in a namespace.
    fn reference(&mut self, name: &str, scope: Scope, location: &str) -> Dnf {
        let targets = self.targets(name);
        if targets.is_empty() {
            return self.never(format!("match of unknown rule {name}"));
        }
        let mut parts = Vec::new();
        for target in targets {
            if !target.possible {
                continue;
            }
            let rule = &target.name;
            let part = match (scope, target.scope) {
                (Scope::File, _) => atom(format!("capability({rule}, _)"), false),
                (outer, inner) if outer == inner => {
                    atom(format!("capability({rule}, {location})"), true)
                }
                (Scope::Function, Scope::Block) => {
                    let block = self.variable();
                    vec![Conj {
                        lits: vec![
                            Lit {
                                text: format!("capability({rule}, {block})"),
                                late: false,
                            },
                            Lit {
                                text: format!("block({block}, {location})"),
                                late: false,
                            },
                        ],
                        binds: true,
                    }]
                }
                (Scope::Function | Scope::Block, Scope::Instruction) => {
                    let site = self.variable();
                    let link = if scope == Scope::Function {
                        "in_function"
                    } else {
                        "in_block"
                    };
                    vec![Conj {
                        lits: vec![
                            Lit {
                                text: format!("capability({rule}, {site})"),
                                late: false,
                            },
                            Lit {
                                text: format!("{link}({site}, {location})"),
                                late: false,
                            },
                        ],
                        binds: true,
                    }]
                }
                // capa doesn't let rules see matches of larger scopes.
                _ => continue,
            };
            parts.push(part);
        }
        if parts.is_empty() {
            return self.never(format!("match of {name}, which can't match at this scope"));
        }
        or(parts)
    }
}

/// The variable that names the location of a scope in match clauses.
fn location_variable(scope: Scope) -> &'static str {
    match scope {
        Scope::File => "",
        Scope::Function => "F",
        Scope::Block => "B",
        Scope::Instruction => "S",
    }
}

/// Translates one parsed rule into the text of a rule file, or returns
/// None if the rule can never match.
fn translate(
    rule: &CapaRule,
    known: &BTreeMap<String, Known>,
) -> (Option<String>, BTreeSet<String>) {
    let name = &known[&rule.name].name;
    let mut translator = Translator {
        known,
        prefix: name.replace('.', "_"),
        helpers: Vec::new(),
        notes: BTreeSet::new(),
        next_variable: 0,
        next_helper: 0,
        in_call: false,
    };
    let location = location_variable(rule.scope);
    let dnf = translator.node(&rule.features, rule.scope, location);
    if dnf.is_empty() {
        return (None, translator.notes);
    }
    let mut text = format!(
        "# Translated from the capa rule {} by capibara pack import-capa.\n\n",
        rule.path.display()
    );
    for helper in &translator.helpers {
        text.push_str(helper);
        text.push_str("\n\n");
    }
    text.push_str(&format!("rule {name} {{\n  meta {{\n"));
    text.push_str(&format!("    name = {}\n", quote(&rule.name)));
    text.push_str(&format!("    scope = {}\n", rule.scope.name()));
    for (key, value) in &rule.meta {
        text.push_str(&format!("    {key} = {value}\n"));
    }
    text.push_str(&format!(
        "    source = {}\n  }}\n",
        quote(&format!("capa rules: {}", rule.path.display()))
    ));
    let head = match rule.scope {
        Scope::File => "match()".to_string(),
        _ => format!("match({location})"),
    };
    for conj in &dnf {
        text.push_str(&format!(
            "\n  {head} :-\n    {}.\n",
            Translator::body(conj, rule.scope, location)
        ));
    }
    text.push_str("}\n");
    (Some(text), translator.notes)
}

/// Returns the path of the translated file for a capa rule.
fn output_path(path: &Path) -> PathBuf {
    path.with_extension("rule")
}

/// Translates capa rules into the rule files of a pack named `pack`.
///
/// Rules that can't be parsed, that capa runs only in dynamic analysis,
/// that can never match with the facts that Capibara extracts, or whose
/// translation doesn't compile are skipped, with the reason.
pub fn import_capa(files: &[CapaFile], pack: &str) -> Imported {
    import_capa_with(files, pack, &ComNames::builtin())
}

/// Translates capa rules into a pack, as [`import_capa`] does, with the
/// GUIDs of COM classes and interfaces from `com`.
pub fn import_capa_with(files: &[CapaFile], pack: &str, com: &ComNames) -> Imported {
    let mut imported = Imported::default();
    let mut rules = Vec::new();
    for file in files {
        match parse_rule(file, com) {
            Ok(rule) => rules.push(rule),
            Err(reason) => imported.skipped.push((file.path.clone(), reason)),
        }
    }
    // Names in the rule language, unique, by capa name.
    let mut known: BTreeMap<String, Known> = BTreeMap::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for rule in &rules {
        let mut segments: Vec<String> = rule
            .namespace
            .as_deref()
            .unwrap_or_default()
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(identifier)
            .collect();
        segments.push(identifier(&rule.name));
        let base = segments.join(".");
        let mut name = base.clone();
        let mut suffix = 2;
        while !taken.insert(name.clone()) {
            name = format!("{base}_{suffix}");
            suffix += 1;
        }
        known.insert(
            rule.name.clone(),
            Known {
                name,
                scope: rule.scope,
                namespace: rule.namespace.clone(),
                possible: true,
            },
        );
    }
    // Translate until no more rules turn out impossible, since a rule that
    // can never match makes the rules that need it impossible too. Rules
    // whose translation doesn't compile become impossible as well.
    let mut reasons: BTreeMap<String, String> = BTreeMap::new();
    let mut output: BTreeMap<String, (PathBuf, String, BTreeSet<String>)>;
    loop {
        output = BTreeMap::new();
        let mut changed = false;
        for rule in &rules {
            if !known[&rule.name].possible {
                continue;
            }
            let (text, notes) = translate(rule, &known);
            match text {
                Some(text) => {
                    output.insert(rule.name.clone(), (output_path(&rule.path), text, notes));
                }
                None => {
                    let reason = if notes.is_empty() {
                        "the rule can never match".to_string()
                    } else {
                        format!(
                            "the rule can never match: {}",
                            notes.iter().cloned().collect::<Vec<_>>().join("; ")
                        )
                    };
                    reasons.insert(rule.name.clone(), reason);
                    known.get_mut(&rule.name).unwrap().possible = false;
                    changed = true;
                }
            }
        }
        if changed {
            continue;
        }
        // Compile the translation, and drop rules whose files have errors.
        let source = PackSource {
            name: pack.to_string(),
            files: output
                .values()
                .map(|(path, text, _)| (path.display().to_string(), text.clone()))
                .collect(),
            facts: Vec::new(),
        };
        let (_, diagnostics) = compile(&[source]);
        let mut failed = false;
        for diagnostic in diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
        {
            if let Some((name, _)) = output
                .iter()
                .find(|(_, (path, _, _))| path.display().to_string() == diagnostic.file)
            {
                let name = name.clone();
                if known[&name].possible {
                    known.get_mut(&name).unwrap().possible = false;
                    reasons.insert(
                        name,
                        format!("the translation doesn't compile: {}", diagnostic.message),
                    );
                    failed = true;
                }
            }
        }
        if !failed {
            break;
        }
    }
    for rule in &rules {
        if let Some(reason) = reasons.get(&rule.name) {
            imported.skipped.push((rule.path.clone(), reason.clone()));
        }
    }
    for (_, (path, text, notes)) in output {
        for note in notes {
            imported.notes.push((path.clone(), note));
        }
        imported.files.push((path, text));
    }
    imported.skipped.sort();
    imported
}
