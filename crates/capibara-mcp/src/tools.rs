//! The tools that the server offers, and what they do.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use capibara::{
    FactCache, FactKey, Profile, Raw, RuleSet, analyze, build_report, compile_query, explain_rule,
    fact_schema_json, results_json, run_query,
};
use capibara_facts::Facts;
use capibara_loader::{Arch, Os};
use serde_json::{Map, Value, json};

/// How the server was started.
#[derive(Clone, Debug)]
pub struct Config {
    /// The directories whose files the tools may read, as absolute paths.
    /// Paths outside them are refused, so that a client can't make the
    /// server read any file that the user can. A path is inside a root if
    /// it is, both as written and with its symbolic links resolved, so
    /// roots should be given both as named and canonicalized.
    pub roots: Vec<PathBuf>,
    /// The budget of join steps for rules and queries.
    pub budget: u64,
}

/// The most fact databases that the server keeps in memory.
const REMEMBERED: usize = 2;

/// The rows of query results that a call returns unless it asks for more.
const DEFAULT_ROWS: usize = 100;

/// The matches that an explanation shows unless the call asks for more.
const DEFAULT_MATCHES: usize = 10;

/// The functions that a listing returns unless the call asks for more.
const DEFAULT_FUNCTIONS: usize = 200;

/// What the server keeps between calls.
pub struct Session {
    config: Config,
    rules: RuleSet,
    cache: Option<FactCache>,
    /// The facts of recent files, most recently used last.
    remembered: Vec<(FactKey, Arc<Facts>)>,
}

/// The query language, for the descriptions of tools that take queries.
const LANGUAGE: &str = "A query is the body of a Datalog clause in Capibara's rule language: literals separated by commas, such as call_api(S, Library, \"VirtualAlloc\"), arg(S, 3, P), const(P, 0x40). Variables start with an uppercase letter, _ matches anything, strings are in double quotes, and integers are decimal or hexadecimal with 0x. A literal is an atom of a predicate, not and an atom, a comparison with =, !=, <, <=, >, or >=, or count(V; literals) compared with a number. Built-in tests compare strings: prefix(S, P), suffix(S, P), contains(S, P), iequal(A, B), and regex(S, Pattern). An atom followed by from and a source, such as call_api(S, _, N) from api_hashing, matches only facts that a normalization pass found. capability(pack.rule, Location) holds where a rule matched. The fact_schema tool lists the predicates, sources, and derived predicates such as within and flows.";

/// Returns the definitions of the tools, for tools/list. Output schemas
/// are included when `structured` is true.
pub fn definitions(structured: bool) -> Vec<Value> {
    let path = json!({
        "type": "string",
        "description": "The path of the file: a PE or ELF file, or raw code with raw.",
    });
    let profile = json!({
        "type": "string",
        "enum": ["fast", "default", "deep"],
        "description": "How much work to spend. fast skips normalization, the formal metrics, and the search for witnesses; default works within moderate limits; deep raises them. Queries, explanations, and listings use the facts of this profile, from the cache when an earlier call computed them. The default is default.",
    });
    let raw = json!({
        "type": "object",
        "description": "Treat the file as raw code, such as shellcode, instead of a PE or ELF file.",
        "properties": {
            "arch": {"type": "string", "enum": ["x86", "x86_64", "aarch64"], "description": "The architecture."},
            "base": {"type": "string", "description": "The address of the first byte, in hexadecimal with 0x or in decimal. The default is 0."},
            "os": {"type": "string", "enum": ["windows", "linux"], "description": "The operating system that the code runs on."},
        },
        "required": ["arch"],
        "additionalProperties": false,
    });
    let limit = |default: usize| {
        json!({
            "type": "integer",
            "minimum": 1,
            "description": format!("The most items to return. The default is {default}."),
        })
    };
    let read_only = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false,
    });
    let mut tools = vec![
        json!({
            "name": "analyze",
            "title": "Analyze a file",
            "description": "Finds the capabilities of a PE or ELF file for x86 or x86-64 with the installed rule packs, and measures how obfuscated it is. Returns the JSON report: each capability with its locations, a verdict for each (confirmed with an execution witness that Capibara replayed, possible, or unreachable), and the derivation that proves the match; and the obfuscation metrics. The report follows Capibara's published report schema, version 1. With detail summary, the default, the lists of individual branches and expressions in the metrics are empty, though their totals remain; query the facts decided_by, branch_bias, and mixed_expression for them, or ask for detail full. Large files can take a minute or more; later calls about the same file are fast.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "profile": profile,
                    "detail": {
                        "type": "string",
                        "enum": ["summary", "full"],
                        "description": "summary leaves out the lists of individual branches and expressions, which can be long; full keeps them. The default is summary.",
                    },
                    "raw": raw,
                },
                "required": ["path"],
                "additionalProperties": false,
            },
            "annotations": read_only,
        }),
        json!({
            "name": "query",
            "title": "Query the facts of a file",
            "description": format!("Answers a query about a file from the facts that Capibara extracted, and returns a row for each distinct set of values of the query's variables. Integers in the results are hexadecimal strings. {LANGUAGE}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "query": {"type": "string", "description": "The query."},
                    "profile": profile,
                    "limit": limit(DEFAULT_ROWS),
                    "raw": raw,
                },
                "required": ["path", "query"],
                "additionalProperties": false,
            },
            "annotations": read_only,
        }),
        json!({
            "name": "explain",
            "title": "Explain why a rule matched",
            "description": "Shows the derivation of each match of a rule in a file: the clause that derived it and the facts that matched the clause, each with its own derivation, the normalization pass that found facts that only normalization shows, and what the values of the data flow graph are. Rules are named by pack and rule, such as starter.host.memory.allocate_rwx; list_rules lists them.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "rule": {"type": "string", "description": "The rule's full name."},
                    "address": {"type": "string", "description": "Explain only the match at this address, in hexadecimal with 0x or in decimal."},
                    "profile": profile,
                    "limit": limit(DEFAULT_MATCHES),
                    "raw": raw,
                },
                "required": ["path", "rule"],
                "additionalProperties": false,
            },
            "annotations": read_only,
        }),
        json!({
            "name": "list_functions",
            "title": "List the functions of a file",
            "description": "Lists the functions that Capibara recovered in a file, by entry address: their names from symbols, exports, or library signatures, their size, and whether they are thunks or have their address taken.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "profile": profile,
                    "offset": {"type": "integer", "minimum": 0, "description": "How many functions to skip, for paging. The default is 0."},
                    "limit": limit(DEFAULT_FUNCTIONS),
                    "raw": raw,
                },
                "required": ["path"],
                "additionalProperties": false,
            },
            "annotations": read_only,
        }),
        json!({
            "name": "list_rules",
            "title": "List the rules",
            "description": "Lists the rule packs that the server uses and their rules: each rule's full name, what it detects, its scope, and its ATT&CK and Malware Behavior Catalog identifiers.",
            "inputSchema": {"type": "object", "additionalProperties": false},
            "annotations": read_only,
        }),
        json!({
            "name": "fact_schema",
            "title": "Describe the fact schema",
            "description": format!("Returns the fact schema: the predicates that queries and rules match against, with their arguments and what they mean, the sources of facts, and the derived predicates. {LANGUAGE}"),
            "inputSchema": {"type": "object", "additionalProperties": false},
            "annotations": read_only,
        }),
    ];
    if structured {
        let schema = |text: &str| -> Value { serde_json::from_str(text).expect("schemas parse") };
        let outputs = [
            ("query", schema(QUERY_SCHEMA)),
            ("explain", schema(EXPLANATION_SCHEMA)),
        ];
        for (name, output) in outputs {
            let tool = tools
                .iter_mut()
                .find(|tool| tool["name"] == name)
                .expect("the tool exists");
            tool["outputSchema"] = output;
        }
    }
    tools
}

/// The published schema of query results.
const QUERY_SCHEMA: &str = include_str!("../../../schema/query.schema.json");

/// The published schema of explanations.
const EXPLANATION_SCHEMA: &str = include_str!("../../../schema/explanation.schema.json");

/// Reads an optional string argument.
fn string<'a>(arguments: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(other) => bail!("{name} must be a string, not {other}"),
    }
}

/// Reads a required string argument.
fn required<'a>(arguments: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    string(arguments, name)?.ok_or_else(|| anyhow!("{name} is required"))
}

/// Reads an optional count argument.
fn number(arguments: &Map<String, Value>, name: &str) -> Result<Option<usize>> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| anyhow!("{name} must be a whole number, not {value}")),
    }
}

/// Parses an address in hexadecimal with 0x, or in decimal.
fn parse_address(text: &str) -> Result<u64> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.with_context(|| format!("invalid address {text:?}"))
}

/// Reads the profile argument.
fn profile(arguments: &Map<String, Value>) -> Result<Profile> {
    match string(arguments, "profile")? {
        None => Ok(Profile::Default),
        Some(name) => Profile::parse(name)
            .ok_or_else(|| anyhow!("unknown profile {name}; use fast, default, or deep")),
    }
}

/// Reads the raw argument.
fn raw(arguments: &Map<String, Value>) -> Result<Option<Raw>> {
    let Some(value) = arguments.get("raw").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(raw) = value.as_object() else {
        bail!("raw must be an object with arch, and optionally base and os");
    };
    let arch = match required(raw, "arch")? {
        "x86" => Arch::X86,
        "x86_64" => Arch::X86_64,
        "aarch64" => Arch::Aarch64,
        other => bail!("unknown architecture {other}; use x86, x86_64, or aarch64"),
    };
    let base = string(raw, "base")?.map_or(Ok(0), parse_address)?;
    let os = match string(raw, "os")? {
        None => Os::Unknown,
        Some("windows") => Os::Windows,
        Some("linux") => Os::Linux,
        Some(other) => bail!("unknown operating system {other}; use windows or linux"),
    };
    Ok(Some(Raw { arch, base, os }))
}

impl Session {
    /// Starts a session with rules and, unless it is None, the fact cache.
    pub fn new(config: Config, rules: RuleSet, cache: Option<FactCache>) -> Session {
        Session {
            config,
            rules,
            cache,
            remembered: Vec::new(),
        }
    }

    /// Returns true if a path is inside one of the allowed directories.
    fn inside(&self, path: &Path) -> bool {
        self.config.roots.iter().any(|root| path.starts_with(root))
    }

    /// Reads a file that a tool names, if it is a regular file inside the
    /// allowed directories.
    ///
    /// The path is checked as written before anything touches the disk, so
    /// that paths outside the directories, such as network paths on
    /// Windows, are never opened and all get the same message, which says
    /// nothing about whether they exist. Then its symbolic links are
    /// resolved and it is checked again, and only a regular file is read,
    /// since a FIFO or a device could block the server forever. The file
    /// that is opened must be the one that was checked.
    fn read(&self, path: &str) -> Result<Vec<u8>> {
        let refuse = || {
            let roots: Vec<String> = self
                .config
                .roots
                .iter()
                .map(|root| root.display().to_string())
                .collect();
            anyhow!(
                "{path} isn't under the directories that this server may read ({})",
                roots.join(", ")
            )
        };
        let written = lexical_absolute(Path::new(path)).ok_or_else(refuse)?;
        if !self.inside(&written) {
            return Err(refuse());
        }
        let canonical = written
            .canonicalize()
            .with_context(|| format!("can't open {path}"))?;
        if !self.inside(&canonical) {
            return Err(refuse());
        }
        let checked =
            std::fs::metadata(&canonical).with_context(|| format!("can't open {path}"))?;
        if !checked.is_file() {
            bail!("{path} isn't a regular file");
        }
        let mut file =
            std::fs::File::open(&canonical).with_context(|| format!("can't open {path}"))?;
        let opened = file
            .metadata()
            .with_context(|| format!("can't read {path}"))?;
        if !opened.is_file() || !same_file(&checked, &opened) {
            bail!("{path} changed while the server opened it");
        }
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut data)
            .with_context(|| format!("can't read {path}"))?;
        Ok(data)
    }

    /// Returns the facts of a file: from memory, from the cache, or from
    /// analysis.
    fn facts(&mut self, data: &[u8], raw: Option<Raw>, profile: Profile) -> Result<Arc<Facts>> {
        let key = FactKey::new(data, raw, profile, &self.rules.signatures);
        if let Some(index) = self.remembered.iter().position(|(known, _)| *known == key) {
            let entry = self.remembered.remove(index);
            let facts = Arc::clone(&entry.1);
            self.remembered.push(entry);
            return Ok(facts);
        }
        let mut loaded = capibara::load_facts(
            data,
            raw,
            profile,
            &self.rules.signatures,
            self.cache.as_ref(),
        )?;
        if let Some(error) = &loaded.cache_error {
            eprintln!("capibara mcp: {error}");
        }
        for message in capibara::add_plugin_facts(data, raw, &self.rules, &mut loaded.facts)? {
            eprintln!("capibara mcp: {message}");
        }
        Ok(self.remember(key, loaded.facts))
    }

    /// Keeps facts in memory, forgetting the ones used least recently.
    fn remember(&mut self, key: FactKey, facts: Facts) -> Arc<Facts> {
        let facts = Arc::new(facts);
        self.remembered.retain(|(known, _)| *known != key);
        self.remembered.push((key, Arc::clone(&facts)));
        if self.remembered.len() > REMEMBERED {
            self.remembered.remove(0);
        }
        facts
    }

    /// Calls a tool. Returns its result as JSON, or the error to report to
    /// the client as the tool's result. Returns None for unknown tools.
    pub fn call(&mut self, name: &str, arguments: &Map<String, Value>) -> Option<Result<Value>> {
        Some(match name {
            "analyze" => self.analyze(arguments),
            "query" => self.query(arguments),
            "explain" => self.explain(arguments),
            "list_functions" => self.list_functions(arguments),
            "list_rules" => Ok(self.list_rules()),
            "fact_schema" => Ok(fact_schema_json()),
            _ => return None,
        })
    }

    fn analyze(&mut self, arguments: &Map<String, Value>) -> Result<Value> {
        let path = required(arguments, "path")?;
        let (raw, profile) = (raw(arguments)?, profile(arguments)?);
        let full = match string(arguments, "detail")? {
            None | Some("summary") => false,
            Some("full") => true,
            Some(other) => bail!("unknown detail {other}; use summary or full"),
        };
        let data = self.read(path)?;
        let mut analyzed = analyze(&data, raw, &self.rules.signatures.signatures, profile)?;
        let key = FactKey::new(&data, raw, profile, &self.rules.signatures);
        // The cache holds the facts of analysis, without those of plugins.
        if let Some(cache) = &self.cache
            && let Err(error) = cache.store(&key, &analyzed.facts)
        {
            eprintln!(
                "capibara mcp: can't store facts in the cache at {}: {error}",
                cache.root().display()
            );
        }
        analyzed.run_plugins(&self.rules);
        let mut report = build_report(&analyzed, &self.rules, self.config.budget, profile)?;
        if !full {
            if let Some(branches) = &mut report.metrics.branches {
                branches.listed.clear();
            }
            if let Some(expressions) = &mut report.metrics.expressions {
                expressions.listed.clear();
            }
        }
        self.remember(key, analyzed.facts);
        Ok(serde_json::to_value(&report)?)
    }

    fn query(&mut self, arguments: &Map<String, Value>) -> Result<Value> {
        let path = required(arguments, "path")?;
        let text = required(arguments, "query")?;
        let limit = number(arguments, "limit")?.unwrap_or(DEFAULT_ROWS);
        // Check the query before analyzing the file.
        let query = compile_query(&self.rules, text)?;
        let (raw, profile) = (raw(arguments)?, profile(arguments)?);
        let data = self.read(path)?;
        let facts = self.facts(&data, raw, profile)?;
        let results = run_query(&query, &facts, self.config.budget)?;
        Ok(results_json(&results, Some(limit)))
    }

    fn explain(&mut self, arguments: &Map<String, Value>) -> Result<Value> {
        let path = required(arguments, "path")?;
        let rule = required(arguments, "rule")?;
        let at = string(arguments, "address")?
            .map(parse_address)
            .transpose()?;
        let limit = number(arguments, "limit")?.unwrap_or(DEFAULT_MATCHES);
        capibara::find_rule(&self.rules, rule)?;
        let (raw, profile) = (raw(arguments)?, profile(arguments)?);
        let data = self.read(path)?;
        let facts = self.facts(&data, raw, profile)?;
        let explanation = explain_rule(&self.rules, &facts, rule, at, self.config.budget)?;
        Ok(explanation.to_json(Some(limit)))
    }

    fn list_functions(&mut self, arguments: &Map<String, Value>) -> Result<Value> {
        let path = required(arguments, "path")?;
        let offset = number(arguments, "offset")?.unwrap_or(0);
        let limit = number(arguments, "limit")?.unwrap_or(DEFAULT_FUNCTIONS);
        let (raw, profile) = (raw(arguments)?, profile(arguments)?);
        let data = self.read(path)?;
        let facts = self.facts(&data, raw, profile)?;
        Ok(function_listing(&facts, offset, limit))
    }

    fn list_rules(&self) -> Value {
        let packs: Vec<Value> = self
            .rules
            .packs
            .iter()
            .map(|pack| {
                json!({
                    "name": pack.manifest.name,
                    "version": pack.manifest.version.to_string(),
                    "description": pack.manifest.description,
                })
            })
            .collect();
        let rules: Vec<Value> = self
            .rules
            .compiled
            .rules
            .iter()
            .filter(|rule| !rule.is_library())
            .map(|rule| {
                json!({
                    "rule": rule.name,
                    "name": rule.meta_strings("name").into_iter().next(),
                    "scope": rule.scope.name(),
                    "attack": rule.meta_strings("attack"),
                    "mbc": rule.meta_strings("mbc"),
                })
            })
            .collect();
        json!({"packs": packs, "rules": rules})
    }
}

/// Returns a path as an absolute path without `.` and `..` components,
/// from the path alone and the current directory, without resolving
/// symbolic links. Returns None if there is no current directory.
fn lexical_absolute(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut normal = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    Some(normal)
}

/// Returns true if two descriptions of files describe the same file.
#[cfg(unix)]
fn same_file(first: &std::fs::Metadata, second: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    first.dev() == second.dev() && first.ino() == second.ino()
}

/// Returns true if two descriptions of files describe the same file. Without
/// file identifiers, the size and the time of the last change stand in.
#[cfg(not(unix))]
fn same_file(first: &std::fs::Metadata, second: &std::fs::Metadata) -> bool {
    first.len() == second.len() && first.modified().ok() == second.modified().ok()
}

/// Lists the functions of a file from its facts.
fn function_listing(facts: &Facts, offset: usize, limit: usize) -> Value {
    #[derive(Default)]
    struct Function {
        names: Vec<String>,
        library: Option<(String, String)>,
        blocks: usize,
        instructions: usize,
        thunk: bool,
        address_taken: bool,
    }
    let int = |term: &capibara_facts::Term| term.as_int().unwrap_or_default();
    let text = |term: &capibara_facts::Term| term.as_str().unwrap_or_default().to_string();
    let mut functions: BTreeMap<u64, Function> = facts
        .relation("function")
        .map(|terms| (int(&terms[0]), Function::default()))
        .collect();
    let mut with = |predicate: &str,
                    column: usize,
                    update: &dyn Fn(&mut Function, &[capibara_facts::Term])| {
        for terms in facts.relation(predicate) {
            if let Some(function) = functions.get_mut(&int(&terms[column])) {
                update(function, terms);
            }
        }
    };
    with("function_name", 0, &|function, terms| {
        function.names.push(text(&terms[1]));
    });
    with("library_function", 0, &|function, terms| {
        function.library = Some((text(&terms[1]), text(&terms[2])));
    });
    with("block", 1, &|function, _| function.blocks += 1);
    with("in_function", 1, &|function, _| function.instructions += 1);
    with("thunk", 0, &|function, _| function.thunk = true);
    with("address_taken", 0, &|function, _| {
        function.address_taken = true
    });
    let total = functions.len();
    let listed: Vec<Value> = functions
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(entry, mut function)| {
            function.names.sort();
            function.names.dedup();
            json!({
                "entry": format!("{entry:#x}"),
                "names": function.names,
                "library": function.library.map(|(library, name)| json!({"library": library, "name": name})),
                "blocks": function.blocks,
                "instructions": function.instructions,
                "thunk": function.thunk,
                "address_taken": function.address_taken,
            })
        })
        .collect();
    json!({
        "total": total,
        "offset": offset,
        "truncated": offset.saturating_add(listed.len()) < total,
        "functions": listed,
    })
}
