//! Fact snapshots: the facts of a sample, saved to a text file.
//!
//! Rule packs test their rules against snapshots instead of samples, so
//! that authors can share tests without sharing malware. A snapshot is
//! plain text, one fact per line, in the syntax of the rule language:
//!
//! ```text
//! # Capibara fact snapshot
//! # schema: 0.1.0
//! # capibara: 0.1.0
//! # sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
//! import("kernel32.dll", "CreateFileA", 0x402000).
//! insn(0x401000, "push").
//! call_api(0x401020, "kernel32.dll", "VirtualAlloc") from api_hashing.
//! ```
//!
//! Lines that start with `#` are comments. The comments of the form
//! `# key: value` before the first fact are the snapshot's metadata. Facts
//! from a source other than the original one name it after `from`.
//! Facts are sorted by predicate and then by value, so snapshots of the same
//! sample are identical and compare well in version control.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use thiserror::Error;

use crate::db::{Facts, ORIGINAL, Term};

/// What a snapshot records besides its facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    /// The metadata entries, by key.
    pub entries: BTreeMap<String, String>,
}

impl Metadata {
    /// Returns the value of a key.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }
}

/// An error from reading a snapshot.
#[derive(Debug, Error)]
pub enum SnapshotError {
    /// The snapshot couldn't be read.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A line isn't a fact.
    #[error("line {line}: {message}")]
    Syntax {
        /// The line number, from 1.
        line: usize,
        /// What is wrong.
        message: String,
    },
}

/// Writes facts and metadata as a snapshot.
pub fn write_snapshot(facts: &Facts, metadata: &Metadata, out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "# Capibara fact snapshot")?;
    for (key, value) in &metadata.entries {
        writeln!(out, "# {key}: {value}")?;
    }
    for predicate in facts.predicates() {
        for (terms, source) in facts.relation_with_sources(predicate) {
            write!(out, "{predicate}(")?;
            for (index, term) in terms.iter().enumerate() {
                if index > 0 {
                    write!(out, ", ")?;
                }
                write!(out, "{term}")?;
            }
            if source == ORIGINAL {
                writeln!(out, ").")?;
            } else {
                writeln!(out, ") from {source}.")?;
            }
        }
    }
    Ok(())
}

/// Reads a snapshot. Every fact is checked against the schema, except
/// the facts of plugins, whose packs describe them.
pub fn read_snapshot(input: &mut dyn BufRead) -> Result<(Facts, Metadata), SnapshotError> {
    let mut facts = Facts::new();
    let mut metadata = Metadata::default();
    let mut seen_fact = false;
    for (index, line) in input.lines().enumerate() {
        let line = line?;
        let number = index + 1;
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        if let Some(comment) = text.strip_prefix('#') {
            if !seen_fact && let Some((key, value)) = comment.split_once(':') {
                metadata
                    .entries
                    .insert(key.trim().to_string(), value.trim().to_string());
            }
            continue;
        }
        seen_fact = true;
        let (predicate, terms, source) =
            parse_fact(text).map_err(|message| SnapshotError::Syntax {
                line: number,
                message,
            })?;
        // Facts of plugins, such as example_net.config_server, have names
        // with the pack's name, and the pack's declaration describes them.
        let inserted = if crate::db::is_extension_name(&predicate) && source.is_none() {
            facts.insert_extension(&predicate, terms)
        } else {
            facts.insert_from(source.as_deref().unwrap_or(ORIGINAL), &predicate, terms)
        };
        inserted.map_err(|error| SnapshotError::Syntax {
            line: number,
            message: error.to_string(),
        })?;
    }
    Ok((facts, metadata))
}

/// Parses one fact, `name(term, ...).`, or a fact with its source,
/// `name(term, ...) from source.`, and returns the predicate, the terms,
/// and the source if the fact names one.
pub fn parse_fact(text: &str) -> Result<(String, Vec<Term>, Option<String>), String> {
    let open = text.find('(').ok_or("expected (")?;
    let predicate = text[..open].trim();
    if !crate::db::is_identifier(predicate) && !crate::db::is_extension_name(predicate) {
        return Err(format!("bad predicate name {predicate:?}"));
    }
    let mut rest = &text[open + 1..];
    let mut terms = Vec::new();
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix(')') {
            rest = after;
            break;
        }
        if !terms.is_empty() {
            rest = rest
                .strip_prefix(',')
                .ok_or("expected , or )")?
                .trim_start();
        }
        let (term, after) = parse_term(rest)?;
        terms.push(term);
        rest = after;
    }
    let rest = rest.trim();
    let source = match rest.strip_prefix("from") {
        Some(after) if after.starts_with(char::is_whitespace) => {
            let name = after.trim_start().trim_end_matches('.').trim_end();
            if !crate::db::is_identifier(name) {
                return Err(format!("bad source name {name:?}"));
            }
            Some(name.to_string())
        }
        _ => None,
    };
    if !rest.ends_with('.') || (source.is_none() && rest != ".") {
        return Err("expected . at the end of the fact".into());
    }
    Ok((predicate.to_string(), terms, source))
}

/// Parses a term at the start of `text` and returns it with the rest of the
/// text: a decimal or `0x` hexadecimal integer, or a string in double
/// quotes with the escapes `\"`, `\\`, `\n`, `\r`, `\t`, and `\u{...}`.
pub fn parse_term(text: &str) -> Result<(Term, &str), String> {
    if let Some(body) = text.strip_prefix('"') {
        let mut value = String::new();
        let mut characters = body.char_indices();
        while let Some((index, character)) = characters.next() {
            match character {
                '"' => return Ok((Term::from(value), &body[index + 1..])),
                '\\' => {
                    let (_, escape) = characters.next().ok_or("unfinished escape")?;
                    match escape {
                        '"' => value.push('"'),
                        '\\' => value.push('\\'),
                        'n' => value.push('\n'),
                        'r' => value.push('\r'),
                        't' => value.push('\t'),
                        'u' => {
                            let rest = &body[index + 2..];
                            let close = rest.find('}').ok_or("unfinished \\u escape")?;
                            let digits = rest
                                .strip_prefix('{')
                                .ok_or("expected { after \\u")?
                                .get(..close - 1)
                                .ok_or("bad \\u escape")?;
                            let code = u32::from_str_radix(digits, 16)
                                .ok()
                                .and_then(char::from_u32)
                                .ok_or("bad \\u escape")?;
                            value.push(code);
                            // Skip the digits and both braces.
                            for _ in 0..=close {
                                characters.next();
                            }
                        }
                        other => return Err(format!("unknown escape \\{other}")),
                    }
                }
                other => value.push(other),
            }
        }
        return Err("unfinished string".into());
    }
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric()))
        .unwrap_or(text.len());
    let digits = &text[..end];
    let value = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => digits.parse(),
    }
    .map_err(|_| format!("expected a number or a string, found {digits:?}"))?;
    Ok((Term::Int(value), &text[end..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_facts_of_plugins() {
        let mut facts = Facts::new();
        facts.insert("function", vec![0x401000.into()]).unwrap();
        facts
            .insert_extension(
                "example_net.config_server",
                vec![0x401000.into(), "evil.example".into()],
            )
            .unwrap();
        assert!(facts.insert_extension("no_pack", vec![]).is_err());
        assert!(facts.insert_extension("Bad.name", vec![]).is_err());
        let mut text = Vec::new();
        write_snapshot(&facts, &Metadata::default(), &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(
            text.contains("example_net.config_server(0x401000, \"evil.example\")."),
            "{text}"
        );
        let (read, _) = read_snapshot(&mut text.as_bytes()).unwrap();
        assert_eq!(read, facts);
        // A name with a dot but no pack is still an error.
        assert!(read_snapshot(&mut "a.(1).\n".as_bytes()).is_err());
    }

    #[test]
    fn round_trips() {
        let mut facts = Facts::new();
        facts
            .insert(
                "import",
                vec!["kernel32.dll".into(), "CreateFileA".into(), 0x402000.into()],
            )
            .unwrap();
        facts
            .insert(
                "string",
                vec![0x403000.into(), "a \"b\"\\\n\u{7}é".into(), "ascii".into()],
            )
            .unwrap();
        facts.insert("function", vec![0x401000.into()]).unwrap();
        facts
            .insert_from(
                "api_hashing",
                "call_api",
                vec![
                    0x401020.into(),
                    "kernel32.dll".into(),
                    "VirtualAlloc".into(),
                ],
            )
            .unwrap();
        let mut metadata = Metadata::default();
        metadata.entries.insert("schema".into(), "0.1.0".into());
        let mut text = Vec::new();
        write_snapshot(&facts, &metadata, &mut text).unwrap();
        let (read, read_metadata) = read_snapshot(&mut text.as_slice()).unwrap();
        assert_eq!(read, facts);
        assert_eq!(read_metadata, metadata);
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains("function(0x401000)."), "{text}");
        assert!(
            text.contains(
                "call_api(0x401020, \"kernel32.dll\", \"VirtualAlloc\") from api_hashing."
            ),
            "{text}"
        );
        assert_eq!(
            read.source_of(
                "call_api",
                &[
                    0x401020.into(),
                    "kernel32.dll".into(),
                    "VirtualAlloc".into()
                ]
            ),
            Some("api_hashing")
        );
    }

    #[test]
    fn reports_bad_lines() {
        for (text, expected) in [
            ("function(1", "expected"),
            ("function(1)", "expected ."),
            ("function(\"x).", "unfinished"),
            ("Function(1).", "bad predicate"),
            ("function(zz).", "expected a number"),
            ("nonsense(1).", "unknown predicate"),
            ("function(1, 2).", "takes 1 arguments"),
            ("function(1) from.", "expected ."),
            ("function(1) from Bad.", "bad source"),
            ("function(1) from nowhere.", "unknown source"),
            ("function(1) from original", "expected ."),
        ] {
            let error = read_snapshot(&mut format!("{text}\n").as_bytes()).unwrap_err();
            assert!(error.to_string().contains(expected), "{text}: {error}");
            assert!(error.to_string().starts_with("line 1"), "{error}");
        }
    }

    #[test]
    fn parses_terms() {
        assert_eq!(parse_term("12)").unwrap(), (Term::Int(12), ")"));
        assert_eq!(parse_term("0xff, 1").unwrap(), (Term::Int(255), ", 1"));
        assert_eq!(parse_term(r#""\u{41}b")"#).unwrap(), (Term::str("Ab"), ")"));
        assert!(parse_term("99999999999999999999999").is_err());
    }
}
