//! The shared index of rule packs: a Git repository with a file for each
//! pack, which says where the pack is and which keys sign it, so that
//! people can find packs and install them by name.
//!
//! ```text
//! index.toml
//! packs/
//!   example_net.toml
//! ```
//!
//! `index.toml` names the format of the index. Each file in `packs/`
//! describes one pack:
//!
//! ```toml
//! name = "example_net"
//! description = "Network capabilities of Windows programs."
//! git = "https://github.com/example/capibara-example-net"
//! authors = ["Example Author"]
//! license = "Apache-2.0"
//! tags = ["network", "windows"]
//! keys = ["ssh-ed25519 AAAA... example"]
//! ```

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use ssh_key::PublicKey;

use crate::pack::is_pack_name;
use crate::signing::parse_public_key;

/// The index that Capibara uses unless its configuration names another.
pub const DEFAULT_INDEX: &str = "https://github.com/namberino/capibara-index";

/// The largest file of an entry.
const MAX_ENTRY: u64 = 64 << 10;

/// The format of the index that this version reads.
pub const INDEX_FORMAT: u32 = 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexFile {
    index: IndexSection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexSection {
    format: u32,
    #[allow(dead_code)]
    description: Option<String>,
}

/// A pack in the index.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexEntry {
    /// The pack name, which is also the name of the file.
    pub name: String,
    /// What the pack's rules find.
    pub description: String,
    /// The pack's Git repository, whose tags name its versions.
    pub git: String,
    /// The authors.
    #[serde(default)]
    pub authors: Vec<String>,
    /// The license, as an SPDX expression.
    pub license: Option<String>,
    /// Words to find the pack by.
    #[serde(default)]
    pub tags: Vec<String>,
    /// The keys that sign the pack's releases, in OpenSSH's format.
    #[serde(default)]
    pub keys: Vec<String>,
}

impl IndexEntry {
    /// Returns the keys that sign the pack. The index check rejects
    /// entries with keys that don't parse.
    pub fn public_keys(&self) -> Vec<PublicKey> {
        self.keys
            .iter()
            .filter_map(|key| parse_public_key(key).ok())
            .collect()
    }

    /// Returns true if every word occurs in the name, the description, or
    /// a tag, ignoring case.
    pub fn matches(&self, words: &[String]) -> bool {
        let text =
            format!("{} {} {}", self.name, self.description, self.tags.join(" ")).to_lowercase();
        words.iter().all(|word| text.contains(&word.to_lowercase()))
    }
}

/// The packs of an index, by name.
#[derive(Clone, Debug, Default)]
pub struct Index {
    /// The entries, by pack name.
    pub entries: BTreeMap<String, IndexEntry>,
}

/// Checks an entry of the index. Returns what is wrong with it.
fn check_entry(file_name: &str, entry: &IndexEntry) -> Vec<String> {
    let mut problems = Vec::new();
    if !is_pack_name(&entry.name) {
        problems.push(format!(
            "{:?} isn't a pack name: use lowercase letters, digits, and underscores",
            entry.name
        ));
    }
    if file_name != format!("{}.toml", entry.name) {
        problems.push(format!(
            "the file of {} must be {}.toml",
            entry.name, entry.name
        ));
    }
    if entry.description.trim().is_empty() {
        problems.push("the description is empty".into());
    }
    if !(entry.git.starts_with("https://") || entry.git.starts_with("file://"))
        || entry.git.contains(char::is_whitespace)
        || entry.git.contains('@')
    {
        problems.push(format!(
            "{} isn't an https:// URL of a Git repository, or a file:// URL for an index of local repositories",
            entry.git
        ));
    }
    for key in &entry.keys {
        if let Err(error) = parse_public_key(key) {
            problems.push(format!("key {key:?}: {error}"));
        }
    }
    problems
}

impl Index {
    /// Reads an index from a directory: a checkout of an index repository.
    /// Returns the index with its valid entries, and the problems of the
    /// others, each with the file it is in. Fails if the directory isn't
    /// an index of a format that this version reads.
    pub fn load(root: &Path) -> Result<(Index, Vec<String>), String> {
        let path = root.join("index.toml");
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let file: IndexFile =
            toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
        if file.index.format != INDEX_FORMAT {
            return Err(format!(
                "{} has format {}, but this version of Capibara reads format {INDEX_FORMAT}; update Capibara",
                path.display(),
                file.index.format
            ));
        }
        let directory = root.join("packs");
        let mut names: Vec<String> = match std::fs::read_dir(&directory) {
            // Hidden files, such as .gitkeep, aren't entries.
            Ok(entries) => entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| !name.starts_with('.'))
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(format!("{}: {error}", directory.display())),
        };
        names.sort();
        let mut index = Index::default();
        let mut problems = Vec::new();
        for name in names {
            let path = directory.join(&name);
            if !name.ends_with(".toml") {
                problems.push(format!(
                    "{}: the packs directory holds only .toml files",
                    path.display()
                ));
                continue;
            }
            if std::fs::metadata(&path).map_or(true, |metadata| metadata.len() > MAX_ENTRY) {
                problems.push(format!(
                    "{}: an entry is a regular file of at most {MAX_ENTRY} bytes",
                    path.display()
                ));
                continue;
            }
            let entry: IndexEntry = match std::fs::read_to_string(&path)
                .map_err(|error| error.to_string())
                .and_then(|text| toml::from_str(&text).map_err(|error| error.to_string()))
            {
                Ok(entry) => entry,
                Err(error) => {
                    problems.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            let found = check_entry(&name, &entry);
            if found.is_empty() {
                index.entries.insert(entry.name.clone(), entry);
            } else {
                problems.extend(
                    found
                        .into_iter()
                        .map(|problem| format!("{}: {problem}", path.display())),
                );
            }
        }
        Ok((index, problems))
    }

    /// Returns the entries that match every word, by name.
    pub fn search(&self, words: &[String]) -> Vec<&IndexEntry> {
        self.entries
            .values()
            .filter(|entry| entry.matches(words))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_entries() {
        let entry = IndexEntry {
            name: "example_net".into(),
            description: "Network capabilities.".into(),
            git: "https://example.com/net.git".into(),
            authors: vec![],
            license: None,
            tags: vec!["network".into()],
            keys: vec![],
        };
        assert!(check_entry("example_net.toml", &entry).is_empty());
        assert!(entry.matches(&["NETWORK".into(), "example".into()]));
        assert!(!entry.matches(&["disk".into()]));
        let bad = IndexEntry {
            name: "Example".into(),
            description: " ".into(),
            git: "git@example.com:net.git".into(),
            keys: vec!["ssh-rsa AAAA".into()],
            ..entry
        };
        let problems = check_entry("other.toml", &bad);
        assert_eq!(problems.len(), 5, "{problems:?}");
    }
}
