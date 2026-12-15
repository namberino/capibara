//! Rule packs: directories of rules, with a manifest and tests.
//!
//! ```text
//! example_net/
//!   pack.toml
//!   rules/
//!     download_and_execute.rule
//!   plugins/
//!     config.wasm
//!   tests/
//!     tests.toml
//!     snapshots/
//!       sample-a.cfacts
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use capibara_facts::{Type, is_identifier, schema};
use semver::{Version, VersionReq};
use serde::Deserialize;
use thiserror::Error;

use crate::compile::PackSource;

/// An error from reading a pack.
#[derive(Debug, Error)]
pub enum PackError {
    /// A file couldn't be read.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The manifest or the tests file is invalid.
    #[error("{path}: {message}")]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
}

/// Where a dependency comes from: a Git repository, a local directory, or
/// with neither, the shared index, by the dependency's name.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// A Git repository.
    pub git: Option<String>,
    /// A local directory, relative to the pack.
    pub path: Option<String>,
    /// The versions that the pack works with.
    pub version: Option<VersionReq>,
}

/// A fact that a plugin adds: a predicate that the pack's rules can use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginFact {
    /// The predicate's name. Inside the pack, rules use it as it is; in
    /// the fact database and in snapshots, it has the pack's name in front,
    /// as in `example_net.config_server`.
    pub name: String,
    /// The names and types of the arguments.
    pub arguments: Vec<(String, Type)>,
    /// What a fact means.
    pub description: Option<String>,
}

/// A plugin of a pack: a WebAssembly module that adds facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plugin {
    /// The name.
    pub name: String,
    /// The module, relative to the pack.
    pub file: String,
    /// What it does.
    pub description: Option<String>,
    /// The facts that it adds.
    pub facts: Vec<PluginFact>,
}

/// The manifest of a pack, from `pack.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The name: lowercase letters, digits, and underscores.
    pub name: String,
    /// The version.
    pub version: Version,
    /// The fact schema versions that the rules work with.
    pub schema: VersionReq,
    /// The authors.
    pub authors: Vec<String>,
    /// The license, as an SPDX expression.
    pub license: Option<String>,
    /// A description.
    pub description: Option<String>,
    /// The packs that this pack's rules refer to, by name.
    pub dependencies: BTreeMap<String, Dependency>,
    /// The plugins.
    pub plugins: Vec<Plugin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    pack: PackSection,
    #[serde(default)]
    dependencies: BTreeMap<String, Dependency>,
    #[serde(default)]
    plugin: Vec<PluginSection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginSection {
    name: String,
    file: String,
    description: Option<String>,
    #[serde(default)]
    fact: Vec<FactSection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FactSection {
    name: String,
    arguments: Vec<String>,
    description: Option<String>,
}

/// Parses an argument of a fact, such as `address: int`.
fn parse_argument(text: &str) -> Result<(String, Type), String> {
    let (name, kind) = text.split_once(':').ok_or_else(|| {
        format!("argument {text:?} needs a name and a type, such as \"address: int\"")
    })?;
    let (name, kind) = (name.trim(), kind.trim());
    if !is_identifier(name) {
        return Err(format!(
            "argument name {name:?} must be lowercase letters, digits, and underscores"
        ));
    }
    let kind = match kind {
        "int" => Type::Int,
        "string" => Type::String,
        other => {
            return Err(format!(
                "unknown type {other} of argument {name}; use int or string"
            ));
        }
    };
    Ok((name.to_string(), kind))
}

/// Returns true if a path inside a pack is relative and stays inside it.
fn is_inside(path: &str) -> bool {
    let path = Path::new(path);
    path.is_relative()
        && path.components().all(
            |component| matches!(component, std::path::Component::Normal(name) if name != ".git"),
        )
}

fn parse_plugins(sections: Vec<PluginSection>) -> Result<Vec<Plugin>, String> {
    let mut plugins: Vec<Plugin> = Vec::new();
    let mut facts: Vec<String> = Vec::new();
    for section in sections {
        if !is_identifier(&section.name) {
            return Err(format!(
                "plugin name {:?} must be lowercase letters, digits, and underscores",
                section.name
            ));
        }
        if plugins.iter().any(|plugin| plugin.name == section.name) {
            return Err(format!("plugin {} is declared twice", section.name));
        }
        if !is_inside(&section.file) || !section.file.ends_with(".wasm") {
            return Err(format!(
                "plugin {} needs a .wasm file inside the pack, such as plugins/{}.wasm",
                section.name, section.name
            ));
        }
        let mut declared = Vec::new();
        for fact in section.fact {
            if !is_identifier(&fact.name) {
                return Err(format!(
                    "fact name {:?} must be lowercase letters, digits, and underscores",
                    fact.name
                ));
            }
            if schema().predicate(&fact.name).is_some() {
                return Err(format!(
                    "fact {} is a predicate of the schema; give the plugin's fact another name",
                    fact.name
                ));
            }
            if facts.contains(&fact.name) {
                return Err(format!("fact {} is declared twice", fact.name));
            }
            facts.push(fact.name.clone());
            let arguments = fact
                .arguments
                .iter()
                .map(|argument| parse_argument(argument))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|message| format!("fact {}: {message}", fact.name))?;
            declared.push(PluginFact {
                name: fact.name,
                arguments,
                description: fact.description,
            });
        }
        plugins.push(Plugin {
            name: section.name,
            file: section.file,
            description: section.description,
            facts: declared,
        });
    }
    Ok(plugins)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackSection {
    name: String,
    version: Version,
    schema: VersionReq,
    #[serde(default)]
    authors: Vec<String>,
    license: Option<String>,
    description: Option<String>,
}

/// Returns true if `name` can name a pack.
pub fn is_pack_name(name: &str) -> bool {
    capibara_facts::is_identifier(name)
}

/// Parses a manifest.
pub fn parse_manifest(text: &str, path: &Path) -> Result<Manifest, PackError> {
    let invalid = |message: String| PackError::Invalid {
        path: path.to_path_buf(),
        message,
    };
    let file: ManifestFile = toml::from_str(text).map_err(|error| invalid(error.to_string()))?;
    if !is_pack_name(&file.pack.name) {
        return Err(invalid(format!(
            "pack name {:?} must be lowercase letters, digits, and underscores, starting with a letter",
            file.pack.name
        )));
    }
    for (name, dependency) in &file.dependencies {
        if dependency.git.is_some() && dependency.path.is_some() {
            return Err(invalid(format!(
                "dependency {name} can't have both git and path"
            )));
        }
        if !is_pack_name(name) {
            return Err(invalid(format!("dependency {name:?} isn't a pack name")));
        }
        if let Some(url) = &dependency.git
            && (url.is_empty()
                || url.starts_with('-')
                || url.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(invalid(format!(
                "dependency {name} has the bad git URL {url:?}"
            )));
        }
    }
    let plugins = parse_plugins(file.plugin).map_err(invalid)?;
    Ok(Manifest {
        name: file.pack.name,
        version: file.pack.version,
        schema: file.pack.schema,
        authors: file.pack.authors,
        license: file.pack.license,
        description: file.pack.description,
        dependencies: file.dependencies,
        plugins,
    })
}

/// A pack read from a directory.
#[derive(Clone, Debug)]
pub struct Pack {
    /// The directory.
    pub root: PathBuf,
    /// The manifest.
    pub manifest: Manifest,
    /// The rule files, by path relative to the pack, sorted.
    pub files: Vec<(String, String)>,
    /// The signature files of library functions, by path relative to the
    /// pack, sorted.
    pub signatures: Vec<(String, String)>,
    /// The WebAssembly modules of the plugins, in the order of the
    /// manifest.
    pub modules: Vec<Vec<u8>>,
}

/// The largest WebAssembly module that a plugin may have.
pub const MAX_MODULE_SIZE: u64 = 64 << 20;

impl Pack {
    /// Returns the pack's rules for compilation. File names include the
    /// pack's directory, so that messages point at the files.
    pub fn source(&self) -> PackSource {
        PackSource {
            name: self.manifest.name.clone(),
            files: self
                .files
                .iter()
                .map(|(path, text)| (self.root.join(path).display().to_string(), text.clone()))
                .collect(),
            facts: self
                .manifest
                .plugins
                .iter()
                .flat_map(|plugin| plugin.facts.iter())
                .map(|fact| {
                    (
                        fact.name.clone(),
                        fact.arguments.iter().map(|(_, kind)| *kind).collect(),
                    )
                })
                .collect(),
        }
    }

    /// Returns true if the pack works with a fact schema version.
    pub fn supports_schema(&self, version: &str) -> bool {
        Version::parse(version).is_ok_and(|version| self.manifest.schema.matches(&version))
    }
}

fn read(path: &Path) -> Result<String, PackError> {
    std::fs::read_to_string(path).map_err(|source| PackError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Reads the pack in a directory: its manifest and every `.rule` file under
/// `rules/`.
pub fn load_pack(root: &Path) -> Result<Pack, PackError> {
    let manifest_path = root.join("pack.toml");
    let manifest = parse_manifest(&read(&manifest_path)?, &manifest_path)?;
    let files = read_tree(root, "rules", "rule")?;
    let signatures = read_tree(root, "signatures", "sig")?;
    let mut modules = Vec::new();
    for plugin in &manifest.plugins {
        let path = root.join(&plugin.file);
        let size = std::fs::metadata(&path)
            .map_err(|source| PackError::Io {
                path: path.clone(),
                source,
            })?
            .len();
        if size > MAX_MODULE_SIZE {
            return Err(PackError::Invalid {
                path,
                message: format!(
                    "the module has {size} bytes, more than the {MAX_MODULE_SIZE} that a plugin may have"
                ),
            });
        }
        modules.push(std::fs::read(&path).map_err(|source| PackError::Io { path, source })?);
    }
    Ok(Pack {
        root: root.to_path_buf(),
        manifest,
        files,
        signatures,
        modules,
    })
}

/// Reads the files with an extension under a directory of a pack, by path
/// relative to the pack, sorted. A missing directory has no files.
fn read_tree(
    root: &Path,
    directory: &str,
    extension: &str,
) -> Result<Vec<(String, String)>, PackError> {
    let top = root.join(directory);
    let mut files = Vec::new();
    let mut stack = vec![top.clone()];
    while let Some(directory) = stack.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound && directory == top => {
                break;
            }
            Err(source) => {
                return Err(PackError::Io {
                    path: directory,
                    source,
                });
            }
        };
        for entry in entries {
            let entry = entry.map_err(|source| PackError::Io {
                path: directory.clone(),
                source,
            })?;
            let path = entry.path();
            // Signatures don't cover .git directories, so neither do packs.
            if entry.file_name() == ".git" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|found| found == extension) {
                let relative = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((relative, read(&path)?));
            }
        }
    }
    files.sort();
    Ok(files)
}

/// A test of a pack: a snapshot and the rules that must and must not
/// match it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackTest {
    /// The snapshot, relative to the tests directory.
    pub snapshot: String,
    /// The SHA-256 hash of the sample that the snapshot came from, so that
    /// people who have the sample can make the snapshot again.
    pub sha256: Option<String>,
    /// Rules that must match, by full name.
    #[serde(default)]
    pub expect: Vec<String>,
    /// Rules that must not match, by full name.
    #[serde(default)]
    pub expect_not: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestsFile {
    #[serde(default)]
    test: Vec<PackTest>,
}

/// Reads the tests of a pack from `tests/tests.toml`. A pack without the
/// file has no tests.
pub fn load_tests(pack: &Pack) -> Result<Vec<PackTest>, PackError> {
    let path = pack.root.join("tests/tests.toml");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file: TestsFile = toml::from_str(&read(&path)?).map_err(|error| PackError::Invalid {
        path: path.clone(),
        message: error.to_string(),
    })?;
    Ok(file.test)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifests() {
        let text = r#"
[pack]
name = "example_net"
version = "1.2.0"
schema = "^0.1"
authors = ["example"]
license = "Apache-2.0"

[dependencies]
core = { git = "https://example.com/core.git", version = "^1.0" }
local = { path = "../local" }
shared = { version = "^2.1" }
"#;
        let manifest = parse_manifest(text, Path::new("pack.toml")).unwrap();
        assert_eq!(manifest.name, "example_net");
        assert_eq!(manifest.version, Version::new(1, 2, 0));
        assert!(manifest.schema.matches(&Version::new(0, 1, 3)));
        assert!(!manifest.schema.matches(&Version::new(0, 2, 0)));
        assert_eq!(manifest.dependencies.len(), 3);
        // A dependency without git or path comes from the index.
        assert_eq!(manifest.dependencies["shared"].git, None);
    }

    #[test]
    fn parses_plugins() {
        let text = r#"
[pack]
name = "net"
version = "1.0.0"
schema = "^1.0"

[[plugin]]
name = "config"
file = "plugins/config.wasm"
description = "Decodes the configuration."

[[plugin.fact]]
name = "config_server"
arguments = ["address: int", "host: string"]
description = "A server that the configuration names."
"#;
        let manifest = parse_manifest(text, Path::new("pack.toml")).unwrap();
        assert_eq!(manifest.plugins.len(), 1);
        let fact = &manifest.plugins[0].facts[0];
        assert_eq!(fact.name, "config_server");
        assert_eq!(
            fact.arguments,
            [
                ("address".to_string(), Type::Int),
                ("host".to_string(), Type::String)
            ]
        );
        for (change, expected) in [
            (
                "file = \"plugins/config.wasm\"",
                "file = \"../config.wasm\"",
            ),
            ("address: int", "address: float"),
            ("name = \"config_server\"", "name = \"call_api\""),
            ("name = \"config\"", "name = \"Config\""),
        ] {
            let error = parse_manifest(&text.replace(change, expected), Path::new("pack.toml"))
                .unwrap_err()
                .to_string();
            assert!(!error.is_empty(), "{expected}");
        }
    }

    #[test]
    fn rejects_bad_manifests() {
        for (text, expected) in [
            (
                "[pack]\nname = \"Bad\"\nversion = \"1.0.0\"\nschema = \"^0.1\"\n",
                "pack name",
            ),
            (
                "[pack]\nname = \"a\"\nversion = \"one\"\nschema = \"^0.1\"\n",
                "version",
            ),
            ("[pack]\nname = \"a\"\nversion = \"1.0.0\"\n", "schema"),
            (
                "[pack]\nname = \"a\"\nversion = \"1.0.0\"\nschema = \"^0.1\"\n[dependencies]\nb = { git = \"https://example.com/b.git\", path = \"../b\" }\n",
                "both git and path",
            ),
            (
                "[pack]\nname = \"a\"\nversion = \"1.0.0\"\nschema = \"^0.1\"\ncolor = \"red\"\n",
                "unknown field",
            ),
        ] {
            let error = parse_manifest(text, Path::new("pack.toml"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{text}: {error}");
        }
    }
}
