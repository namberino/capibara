//! Installed packs and the lock file.
//!
//! Packs are installed into a directory of packs, by name, and a lock file
//! records the exact version, source, Git commit, digest, and signer of
//! each one, so that results can be reproduced and changes noticed. Packs
//! come from Git repositories, whose tags name versions, from local
//! directories, or by name from the shared index. Installation runs the
//! `git` command; analysis never touches the network.
//!
//! The store's directory holds:
//!
//! ```text
//! config.toml     the index to use, and whether packs must be signed
//! trusted-keys    the keys trusted to sign packs
//! packs.lock      the installed packs
//! packs/          the installed packs, by name
//! index/          a copy of the index
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::index::{DEFAULT_INDEX, Index, IndexEntry};
use crate::pack::{Pack, PackError, is_pack_name, load_pack};
use crate::signing::{self, Signer, SigningError, TrustedKeys};

/// An error from installing or finding packs.
#[derive(Debug, Error)]
pub enum StoreError {
    /// A pack is invalid.
    #[error(transparent)]
    Pack(#[from] PackError),
    /// A signature or a digest is invalid.
    #[error(transparent)]
    Signing(#[from] SigningError),
    /// A file operation failed.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// Git failed.
    #[error("git {command} failed: {message}")]
    Git {
        /// The git command.
        command: String,
        /// Git's error output.
        message: String,
    },
    /// Something else is wrong.
    #[error("{0}")]
    Other(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// An installed pack, as the lock file records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEntry {
    /// The pack name.
    pub name: String,
    /// The installed version.
    pub version: String,
    /// Where the pack came from: a Git URL, or a local directory.
    pub source: String,
    /// True if the source is a Git repository.
    pub git: bool,
    /// The versions that `pack update` may move to.
    pub requirement: String,
    /// The Git commit, for packs from Git.
    pub commit: Option<String>,
    /// The digest of the installed files, as `sha256:` and hexadecimal.
    pub digest: Option<String>,
    /// The key that signed the pack, in OpenSSH's format, for signed
    /// packs.
    pub signer: Option<String>,
}

/// What a pack's signature says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The pack has no signature.
    Unsigned,
    /// A key that the user trusts signed the pack: a key of the trusted
    /// keys, a key that the index lists for the pack, or the key that
    /// signed the installed version. Holds the key's fingerprint.
    Trusted(String),
    /// A key that the user doesn't trust signed the pack. Holds the key's
    /// fingerprint.
    Untrusted(String),
}

/// A pack that `add` or `update` installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    /// The lock entry.
    pub entry: LockEntry,
    /// What its signature says.
    pub signature: SignatureStatus,
}

/// How installation treats signatures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Refuse packs that a trusted key didn't sign. The configuration can
    /// also ask for this.
    pub require_signature: bool,
}

/// The configuration of a store, from `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The URL of the index's Git repository.
    #[serde(default = "default_index")]
    pub index: String,
    /// Refuse packs that a trusted key didn't sign.
    #[serde(default)]
    pub require_signatures: bool,
}

fn default_index() -> String {
    DEFAULT_INDEX.to_string()
}

impl Default for Config {
    fn default() -> Config {
        Config {
            index: default_index(),
            require_signatures: false,
        }
    }
}

/// What `verify_installed` found for an installed pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The lock entry.
    pub entry: LockEntry,
    /// What its signature says, or what is wrong with the pack.
    pub result: Result<SignatureStatus, String>,
}

/// The state of one installation: what is trusted, and the index if it
/// was needed.
struct Session {
    trusted: TrustedKeys,
    require_signature: bool,
    index: Option<Index>,
}

#[derive(Default, Serialize, Deserialize)]
struct LockFile {
    #[serde(default)]
    pack: Vec<LockEntry>,
}

/// The directory of installed packs.
#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// Opens the store in a directory, which needn't exist yet.
    pub fn open(root: impl Into<PathBuf>) -> Store {
        Store { root: root.into() }
    }

    /// Returns the default directory: `CAPIBARA_HOME`, or `capibara` under
    /// `%LOCALAPPDATA%` on Windows or under `XDG_DATA_HOME` elsewhere, or
    /// `~/.local/share/capibara`.
    pub fn default_root() -> PathBuf {
        if let Some(home) = std::env::var_os("CAPIBARA_HOME") {
            return PathBuf::from(home);
        }
        if cfg!(windows) {
            if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                return PathBuf::from(local).join("capibara");
            }
        } else if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(data).join("capibara");
        }
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
        home.join(".local/share/capibara")
    }

    /// Returns the store's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn packs(&self) -> PathBuf {
        self.root.join("packs")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("packs.lock")
    }

    /// Returns the path of the file of trusted keys.
    pub fn trusted_keys_path(&self) -> PathBuf {
        self.root.join("trusted-keys")
    }

    /// Returns the keys trusted to sign packs.
    pub fn trusted_keys(&self) -> Result<TrustedKeys, StoreError> {
        Ok(TrustedKeys::load(&self.trusted_keys_path())?)
    }

    /// Returns the configuration, from `config.toml`, or the defaults.
    pub fn config(&self) -> Result<Config, StoreError> {
        let path = self.root.join("config.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text)
                .map_err(|error| StoreError::Other(format!("{}: {error}", path.display()))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(error) => Err(io(&path)(error)),
        }
    }

    /// Returns the directory of the copy of the index.
    pub fn index_dir(&self) -> PathBuf {
        self.root.join("index")
    }

    /// Returns the copy of the index, without the entries that are
    /// invalid.
    pub fn index(&self) -> Result<Index, StoreError> {
        let directory = self.index_dir();
        if !directory.join("index.toml").exists() {
            return Err(StoreError::Other(
                "there is no copy of the index; get one with capibara index update".into(),
            ));
        }
        Index::load(&directory)
            .map(|(index, _)| index)
            .map_err(StoreError::Other)
    }

    /// Replaces the copy of the index with the newest version of the
    /// index that the configuration names. Returns the index and the
    /// problems of its invalid entries.
    pub fn update_index(&self) -> Result<(Index, Vec<String>), StoreError> {
        let url = self.config()?.index;
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        let staging = self
            .root
            .join(format!(".index-staging-{}", std::process::id()));
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
        }
        check_url(&url)?;
        let result = (|| {
            git(&[
                "clone",
                "--quiet",
                "--depth",
                "1",
                "--",
                &url,
                &staging.display().to_string(),
            ])?;
            let dot_git = staging.join(".git");
            std::fs::remove_dir_all(&dot_git).map_err(io(&dot_git))?;
            // Nothing of the clone is read before it is known to hold only
            // files and directories.
            signing::digest(&staging)?;
            let loaded = Index::load(&staging).map_err(StoreError::Other)?;
            let target = self.index_dir();
            if target.exists() {
                std::fs::remove_dir_all(&target).map_err(io(&target))?;
            }
            std::fs::rename(&staging, &target).map_err(io(&target))?;
            Ok(loaded)
        })();
        if staging.exists() {
            let _ = std::fs::remove_dir_all(&staging);
        }
        result
    }

    /// Returns the lock entries, by name.
    pub fn lock(&self) -> Result<BTreeMap<String, LockEntry>, StoreError> {
        let path = self.lock_path();
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let text = std::fs::read_to_string(&path).map_err(io(&path))?;
        let file: LockFile = toml::from_str(&text)
            .map_err(|error| StoreError::Other(format!("{}: {error}", path.display())))?;
        Ok(file
            .pack
            .into_iter()
            .map(|entry| (entry.name.clone(), entry))
            .collect())
    }

    fn write_lock(&self, entries: &BTreeMap<String, LockEntry>) -> Result<(), StoreError> {
        let file = LockFile {
            pack: entries.values().cloned().collect(),
        };
        let text = format!(
            "# Installed rule packs. Capibara writes this file; don't edit it.\n{}",
            toml::to_string(&file).map_err(|error| StoreError::Other(error.to_string()))?
        );
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        let path = self.lock_path();
        std::fs::write(&path, text).map_err(io(&path))
    }

    /// Returns the installed packs, in the order of the lock file.
    pub fn installed(&self) -> Result<Vec<Pack>, StoreError> {
        self.lock()?
            .keys()
            .map(|name| Ok(load_pack(&self.packs().join(name))?))
            .collect()
    }

    /// Installs a pack and the packs it depends on. `source` is a local
    /// directory, a pack name in the index with an optional `@` and a
    /// version or requirement, such as `core@^1.0`, or a Git URL with the
    /// same, such as `https://example.com/core.git@^1.0`. Checks the
    /// signature of each pack, and refuses a pack whose signature is
    /// invalid, a pack whose key changed to one that the user doesn't
    /// trust, and with `require_signature`, a pack that a trusted key
    /// didn't sign. Returns the packs that changed.
    pub fn add(&self, source: &str, policy: Policy) -> Result<Vec<Installed>, StoreError> {
        let mut session = self.session(policy)?;
        let mut lock = self.lock()?;
        let mut changed = Vec::new();
        self.add_one(source, None, &mut lock, &mut changed, &mut session, 0)?;
        Ok(changed)
    }

    fn session(&self, policy: Policy) -> Result<Session, StoreError> {
        Ok(Session {
            trusted: self.trusted_keys()?,
            require_signature: policy.require_signature || self.config()?.require_signatures,
            index: None,
        })
    }

    /// Finds a pack in the copy of the index.
    fn index_entry(&self, session: &mut Session, name: &str) -> Result<IndexEntry, StoreError> {
        if session.index.is_none() {
            session.index = Some(self.index()?);
        }
        session
            .index
            .as_ref()
            .and_then(|index| index.entries.get(name))
            .cloned()
            .ok_or_else(|| {
                StoreError::Other(format!(
                    "the index has no pack named {name}; search it with capibara index search, or get a newer copy with capibara index update"
                ))
            })
    }

    /// Installs one pack and its dependencies, and writes the lock file
    /// after each, so that it always describes the installed packs.
    /// `expected` is the name that the pack must have, for dependencies.
    fn add_one(
        &self,
        source: &str,
        expected: Option<&str>,
        lock: &mut BTreeMap<String, LockEntry>,
        changed: &mut Vec<Installed>,
        session: &mut Session,
        depth: usize,
    ) -> Result<String, StoreError> {
        if depth > 16 {
            return Err(StoreError::Other(
                "pack dependencies nest too deeply".into(),
            ));
        }
        std::fs::create_dir_all(self.packs()).map_err(io(&self.packs()))?;
        let staging = self.root.join(format!(".staging-{}", std::process::id()));
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
        }
        let local = Path::new(source);
        // A name from the index, whose entry also lists the keys that sign
        // the pack.
        let mut from_index: Option<IndexEntry> = None;
        let mut entry = if local.is_dir() {
            copy_tree(local, &staging)?;
            signing::digest(&staging)?;
            let pack = load_pack(&staging)?;
            let absolute = std::fs::canonicalize(local).map_err(io(local))?;
            LockEntry {
                name: pack.manifest.name.clone(),
                version: pack.manifest.version.to_string(),
                source: absolute.display().to_string(),
                git: false,
                requirement: "*".into(),
                commit: None,
                digest: None,
                signer: None,
            }
        } else {
            let (mut url, requirement) = split_source(source)?;
            if is_pack_name(&url) {
                let found = self.index_entry(session, &url)?;
                url = found.git.clone();
                from_index = Some(found);
            }
            check_url(&url)?;
            let tag = choose_tag(&url, &requirement)?;
            // Check out the files as they were committed, so that they match
            // pack.sig: Git for Windows converts line endings by default.
            git(&[
                "-c",
                "advice.detachedHead=false",
                "-c",
                "core.autocrlf=false",
                "clone",
                "--quiet",
                "--depth",
                "1",
                "--branch",
                &tag.0,
                "--",
                &url,
                &staging.display().to_string(),
            ])?;
            let commit = git(&["-C", &staging.display().to_string(), "rev-parse", "HEAD"])?;
            let dot_git = staging.join(".git");
            std::fs::remove_dir_all(&dot_git).map_err(io(&dot_git))?;
            // Nothing of the clone is read before it is known to hold only
            // files and directories.
            signing::digest(&staging)?;
            let pack = load_pack(&staging)?;
            if pack.manifest.version != tag.1 {
                return Err(StoreError::Other(format!(
                    "tag {} of {url} holds version {} of {}",
                    tag.0, pack.manifest.version, pack.manifest.name
                )));
            }
            if let Some(found) = &from_index
                && found.name != pack.manifest.name
            {
                return Err(StoreError::Other(format!(
                    "the index says that {url} holds {}, but it holds {}",
                    found.name, pack.manifest.name
                )));
            }
            LockEntry {
                name: pack.manifest.name.clone(),
                version: pack.manifest.version.to_string(),
                source: url,
                git: true,
                requirement: requirement.to_string(),
                commit: Some(commit.trim().to_string()),
                digest: None,
                signer: None,
            }
        };
        let pack = load_pack(&staging)?;
        let name = entry.name.clone();
        if let Some(expected) = expected
            && expected != name
        {
            return Err(StoreError::Other(format!(
                "a pack depends on {expected}, but {source} holds {name}"
            )));
        }
        let digest = signing::digest(&staging)?;
        let signer = signing::verify(&staging)
            .map_err(|error| StoreError::Other(format!("{name} {}: {error}", entry.version)))?;
        let index_keys = from_index
            .as_ref()
            .map(IndexEntry::public_keys)
            .unwrap_or_default();
        let signature = self.judge(
            &name,
            &entry.version,
            signer.as_ref(),
            lock.get(&name),
            &index_keys,
            session,
        )?;
        entry.digest = Some(digest.hash);
        entry.signer = signer.as_ref().map(Signer::openssh);

        let target = self.packs().join(&name);
        if target.exists() {
            std::fs::remove_dir_all(&target).map_err(io(&target))?;
        }
        std::fs::rename(&staging, &target).map_err(io(&target))?;
        if lock.get(&name) != Some(&entry) {
            changed.push(Installed {
                entry: entry.clone(),
                signature,
            });
        }
        lock.insert(name.clone(), entry);
        self.write_lock(lock)?;

        // Dependencies.
        for (dependency_name, dependency) in &pack.manifest.dependencies {
            let requirement = dependency.version.clone().unwrap_or(VersionReq::STAR);
            let satisfied = lock.get(dependency_name).is_some_and(|installed| {
                Version::parse(&installed.version)
                    .is_ok_and(|version| requirement.matches(&version))
            });
            if satisfied {
                continue;
            }
            let source = match (&dependency.git, &dependency.path) {
                (Some(url), _) => format!("{url}@{requirement}"),
                (None, Some(path)) if local.is_dir() => local.join(path).display().to_string(),
                (None, Some(_)) => {
                    return Err(StoreError::Other(format!(
                        "{name} depends on {dependency_name} by path, which only works for packs installed from a directory"
                    )));
                }
                (None, None) => format!("{dependency_name}@{requirement}"),
            };
            self.add_one(
                &source,
                Some(dependency_name),
                lock,
                changed,
                session,
                depth + 1,
            )?;
        }
        Ok(name)
    }

    /// Decides whether to accept a pack by its signature.
    fn judge(
        &self,
        name: &str,
        version: &str,
        signer: Option<&Signer>,
        installed: Option<&LockEntry>,
        index_keys: &[ssh_key::PublicKey],
        session: &Session,
    ) -> Result<SignatureStatus, StoreError> {
        let previous = installed.and_then(|entry| entry.signer.as_deref());
        let status = match signer {
            None => SignatureStatus::Unsigned,
            Some(signer) => {
                // The index's keys count only for a pack that isn't signed
                // yet, so that whoever changes an entry of the index can't
                // replace a pack that a key signed with one of their own.
                let trusted = session.trusted.trusts(name, &signer.key)
                    || (previous.is_none()
                        && index_keys
                            .iter()
                            .any(|key| key.key_data() == signer.key.key_data()))
                    || previous == Some(signer.openssh().as_str());
                if trusted {
                    SignatureStatus::Trusted(signer.fingerprint())
                } else {
                    SignatureStatus::Untrusted(signer.fingerprint())
                }
            }
        };
        let described = match &status {
            SignatureStatus::Unsigned => "isn't signed".to_string(),
            SignatureStatus::Trusted(fingerprint) => format!("is signed by {fingerprint}"),
            SignatureStatus::Untrusted(fingerprint) => {
                format!("is signed by {fingerprint}, which you don't trust")
            }
        };
        // A pack whose installed version was signed must stay signed by
        // that key, or by one that the user trusts, so that someone who
        // takes over its repository can't replace its rules unnoticed.
        if let Some(previous) = previous
            && !matches!(status, SignatureStatus::Trusted(_))
        {
            let previous = signing::parse_public_key(previous)
                .map(|key| key.fingerprint(ssh_key::HashAlg::Sha256).to_string())
                .unwrap_or_else(|_| previous.to_string());
            return Err(StoreError::Other(format!(
                "{name} {version} {described}, but the installed version was signed by {previous}; if its author changed keys, trust the new key with capibara pack trust {name} KEY"
            )));
        }
        if session.require_signature && !matches!(status, SignatureStatus::Trusted(_)) {
            return Err(StoreError::Other(format!(
                "{name} {version} {described}, and signatures are required; trust its key with capibara pack trust {name} KEY"
            )));
        }
        Ok(status)
    }

    /// Moves Git packs to the newest versions that their requirements
    /// allow. Returns the packs that changed.
    pub fn update(&self, policy: Policy) -> Result<Vec<Installed>, StoreError> {
        let lock = self.lock()?;
        let mut changed = Vec::new();
        for entry in lock.values().filter(|entry| entry.git) {
            let requirement = VersionReq::parse(&entry.requirement).unwrap_or(VersionReq::STAR);
            let (_, version) = choose_tag(&entry.source, &requirement)?;
            if version.to_string() != entry.version {
                changed
                    .extend(self.add(&format!("{}@{}", entry.source, entry.requirement), policy)?);
            }
        }
        Ok(changed)
    }

    /// Checks the installed packs: that their files are the ones that
    /// were installed, and that their signatures match them.
    pub fn verify_installed(&self) -> Result<Vec<Verified>, StoreError> {
        let trusted = self.trusted_keys()?;
        let mut found = Vec::new();
        for entry in self.lock()?.into_values() {
            let directory = self.packs().join(&entry.name);
            let result = (|| {
                let digest = signing::digest(&directory).map_err(|error| error.to_string())?;
                if entry
                    .digest
                    .as_ref()
                    .is_some_and(|known| *known != digest.hash)
                {
                    return Err("its files changed after it was installed".to_string());
                }
                let signer = signing::verify(&directory).map_err(|error| error.to_string())?;
                Ok(match signer {
                    None if entry.signer.is_some() => {
                        return Err(
                            "its signature is missing, but it was signed when it was installed"
                                .to_string(),
                        );
                    }
                    None => SignatureStatus::Unsigned,
                    Some(signer)
                        if trusted.trusts(&entry.name, &signer.key)
                            || entry.signer.as_deref() == Some(signer.openssh().as_str()) =>
                    {
                        SignatureStatus::Trusted(signer.fingerprint())
                    }
                    Some(signer) => SignatureStatus::Untrusted(signer.fingerprint()),
                })
            })();
            found.push(Verified { entry, result });
        }
        Ok(found)
    }

    /// Finds the packs that a pack depends on: from paths next to it, or
    /// from the installed packs.
    pub fn dependencies(&self, pack: &Pack) -> Result<Vec<Pack>, StoreError> {
        let mut found: Vec<Pack> = Vec::new();
        let mut work = vec![pack.clone()];
        let installed = self.installed().unwrap_or_default();
        while let Some(current) = work.pop() {
            for (name, dependency) in &current.manifest.dependencies {
                if found.iter().any(|known| &known.manifest.name == name)
                    || name == &pack.manifest.name
                {
                    continue;
                }
                let dependency_pack = match &dependency.path {
                    Some(path) => load_pack(&current.root.join(path))?,
                    None => installed
                        .iter()
                        .find(|candidate| &candidate.manifest.name == name)
                        .cloned()
                        .ok_or_else(|| {
                            StoreError::Other(format!(
                                "{} needs pack {name}; install it with capibara pack add",
                                current.manifest.name
                            ))
                        })?,
                };
                if let Some(requirement) = &dependency.version
                    && !requirement.matches(&dependency_pack.manifest.version)
                {
                    return Err(StoreError::Other(format!(
                        "{} needs {name} {requirement}, but {} is available",
                        current.manifest.name, dependency_pack.manifest.version
                    )));
                }
                work.push(dependency_pack.clone());
                found.push(dependency_pack);
            }
        }
        Ok(found)
    }
}

/// Checks a Git URL before it goes to git: it can't start with `-`, which
/// git would read as an option, or contain whitespace or control
/// characters.
fn check_url(url: &str) -> Result<(), StoreError> {
    if url.is_empty()
        || url.starts_with('-')
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(StoreError::Other(format!(
            "{url:?} isn't a URL of a Git repository"
        )));
    }
    Ok(())
}

/// Splits a Git source into the URL and the version requirement. A version
/// such as `1.2.0` means exactly that version.
fn split_source(source: &str) -> Result<(String, VersionReq), StoreError> {
    if let Some((url, version)) = source.rsplit_once('@')
        && !version.contains('/')
        && !version.contains(':')
        && !url.is_empty()
    {
        let requirement = match Version::parse(version) {
            Ok(exact) => VersionReq::parse(&format!("={exact}")),
            Err(_) => VersionReq::parse(version),
        }
        .map_err(|error| StoreError::Other(format!("bad version {version:?}: {error}")))?;
        return Ok((url.to_string(), requirement));
    }
    Ok((source.to_string(), VersionReq::STAR))
}

/// Returns the tag of the newest version of a repository that meets the
/// requirement. Tags name versions, with or without a leading `v`.
fn choose_tag(url: &str, requirement: &VersionReq) -> Result<(String, Version), StoreError> {
    check_url(url)?;
    let output = git(&["ls-remote", "--tags", "--refs", "--", url])?;
    let mut best: Option<(String, Version)> = None;
    for line in output.lines() {
        let Some(tag) = line
            .split('\t')
            .nth(1)
            .and_then(|reference| reference.strip_prefix("refs/tags/"))
        else {
            continue;
        };
        let Ok(version) = Version::parse(tag.strip_prefix('v').unwrap_or(tag)) else {
            continue;
        };
        if requirement.matches(&version) && best.as_ref().is_none_or(|(_, known)| version > *known)
        {
            best = Some((tag.to_string(), version));
        }
    }
    best.ok_or_else(|| {
        StoreError::Other(format!(
            "{url} has no version tag that matches {requirement}"
        ))
    })
}

/// Runs git and returns its output.
fn git(arguments: &[&str]) -> Result<String, StoreError> {
    let output = Command::new("git")
        .args(arguments)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|error| StoreError::Git {
            command: arguments.join(" "),
            message: error.to_string(),
        })?;
    if !output.status.success() {
        return Err(StoreError::Git {
            command: arguments.join(" "),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Copies a directory, without `.git` directories. Fails on symbolic
/// links and special files, which a pack can't contain.
fn copy_tree(from: &Path, to: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(to).map_err(io(to))?;
    for entry in std::fs::read_dir(from).map_err(io(from))? {
        let entry = entry.map_err(io(from))?;
        let path = entry.path();
        let target = to.join(entry.file_name());
        if entry.file_name() == ".git" {
            continue;
        }
        let kind = entry.file_type().map_err(io(&path))?;
        if kind.is_dir() {
            copy_tree(&path, &target)?;
        } else if kind.is_file() {
            std::fs::copy(&path, &target).map_err(io(&path))?;
        } else {
            return Err(StoreError::Other(format!(
                "{}: a pack can't contain symbolic links or special files",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_sources() {
        let (url, requirement) = split_source("https://example.com/core.git@^1.2").unwrap();
        assert_eq!(url, "https://example.com/core.git");
        assert!(requirement.matches(&Version::new(1, 3, 0)));
        let (_, exact) = split_source("https://example.com/core.git@1.2.0").unwrap();
        assert!(exact.matches(&Version::new(1, 2, 0)));
        assert!(!exact.matches(&Version::new(1, 2, 1)));
        let (url, any) = split_source("git@example.com:team/core.git").unwrap();
        assert_eq!(url, "git@example.com:team/core.git");
        assert_eq!(any, VersionReq::STAR);
        assert!(split_source("https://example.com/core.git@one").is_err());
    }
}
