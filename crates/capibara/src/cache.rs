//! The fact cache: fact databases saved on disk, so that queries and
//! explanations of a file don't analyze it again.
//!
//! Each entry is a fact snapshot whose metadata records its key: the
//! file's SHA-256 hash, the Capibara version and build, the fact schema
//! version, the profile, the options for raw code, and a digest of the
//! signatures of library functions. A change to any of them makes a new
//! entry, so stale facts are never reused. Entries are written to a
//! temporary file and renamed, so a reader never sees half an entry. When
//! the cache grows past its limit, the entries used least recently go
//! first.

use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use capibara_facts::{Facts, Metadata, read_snapshot, schema, write_snapshot};
use sha2::{Digest, Sha256};

use crate::pipeline::{Profile, Raw, analyze};
use crate::rules::{SignatureSet, hex};

/// The most megabytes that the cache holds unless `CAPIBARA_CACHE_MB` says
/// otherwise.
pub const DEFAULT_LIMIT_MB: u64 = 1024;

/// What identifies the facts of a file, besides the Capibara build and the
/// fact schema.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FactKey {
    /// The SHA-256 hash of the file, in lowercase hexadecimal.
    pub sha256: String,
    /// The profile.
    pub profile: Profile,
    /// The options for raw code, if the file is raw code.
    pub raw: Option<Raw>,
    /// The digest of the signatures of library functions.
    pub signatures: String,
}

impl FactKey {
    /// Returns the key of a file's facts.
    pub fn new(
        data: &[u8],
        raw: Option<Raw>,
        profile: Profile,
        signatures: &SignatureSet,
    ) -> FactKey {
        FactKey {
            sha256: sha256(data),
            profile,
            raw,
            signatures: signatures.digest.clone(),
        }
    }
}

/// Returns the SHA-256 hash of data in lowercase hexadecimal.
pub fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Returns the metadata that a snapshot of a file's facts records: the
/// fact schema version, the Capibara version, and the file's hash.
pub fn snapshot_metadata(sha256: &str) -> Metadata {
    let mut metadata = Metadata::default();
    metadata
        .entries
        .insert("schema".into(), schema().version.clone());
    metadata
        .entries
        .insert("capibara".into(), env!("CARGO_PKG_VERSION").into());
    metadata.entries.insert("sha256".into(), sha256.into());
    metadata
}

/// An entry of the cache.
#[derive(Clone, Debug)]
pub struct CacheEntry {
    /// The file that holds it.
    pub path: PathBuf,
    /// Its size in bytes.
    pub bytes: u64,
    /// When it was last written or read.
    pub used: SystemTime,
    /// Its metadata, which records its key.
    pub metadata: Metadata,
}

/// A directory of cached fact databases.
#[derive(Clone, Debug)]
pub struct FactCache {
    root: PathBuf,
    build: String,
    limit: u64,
}

impl FactCache {
    /// Opens a cache in a directory, for a build of Capibara, holding at
    /// most `limit` bytes. Nothing is created until an entry is stored.
    pub fn new(root: PathBuf, build: String, limit: u64) -> FactCache {
        FactCache { root, build, limit }
    }

    /// Opens the cache that the environment chooses: in the directory of
    /// [`FactCache::default_root`], for the running build, and holding at
    /// most `CAPIBARA_CACHE_MB` megabytes, 1,024 by default. Returns None
    /// when `CAPIBARA_CACHE_MB` is 0, which turns the cache off.
    pub fn from_env() -> Result<Option<FactCache>> {
        let megabytes = match std::env::var("CAPIBARA_CACHE_MB") {
            Ok(text) => text.trim().parse::<u64>().with_context(|| {
                format!("CAPIBARA_CACHE_MB must be a number of megabytes, not {text:?}")
            })?,
            Err(std::env::VarError::NotPresent) => DEFAULT_LIMIT_MB,
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("CAPIBARA_CACHE_MB must be a number of megabytes")
            }
        };
        if megabytes == 0 {
            return Ok(None);
        }
        Ok(Some(FactCache::new(
            FactCache::default_root(),
            FactCache::build_id(),
            megabytes.saturating_mul(1 << 20),
        )))
    }

    /// Returns the default directory of the cache: `CAPIBARA_CACHE` if it
    /// is set, and otherwise the system's directory for caches.
    ///
    /// Empty variables count as unset, and so does a relative
    /// `XDG_CACHE_HOME`, as the XDG specification says. Without a home
    /// directory, the cache is in the system's temporary directory.
    pub fn default_root() -> PathBuf {
        let variable = |name: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        if let Some(root) = variable("CAPIBARA_CACHE") {
            return root;
        }
        if cfg!(windows) {
            if let Some(local) = variable("LOCALAPPDATA") {
                return local.join("capibara").join("cache");
            }
        } else if let Some(cache) = variable("XDG_CACHE_HOME").filter(|path| path.is_absolute()) {
            return cache.join("capibara");
        }
        let Some(home) = variable("HOME") else {
            return std::env::temp_dir().join("capibara-cache");
        };
        if cfg!(target_os = "macos") {
            home.join("Library/Caches/capibara")
        } else {
            home.join(".cache/capibara")
        }
    }

    /// Returns an identifier of the running build: the Capibara version,
    /// and the size and time of the running program, so that a rebuilt
    /// program doesn't reuse the facts of an older build of the same
    /// version.
    pub fn build_id() -> String {
        let version = env!("CARGO_PKG_VERSION");
        let program = std::env::current_exe().and_then(fs::metadata);
        match program {
            Ok(metadata) => {
                let modified = metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .map_or(0, |since| since.as_nanos());
                format!("{version} {} {modified}", metadata.len())
            }
            Err(_) => version.to_string(),
        }
    }

    /// Returns the cache's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the most bytes that the cache holds.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Returns the metadata that an entry for a key records.
    fn metadata(&self, key: &FactKey) -> Metadata {
        let mut metadata = snapshot_metadata(&key.sha256);
        let entries = &mut metadata.entries;
        entries.insert("build".into(), self.build.clone());
        entries.insert("profile".into(), key.profile.name().into());
        entries.insert(
            "raw".into(),
            key.raw.map_or_else(|| "no".into(), |raw| raw.to_string()),
        );
        entries.insert("signatures".into(), key.signatures.clone());
        metadata
    }

    /// Returns the directory of the entries.
    fn facts_directory(&self) -> PathBuf {
        self.root.join("facts")
    }

    /// Returns the file of the entry for a key, or None if the key's hash
    /// isn't 64 hexadecimal digits, which a path must never be built from.
    fn path(&self, key: &FactKey) -> Option<PathBuf> {
        if !is_sha256(&key.sha256) {
            return None;
        }
        let mut hasher = Sha256::new();
        for (name, value) in &self.metadata(key).entries {
            hasher.update(format!("{name}: {value}\n"));
        }
        let digest = hex(&hasher.finalize());
        Some(self.facts_directory().join(&key.sha256[..2]).join(format!(
            "{}-{}.cfacts",
            key.sha256,
            &digest[..16]
        )))
    }

    /// Returns the facts for a key, if the cache has them. An entry that
    /// can't be read is removed.
    pub fn load(&self, key: &FactKey) -> Option<Facts> {
        let path = self.path(key)?;
        let file = fs::File::open(&path).ok()?;
        let (facts, metadata) = match read_snapshot(&mut BufReader::new(&file)) {
            Ok(read) => read,
            Err(_) => {
                let _ = fs::remove_file(&path);
                return None;
            }
        };
        if metadata != self.metadata(key) {
            return None;
        }
        // Reading counts as use for choosing what to remove first.
        drop(file);
        if let Ok(file) = fs::File::options().write(true).open(&path) {
            let _ = file.set_modified(SystemTime::now());
        }
        Some(facts)
    }

    /// Stores the facts for a key, then removes the entries used least
    /// recently while the cache holds more than its limit. Returns false if
    /// the facts alone are larger than the limit, and so weren't stored.
    pub fn store(&self, key: &FactKey, facts: &Facts) -> io::Result<bool> {
        let path = self.path(key).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the file's hash isn't 64 hexadecimal digits",
            )
        })?;
        let directory = path.parent().expect("entries are in a directory");
        fs::create_dir_all(directory)?;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos());
        let temporary = path.with_extension(format!("tmp-{}-{nanos}", std::process::id()));
        let written = (|| {
            let mut out = BufWriter::new(fs::File::create(&temporary)?);
            write_snapshot(facts, &self.metadata(key), &mut out)?;
            out.into_inner()
                .map_err(io::IntoInnerError::into_error)?
                .sync_all()?;
            Ok::<u64, io::Error>(fs::metadata(&temporary)?.len())
        })();
        let bytes = match written {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
        };
        if bytes > self.limit {
            fs::remove_file(&temporary)?;
            return Ok(false);
        }
        fs::rename(&temporary, &path)?;
        self.remove_stale(key, &path)?;
        self.trim(&path)?;
        Ok(true)
    }

    /// Removes the entries for the same file that other builds of the same
    /// version stored, which no build of this version can use: a rebuilt
    /// program has a new build identifier. Entries of other versions stay,
    /// since another installed version may use them.
    fn remove_stale(&self, key: &FactKey, keep: &Path) -> io::Result<()> {
        let Some(directory) = keep.parent() else {
            return Ok(());
        };
        let prefix = format!("{}-", key.sha256);
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if path == keep
                || !name.starts_with(&prefix)
                || !name.ends_with(".cfacts")
                || !entry.file_type()?.is_file()
            {
                continue;
            }
            let Ok(metadata) = read_header(&path) else {
                continue;
            };
            if metadata.get("capibara") == Some(env!("CARGO_PKG_VERSION"))
                && metadata.get("build") != Some(self.build.as_str())
            {
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }

    /// Removes the entries used least recently, but not `keep`, while the
    /// cache holds more than its limit, and temporary files that writers
    /// left more than an hour ago.
    fn trim(&self, keep: &Path) -> io::Result<()> {
        let mut entries = self.entries()?;
        let mut total: u64 = entries.iter().map(|entry| entry.bytes).sum();
        entries.sort_by_key(|entry| entry.used);
        for entry in entries {
            if total <= self.limit {
                break;
            }
            if entry.path == keep {
                continue;
            }
            match fs::remove_file(&entry.path) {
                Ok(()) => total -= entry.bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => total -= entry.bytes,
                Err(error) => return Err(error),
            }
        }
        let hour_ago = SystemTime::now() - Duration::from_secs(3600);
        for path in self.files()? {
            let temporary = path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.starts_with("tmp-"));
            if temporary
                && fs::metadata(&path)
                    .and_then(|metadata| metadata.modified())
                    .is_ok_and(|modified| modified < hour_ago)
            {
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }

    /// Returns the directories of the entries: those in the cache's
    /// directory whose names are two hexadecimal digits, without following
    /// symbolic links.
    fn directories(&self) -> io::Result<Vec<PathBuf>> {
        let mut directories = Vec::new();
        let listing = match fs::read_dir(self.facts_directory()) {
            Ok(listing) => listing,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(directories),
            Err(error) => return Err(error),
        };
        for entry in listing {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().unwrap_or("");
            if entry.file_type()?.is_dir()
                && name.len() == 2
                && name.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                directories.push(entry.path());
            }
        }
        directories.sort();
        Ok(directories)
    }

    /// Returns the files that the cache wrote: entries and temporary files,
    /// as regular files in the entries' directories, without following
    /// symbolic links.
    fn files(&self) -> io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for directory in self.directories()? {
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_str().unwrap_or("");
                let ours = name.ends_with(".cfacts") || name.contains(".tmp-");
                if ours && entry.file_type()?.is_file() {
                    files.push(entry.path());
                }
            }
        }
        files.sort();
        Ok(files)
    }

    /// Lists the entries, with the metadata that records their keys.
    pub fn entries(&self) -> io::Result<Vec<CacheEntry>> {
        let mut entries = Vec::new();
        for path in self.files()? {
            if path.extension().and_then(|extension| extension.to_str()) != Some("cfacts") {
                continue;
            }
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            entries.push(CacheEntry {
                bytes: metadata.len(),
                used: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                metadata: read_header(&path).unwrap_or_default(),
                path,
            });
        }
        Ok(entries)
    }

    /// Removes every entry. Returns the number of entries and the bytes
    /// that they held.
    ///
    /// Only the files that the cache wrote go, and then the directories
    /// that they leave empty: other files in the cache's directory stay.
    pub fn clear(&self) -> io::Result<(usize, u64)> {
        let entries = self.entries()?;
        let bytes = entries.iter().map(|entry| entry.bytes).sum();
        for path in self.files()? {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        for directory in self.directories()? {
            let _ = fs::remove_dir(directory);
        }
        let _ = fs::remove_dir(self.facts_directory());
        Ok((entries.len(), bytes))
    }
}

/// Returns true if text is a SHA-256 hash in lowercase hexadecimal.
fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Reads the metadata of a snapshot without its facts.
fn read_header(path: &Path) -> io::Result<Metadata> {
    let mut metadata = Metadata::default();
    for line in BufReader::new(fs::File::open(path)?).lines() {
        let line = line?;
        let Some(comment) = line.strip_prefix('#') else {
            break;
        };
        if let Some((key, value)) = comment.split_once(':') {
            metadata
                .entries
                .insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    Ok(metadata)
}

/// The facts of a file, and where they came from.
pub struct LoadedFacts {
    /// The facts.
    pub facts: Facts,
    /// True if they came from the cache, and false if analysis extracted
    /// them.
    pub cached: bool,
    /// Why the cache couldn't store them, if it couldn't. The facts are
    /// still good.
    pub cache_error: Option<String>,
}

/// Runs the plugins of a rule set on a file, or raw code, adding the facts
/// that they add to facts that [`load_facts`] returned. Loads the file's
/// memory image only if there are plugins. Returns their messages and
/// failures.
pub fn add_plugin_facts(
    data: &[u8],
    raw: Option<Raw>,
    rules: &crate::RuleSet,
    facts: &mut Facts,
) -> Result<Vec<String>> {
    if rules.plugins.is_empty() {
        return Ok(Vec::new());
    }
    let image = crate::pipeline::load(data, raw)?;
    Ok(rules.run_plugins(&image, facts))
}

/// Returns the facts of a file, or raw code, under a profile: from the
/// cache if it has them, and otherwise from analysis, which then stores
/// them in the cache. The facts don't include those of plugins, which
/// [`add_plugin_facts`] adds.
pub fn load_facts(
    data: &[u8],
    raw: Option<Raw>,
    profile: Profile,
    signatures: &SignatureSet,
    cache: Option<&FactCache>,
) -> Result<LoadedFacts> {
    let key = FactKey::new(data, raw, profile, signatures);
    if let Some(facts) = cache.and_then(|cache| cache.load(&key)) {
        return Ok(LoadedFacts {
            facts,
            cached: true,
            cache_error: None,
        });
    }
    let analyzed = analyze(data, raw, &signatures.signatures, profile)?;
    let cache_error = cache.and_then(|cache| {
        cache.store(&key, &analyzed.facts).err().map(|error| {
            format!(
                "can't store facts in the cache at {}: {error}",
                cache.root().display()
            )
        })
    });
    Ok(LoadedFacts {
        facts: analyzed.facts,
        cached: false,
        cache_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use capibara_facts::Term;
    use std::collections::BTreeMap;

    /// Collects metadata entries for comparisons.
    fn entries_of(metadata: &Metadata) -> BTreeMap<&str, &str> {
        metadata
            .entries
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect()
    }

    /// A directory for a test, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let path =
                std::env::temp_dir().join(format!("capibara-cache-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            Scratch(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn facts(count: u64) -> Facts {
        let mut facts = Facts::new();
        for function in 0..count {
            facts
                .insert("function", vec![Term::Int(0x1000 + function)])
                .unwrap();
        }
        facts
            .insert_from("api_hashing", "library", vec!["kernel32.dll".into()])
            .unwrap();
        facts
    }

    fn key(byte: u8, profile: Profile) -> FactKey {
        FactKey::new(&[byte], None, profile, &SignatureSet::default())
    }

    #[test]
    fn stores_and_loads_facts_by_key() {
        let scratch = Scratch::new("keys");
        let cache = FactCache::new(scratch.0.clone(), "test 1".into(), 1 << 20);
        let (first, fast) = (key(1, Profile::Default), key(1, Profile::Fast));
        assert!(cache.load(&first).is_none());
        assert!(cache.store(&first, &facts(3)).unwrap());
        let loaded = cache.load(&first).unwrap();
        assert_eq!(loaded.len(), 4);
        assert_eq!(
            loaded.source_of("library", &["kernel32.dll".into()]),
            Some("api_hashing")
        );
        // Another profile, file, build, or set of signatures misses.
        assert!(cache.load(&fast).is_none());
        assert!(cache.load(&key(2, Profile::Default)).is_none());
        let rebuilt = FactCache::new(scratch.0.clone(), "test 2".into(), 1 << 20);
        assert!(rebuilt.load(&first).is_none());
        // The entry of a rebuilt program replaces the old build's.
        rebuilt.store(&first, &facts(3)).unwrap();
        assert!(rebuilt.load(&first).is_some());
        assert!(cache.load(&first).is_none());
        assert_eq!(rebuilt.entries().unwrap().len(), 1);
        cache.store(&first, &facts(3)).unwrap();
        let signed = FactKey {
            signatures: "other".into(),
            ..first.clone()
        };
        assert!(cache.load(&signed).is_none());
        let raw = FactKey {
            raw: Some(Raw {
                arch: capibara_loader::Arch::X86,
                base: 0,
                os: capibara_loader::Os::Unknown,
            }),
            ..first.clone()
        };
        assert!(cache.load(&raw).is_none());

        let entries = cache.entries().unwrap();
        assert_eq!(entries.len(), 1);
        let metadata = entries_of(&entries[0].metadata);
        assert_eq!(metadata["sha256"], first.sha256);
        assert_eq!(metadata["profile"], "default");
        assert_eq!(metadata["build"], "test 1");
        assert_eq!(metadata["raw"], "no");
        assert_eq!(metadata["schema"], schema().version);

        assert_eq!(cache.clear().unwrap(), (1, entries[0].bytes));
        assert!(cache.load(&first).is_none());
        assert!(cache.entries().unwrap().is_empty());
        // Clearing an empty cache does nothing.
        assert_eq!(cache.clear().unwrap(), (0, 0));
    }

    #[test]
    fn removes_damaged_entries() {
        let scratch = Scratch::new("damaged");
        let cache = FactCache::new(scratch.0.clone(), "test".into(), 1 << 20);
        let first = key(1, Profile::Default);
        cache.store(&first, &facts(2)).unwrap();
        let path = cache.entries().unwrap()[0].path.clone();
        fs::write(&path, "# Capibara fact snapshot\nnot a fact\n").unwrap();
        assert!(cache.load(&first).is_none());
        assert!(!path.exists());
    }

    #[test]
    fn removes_the_entries_used_least_recently() {
        let scratch = Scratch::new("limit");
        let size = {
            let probe = FactCache::new(scratch.0.join("probe"), "test".into(), 1 << 20);
            probe.store(&key(9, Profile::Default), &facts(50)).unwrap();
            probe.entries().unwrap()[0].bytes
        };
        // Room for two entries but not three.
        let cache = FactCache::new(scratch.0.join("cache"), "test".into(), size * 5 / 2);
        let keys: Vec<FactKey> = (1..=3).map(|byte| key(byte, Profile::Default)).collect();
        cache.store(&keys[0], &facts(50)).unwrap();
        cache.store(&keys[1], &facts(50)).unwrap();
        // Make the first entry older than the second, then use it, so the
        // second is the one used least recently.
        let set_used = |key: &FactKey, seconds: u64| {
            let file = fs::File::options()
                .write(true)
                .open(cache.path(key).unwrap())
                .unwrap();
            file.set_modified(SystemTime::now() - Duration::from_secs(seconds))
                .unwrap();
        };
        set_used(&keys[0], 200);
        set_used(&keys[1], 100);
        assert!(cache.load(&keys[0]).is_some());
        cache.store(&keys[2], &facts(50)).unwrap();
        assert!(cache.load(&keys[0]).is_some());
        assert!(cache.load(&keys[1]).is_none());
        assert!(cache.load(&keys[2]).is_some());
        // Facts larger than the limit aren't stored.
        let tiny = FactCache::new(scratch.0.join("tiny"), "test".into(), 10);
        assert!(!tiny.store(&keys[0], &facts(50)).unwrap());
        assert!(tiny.entries().unwrap().is_empty());
    }

    #[test]
    fn clear_removes_only_the_files_of_the_cache() {
        let scratch = Scratch::new("clear");
        let cache = FactCache::new(scratch.0.clone(), "test".into(), 1 << 20);
        cache.store(&key(1, Profile::Default), &facts(2)).unwrap();
        // Files that the cache didn't write stay, in its directory and in
        // the directories of its entries.
        let entry = cache.entries().unwrap()[0].path.clone();
        let directory = entry.parent().unwrap().to_path_buf();
        fs::write(directory.join("notes.txt"), "mine").unwrap();
        fs::create_dir_all(scratch.0.join("facts/other")).unwrap();
        fs::write(scratch.0.join("facts/other/data.cfacts"), "mine").unwrap();
        #[cfg(unix)]
        {
            // A link to a directory outside the cache isn't followed.
            let outside = scratch.0.join("outside");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("kept.cfacts"), "mine").unwrap();
            std::os::unix::fs::symlink(&outside, scratch.0.join("facts/ab")).unwrap();
        }
        assert_eq!(cache.clear().unwrap().0, 1);
        assert!(!entry.exists());
        assert!(directory.join("notes.txt").exists());
        assert!(scratch.0.join("facts/other/data.cfacts").exists());
        #[cfg(unix)]
        assert!(scratch.0.join("outside/kept.cfacts").exists());
    }

    #[test]
    fn keys_must_hold_a_hash() {
        let scratch = Scratch::new("keys-hash");
        let cache = FactCache::new(scratch.0.clone(), "test".into(), 1 << 20);
        let bad = FactKey {
            sha256: "../../escape".into(),
            ..key(1, Profile::Default)
        };
        assert!(cache.store(&bad, &facts(1)).is_err());
        assert!(cache.load(&bad).is_none());
        assert!(!scratch.0.exists() || cache.entries().unwrap().is_empty());
    }
}
