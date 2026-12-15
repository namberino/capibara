//! The rule packs that an analysis uses: their rules, compiled, and the
//! signatures of library functions that they ship.

use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use capibara_facts::Facts;
use capibara_facts::{Signatures, parse_signatures, schema};
use capibara_loader::Image;
use capibara_plugins::Plugins;
use capibara_rules::{Compiled, Diagnostic, Pack, Severity, Store, compile, load_pack};
use sha2::{Digest, Sha256};

/// The signatures of library functions that a set of packs ships.
#[derive(Clone, Debug, Default)]
pub struct SignatureSet {
    /// The signatures.
    pub signatures: Signatures,
    /// A digest of the signature files, which keys of the fact cache
    /// include, because signatures decide which functions the facts call
    /// library functions.
    pub digest: String,
}

impl SignatureSet {
    /// Returns the signatures that packs ship.
    pub fn of(packs: &[Pack]) -> Result<SignatureSet> {
        let mut signatures = Signatures::new();
        let mut texts: Vec<&str> = Vec::new();
        for pack in packs {
            for (file, text) in &pack.signatures {
                let path = pack.root.join(file);
                signatures.extend(parse_signatures(text, &path.display().to_string())?);
                texts.push(text);
            }
        }
        // The set doesn't depend on the order of the files, so neither does
        // the digest.
        texts.sort_unstable();
        texts.dedup();
        let mut hasher = Sha256::new();
        for text in texts {
            hasher.update((text.len() as u64).to_le_bytes());
            hasher.update(text.as_bytes());
        }
        Ok(SignatureSet {
            signatures,
            digest: hex(&hasher.finalize()),
        })
    }
}

/// Writes bytes as lowercase hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The packs of an analysis with their rules compiled.
#[derive(Clone, Debug)]
pub struct RuleSet {
    /// The packs.
    pub packs: Vec<Pack>,
    /// Their rules, compiled.
    pub compiled: Compiled,
    /// The signatures of library functions that they ship.
    pub signatures: SignatureSet,
    /// The warnings of compilation.
    pub warnings: Vec<Diagnostic>,
    /// The packs' plugins, compiled.
    pub plugins: Plugins,
}

impl RuleSet {
    /// Loads the installed packs of a store, unless `installed` is false,
    /// and the packs in `directories` with their dependencies, and
    /// compiles their rules.
    pub fn load(store: &Store, directories: &[PathBuf], installed: bool) -> Result<RuleSet> {
        RuleSet::new(gather_packs(store, directories, installed)?)
    }

    /// Compiles the rules of packs. Fails if they have errors, with the
    /// errors in the message.
    pub fn new(packs: Vec<Pack>) -> Result<RuleSet> {
        let sources: Vec<_> = packs.iter().map(Pack::source).collect();
        let (compiled, diagnostics) = compile(&sources);
        let Some(compiled) = compiled else {
            bail!(errors_message("the rules", &diagnostics));
        };
        let signatures = SignatureSet::of(&packs)?;
        let plugins = Plugins::new(&packs)?;
        Ok(RuleSet {
            packs,
            compiled,
            signatures,
            warnings: diagnostics,
            plugins,
        })
    }

    /// Runs the packs' plugins on a file, adding the facts that they add.
    /// Returns their messages and failures, for the report's warnings.
    pub fn run_plugins(&self, image: &Image, facts: &mut Facts) -> Vec<String> {
        run_plugins(&self.plugins, image, facts)
    }

    /// Returns the sources of the packs' rules, for compiling queries.
    pub fn sources(&self) -> Vec<capibara_rules::PackSource> {
        self.packs.iter().map(Pack::source).collect()
    }
}

/// Runs plugins on a file, adding the facts that they add. Returns their
/// messages and failures.
pub fn run_plugins(plugins: &Plugins, image: &Image, facts: &mut Facts) -> Vec<String> {
    if plugins.is_empty() {
        return Vec::new();
    }
    let mut messages = Vec::new();
    for outcome in plugins.run(image, facts) {
        for message in &outcome.messages {
            messages.push(format!("plugin {}: {message}", outcome.plugin));
        }
        if let Some(failure) = &outcome.failure {
            messages.push(format!(
                "plugin {} failed, so it added no facts: {failure}",
                outcome.plugin
            ));
        }
    }
    messages
}

/// Describes the errors among diagnostics, one per line after a summary.
pub(crate) fn errors_message(what: &str, diagnostics: &[Diagnostic]) -> String {
    let errors: Vec<&Diagnostic> = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .collect();
    let mut message = format!(
        "{} error{} in {what}:",
        errors.len(),
        if errors.len() == 1 { "" } else { "s" }
    );
    for error in errors {
        let _ = write!(message, "\n{error}");
    }
    message
}

/// Gathers the packs to use: the installed ones unless told otherwise,
/// and the ones in the given directories with their dependencies. A pack
/// in a directory replaces an installed copy.
pub fn gather_packs(store: &Store, directories: &[PathBuf], installed: bool) -> Result<Vec<Pack>> {
    let mut packs: Vec<Pack> = Vec::new();
    if installed {
        packs.extend(
            store
                .installed()
                .context("can't read the installed packs")?,
        );
    }
    for directory in directories {
        let pack = load_pack(directory)?;
        let dependencies = store.dependencies(&pack)?;
        for candidate in dependencies.into_iter().chain([pack]) {
            match packs
                .iter()
                .position(|known| known.manifest.name == candidate.manifest.name)
            {
                Some(index) => packs[index] = candidate,
                None => packs.push(candidate),
            }
        }
    }
    let version = &schema().version;
    for pack in &packs {
        if !pack.supports_schema(version) {
            bail!(
                "pack {} needs fact schema {}, but this Capibara extracts {version}",
                pack.manifest.name,
                pack.manifest.schema
            );
        }
    }
    Ok(packs)
}
