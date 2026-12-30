//! The `analyze`, `extract`, and `signatures` commands.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use capibara::{
    FactCache, FactKey, Profile as LibraryProfile, Raw, RuleSet, SignatureSet, analyze,
    build_report, load_facts, snapshot_metadata,
};
use capibara_disasm::{Options, recover};
use capibara_facts::write_snapshot;
use capibara_loader::{Arch, Os};
use capibara_rules::{Store, load_pack};
use capibara_sleigh::{Language, Sleigh};

use crate::report::write_report;
use crate::style::{ColorWhen, Line, Page, Status, note, plural, print, warn};
use crate::{
    AnalyzeArgs, ExtractArgs, Profile, RawArch, RawOptions, RawOs, RuleOptions, SignaturesArgs,
};

impl From<Profile> for LibraryProfile {
    fn from(profile: Profile) -> LibraryProfile {
        match profile {
            Profile::Fast => LibraryProfile::Fast,
            Profile::Default => LibraryProfile::Default,
            Profile::Deep => LibraryProfile::Deep,
        }
    }
}

/// Returns the options for raw code from the command line.
pub(crate) fn raw_options(options: RawOptions) -> Option<Raw> {
    options.raw.map(|arch| Raw {
        arch: match arch {
            RawArch::X86 => Arch::X86,
            RawArch::X86_64 => Arch::X86_64,
            RawArch::Aarch64 => Arch::Aarch64,
        },
        base: options.base,
        os: match options.os {
            Some(RawOs::Windows) => Os::Windows,
            Some(RawOs::Linux) => Os::Linux,
            None => Os::Unknown,
        },
    })
}

/// Reads a file to analyze.
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("can't read {}", path.display()))
}

/// Opens the fact cache, unless the command line turns it off.
pub(crate) fn open_cache(no_cache: bool) -> Result<Option<FactCache>> {
    if no_cache {
        return Ok(None);
    }
    FactCache::from_env()
}

/// Opens the store of installed packs in the directory that the command
/// line names, or in the default one.
pub(crate) fn open_store(home: Option<&Path>) -> Result<Store> {
    let root = home
        .map(Path::to_path_buf)
        .or_else(Store::default_root)
        .context(
            "can't tell where packs are installed, because no home directory is known: \
             set CAPIBARA_HOME or pass --home",
        )?;
    Ok(Store::open(root))
}

/// Loads the rules for a command and prints their warnings.
pub(crate) fn load_rules(options: &RuleOptions) -> Result<RuleSet> {
    let store = open_store(options.home.as_deref())?;
    let rules = RuleSet::load(&store, &options.pack, !options.no_installed)?;
    for diagnostic in &rules.warnings {
        note(&crate::pack::describe(diagnostic));
    }
    Ok(rules)
}

/// Shows on a terminal that a file is being analyzed.
pub(crate) fn analyzing() -> Status {
    Status::new("Analyzing; this can take a minute...")
}

/// Writes text to a file, or to standard output.
pub(crate) fn write_output(output: Option<&Path>, text: &str) -> Result<()> {
    match output {
        Some(path) => {
            std::fs::write(path, text).with_context(|| format!("can't write {}", path.display()))
        }
        None => Ok(print(text)?),
    }
}

pub(crate) fn extract_command(args: &ExtractArgs) -> Result<()> {
    let mut packs = Vec::new();
    for directory in &args.pack {
        packs.push(load_pack(directory)?);
    }
    let signatures = SignatureSet::of(&packs)?;
    let data = read_file(&args.file)?;
    let profile = if args.no_normalize {
        LibraryProfile::Fast
    } else {
        LibraryProfile::Default
    };
    let cache = open_cache(args.no_cache)?;
    let raw = raw_options(args.raw);
    let status = analyzing();
    let mut loaded = load_facts(&data, raw, profile, &signatures, cache.as_ref())
        .with_context(|| format!("can't analyze {}", args.file.display()))?;
    drop(status);
    if let Some(error) = &loaded.cache_error {
        warn(error);
    }
    // The snapshot includes the facts of the packs' plugins, so that tests
    // of rules that use them run without the sample.
    let plugins = capibara::Plugins::new(&packs)?;
    if !plugins.is_empty() {
        let image = capibara::load(&data, raw)
            .with_context(|| format!("can't load {}", args.file.display()))?;
        for message in capibara::run_plugins(&plugins, &image, &mut loaded.facts) {
            warn(message);
        }
    }
    let metadata = snapshot_metadata(&capibara::sha256(&data));
    let mut out: Box<dyn Write> = match &args.output {
        Some(path) => Box::new(std::io::BufWriter::new(
            std::fs::File::create(path)
                .with_context(|| format!("can't create {}", path.display()))?,
        )),
        None => Box::new(std::io::BufWriter::new(std::io::stdout().lock())),
    };
    write_snapshot(&loaded.facts, &metadata, &mut out)?;
    out.flush()?;
    Ok(())
}

pub(crate) fn signatures_command(args: &SignaturesArgs) -> Result<()> {
    let data = read_file(&args.file)?;
    let image = capibara_loader::load(&data)
        .with_context(|| format!("can't load {}", args.file.display()))?;
    let language = Language::by_id(image.arch.sleigh_language())
        .with_context(|| format!("no embedded language for {}", image.arch))?;
    let mut sleigh = Sleigh::new(language)?;
    let status = analyzing();
    let program = recover(&image, &mut sleigh, &Options::default());
    drop(status);
    let only = args
        .only
        .as_deref()
        .map(regex::Regex::new)
        .transpose()
        .context("invalid --only pattern")?;
    let mut signatures =
        capibara_facts::make_signatures(&image, &program, &args.library, args.min_size);
    if let Some(only) = &only {
        signatures.retain(|signature| only.is_match(&signature.name));
    }
    if signatures.is_empty() {
        bail!(
            "{} has no named functions of at least {} bytes",
            args.file.display(),
            args.min_size
        );
    }
    let text = capibara_facts::write_signatures(&signatures);
    write_output(args.output.as_deref(), &text)?;
    note(&Line::new().plain(plural(signatures.len(), "signature")));
    Ok(())
}

pub(crate) fn analyze_command(args: &AnalyzeArgs, color: ColorWhen) -> Result<()> {
    let rules = load_rules(&args.rules)?;
    let data = read_file(&args.file)?;
    let raw = raw_options(args.raw);
    let profile = LibraryProfile::from(args.profile);
    // Check the cache's settings before the analysis, which can take
    // minutes.
    let cache = open_cache(args.no_cache)?;
    let status = analyzing();
    let mut analyzed = analyze(&data, raw, &rules.signatures.signatures, profile)
        .with_context(|| format!("can't analyze {}", args.file.display()))?;
    // Queries and explanations of the file can reuse its facts.
    let mut cache_warning = None;
    if let Some(cache) = cache {
        let key = FactKey::new(&data, raw, profile, &rules.signatures);
        if let Err(error) = cache.store(&key, &analyzed.facts) {
            cache_warning = Some(format!(
                "can't store facts in the cache at {}: {error}",
                cache.root().display()
            ));
        }
    }
    // Plugins add their facts after the cache stores the facts of
    // analysis.
    analyzed.run_plugins(&rules);
    let report = build_report(&analyzed, &rules, args.rules.budget, profile)?;
    drop(status);
    if let Some(warning) = cache_warning {
        warn(warning);
    }
    if args.json {
        return write_output(args.output.as_deref(), &report.to_json());
    }
    let file = args.file.display().to_string();
    if let Some(output) = &args.output {
        // A file has colors only if the command line asks for them.
        let mut page = Page::new(color == ColorWhen::Always);
        write_report(&mut page, &file, &report, args.verbose);
        return write_output(Some(output), &page.into_text());
    }
    let mut page = Page::stdout();
    write_report(&mut page, &file, &report, args.verbose);
    page.print()?;
    Ok(())
}
