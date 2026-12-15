//! The `pack` commands.

use std::io::BufReader;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use capibara_facts::{read_snapshot, schema};
use capibara_rules::{
    CapaFile, ComKind, ComNames, Pack, Severity, Store, check_redundancy, compile, is_pack_name,
    load_pack, load_tests, parse_manifest, run,
};

use capibara::{RuleSet, gather_packs};

use crate::{PackArgs, PackCommand};

pub(crate) fn run_command(args: &PackArgs) -> Result<()> {
    let store = Store::open(args.home.clone().unwrap_or_else(Store::default_root));
    match &args.command {
        PackCommand::Add { source } => {
            let changed = store.add(source)?;
            if changed.is_empty() {
                println!("Nothing changed.");
            }
            for entry in changed {
                println!(
                    "Installed {} {} from {}.",
                    entry.name, entry.version, entry.source
                );
            }
        }
        PackCommand::Update => {
            let changed = store.update()?;
            if changed.is_empty() {
                println!("Every pack is at the newest version that its requirement allows.");
            }
            for entry in changed {
                println!("Updated {} to {}.", entry.name, entry.version);
            }
        }
        PackCommand::List => {
            let lock = store.lock()?;
            if lock.is_empty() {
                println!("No packs are installed in {}.", store.root().display());
            }
            for entry in lock.values() {
                let commit = entry
                    .commit
                    .as_ref()
                    .map(|commit| format!(" at {}", &commit[..commit.len().min(12)]))
                    .unwrap_or_default();
                println!(
                    "{} {} from {}{commit}",
                    entry.name, entry.version, entry.source
                );
            }
        }
        PackCommand::Lint {
            directory,
            installed,
            subsumed,
        } => lint(&store, directory, *installed, *subsumed)?,
        PackCommand::Test { directory } => test(&store, directory)?,
        PackCommand::ImportCapa {
            rules,
            output,
            name,
            version,
            com,
        } => import_capa(rules, output, name, version, com.as_deref())?,
    }
    Ok(())
}

/// Returns a pack and the packs it depends on, in an order that the
/// compiler accepts.
fn pack_with_dependencies(store: &Store, directory: &Path) -> Result<(Pack, Vec<Pack>)> {
    let pack = load_pack(directory)?;
    let packs = gather_packs(store, &[directory.to_path_buf()], false)?;
    Ok((pack, packs))
}

fn lint(store: &Store, directory: &Path, installed: bool, subsumed: bool) -> Result<()> {
    let pack = load_pack(directory)?;
    let packs = gather_packs(store, &[directory.to_path_buf()], installed)?;
    let sources: Vec<_> = packs.iter().map(Pack::source).collect();
    let (compiled, mut diagnostics) = compile(&sources);
    if compiled.is_some() {
        diagnostics.extend(check_redundancy(
            &sources,
            &[pack.manifest.name.as_str()],
            subsumed,
        ));
    }
    // Only the pack's own files are its problems.
    let own: Vec<_> = diagnostics
        .iter()
        .filter(|diagnostic| {
            Path::new(&diagnostic.file).starts_with(&pack.root) || diagnostic.file.is_empty()
        })
        .collect();
    for diagnostic in &own {
        println!("{diagnostic}");
    }
    let count = |severity| {
        own.iter()
            .filter(|diagnostic| diagnostic.severity == severity)
            .count()
    };
    let (errors, warnings, notes) = (
        count(Severity::Error),
        count(Severity::Warning),
        count(Severity::Note),
    );
    let rules = compiled.as_ref().map_or(0, |compiled| {
        compiled
            .rules
            .iter()
            .filter(|rule| rule.pack == pack.manifest.name)
            .count()
    });
    if errors > 0 || compiled.is_none() {
        bail!(
            "{} has {} and {}",
            pack.manifest.name,
            plural(errors, "error"),
            plural(warnings, "warning")
        );
    }
    let notes = if notes > 0 {
        format!(", {}", plural(notes, "note"))
    } else {
        String::new()
    };
    println!(
        "{} {}: {}, {}{notes}.",
        pack.manifest.name,
        pack.manifest.version,
        plural(rules, "rule"),
        plural(warnings, "warning")
    );
    Ok(())
}

/// Writes a count with a word, in the plural unless the count is one.
fn plural(count: usize, word: &str) -> String {
    if count == 1 {
        format!("1 {word}")
    } else {
        format!("{count} {word}s")
    }
}

fn test(store: &Store, directory: &Path) -> Result<()> {
    let (pack, packs) = pack_with_dependencies(store, directory)?;
    let rules = RuleSet::new(packs)?;
    for warning in &rules.warnings {
        eprintln!("{warning}");
    }
    let compiled = rules.compiled;
    let tests = load_tests(&pack)?;
    if tests.is_empty() {
        println!("{} has no tests.", pack.manifest.name);
        return Ok(());
    }
    let mut failures = 0;
    for test in &tests {
        let path: PathBuf = pack.root.join("tests").join(&test.snapshot);
        let file =
            std::fs::File::open(&path).with_context(|| format!("can't open {}", path.display()))?;
        let (facts, metadata) = read_snapshot(&mut BufReader::new(file))
            .with_context(|| format!("can't read {}", path.display()))?;
        if let (Some(expected), Some(found)) = (&test.sha256, metadata.get("sha256"))
            && expected != found
        {
            println!(
                "FAIL {}: the snapshot is of {found}, not {expected}",
                test.snapshot
            );
            failures += 1;
            continue;
        }
        let result = run(&compiled, &facts, capibara_rules::DEFAULT_BUDGET)?;
        let matched: std::collections::BTreeSet<&str> = result
            .matches
            .iter()
            .map(|found| compiled.rules[found.rule].name.as_str())
            .collect();
        // A test fails if it names a rule that doesn't exist, which is
        // usually a typo that would make an expect_not pass by accident.
        let mut problems: Vec<String> = test
            .expect
            .iter()
            .chain(&test.expect_not)
            .filter(|rule| {
                !compiled
                    .rules
                    .iter()
                    .any(|candidate| &candidate.name == *rule)
            })
            .map(|rule| format!("no rule is named {rule}"))
            .collect();
        problems.extend(
            test.expect
                .iter()
                .filter(|rule| !matched.contains(rule.as_str()))
                .map(|rule| format!("{rule} didn't match")),
        );
        problems.extend(
            test.expect_not
                .iter()
                .filter(|rule| matched.contains(rule.as_str()))
                .map(|rule| format!("{rule} matched")),
        );
        if problems.is_empty() {
            println!("ok   {}", test.snapshot);
        } else {
            failures += 1;
            for problem in problems {
                println!("FAIL {}: {problem}", test.snapshot);
            }
        }
    }
    if failures > 0 {
        bail!("{failures} of {} tests failed", tests.len());
    }
    println!("{} tests passed.", tests.len());
    Ok(())
}

/// Collects the capa rule files under a directory, skipping hidden
/// directories such as .git and .github.
fn capa_files(root: &Path, directory: &Path, files: &mut Vec<CapaFile>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(directory)
        .with_context(|| format!("can't read {}", directory.display()))?
        .collect::<std::io::Result<_>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if entry.file_type()?.is_dir() {
            capa_files(root, &path, files)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension == "yml" || extension == "yaml")
        {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("can't read {}", path.display()))?;
            files.push(CapaFile {
                path: path.strip_prefix(root).unwrap_or(&path).to_path_buf(),
                text,
            });
        }
    }
    Ok(())
}

fn import_capa(
    rules: &Path,
    output: &Path,
    name: &str,
    version: &str,
    com: Option<&Path>,
) -> Result<()> {
    if !is_pack_name(name) {
        bail!("{name} isn't a pack name; use lowercase letters, digits, and underscores");
    }
    // The pack needs the minor version of the schema that translated it,
    // which is a compatible version while the schema is below 1.0.
    let schema = schema()
        .version
        .rsplit_once('.')
        .map_or(schema().version.as_str(), |(minor, _)| minor);
    let manifest = format!(
        "[pack]\nname = \"{name}\"\nversion = \"{version}\"\nschema = \"^{schema}\"\ndescription = \"Rules translated from capa rules by capibara pack import-capa.\"\n"
    );
    parse_manifest(&manifest, &output.join("pack.toml"))
        .with_context(|| format!("can't make a pack named {name} with version {version}"))?;
    if output.exists()
        && std::fs::read_dir(output)
            .with_context(|| format!("can't read {}", output.display()))?
            .next()
            .is_some()
    {
        bail!("{} isn't empty", output.display());
    }
    let mut files = Vec::new();
    capa_files(rules, rules, &mut files)?;
    if files.is_empty() {
        bail!("{} has no .yml files", rules.display());
    }
    let mut names = ComNames::builtin();
    if let Some(directory) = com {
        for (kind, file) in [
            (ComKind::Class, "classes.py"),
            (ComKind::Interface, "interfaces.py"),
        ] {
            let path = directory.join(file);
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("can't read {}", path.display()))?;
            if names.add_capa_database(kind, &text) == 0 {
                bail!("{} has no COM names", path.display());
            }
        }
    }
    let imported = capibara_rules::import_capa_with(&files, name, &names);
    let rules_directory = output.join("rules");
    for (path, text) in &imported.files {
        let path = rules_directory.join(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, text).with_context(|| format!("can't write {}", path.display()))?;
    }
    std::fs::create_dir_all(output)?;
    std::fs::write(output.join("pack.toml"), manifest)?;
    // capa's rules come with their license, which the translation keeps.
    for license in ["LICENSE.txt", "LICENSE"] {
        if rules.join(license).is_file() {
            std::fs::copy(rules.join(license), output.join(license))?;
        }
    }
    let mut skipped = String::new();
    for (path, reason) in &imported.skipped {
        skipped.push_str(&format!("{}: {reason}\n", path.display()));
    }
    std::fs::write(output.join("skipped.txt"), &skipped)?;
    print!("{skipped}");
    println!(
        "Translated {} of {} capa rules into {}; skipped {}.",
        imported.files.len(),
        files.len(),
        output.display(),
        imported.skipped.len()
    );
    Ok(())
}
