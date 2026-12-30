//! Compares Sleigh's x86 decoding with iced-x86 and reports disagreements.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use capibara_difftest::{Bitness, KnownDifferences, Report, compare_image, compare_random};
use capibara_sleigh::{Language, Sleigh};
use clap::Parser;

/// Compares Sleigh's x86 decoding with iced-x86.
#[derive(Parser)]
#[command(name = "capibara-difftest", version, about)]
struct Args {
    /// PE or ELF files whose code sections to compare. Files that don't
    /// load are skipped and counted.
    files: Vec<PathBuf>,

    /// Also compare this many generated instructions in each mode.
    #[arg(long, default_value_t = 0)]
    random: u64,

    /// The seed for generated instructions.
    #[arg(long, default_value_t = 1)]
    seed: u64,

    /// How many examples to show for each class.
    #[arg(long, default_value_t = 3)]
    examples: usize,

    /// Write the report as JSON.
    #[arg(long)]
    json: bool,

    /// Exit with an error if a class isn't in known-differences.toml.
    #[arg(long)]
    check: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("capibara-difftest: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn sleigh_for(id: &str) -> Result<Sleigh> {
    let language = Language::by_id(id).context("missing embedded language")?;
    Ok(Sleigh::new(language)?)
}

fn run() -> Result<bool> {
    let args = Args::parse();
    let mut x86 = sleigh_for(Language::X86)?;
    let mut x86_64 = sleigh_for(Language::X86_64)?;
    let mut report = Report::new(args.examples);
    let mut random = Report::new(args.examples);
    let mut loaded = 0usize;
    let mut skipped = 0usize;

    for path in &args.files {
        let Ok(data) = std::fs::read(path) else {
            skipped += 1;
            continue;
        };
        let Ok(image) = capibara_loader::load(&data) else {
            skipped += 1;
            continue;
        };
        let sleigh = match image.arch {
            capibara_loader::Arch::X86 => &mut x86,
            capibara_loader::Arch::X86_64 => &mut x86_64,
            capibara_loader::Arch::Aarch64 => {
                skipped += 1;
                continue;
            }
        };
        loaded += 1;
        compare_image(sleigh, &image, &mut report);
    }
    if args.random > 0 {
        compare_random(
            &mut x86,
            Bitness::Bits32,
            args.seed,
            args.random,
            &mut random,
        );
        compare_random(
            &mut x86_64,
            Bitness::Bits64,
            args.seed,
            args.random,
            &mut random,
        );
    }

    let known = KnownDifferences::builtin();
    let mut unexplained = known.unexplained(&report);
    unexplained.extend(known.unexplained(&random));
    unexplained.sort_unstable();
    unexplained.dedup();
    if args.json {
        let both = serde_json::json!({ "files": report, "random": random });
        println!("{}", serde_json::to_string_pretty(&both)?);
    } else {
        println!("files: {loaded} compared, {skipped} skipped");
        print_report("code from files", &report, &known);
        if args.random > 0 {
            print_report("generated instructions", &random, &known);
        }
    }
    if !unexplained.is_empty() {
        eprintln!("unexplained classes: {}", unexplained.join(", "));
    }
    Ok(!args.check || unexplained.is_empty())
}

fn print_report(title: &str, report: &Report, known: &KnownDifferences) {
    println!("\n== {title}");
    println!(
        "instructions: {} compared, {} agreed, {} rejected by both, {} disagreed ({:.4}%)",
        report.compared,
        report.agreed,
        report.both_invalid,
        report.disagreements(),
        report.disagreement_rate() * 100.0
    );
    let mut classes: Vec<_> = report.classes.iter().collect();
    classes.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.0.cmp(b.0)));
    for (key, stats) in classes {
        let status = if known.explain(key).is_some() {
            "known"
        } else {
            "UNEXPLAINED"
        };
        println!("\n{key}: {} ({status})", stats.count);
        for example in &stats.examples {
            println!(
                "  {} {} [{}]: iced `{}`, sleigh `{}`",
                example.address, example.bytes, example.following, example.iced, example.sleigh
            );
        }
    }
}
