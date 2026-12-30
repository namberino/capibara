//! The `capibara` command.

mod analyze;
mod cache;
mod explain;
mod help;
mod lift;
mod metrics;
mod pack;
mod report;
mod schema;
mod style;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::error::ContextKind;
use clap::{FromArgMatches, Parser, Subcommand, ValueEnum};

use crate::style::ColorWhen;

/// Finds what a program can do, and measures how obfuscated its code is.
#[derive(Parser)]
#[command(name = "capibara", version, about, disable_help_subcommand = true)]
struct Cli {
    /// Use colors: on a terminal, always, or never.
    #[arg(
        long,
        global = true,
        value_enum,
        value_name = "WHEN",
        default_value_t = ColorWhen::Auto,
        hide_possible_values = true,
        display_order = 900,
        help = "Use colors: auto, always, or never"
    )]
    color: ColorWhen,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Find the capabilities of a file and measure its obfuscation.
    ///
    /// Loads the file, recovers its code, extracts facts, runs the rules
    /// of the installed packs and of --pack directories, and writes a
    /// report.
    Analyze(AnalyzeArgs),

    /// Show why a rule matched a file.
    ///
    /// Prints, for each match, the clause that derived it and the facts that
    /// matched the clause, with the derivations of derived predicates such
    /// as flows and reaches, and says what each value of the data flow
    /// graph is. Only the rule and what it uses run.
    Explain(ExplainArgs),

    /// Answer a query in the rule language about a file.
    ///
    /// The query is the body of a clause, such as
    /// 'call_api(S, _, "VirtualAlloc"), arg(S, 3, P), const(P, 0x40)'. It
    /// can use the predicates of the fact schema, the derived predicates,
    /// the matches of rules through capability, and the helper predicates
    /// of the packs. Prints a row for each distinct set of values of its
    /// variables. Facts come from the fact cache when it has them, so later
    /// queries of the same file are fast.
    Query(QueryArgs),

    /// Write the facts of a file to a snapshot.
    ///
    /// Rule packs test their rules against snapshots, so that authors can
    /// share tests without sharing samples.
    Extract(ExtractArgs),

    /// Make signatures of library functions from a file with symbols.
    ///
    /// Writes a signature for each function that a symbol names, for rule
    /// packs to ship under signatures/. Capibara then identifies the same
    /// functions in other files that link the library, without symbols.
    Signatures(SignaturesArgs),

    /// Install, update, list, check, test, and sign rule packs.
    Pack(PackArgs),

    /// Search the shared index of rule packs.
    ///
    /// The index is a Git repository with a file for each pack, which says
    /// where the pack is and which keys sign it. index update gets a copy,
    /// index search searches it, and pack add NAME installs a pack from it.
    /// config.toml in the store's directory can name another index.
    Index(IndexArgs),

    /// List or clear the fact cache.
    ///
    /// The cache holds the facts of analyzed files, so that queries and
    /// explanations don't analyze them again. It is in CAPIBARA_CACHE, or
    /// in the system's directory for caches, and holds at most
    /// CAPIBARA_CACHE_MB megabytes, 1024 by default. When it is full, the
    /// entries used least recently go first. CAPIBARA_CACHE_MB=0 turns it
    /// off.
    Cache(CacheArgs),

    /// Serve the analysis over the Model Context Protocol.
    ///
    /// Reads JSON-RPC messages from standard input and writes answers to
    /// standard output, one per line, for a client such as a language-model
    /// agent. The tools analyze files, answer queries, explain matches, and
    /// list functions, rules, and the fact schema. Tools may read only files
    /// under the --root directories.
    #[cfg(feature = "mcp")]
    Mcp(McpArgs),

    /// Print the published schemas.
    ///
    /// The fact schema lists the predicates that rules and queries match
    /// against, and the report schema is the JSON Schema of the report that
    /// analyze --json writes.
    Schema(SchemaArgs),

    /// Explain the commands, the report, and the metrics.
    ///
    /// Without a topic, lists the commands and the topics. A topic is a
    /// command, such as pack add; a metric, such as branch bias; or one of
    /// the topics that the list names, such as metrics or queries.
    Help(HelpArgs),

    /// Lift machine code to p-code and print it.
    ///
    /// Without --all, lifts --count instructions in a linear sweep that
    /// starts at --address, or at the entry point. With --all, lifts every
    /// code section from start to end. After an invalid instruction, the
    /// sweep moves on by one byte.
    Lift(LiftArgs),
}

/// Options for the help command.
#[derive(clap::Args)]
struct HelpArgs {
    /// The topic, metric, or command to explain.
    topic: Vec<String>,
}

/// Options that choose the rules.
#[derive(clap::Args)]
#[command(next_help_heading = "Rules")]
struct RuleOptions {
    /// Use the rules of the pack in this directory too. Repeat for more
    /// packs. Its dependencies come from next to it or from the installed
    /// packs.
    #[arg(long, value_name = "DIRECTORY")]
    pack: Vec<PathBuf>,

    /// Don't use the installed packs.
    #[arg(long)]
    no_installed: bool,

    /// The directory of installed packs. Defaults to CAPIBARA_HOME, or
    /// ~/.local/share/capibara (%LOCALAPPDATA%\capibara on Windows).
    #[arg(long, value_name = "DIRECTORY")]
    home: Option<PathBuf>,

    /// The most join steps that evaluating rules and queries may take.
    #[arg(long, value_name = "STEPS", default_value_t = capibara_rules::DEFAULT_BUDGET)]
    budget: u64,
}

/// Options for code without a file format.
#[derive(Clone, Copy, clap::Args)]
#[command(next_help_heading = "Raw code")]
struct RawOptions {
    /// Treat the file as raw code for this architecture, such as
    /// shellcode, instead of a PE or ELF file.
    #[arg(long, value_enum, value_name = "ARCH")]
    raw: Option<RawArch>,

    /// The address of the first byte of a raw file.
    #[arg(long, value_name = "ADDRESS", value_parser = parse_address, default_value = "0", requires = "raw")]
    base: u64,

    /// The operating system that a raw file runs on, which rules can test
    /// and whose process normalization emulates it in. Without it, the
    /// system is unknown to rules, and normalization emulates a Windows
    /// process.
    #[arg(long, value_enum, requires = "raw")]
    os: Option<RawOs>,
}

/// Options for the lift command.
#[derive(clap::Args)]
struct LiftArgs {
    /// The file to lift: a PE or ELF file, or raw code with --raw.
    file: PathBuf,

    /// Where to start, in hexadecimal with a 0x prefix or in decimal.
    #[arg(long, value_parser = parse_address, conflicts_with = "all")]
    address: Option<u64>,

    /// How many instructions to lift.
    #[arg(long, default_value_t = 32, conflicts_with = "all")]
    count: usize,

    /// Lift every code section from start to end.
    #[arg(long)]
    all: bool,

    /// Print only the summary.
    #[arg(long)]
    summary: bool,

    /// Print assembly without p-code.
    #[arg(long)]
    no_pcode: bool,

    /// Write JSON Lines instead of text.
    #[arg(long)]
    json: bool,

    /// Treat the file as raw code for this architecture, such as
    /// shellcode, instead of a PE or ELF file.
    #[arg(long, value_enum)]
    raw: Option<RawArch>,

    /// The address of the first byte of a raw file.
    #[arg(long, value_parser = parse_address, default_value = "0", requires = "raw")]
    base: u64,
}

/// Options for the analyze command.
#[derive(clap::Args)]
struct AnalyzeArgs {
    /// The file to analyze: a PE or ELF file, or raw code with --raw.
    file: PathBuf,

    /// Show every match with the reason for its verdict, what the file
    /// hides, and the metrics of single functions.
    #[arg(long, short, conflicts_with = "json")]
    verbose: bool,

    /// Write JSON instead of text.
    #[arg(long)]
    json: bool,

    /// Write the report to this file instead of standard output.
    #[arg(long, short, value_name = "FILE")]
    output: Option<PathBuf>,

    /// How much work to spend on normalization and verdicts.
    #[arg(long, value_enum, default_value_t = Profile::Default)]
    profile: Profile,

    /// Don't store the facts in the fact cache.
    #[arg(long)]
    no_cache: bool,

    #[command(flatten)]
    rules: RuleOptions,

    #[command(flatten)]
    raw: RawOptions,
}

/// Options for the query command.
#[derive(clap::Args)]
struct QueryArgs {
    /// The file: a PE or ELF file, or raw code with --raw.
    file: PathBuf,

    /// The query: literals of the rule language, separated by commas.
    query: String,

    /// Print at most this many rows.
    #[arg(long, value_name = "ROWS")]
    limit: Option<usize>,

    /// Write JSON instead of text. Integers are hexadecimal strings.
    #[arg(long)]
    json: bool,

    /// The profile whose facts to query: fast has only the facts from
    /// before normalization, and default and deep add those that
    /// normalization finds within their limits.
    #[arg(long, value_enum, default_value_t = Profile::Default, hide_possible_values = true)]
    profile: Profile,

    /// Don't use the fact cache: analyze the file, and don't store its
    /// facts.
    #[arg(long)]
    no_cache: bool,

    #[command(flatten)]
    rules: RuleOptions,

    #[command(flatten)]
    raw: RawOptions,
}

/// Options for the mcp command.
#[cfg(feature = "mcp")]
#[derive(clap::Args)]
struct McpArgs {
    /// A directory whose files the tools may read, with its subdirectories.
    /// Repeat for more. At least one is required, so that what a client can
    /// read never depends on the directory that the server starts in.
    #[arg(long, value_name = "DIRECTORY", required = true)]
    root: Vec<PathBuf>,

    /// Don't use the fact cache.
    #[arg(long)]
    no_cache: bool,

    #[command(flatten)]
    rules: RuleOptions,
}

/// Options for the schema command.
#[derive(clap::Args)]
struct SchemaArgs {
    #[command(subcommand)]
    command: SchemaCommand,
}

#[derive(Subcommand)]
enum SchemaCommand {
    /// Print the fact schema: its sources, predicates, and derived
    /// predicates.
    Facts {
        /// Write JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Print the JSON Schema of the report.
    Report,
}

/// Options for the cache commands.
#[derive(clap::Args)]
struct CacheArgs {
    #[command(subcommand)]
    command: CacheCommand,
}

#[derive(Subcommand)]
enum CacheCommand {
    /// List the entries, most recently used first.
    List,
    /// Remove every entry.
    Clear,
}

/// Analysis profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Profile {
    /// Skip normalization, most metrics, and the search for witnesses.
    Fast,
    /// Normalize and search for witnesses within moderate limits.
    Default,
    /// Normalize and search for witnesses with higher limits.
    Deep,
}

/// Options for the explain command.
#[derive(clap::Args)]
struct ExplainArgs {
    /// The file: a PE or ELF file, or raw code with --raw.
    file: PathBuf,

    /// The rule, by its full name, such as
    /// starter.host.memory.allocate_rwx.
    rule: String,

    /// Explain only the match at this address.
    #[arg(long, value_name = "ADDRESS", value_parser = parse_address)]
    at: Option<u64>,

    /// Write JSON instead of text.
    #[arg(long)]
    json: bool,

    /// Don't normalize the file, so that only facts from before
    /// normalization explain matches.
    #[arg(long)]
    no_normalize: bool,

    /// Don't use the fact cache: analyze the file, and don't store its
    /// facts.
    #[arg(long)]
    no_cache: bool,

    #[command(flatten)]
    rules: RuleOptions,

    #[command(flatten)]
    raw: RawOptions,
}

/// Options for the extract command.
#[derive(clap::Args)]
struct ExtractArgs {
    /// The file: a PE or ELF file, or raw code with --raw.
    file: PathBuf,

    /// Write the snapshot to this file instead of standard output.
    #[arg(long, short, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Don't normalize the file, so that the snapshot has only the facts
    /// from before normalization.
    #[arg(long)]
    no_normalize: bool,

    /// Identify library functions with the signatures of the pack in this
    /// directory, and add the facts of its plugins. Repeat for more packs.
    #[arg(long, value_name = "DIRECTORY")]
    pack: Vec<PathBuf>,

    /// Don't use the fact cache: analyze the file, and don't store its
    /// facts.
    #[arg(long)]
    no_cache: bool,

    #[command(flatten)]
    raw: RawOptions,
}

/// Options for the signatures command.
#[derive(clap::Args)]
struct SignaturesArgs {
    /// A PE or ELF file with symbols, such as a program linked with the
    /// library and not stripped.
    file: PathBuf,

    /// The name of the library, such as zlib.
    #[arg(long)]
    library: String,

    /// Write the signatures to this file instead of standard output.
    #[arg(long, short, value_name = "FILE")]
    output: Option<PathBuf>,

    /// The smallest function, in bytes, to make a signature for. Small
    /// functions are too alike to tell apart.
    #[arg(long, value_name = "BYTES", default_value_t = capibara_facts::DEFAULT_MIN_SIZE)]
    min_size: u64,

    /// Only functions whose names match this regular expression.
    #[arg(long, value_name = "REGEX")]
    only: Option<String>,
}

/// Options for the pack commands.
#[derive(clap::Args)]
struct PackArgs {
    /// The directory of installed packs. Defaults to CAPIBARA_HOME, or
    /// ~/.local/share/capibara (%LOCALAPPDATA%\capibara on Windows).
    #[arg(long, value_name = "DIRECTORY", global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: PackCommand,
}

#[derive(Subcommand)]
enum PackCommand {
    /// Install a pack and the packs it depends on.
    ///
    /// SOURCE is a local directory, the name of a pack in the index, or a
    /// Git URL, with an optional @ and a version or requirement, such as
    /// core@^1.0 or https://example.com/core.git@^1.0. Git tags name
    /// versions. Signed packs are checked: a signature that doesn't match
    /// the files, or a key that changed to one that you don't trust, stops
    /// the installation.
    Add {
        /// Where the pack comes from.
        source: String,
        /// Refuse packs that a key you trust didn't sign. config.toml can
        /// ask for this with require_signatures = true.
        #[arg(long)]
        require_signature: bool,
    },
    /// Make a new pack in a directory, with a manifest, an example rule,
    /// and a file for tests.
    New {
        /// The directory, which must be empty or not exist.
        directory: PathBuf,
        /// The pack name: lowercase letters, digits, and underscores.
        /// Defaults to the directory's name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Move installed packs to the newest versions that their requirements
    /// allow.
    Update {
        /// Refuse packs that a key you trust didn't sign.
        #[arg(long)]
        require_signature: bool,
    },
    /// List the installed packs.
    List,
    /// Sign a pack with an SSH key.
    ///
    /// Signs the digest of the pack's files with ssh-keygen -Y sign, and
    /// writes the signature to pack.sig. Sign after the last change to the
    /// pack, before tagging the release. The key must be an Ed25519 key.
    Sign {
        /// The pack's directory.
        #[arg(default_value = ".")]
        directory: PathBuf,
        /// The private key, or the public key of a key that ssh-agent
        /// holds.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
    },
    /// Check the signature of a pack, or of every installed pack.
    ///
    /// With a directory, checks that its signature matches its files and
    /// says who signed it. Without one, also checks that the files of the
    /// installed packs are the ones that were installed.
    Verify {
        /// The pack's directory.
        directory: Option<PathBuf>,
    },
    /// Trust a key to sign a pack, or list the trusted keys.
    ///
    /// PACK is a pack name, or * for every pack. KEY is a public key in
    /// OpenSSH's format, such as a line of a .pub file, or a file of such
    /// lines, such as the keys that https://github.com/NAME.keys lists.
    Trust {
        /// The pack that the key may sign, or * for every pack.
        pack: Option<String>,
        /// The key, or a file of keys.
        key: Option<String>,
    },
    /// Stop trusting the keys of a pack, or one of them by fingerprint.
    Distrust {
        /// The pack, or *.
        pack: String,
        /// The fingerprint of the key, such as SHA256:..., as pack verify
        /// shows it.
        fingerprint: Option<String>,
    },
    /// Check the rules of a pack.
    ///
    /// Reports errors, and warnings for rules that may not do what their
    /// author meant, including redundancy: rules that match exactly where
    /// another rule matches, clauses that another clause covers, conditions
    /// that the other conditions imply, and clauses that can never match.
    Lint {
        /// The pack's directory.
        #[arg(default_value = ".")]
        directory: PathBuf,
        /// Also compare the pack's rules with the rules of the installed
        /// packs, to find rules that they already have.
        #[arg(long)]
        installed: bool,
        /// Also note rules that match only where another rule matches,
        /// unless they build on that rule.
        #[arg(long)]
        subsumed: bool,
    },
    /// Run the tests of a pack against its snapshots.
    Test {
        /// The pack's directory.
        #[arg(default_value = ".")]
        directory: PathBuf,
    },
    /// Translate capa rules into a pack.
    ///
    /// Reads the .yml files under RULES, such as a clone of capa's rules
    /// repository, translates each rule into the rule language, and writes
    /// a pack to OUTPUT. Rules that can't be translated are listed with
    /// the reason, here and in OUTPUT/skipped.txt.
    ImportCapa {
        /// The directory of capa rules.
        rules: PathBuf,
        /// The directory to write the pack to, which must be empty or not
        /// exist.
        output: PathBuf,
        /// The pack name.
        #[arg(long, default_value = "capa")]
        name: String,
        /// The pack version.
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// The COM database of a capa checkout, the directory
        /// capa/features/com with classes.py and interfaces.py, for rules
        /// that name COM classes and interfaces that Capibara's own table
        /// lacks. The files are read as text.
        #[arg(long, value_name = "DIRECTORY")]
        com: Option<PathBuf>,
    },
}

/// Options for the index commands.
#[derive(clap::Args)]
struct IndexArgs {
    /// The directory of installed packs, which holds the copy of the
    /// index. Defaults to CAPIBARA_HOME or ~/.local/share/capibara.
    #[arg(long, value_name = "DIRECTORY", global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: IndexCommand,
}

#[derive(Subcommand)]
enum IndexCommand {
    /// Get the newest copy of the index.
    Update,
    /// List the packs of the index whose name, description, or tags
    /// contain every word.
    Search {
        /// The words. Without any, lists every pack.
        words: Vec<String>,
    },
    /// Check a checkout of an index repository, as its maintainers and
    /// its continuous integration do before they accept a change.
    Check {
        /// The checkout.
        #[arg(default_value = ".")]
        directory: PathBuf,
    },
}

/// Operating systems for raw files.
#[derive(Clone, Copy, ValueEnum)]
enum RawOs {
    /// Microsoft Windows.
    Windows,
    /// Linux.
    Linux,
}

/// Architectures for raw files.
#[derive(Clone, Copy, ValueEnum)]
enum RawArch {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    #[value(name = "x86_64")]
    X86_64,
    /// 64-bit ARM.
    Aarch64,
}

fn parse_address(text: &str) -> Result<u64, String> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.map_err(|err| format!("invalid address {text:?}: {err}"))
}

#[cfg(feature = "mcp")]
fn mcp_command(args: &McpArgs) -> anyhow::Result<()> {
    use anyhow::Context;
    let rules = analyze::load_rules(&args.rules)?;
    let cache = analyze::open_cache(args.no_cache)?;
    // Each root as named, made absolute, and with its symbolic links
    // resolved, since a path must be inside a root in both forms.
    let mut roots = Vec::new();
    for root in &args.root {
        let canonical = root
            .canonicalize()
            .with_context(|| format!("can't find {}", root.display()))?;
        if !canonical.is_dir() {
            anyhow::bail!("{} isn't a directory", root.display());
        }
        let named =
            std::path::absolute(root).with_context(|| format!("can't find {}", root.display()))?;
        for form in [canonical, named] {
            if !roots.contains(&form) {
                roots.push(form);
            }
        }
    }
    eprintln!(
        "capibara mcp: {} rules from {} packs; reading files under {}",
        rules.compiled.rules.len(),
        rules.packs.len(),
        roots
            .iter()
            .map(|root| root.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let config = capibara_mcp::Config {
        roots,
        budget: args.rules.budget,
    };
    let session = capibara_mcp::Session::new(config, rules, cache);
    capibara_mcp::serve(
        std::io::BufReader::new(std::io::stdin()),
        std::io::stdout(),
        session,
        std::time::Duration::from_secs(5),
    )
    .context("the connection failed")
}

/// Returns the choice of colors on a command line that isn't parsed yet, so
/// that help and errors about the command line follow it too.
fn color_choice(args: &[OsString]) -> ColorWhen {
    let mut words = args.iter().skip(1).map(|word| word.to_string_lossy());
    while let Some(word) = words.next() {
        let choice = match word.strip_prefix("--color") {
            Some("") => words.next().map(|value| value.into_owned()),
            Some(value) => value.strip_prefix('=').map(str::to_string),
            None => None,
        };
        if let Some(choice) = choice {
            return ColorWhen::from_str(&choice, false).unwrap_or_default();
        }
    }
    ColorWhen::Auto
}

/// Makes `capibara FILE` short for `capibara analyze FILE`. The names of
/// commands go first, and have no dots or slashes.
fn expand_file(mut args: Vec<OsString>, command: &clap::Command) -> Vec<OsString> {
    let Some(first) = args.get(1) else {
        return args;
    };
    let name = first.to_string_lossy();
    if !name.starts_with('-')
        && command.find_subcommand(name.as_ref()).is_none()
        && (name.contains(['.', '/', '\\']) || Path::new(first).is_file())
    {
        args.insert(1, "analyze".into());
    }
    args
}

/// Returns true if an error only says that whoever read the output, such as
/// a pager or head, stopped reading.
fn is_closed_output(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let color = color_choice(&args);
    color.apply();
    let mut command = help::command(color);
    let args = expand_file(args, &command);
    let cli = match command.try_get_matches_from_mut(args) {
        Ok(matches) => Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit()),
        Err(mut error) => {
            // Only the help tells users what to type.
            error.remove(ContextKind::Suggested);
            error.exit()
        }
    };
    let result = match cli.command {
        Command::Analyze(args) => analyze::analyze_command(&args, cli.color),
        Command::Explain(args) => explain::explain_command(&args),
        Command::Query(args) => explain::query_command(&args),
        Command::Extract(args) => analyze::extract_command(&args),
        Command::Signatures(args) => analyze::signatures_command(&args),
        Command::Pack(args) => pack::run_command(&args),
        Command::Index(args) => pack::index_command(&args),
        Command::Cache(args) => cache::run_command(&args),
        Command::Schema(args) => schema::run_command(&args),
        Command::Help(args) => help::run_command(&args, command),
        #[cfg(feature = "mcp")]
        Command::Mcp(args) => mcp_command(&args),
        Command::Lift(args) => lift::run(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if is_closed_output(&error) => ExitCode::SUCCESS,
        Err(error) => {
            style::error(format!("{error:#}"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
        help::command(ColorWhen::Auto).debug_assert();
    }

    fn words(line: &str) -> Vec<OsString> {
        line.split(' ').map(OsString::from).collect()
    }

    #[test]
    fn colors_are_chosen_before_parsing() {
        for (line, choice) in [
            ("capibara analyze x", ColorWhen::Auto),
            ("capibara --color never analyze x", ColorWhen::Never),
            ("capibara analyze --color=always x", ColorWhen::Always),
            ("capibara analyze --color", ColorWhen::Auto),
            ("capibara analyze --color=blue x", ColorWhen::Auto),
        ] {
            assert_eq!(color_choice(&words(line)), choice, "{line}");
        }
    }

    #[test]
    fn a_file_alone_is_analyzed() {
        let command = help::command(ColorWhen::Auto);
        let expand = |line: &str| expand_file(words(line), &command);
        for (line, expanded) in [
            ("capibara a.exe --json", "capibara analyze a.exe --json"),
            ("capibara dir/a", "capibara analyze dir/a"),
            ("capibara dir\\a", "capibara analyze dir\\a"),
            ("capibara query a.exe", "capibara query a.exe"),
            // A misspelled command stays one, so that the error names it.
            ("capibara analyse a.exe", "capibara analyse a.exe"),
            ("capibara --version", "capibara --version"),
            ("capibara", "capibara"),
        ] {
            assert_eq!(expand(line), words(expanded), "{line}");
        }
    }

    #[test]
    fn parses_addresses() {
        assert_eq!(parse_address("0x401000"), Ok(0x401000));
        assert_eq!(parse_address("4096"), Ok(4096));
        assert!(parse_address("0xzz").is_err());
        assert!(parse_address("-1").is_err());
    }
}
