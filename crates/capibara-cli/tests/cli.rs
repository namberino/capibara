//! End-to-end tests of the capibara command.

use std::path::PathBuf;
use std::process::{Command, Output};

fn corpus(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name)
}

/// Runs capibara with the fact cache off, so that tests don't write to the
/// user's cache. Tests of the cache use [`capibara_cached`].
fn capibara(args: &[&str]) -> Output {
    capibara_with(&[], args)
}

/// Runs capibara as [`capibara`] does, with environment variables.
fn capibara_with(variables: &[(&str, &str)], args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_capibara"))
        .args(args)
        .env("CAPIBARA_CACHE_MB", "0")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("NO_COLOR")
        .envs(variables.iter().copied())
        .output()
        .expect("run capibara")
}

/// Runs capibara with the fact cache in a directory.
fn capibara_cached(cache: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_capibara"))
        .args(args)
        .env("CAPIBARA_CACHE", cache)
        .env_remove("CAPIBARA_CACHE_MB")
        .env_remove("CLICOLOR_FORCE")
        .output()
        .expect("run capibara")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("UTF-8 output")
}

const CORPUS: &[&str] = &[
    "features-elf-i386",
    "features-elf-x86_64",
    "features-elf-x86_64-O0",
    "features-elf-x86_64-nosections",
    "features-pe-i386.exe",
    "features-pe-x86_64.exe",
    "hello-elf-x86_64",
];

#[test]
fn lifts_from_the_entry_point() {
    capibara_testdata::require!();
    let file = corpus("features-pe-x86_64.exe");
    let output = capibara(&["lift", "--count", "3", file.to_str().unwrap()]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("format: PE, architecture: x86-64"), "{text}");
    assert!(text.contains("0x140001700  4156"), "{text}");
    assert!(text.contains("RSP = INT_SUB RSP, 0x8:8"), "{text}");
    assert!(text.contains("instructions: 3,"), "{text}");
}

#[test]
fn lifts_every_corpus_file_without_errors() {
    capibara_testdata::require!();
    for name in CORPUS {
        let file = corpus(name);
        let output = capibara(&["lift", "--all", "--json", file.to_str().unwrap()]);
        assert!(output.status.success(), "{name}");
        let text = stdout(&output);
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON line"))
            .collect();
        assert_eq!(records.first().unwrap()["type"], "file", "{name}");
        let summary = records.last().unwrap();
        assert_eq!(summary["type"], "summary", "{name}");
        assert!(summary["instructions"].as_u64().unwrap() > 100, "{name}");
        assert_eq!(summary["errors"], serde_json::json!({}), "{name}");
        let instructions = records
            .iter()
            .filter(|record| record["type"] == "instruction")
            .count() as u64;
        assert_eq!(instructions, summary["instructions"].as_u64().unwrap());
    }
}

#[test]
fn json_instructions_have_text_and_pcode() {
    capibara_testdata::require!();
    let file = corpus("features-elf-i386");
    let output = capibara(&["lift", "--json", "--count", "1", file.to_str().unwrap()]);
    let text = stdout(&output);
    let instruction: serde_json::Value =
        serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
    assert_eq!(instruction["type"], "instruction");
    assert_eq!(instruction["address"], "0x80496c0");
    assert_eq!(instruction["bytes"], "55");
    assert_eq!(instruction["mnemonic"], "PUSH");
    assert_eq!(instruction["pcode"][1], "ESP = INT_SUB ESP, 0x4:4");
}

#[test]
fn lifts_raw_code_and_skips_invalid_bytes() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let file = dir.join("raw.bin");
    // nop; push es, which is invalid in 64-bit mode; ret
    std::fs::write(&file, [0x90, 0x06, 0xc3]).unwrap();
    let output = capibara(&[
        "lift",
        "--raw",
        "x86_64",
        "--base",
        "0x1000",
        "--all",
        "--no-pcode",
        file.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("0x00001000  90"), "{text}");
    assert!(
        text.contains("0x00001001  error: InvalidInstruction"),
        "{text}"
    );
    assert!(text.contains("0x00001002  c3"), "{text}");
    assert!(!text.contains("COPY"), "{text}");
    assert!(text.contains("errors: invalid_instruction: 1"), "{text}");
}

#[test]
fn reports_failures() {
    capibara_testdata::require!();
    let missing = capibara(&["lift", "/no/such/file"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("can't read"));

    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let unsupported = capibara(&["lift", source.to_str().unwrap()]);
    assert!(!unsupported.status.success());
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains("unsupported file format"));

    let file = corpus("features-elf-x86_64");
    let unmapped = capibara(&["lift", "--address", "0x10", file.to_str().unwrap()]);
    assert!(!unmapped.status.success());
    assert!(String::from_utf8_lossy(&unmapped.stderr).contains("isn't mapped"));
}

/// Writes a file of raw code that every analysis reads at once: a return.
fn raw_file(scratch: &Scratch) -> String {
    let file = scratch.0.join("code.bin");
    std::fs::write(&file, [0xc3]).unwrap();
    file.to_str().unwrap().to_string()
}

fn has_colors(text: &[u8]) -> bool {
    text.contains(&0x1b)
}

/// Removes the escape sequences of colors.
fn without_colors(text: &str) -> String {
    let pattern = regex::Regex::new("\u{1b}\\[[0-9;]*m").unwrap();
    pattern.replace_all(text, "").into_owned()
}

#[test]
fn colors_follow_the_command_line_and_the_environment() {
    let scratch = Scratch::new("colors");
    let file = raw_file(&scratch);
    let analyze = ["analyze", "--no-installed", "--raw", "x86_64", &file];
    let run = |variables: &[(&str, &str)], extra: &[&str]| {
        let output = capibara_with(variables, &[&analyze[..], extra].concat());
        assert!(output.status.success(), "{output:?}");
        output.stdout
    };
    // A pipe gets no colors unless someone asks for them.
    let plain = run(&[], &[]);
    assert!(!has_colors(&plain));
    let colored = run(&[], &["--color", "always"]);
    assert!(has_colors(&colored));
    assert_eq!(
        without_colors(&String::from_utf8(colored.clone()).unwrap()),
        String::from_utf8(plain.clone()).unwrap()
    );
    assert_eq!(run(&[("CLICOLOR_FORCE", "1")], &[]), colored);
    let both = [("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")];
    assert_eq!(run(&both, &[]), plain);
    assert_eq!(run(&both, &["--color=always"]), colored);
    assert_eq!(
        run(&[("CLICOLOR_FORCE", "1")], &["--color", "never"]),
        plain
    );
    // JSON never has colors, and a file only when the command line asks.
    let json = run(&[], &["--color", "always", "--json"]);
    assert!(!has_colors(&json));
    let output = scratch.0.join("report.txt");
    let output = output.to_str().unwrap();
    run(&[("CLICOLOR_FORCE", "1")], &["-o", output]);
    assert_eq!(std::fs::read(output).unwrap(), plain);
    run(&[], &["--color", "always", "-o", output]);
    assert_eq!(std::fs::read(output).unwrap(), colored);

    // Errors and help follow the same choice.
    let missing = ["analyze", "no/such/file"];
    assert!(!has_colors(&capibara(&missing).stderr));
    let output = capibara(&["--color", "always", "analyze", "no/such/file"]);
    assert!(has_colors(&output.stderr));
    let output = capibara(&["--color", "always", "analyze", "--no-such-option"]);
    assert!(has_colors(&output.stderr));
    for help in [
        &["--help"][..],
        &["help"],
        &["help", "metrics"],
        &["help", "pack"],
    ] {
        assert!(!has_colors(&capibara(help).stdout), "{help:?}");
        let colored = capibara(&[&["--color", "always"], help].concat());
        assert!(has_colors(&colored.stdout), "{help:?}");
    }
}

#[test]
fn a_file_without_a_command_is_analyzed() {
    let scratch = Scratch::new("shorthand");
    let file = raw_file(&scratch);
    let options = ["--no-installed", "--raw", "x86"];
    let long = capibara(&[&["analyze", &file], &options[..]].concat());
    assert!(long.status.success(), "{long:?}");
    let short = capibara(&[&[file.as_str()], &options[..]].concat());
    assert!(short.status.success(), "{short:?}");
    assert_eq!(short.stdout, long.stdout);
    let missing = capibara(&["no-such-file.exe"]);
    assert_eq!(missing.status.code(), Some(1));
    let error = String::from_utf8_lossy(&missing.stderr).into_owned();
    assert!(
        error.starts_with("error: can't read no-such-file.exe"),
        "{error}"
    );
    // A misspelled command isn't a file.
    let misspelled = capibara(&["analyse", &file]);
    assert_eq!(misspelled.status.code(), Some(2));
    let error = String::from_utf8_lossy(&misspelled.stderr).into_owned();
    assert!(error.contains("'analyse'"), "{error}");
}

#[test]
fn help_explains_commands_and_metrics() {
    let help = |topic: &[&str]| {
        let output = capibara(&[&["help"], topic].concat());
        assert!(output.status.success(), "{output:?}");
        stdout(&output)
    };
    let overview = help(&[]);
    assert_eq!(overview, stdout(&capibara(&["--help"])));
    assert_eq!(overview, stdout(&capibara(&["-h"])));
    assert!(overview.contains("\n  pack import-capa  "), "{overview}");
    assert!(overview.contains("\nTopics:\n"), "{overview}");

    let metrics = help(&["metrics"]);
    for topic in ["abstraction-depth", "branch-bias", "entropy"] {
        assert!(metrics.contains(&format!("\n  {topic}  ")), "{metrics}");
    }
    let bias = help(&["branch", "bias"]);
    assert!(bias.starts_with("Branch bias  (branches)\n"), "{bias}");
    assert!(bias.contains("metrics.branches.bias"), "{bias}");

    // The help of a command is what its own option prints.
    assert_eq!(
        help(&["pack", "add"]),
        stdout(&capibara(&["pack", "add", "--help"]))
    );
    let analyze = help(&["analyze"]);
    assert!(analyze.contains("\nExamples:\n"), "{analyze}");

    // A paragraph is one line, which the terminal breaks where it fits.
    for (page, sentence) in [
        (
            &analyze,
            "runs the rules of the installed packs and of --pack directories, and writes a report",
        ),
        (
            &help(&["verdicts"]),
            "A capability has the strongest verdict of its matches.",
        ),
    ] {
        let line = page.lines().find(|line| line.contains(sentence));
        assert!(line.is_some_and(|line| line.len() > 120), "{page}");
    }

    let output = capibara(&["help", "metrcis"]);
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(error, "error: the help has no topic \"metrcis\"\n");
}

/// Commands say what they found or what went wrong. Only the help says what
/// commands there are.
#[test]
fn output_suggests_no_commands() {
    let scratch = Scratch::new("suggestions");
    let file = raw_file(&scratch);
    let home = scratch.0.join("empty-home").display().to_string();
    let pack = scratch.0.join("my_pack").display().to_string();
    for (args, status, expected) in [
        (
            vec!["analyze", "--no-installed", &file],
            1,
            "unsupported file format",
        ),
        (
            vec!["query", "--no-installed", &file, "no_such_thing(X)"],
            1,
            "unknown predicate no_such_thing",
        ),
        (
            vec!["analyze", "--home", &home, "--raw", "x86_64", &file],
            0,
            "no rule packs are installed",
        ),
        (vec!["pack", "list", "--home", &home], 0, "No packs are"),
        (
            vec!["pack", "add", "--home", &home, "core"],
            1,
            "no local copy",
        ),
        (vec!["index", "search", "--home", &home], 1, "no local copy"),
        (vec!["pack", "new", &pack], 0, "Made the pack my_pack"),
        (vec!["schema", "facts"], 0, "Fact schema"),
        (vec!["analyse", &file], 2, "unrecognized subcommand"),
        (
            vec!["analyze", "--jsn", &file],
            2,
            "analyze [OPTIONS] <FILE>",
        ),
        (vec!["analyze", "--jsonx", &file], 2, "unexpected argument"),
        (
            vec!["analyze", "--profile", "fst", &file],
            2,
            "fast, default",
        ),
        (vec!["help", "metrcis"], 1, "no topic"),
    ] {
        let output = capibara(&args);
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        assert!(text.contains(expected), "{args:?}: {text}");
        for line in text.lines().filter(|line| !line.starts_with("Usage: ")) {
            assert!(!line.contains("capibara "), "{args:?}: {line}");
            assert!(!line.contains("tip: "), "{args:?}: {line}");
        }
    }
}

#[test]
fn errors_cannot_control_the_terminal() {
    let error = |args: &[&str]| {
        let output = capibara(args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    if cfg!(unix) {
        let text = error(&["analyze", "no\u{1b}[2J/file"]);
        assert!(text.contains("no\\u{1b}[2J/file"), "{text}");
        assert!(!has_colors(text.as_bytes()));
    }
}

/// A reader that stops early, such as head, isn't an error.
#[test]
fn closed_output_ends_quietly() {
    use std::process::Stdio;
    for args in [
        &["schema", "facts"][..],
        &["help", "queries"],
        &["help", "pack"],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_capibara"))
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run capibara");
        drop(child.stdout.take());
        let output = child.wait_with_output().expect("capibara ends");
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    }
}

fn starter_pack() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/packs/starter")
}

/// A directory for a test, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("capibara-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn analyze_writes_a_json_report() {
    capibara_testdata::require!();
    let file = corpus("features-pe-x86_64.exe");
    let home = Scratch::new("analyze-home");
    let pack = starter_pack();
    let arguments = [
        "analyze",
        "--json",
        "--home",
        home.0.to_str().unwrap(),
        "--pack",
        pack.to_str().unwrap(),
        file.to_str().unwrap(),
    ];
    let output = capibara(&arguments);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["schema_version"], "1.1.0");
    assert_eq!(report["sample"]["format"], "pe");
    assert_eq!(report["analysis"]["packs"][0]["name"], "starter");
    let rules: Vec<&str> = report["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|capability| capability["rule"].as_str().unwrap())
        .collect();
    assert!(
        rules.contains(&"starter.host.memory.allocate_rwx"),
        "{rules:?}"
    );
    let allocate = report["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|capability| capability["rule"] == "starter.host.memory.allocate_rwx")
        .unwrap();
    // The entry point reaches the call, so a witness confirms it.
    assert_eq!(allocate["verdict"], "confirmed");
    assert_eq!(allocate["locations"][0]["verdict"], "confirmed");
    assert!(allocate["locations"][0]["witness"]["chain"].is_array());
    assert_eq!(allocate["mbc"], serde_json::json!(["C0007"]));
    assert!(
        allocate["locations"][0]["address"]
            .as_str()
            .unwrap()
            .starts_with("0x1400")
    );
    assert!(!allocate["evidence"].as_array().unwrap().is_empty());
    assert!(report["metrics"]["file"]["functions"].as_u64().unwrap() > 20);
    let function = &report["metrics"]["functions"][0];
    assert!(
        function["entry"].as_str().unwrap().starts_with("0x"),
        "{function}"
    );
    // Each function has one entry key, written as a string, in the
    // classical, branch, and expression metrics.
    let text = stdout(&output);
    let listed = |key: &str| {
        report["metrics"][key]
            .as_array()
            .or_else(|| report["metrics"][key]["functions"].as_array())
            .map_or(0, Vec::len)
    };
    assert_eq!(
        text.matches("\"entry\":").count(),
        listed("functions") + listed("branches") + listed("expressions"),
        "{text}"
    );
    // The same input gives the same report.
    assert_eq!(stdout(&capibara(&arguments)), stdout(&output));
}

#[test]
fn analyze_warns_without_packs() {
    capibara_testdata::require!();
    let home = Scratch::new("empty-home");
    let file = corpus("hello-elf-x86_64");
    let output = capibara(&[
        "analyze",
        "--home",
        home.0.to_str().unwrap(),
        file.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("Capabilities  none found"), "{text}");
    assert!(text.contains("no rule packs are installed"), "{text}");
}

#[test]
fn the_example_pack_passes_lint_and_tests() {
    let pack = starter_pack();
    let output = capibara(&["pack", "lint", pack.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stdout(&output));
    assert!(stdout(&output).contains("starter 0.5.0: 8 rules, 0 warnings."));
    let output = capibara(&["pack", "test", pack.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stdout(&output));
    assert!(stdout(&output).contains("2 tests passed."));
}

#[test]
fn the_example_snapshots_are_current() {
    capibara_testdata::require!();
    // If this fails after a change to fact extraction, make the snapshots
    // again, as examples/packs/starter/README.md describes.
    for (sample, snapshot) in [
        ("features-pe-x86_64.exe", "features-pe-x86_64.cfacts"),
        ("features-elf-x86_64", "features-elf-x86_64.cfacts"),
    ] {
        let output = capibara(&["extract", corpus(sample).to_str().unwrap()]);
        assert!(output.status.success());
        let expected =
            std::fs::read_to_string(starter_pack().join("tests/snapshots").join(snapshot)).unwrap();
        assert!(stdout(&output) == expected, "{snapshot} is out of date");
    }
}

#[test]
fn pack_lint_reports_errors() {
    let scratch = Scratch::new("bad-pack");
    std::fs::create_dir_all(scratch.0.join("rules")).unwrap();
    std::fs::write(
        scratch.0.join("pack.toml"),
        "[pack]\nname = \"bad\"\nversion = \"0.1.0\"\nschema = \"^1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        scratch.0.join("rules/bad.rule"),
        "rule a {\n  meta { name = \"a\" scope = function }\n  match(F) :- no_such_thing(F).\n}\n",
    )
    .unwrap();
    let output = capibara(&["pack", "lint", scratch.0.to_str().unwrap()]);
    assert!(!output.status.success());
    let text = stdout(&output);
    assert!(
        text.contains("bad.rule:3:15: error: unknown predicate no_such_thing"),
        "{text}"
    );
}

/// Writes a pack with one rule file to a directory.
fn write_pack(directory: &std::path::Path, name: &str, rules: &str) {
    std::fs::create_dir_all(directory.join("rules")).unwrap();
    std::fs::write(
        directory.join("pack.toml"),
        format!("[pack]\nname = \"{name}\"\nversion = \"0.1.0\"\nschema = \"^1.0\"\n"),
    )
    .unwrap();
    std::fs::write(directory.join(format!("rules/{name}.rule")), rules).unwrap();
}

#[test]
fn makes_new_packs() {
    let scratch = Scratch::new("new-pack");
    let directory = scratch.0.join("my-pack");
    let output = capibara(&["pack", "new", directory.to_str().unwrap()]);
    assert!(output.status.success(), "{output:?}");
    let output = capibara(&["pack", "lint", directory.to_str().unwrap()]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("my_pack 0.1.0: 1 rule, 0 warnings."));
    let output = capibara(&["pack", "test", directory.to_str().unwrap()]);
    assert!(stdout(&output).contains("my_pack has no tests."));
    // Not over an existing pack.
    let output = capibara(&["pack", "new", directory.to_str().unwrap()]);
    assert!(!output.status.success());
}

#[test]
fn pack_lint_reports_redundancy() {
    let scratch = Scratch::new("redundant-pack");
    let theirs = scratch.0.join("theirs");
    let mine = scratch.0.join("mine");
    let home = scratch.0.join("home");
    write_pack(
        &theirs,
        "theirs",
        "rule send {\n  meta { name = \"send data\" scope = function }\n  match(F) :- call_api(S, _, \"send\"), in_function(S, F).\n}\n",
    );
    write_pack(
        &mine,
        "mine",
        "rule transmit {\n  meta { name = \"transmit data\" scope = function }\n  match(F) :- in_function(S, F), call_api(S, _, \"send\").\n}\n\
         rule transmit_to {\n  meta { name = \"transmit data to a port\" scope = function }\n  match(F) :- in_function(S, F), call_api(S, _, \"send\"), arg(S, 1, _), call_api(S, _, _).\n}\n",
    );
    let lint = |extra: &[&str]| {
        let mut args = vec!["pack", "lint", "--home", home.to_str().unwrap()];
        args.extend(extra);
        args.push(mine.to_str().unwrap());
        let output = capibara(&args);
        assert!(output.status.success(), "{}", stdout(&output));
        stdout(&output)
    };

    // Warnings don't fail the lint.
    let text = lint(&[]);
    assert!(
        text.contains(
            "mine.rule:7:72: warning: the condition call_api(S, _, _) is redundant: the other conditions of the clause imply it"
        ),
        "{text}"
    );
    assert!(text.contains("mine 0.1.0: 2 rules, 1 warning."), "{text}");

    // Notes for rules that match only where another matches.
    let text = lint(&["--subsumed"]);
    assert!(
        text.contains("mine.rule:5:1: note: rule mine.transmit_to matches only where rule mine.transmit matches"),
        "{text}"
    );
    assert!(text.contains("1 warning, 1 note."), "{text}");

    // Rules that an installed pack already has.
    let output = capibara(&[
        "pack",
        "add",
        "--home",
        home.to_str().unwrap(),
        theirs.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stdout(&output));
    assert!(!lint(&[]).contains("theirs.send"));
    let text = lint(&["--installed"]);
    assert!(
        text.contains("mine.rule:1:1: warning: rule mine.transmit matches exactly where rule theirs.send matches, so one of them is redundant"),
        "{text}"
    );
}

#[test]
fn signs_verifies_and_trusts_packs() {
    let scratch = Scratch::new("signing");
    let key = scratch.0.join("key");
    let Ok(made) = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "author", "-f"])
        .arg(&key)
        .output()
    else {
        eprintln!("ssh-keygen isn't installed; skipping");
        return;
    };
    assert!(made.status.success());
    let pack = scratch.0.join("pack");
    let home = scratch.0.join("home");
    write_pack(
        &pack,
        "signed",
        "rule send {\n  meta { name = \"send data\" scope = function }\n  match(F) :- call_api(S, _, \"send\"), in_function(S, F).\n}\n",
    );
    let run = |args: &[&str]| {
        let mut all = vec!["pack"];
        all.extend(args);
        all.extend(["--home", home.to_str().unwrap()]);
        capibara(&all)
    };
    let pack_path = pack.to_str().unwrap();
    let output = run(&["verify", pack_path]);
    assert!(stdout(&output).contains("signed 0.1.0 isn't signed."));
    let output = run(&["sign", pack_path, "--key", key.to_str().unwrap()]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).starts_with("Signed signed 0.1.0 with SHA256:"));
    let output = run(&["verify", pack_path]);
    assert!(
        stdout(&output).contains("which you don't trust."),
        "{}",
        stdout(&output)
    );

    // Required signatures need a trusted key.
    let output = run(&["add", "--require-signature", pack_path]);
    assert!(!output.status.success());
    let public = key.with_extension("pub");
    let output = run(&["trust", "signed", public.to_str().unwrap()]);
    assert!(stdout(&output).starts_with("Trusted SHA256:"), "{output:?}");
    let output = run(&["add", "--require-signature", pack_path]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains(", signed by SHA256:"));
    let output = run(&["verify"]);
    assert!(output.status.success());
    assert!(stdout(&output).starts_with("ok   signed 0.1.0, signed by SHA256:"));

    // A change after signing breaks the signature.
    std::fs::write(pack.join("rules/extra.rule"), "# extra\n").unwrap();
    let output = run(&["verify", pack_path]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("doesn't match the files of the pack"),
        "{output:?}"
    );
    let output = run(&["distrust", "signed"]);
    assert!(stdout(&output).contains("Removed 1 key."));
}

#[test]
fn checks_index_checkouts() {
    let scratch = Scratch::new("index-check");
    std::fs::create_dir_all(scratch.0.join("packs")).unwrap();
    std::fs::write(scratch.0.join("index.toml"), "[index]\nformat = 1\n").unwrap();
    std::fs::write(
        scratch.0.join("packs/net.toml"),
        "name = \"net\"\ndescription = \"Network capabilities.\"\ngit = \"https://example.com/net.git\"\n",
    )
    .unwrap();
    let directory = scratch.0.to_str().unwrap();
    let output = capibara(&["index", "check", directory]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("The index is valid and has 1 pack."));
    std::fs::write(
        scratch.0.join("packs/disk.toml"),
        "name = \"disk\"\ndescription = \"Disk.\"\ngit = \"https://example.com/disk.git\"\ncolor = \"red\"\n",
    )
    .unwrap();
    let output = capibara(&["index", "check", directory]);
    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("unknown field `color`"),
        "{output:?}"
    );
    std::fs::write(scratch.0.join("index.toml"), "[index]\nformat = 2\n").unwrap();
    let output = capibara(&["index", "check", directory]);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("update Capibara"),
        "{output:?}"
    );
}

/// Builds the example plugin and returns a copy of its pack with the
/// module in place, or None if the WebAssembly target isn't installed and
/// CAPIBARA_REQUIRE_PLUGINS doesn't ask for the test.
fn example_plugin_pack(scratch: &Scratch) -> Option<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    let output = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args([
            "build",
            "--quiet",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
        ])
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .env_remove("RUSTFLAGS")
        .output()
        .expect("run cargo");
    if !output.status.success() {
        assert!(
            std::env::var_os("CAPIBARA_REQUIRE_PLUGINS").is_none(),
            "can't build the example plugin: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        eprintln!(
            "can't build the example plugin, perhaps for want of the wasm32-unknown-unknown target; skipping"
        );
        return None;
    }
    let pack = scratch.0.join("decoder");
    let copy = Command::new("cp")
        .arg("-r")
        .arg(root.join("decoder/pack"))
        .arg(&pack)
        .status()
        .unwrap();
    assert!(copy.success());
    std::fs::copy(
        root.join("target/wasm32-unknown-unknown/release/decoder.wasm"),
        pack.join("plugins/decoder.wasm"),
    )
    .unwrap();
    Some(pack)
}

#[test]
fn the_example_plugin_decodes_strings() {
    let scratch = Scratch::new("plugin");
    let Some(pack) = example_plugin_pack(&scratch) else {
        return;
    };
    let pack_path = pack.to_str().unwrap();
    let output = capibara(&["pack", "lint", pack_path]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("decoder 0.1.0: 2 rules, 0 warnings."));
    let output = capibara(&["pack", "test", pack_path]);
    assert!(output.status.success(), "{output:?}");

    capibara_testdata::require!();
    // The plugin runs the program's own routine that decrypts its
    // strings.
    let sample = corpus("obfuscated-pe-x86_64.exe");
    let output = capibara(&[
        "query",
        "--no-installed",
        "--pack",
        pack_path,
        sample.to_str().unwrap(),
        "decoded_string(S, T)",
    ]);
    let text = stdout(&output);
    assert!(
        text.contains("\"Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\""),
        "{text}"
    );
    assert!(text.contains("\"capibara-test-mutex\""), "{text}");
    assert_eq!(text.lines().count(), 8, "{text}");
    let output = capibara(&[
        "analyze",
        "--no-installed",
        "--pack",
        pack_path,
        sample.to_str().unwrap(),
    ]);
    let text = stdout(&output);
    assert!(
        text.contains("decode the name of the Run registry key"),
        "{text}"
    );
    // The snapshot of the pack's test holds the plugin's facts, and is
    // current.
    let output = capibara(&["extract", "--pack", pack_path, sample.to_str().unwrap()]);
    let expected =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
            "../../examples/plugins/decoder/pack/tests/snapshots/obfuscated-pe-x86_64.cfacts",
        ))
        .unwrap();
    assert!(
        stdout(&output) == expected,
        "the decoder's snapshot is out of date"
    );
}

#[test]
fn installs_packs_and_uses_them() {
    capibara_testdata::require!();
    let home = Scratch::new("install-home");
    let home_path = home.0.to_str().unwrap();
    let output = capibara(&[
        "pack",
        "add",
        "--home",
        home_path,
        starter_pack().to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout(&output).contains("Installed starter 0.5.0"));
    let output = capibara(&["pack", "list", "--home", home_path]);
    let listing = stdout(&output);
    let mut lines = listing.lines().map(str::split_whitespace);
    let header: Vec<&str> = lines.next().expect("a header").collect();
    assert_eq!(header, ["pack", "version", "signed", "by", "source"]);
    let pack: Vec<&str> = lines.next().expect("a pack").take(3).collect();
    assert_eq!(pack, ["starter", "0.5.0", "nobody"]);
    assert!(lines.next().is_none(), "{listing}");
    let file = corpus("features-elf-i386");
    let output = capibara(&["analyze", "--home", home_path, file.to_str().unwrap()]);
    let text = stdout(&output);
    assert!(
        text.contains("terminate the process with a system call"),
        "{text}"
    );
}

#[test]
fn pack_test_reports_failures() {
    let scratch = Scratch::new("failing-pack");
    let pack = starter_pack();
    for directory in ["rules", "tests/snapshots"] {
        std::fs::create_dir_all(scratch.0.join(directory)).unwrap();
    }
    for file in [
        "pack.toml",
        "rules/process.rule",
        "tests/snapshots/features-elf-x86_64.cfacts",
    ] {
        std::fs::copy(pack.join(file), scratch.0.join(file)).unwrap();
    }
    std::fs::write(
        scratch.0.join("tests/tests.toml"),
        "[[test]]\nsnapshot = \"snapshots/features-elf-x86_64.cfacts\"\nexpect_not = [\"starter.host.process.exit_syscall\", \"starter.host.process.typo\"]\n",
    )
    .unwrap();
    let output = capibara(&["pack", "test", scratch.0.to_str().unwrap()]);
    assert!(!output.status.success());
    let text = stdout(&output);
    assert!(
        text.contains(
            "FAIL snapshots/features-elf-x86_64.cfacts: no rule is named starter.host.process.typo"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "FAIL snapshots/features-elf-x86_64.cfacts: starter.host.process.exit_syscall matched"
        ),
        "{text}"
    );
    assert!(!text.contains("ok "), "{text}");
}

#[test]
fn imports_capa_rules_into_a_pack() {
    capibara_testdata::require!();
    let scratch = Scratch::new("capa-import");
    let rules = scratch.0.join("capa-rules");
    std::fs::create_dir_all(rules.join("host-interaction")).unwrap();
    std::fs::create_dir_all(rules.join(".github")).unwrap();
    std::fs::write(rules.join(".github/ignored.yml"), "not: [a rule\n").unwrap();
    std::fs::write(rules.join("LICENSE.txt"), "Apache License\n").unwrap();
    std::fs::write(
        rules.join("host-interaction/allocate-rwx.yml"),
        "rule:\n  meta:\n    name: allocate RWX memory\n    namespace: host-interaction/process/inject\n    scopes:\n      static: function\n      dynamic: call\n  features:\n    - and:\n      - api: kernel32.VirtualAlloc\n      - number: 0x40 = PAGE_EXECUTE_READWRITE\n      - match: contain loop\n",
    )
    .unwrap();
    std::fs::write(
        rules.join("contain-loop.yml"),
        "rule:\n  meta:\n    name: contain loop\n    lib: true\n    scopes:\n      static: function\n  features:\n    - characteristic: loop\n",
    )
    .unwrap();
    std::fs::write(
        rules.join("dotnet.yml"),
        "rule:\n  meta:\n    name: dotnet\n    scopes:\n      static: function\n  features:\n    - class: System.Object\n",
    )
    .unwrap();
    let pack = scratch.0.join("pack");
    let output = capibara(&[
        "pack",
        "import-capa",
        rules.to_str().unwrap(),
        pack.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = stdout(&output);
    assert!(text.contains("Translated 2 of 3 capa rules"), "{text}");
    assert!(
        text.contains("dotnet.yml: the rule can never match: class is a .NET feature"),
        "{text}"
    );
    assert!(
        pack.join("rules/host-interaction/allocate-rwx.rule")
            .is_file()
    );
    assert!(pack.join("LICENSE.txt").is_file());
    assert!(
        std::fs::read_to_string(pack.join("skipped.txt"))
            .unwrap()
            .contains("dotnet.yml")
    );

    let output = capibara(&["pack", "lint", pack.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stdout(&output));

    // The function that allocates RWX memory has no loop, so the rule
    // doesn't match, and the library rule matches but isn't listed.
    let file = corpus("features-pe-x86_64.exe");
    let output = capibara(&[
        "analyze",
        "--json",
        "--no-installed",
        "--pack",
        pack.to_str().unwrap(),
        file.to_str().unwrap(),
    ]);
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["capabilities"], serde_json::json!([]), "{report}");

    // The output directory must be empty.
    let output = capibara(&[
        "pack",
        "import-capa",
        rules.to_str().unwrap(),
        pack.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("isn't empty"));
}

#[test]
fn explains_matches_with_their_data_flow() {
    capibara_testdata::require!();
    let pack = starter_pack();
    let file = corpus("features-pe-i386.exe");
    let output = capibara(&[
        "explain",
        file.to_str().unwrap(),
        "starter.host.linking.resolve_from_loaded_library",
        "--no-installed",
        "--pack",
        pack.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{output:?}");
    let text = stdout(&output);
    assert!(text.contains("  Matches   1 "), "{text}");
    assert!(
        text.contains("\nMatch at  0x4016c1 in 0x4016b0\n"),
        "{text}"
    );
    assert!(
        text.contains("call_api(0x4016b5, \"kernel32.dll\", \"LoadLibraryA\")"),
        "{text}"
    );
    // The derivation of flows, which the engine records only to explain.
    assert!(text.contains("by flows clause 1"), "{text}");
    assert!(text.contains("result of the call at 0x4016b5"), "{text}");

    // An unknown rule gets a suggestion.
    let output = capibara(&[
        "explain",
        file.to_str().unwrap(),
        "allocate_rwx",
        "--no-installed",
        "--pack",
        pack.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("did you mean starter.host.memory.allocate_rwx?"),
        "{error}"
    );
}

#[test]
fn signatures_identify_library_functions_in_stripped_files() {
    capibara_testdata::require!();
    let scratch = Scratch::new("signatures");
    let pack = scratch.0.join("libs");
    std::fs::create_dir_all(pack.join("signatures")).unwrap();
    std::fs::create_dir_all(pack.join("rules")).unwrap();
    std::fs::write(
        pack.join("pack.toml"),
        "[pack]\nname = \"libs\"\nversion = \"0.1.0\"\nschema = \"^1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        pack.join("rules/parse.rule"),
        "rule parse {\n  meta {\n    name = \"parse text\"\n    scope = function\n  }\n  match(F) :- library_function(F, \"unwind\", \"_Z5parsePKc\").\n}\n",
    )
    .unwrap();
    let signatures = pack.join("signatures/unwind.sig");
    let named = corpus("unwind-elf-x86_64");
    let output = capibara(&[
        "signatures",
        named.to_str().unwrap(),
        "--library",
        "unwind",
        "-o",
        signatures.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{output:?}");
    let text = std::fs::read_to_string(&signatures).unwrap();
    assert!(text.contains("library unwind\n"), "{text}");
    assert!(text.contains(" _Z5parsePKc\n"), "{text}");

    let stripped = corpus("unwind-elf-x86_64-stripped");
    let output = capibara(&[
        "analyze",
        stripped.to_str().unwrap(),
        "--no-installed",
        "--json",
        "--pack",
        pack.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let capabilities = report["capabilities"].as_array().unwrap();
    assert_eq!(capabilities.len(), 1, "{report}");
    let location = &capabilities[0]["locations"][0];
    assert_eq!(location["library"], "unwind");
    assert_eq!(location["function_name"], "_Z5parsePKc");
}

#[test]
fn reports_verdicts_with_witnesses() {
    capibara_testdata::require!();
    let scratch = Scratch::new("verdicts");
    let pack = scratch.0.join("probe");
    std::fs::create_dir_all(pack.join("rules")).unwrap();
    std::fs::write(
        pack.join("pack.toml"),
        "[pack]\nname = \"probe\"\nversion = \"0.1.0\"\nschema = \"^1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        pack.join("rules/actions.rule"),
        "rule action {\n  meta {\n    name = \"run an action\"\n    scope = function\n  }\n  match(F) :- function_name(F, Name), prefix(Name, \"action_\").\n}\n",
    )
    .unwrap();
    let file = corpus("verdicts-elf-x86_64");
    let analyze = |profile: &str| {
        let output = capibara(&[
            "analyze",
            file.to_str().unwrap(),
            "--no-installed",
            "--json",
            "--profile",
            profile,
            "--pack",
            pack.to_str().unwrap(),
        ]);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_str::<serde_json::Value>(&stdout(&output)).unwrap()
    };
    let report = analyze("default");
    let locations = report["capabilities"][0]["locations"].as_array().unwrap();
    let verdict = |name: &str| {
        locations
            .iter()
            .find(|location| location["function_name"] == name)
            .unwrap_or_else(|| panic!("no {name}"))
    };
    assert_eq!(report["capabilities"][0]["verdict"], "confirmed");
    assert_eq!(verdict("action_magic")["verdict"], "confirmed");
    let free = &verdict("action_magic")["witness"]["free_values"];
    assert!(
        free.as_array()
            .unwrap()
            .iter()
            .any(|value| value["value"] == "0x1234abcd"),
        "{free}"
    );
    // The solver proves that x * (x + 1) is never odd, so the branch to
    // action_never is never taken, and constant branches make it
    // unreachable.
    assert_eq!(verdict("action_never")["verdict"], "unreachable");
    assert_eq!(verdict("action_dead")["verdict"], "unreachable");
    assert_eq!(
        report["analysis"]["verdicts"],
        serde_json::json!({"confirmed": 3, "possible": 0, "unreachable": 2})
    );

    // The fast profile doesn't search, and doesn't decide branches.
    let report = analyze("fast");
    assert_eq!(
        report["analysis"]["verdicts"],
        serde_json::json!({"confirmed": 0, "possible": 4, "unreachable": 1})
    );
}

#[test]
fn rules_with_data_flow_match_only_related_calls() {
    capibara_testdata::require!();
    let pack = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/packs/dataflow");
    for name in [
        "dataflow-pe-x86_64.exe",
        "dataflow-pe-x86_64-O0.exe",
        "dataflow-pe-i386.exe",
    ] {
        let file = corpus(name);
        let output = capibara(&[
            "analyze",
            file.to_str().unwrap(),
            "--no-installed",
            "--json",
            "--profile",
            "fast",
            "--pack",
            pack.to_str().unwrap(),
        ]);
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
        let functions = |rule: &str| -> Vec<String> {
            let mut names: Vec<String> = report["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|capability| capability["rule"] == format!("evaluation.{rule}"))
                .flat_map(|capability| capability["locations"].as_array().unwrap())
                .map(|location| {
                    location["function_name"]
                        .as_str()
                        .unwrap()
                        .trim_start_matches('_')
                        .to_string()
                })
                .collect();
            names.sort();
            names
        };
        for pair in ["create_write", "allocate_rwx", "load_find"] {
            assert_eq!(
                functions(&format!("flow.{pair}")),
                [format!("related_{pair}")],
                "{name}"
            );
            assert_eq!(
                functions(&format!("scope.{pair}")),
                [format!("related_{pair}"), format!("unrelated_{pair}")],
                "{name}"
            );
        }
        // The file is opened in a helper, which only data flow follows.
        assert_eq!(functions("flow.open_read"), ["related_open_read"], "{name}");
        assert_eq!(
            functions("scope.open_read"),
            ["unrelated_open_read"],
            "{name}"
        );
    }
}

#[test]
fn normalization_reveals_hidden_calls_and_strings() {
    capibara_testdata::require!();
    let scratch = Scratch::new("normalization");
    let pack = scratch.0.join("hidden");
    std::fs::create_dir_all(pack.join("rules")).unwrap();
    std::fs::write(
        pack.join("pack.toml"),
        "[pack]\nname = \"hidden\"\nversion = \"0.1.0\"\nschema = \"^1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        pack.join("rules/hidden.rule"),
        r#"
rule allocate_rwx {
  meta { name = "allocate executable memory" scope = instruction }
  match(S) :- call_api(S, _, "VirtualAlloc"), arg(S, 3, V), const(V, 0x40).
}
rule hashed_api {
  meta { name = "call a function found by hash" scope = instruction }
  match(S) :- call_api(S, _, _) from api_hashing.
}
rule run_key {
  meta { name = "reference the Run key" scope = function }
  match(F) :-
    in_function(S, F),
    reference(S, A),
    string(A, Text, _),
    contains(Text, "CurrentVersion\\Run").
}
"#,
    )
    .unwrap();
    let file = corpus("obfuscated-pe-x86_64.exe");
    let analyze = |profile: &str| {
        let output = capibara(&[
            "analyze",
            file.to_str().unwrap(),
            "--no-installed",
            "--json",
            "--profile",
            profile,
            "--pack",
            pack.to_str().unwrap(),
        ]);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_str::<serde_json::Value>(&stdout(&output)).unwrap()
    };
    let report = analyze("default");
    let capability = |rule: &str| {
        report["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|capability| capability["rule"] == rule)
            .unwrap_or_else(|| panic!("no {rule} in {report:#}"))
            .clone()
    };
    let allocate = capability("hidden.allocate_rwx");
    assert_eq!(
        allocate["locations"][0]["function_name"],
        "allocate_executable"
    );
    assert_eq!(allocate["locations"][0]["hidden_by"], "api_hashing");
    assert_eq!(
        capability("hidden.hashed_api")["locations"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        capability("hidden.run_key")["locations"][0]["hidden_by"],
        "string_decryption"
    );
    let normalization = &report["analysis"]["normalization"];
    assert!(
        normalization["imports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|import| import["name"] == "CreateMutexA" && import["pass"] == "runtime_imports"),
        "{normalization:#}"
    );
    let hidden = &report["metrics"]["hidden_features"];
    assert_eq!(hidden["api_references"]["hidden"], 7, "{hidden:#}");
    assert_eq!(hidden["rule_matches"]["hidden"], 6, "{hidden:#}");

    // The fast profile doesn't normalize, so none of the rules match.
    let report = analyze("fast");
    assert!(report["analysis"]["normalization"].is_null());
    assert!(report["metrics"]["hidden_features"].is_null());
    assert_eq!(report["capabilities"], serde_json::json!([]), "{report:#}");
}

#[test]
fn snapshots_record_the_sources_of_facts() {
    capibara_testdata::require!();
    let file = corpus("obfuscated-pe-i386.exe");
    let normalized = stdout(&capibara(&["extract", file.to_str().unwrap()]));
    assert!(
        normalized.lines().any(|line| line.starts_with("call_api(")
            && line.ends_with("\"VirtualAlloc\") from api_hashing.")),
        "no hidden VirtualAlloc"
    );
    assert!(normalized.contains(") from stack_strings."));
    let plain = stdout(&capibara(&[
        "extract",
        "--no-normalize",
        file.to_str().unwrap(),
    ]));
    assert!(!plain.contains(") from "));
    assert!(plain.lines().count() < normalized.lines().count());
}

#[test]
fn raw_code_runs_in_the_process_of_its_system() {
    capibara_testdata::require!();
    let file = corpus("shellcode-x86_64.bin");
    let output = capibara(&[
        "extract",
        "--raw",
        "x86_64",
        "--os",
        "windows",
        file.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{output:?}");
    let facts = stdout(&output);
    assert!(facts.contains("os(\"windows\")."));
    for name in ["VirtualAlloc", "Sleep"] {
        assert!(
            facts.lines().any(|line| line.starts_with("call_api(")
                && line.ends_with(&format!("\"{name}\") from api_hashing."))),
            "no hidden {name}"
        );
    }
    // The system applies only to raw files.
    let output = capibara(&["extract", "--os", "windows", file.to_str().unwrap()]);
    assert!(!output.status.success());
}

#[test]
fn simplification_reveals_constants_that_mba_hides() {
    capibara_testdata::require!();
    let file = corpus("mba-pe-x86_64.exe");
    let pack = starter_pack();
    let analyze = |profile: &str| {
        let output = capibara(&[
            "analyze",
            file.to_str().unwrap(),
            "--no-installed",
            "--json",
            "--profile",
            profile,
            "--pack",
            pack.to_str().unwrap(),
        ]);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_str::<serde_json::Value>(&stdout(&output)).unwrap()
    };
    let report = analyze("default");
    // (x ^ 0x40) + 2 * (x & 0x40) - x is 0x40, so the call allocates
    // memory that can be written and executed.
    let allocate = report["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|capability| capability["rule"] == "starter.host.memory.allocate_rwx")
        .expect("the rule matches after simplification");
    let location = &allocate["locations"][0];
    assert_eq!(location["hidden_by"], "expression_simplification");
    assert_eq!(location["verdict"], "confirmed");
    let hidden = &report["metrics"]["hidden_features"];
    assert_eq!(hidden["constants"]["hidden"], 1);
    assert_eq!(hidden["rule_matches"]["hidden"], 1);
    let expressions = &report["metrics"]["expressions"];
    assert_eq!(expressions["constants"], 1);
    let argument = expressions["listed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|expression| expression["sink"] == "argument 3")
        .unwrap();
    assert_eq!(argument["constant"], "0x40");
    // mix computes x + 2y in an encoded form.
    assert!(
        expressions["max_ratio"].as_f64().unwrap() >= 2.0,
        "{expressions}"
    );
    // The fast profile doesn't simplify, so the rule doesn't match.
    let report = analyze("fast");
    assert!(
        report["capabilities"].as_array().unwrap().is_empty(),
        "{}",
        report["capabilities"]
    );
    assert!(report["metrics"]["expressions"].is_null());
}

#[test]
fn queries_answer_from_the_fact_cache() {
    capibara_testdata::require!();
    let scratch = Scratch::new("query-cache");
    let cache = scratch.0.join("cache");
    let pack = starter_pack();
    let file = corpus("features-pe-i386.exe");
    let query = |extra: &[&str]| {
        let mut arguments = vec![
            "query",
            file.to_str().unwrap(),
            r#"call_api(S, Library, "LoadLibraryA"), in_function(S, F)"#,
            "--no-installed",
            "--pack",
            pack.to_str().unwrap(),
        ];
        arguments.extend_from_slice(extra);
        let output = capibara_cached(&cache, &arguments);
        assert!(output.status.success(), "{output:?}");
        output
    };
    let output = query(&["--json"]);
    let results: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(
        results["columns"],
        serde_json::json!([
            {"name": "S", "type": "int"},
            {"name": "Library", "type": "string"},
            {"name": "F", "type": "int"},
        ])
    );
    assert_eq!(
        results["rows"][0],
        serde_json::json!(["0x4016b5", "kernel32.dll", "0x4016b0"])
    );
    assert_eq!(results["truncated"], false);
    assert_eq!(results["partial"], false);

    // The facts are now in the cache: change them there, and the next
    // query sees the change.
    let list = capibara_cached(&cache, &["cache", "list"]);
    let listing = stdout(&list);
    assert!(listing.contains(": 1 entry,"), "{listing}");
    let sha256 = sha256_of(&file);
    assert!(listing.contains(&format!("{sha256}  default")), "{listing}");
    let entry = find_files(&cache, "cfacts");
    assert_eq!(entry.len(), 1);
    let mut snapshot = std::fs::read_to_string(&entry[0]).unwrap();
    snapshot.push_str("call_api(0x99, \"kernel32.dll\", \"LoadLibraryA\").\n");
    snapshot.push_str("in_function(0x99, 0x90).\n");
    std::fs::write(&entry[0], snapshot).unwrap();
    let output = query(&[]);
    let text = stdout(&output);
    assert_eq!(
        text.lines().take(2).collect::<Vec<_>>(),
        ["S\tLibrary\tF", "153\t\"kernel32.dll\"\t144"],
        "{text}"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("rows"),
        "{output:?}"
    );
    // Without the cache, the file is analyzed again.
    let fresh = stdout(&query(&["--no-cache"]));
    assert!(!fresh.contains("153\t"), "{fresh}");
    assert_eq!(fresh.lines().count() + 1, text.lines().count());
    // Another profile is another entry, and analyze stores its facts too.
    query(&["--profile", "fast", "--limit", "1"]);
    let home = Scratch::new("query-cache-home");
    let analyze = capibara_cached(
        &cache,
        &[
            "analyze",
            "--home",
            home.0.to_str().unwrap(),
            "--profile",
            "fast",
            corpus("hello-elf-x86_64").to_str().unwrap(),
        ],
    );
    assert!(analyze.status.success(), "{analyze:?}");
    let listing = stdout(&capibara_cached(&cache, &["cache", "list"]));
    assert!(listing.contains(": 3 entries,"), "{listing}");
    let cleared = capibara_cached(&cache, &["cache", "clear"]);
    assert!(
        stdout(&cleared).starts_with("Removed 3 entries"),
        "{cleared:?}"
    );
    assert!(find_files(&cache, "cfacts").is_empty());
    // CAPIBARA_CACHE_MB=0 turns the cache off.
    let off = capibara(&["cache", "list"]);
    assert!(!off.status.success());
    assert!(String::from_utf8_lossy(&off.stderr).contains("the cache is off"));
}

/// Returns the SHA-256 hash of a file, as sha256sum prints it.
fn sha256_of(path: &std::path::Path) -> String {
    let output = Command::new("sha256sum").arg(path).output().unwrap();
    stdout(&output)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

/// Returns the files under a directory with an extension.
fn find_files(directory: &std::path::Path, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return found;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(find_files(&path, extension));
        } else if path.extension().is_some_and(|found| found == extension) {
            found.push(path);
        }
    }
    found
}

#[test]
fn queries_report_errors_and_answer_yes_or_no() {
    capibara_testdata::require!();
    let file = corpus("features-pe-i386.exe");
    let output = capibara(&[
        "query",
        file.to_str().unwrap(),
        "call_api(S, _, Name), insn(S, 3)",
        "--no-installed",
    ]);
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains(
            "1 error in the query:\nquery:1:23: error: insn expects string where 3 is given"
        ),
        "{error}"
    );
    let output = capibara(&[
        "query",
        file.to_str().unwrap(),
        r#"import(Library, "LoadLibraryA", _)"#,
        "--no-installed",
        "--profile",
        "fast",
    ]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(stdout(&output), "Library\n\"kernel32.dll\"\n");
    let output = capibara(&[
        "query",
        file.to_str().unwrap(),
        r#"import(_, "LoadLibraryA", _)"#,
        "--no-installed",
        "--profile",
        "fast",
        "--json",
    ]);
    let results: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(results["columns"], serde_json::json!([]));
    assert_eq!(results["rows"], serde_json::json!([[]]));
    let output = capibara(&[
        "query",
        file.to_str().unwrap(),
        r#"import(_, "NoSuchFunction", _)"#,
        "--no-installed",
        "--profile",
        "fast",
    ]);
    assert_eq!(stdout(&output), "");
    assert!(String::from_utf8_lossy(&output.stderr).contains("false: the query doesn't hold"));
}

#[test]
fn explanations_are_the_same_from_the_cache_and_in_json() {
    capibara_testdata::require!();
    let scratch = Scratch::new("explain-cache");
    let cache = scratch.0.join("cache");
    let pack = starter_pack();
    let file = corpus("features-pe-i386.exe");
    let explain = |extra: &[&str]| {
        let mut arguments = vec![
            "explain",
            file.to_str().unwrap(),
            "starter.host.linking.resolve_from_loaded_library",
            "--no-installed",
            "--pack",
            pack.to_str().unwrap(),
        ];
        arguments.extend_from_slice(extra);
        let output = capibara_cached(&cache, &arguments);
        assert!(output.status.success(), "{output:?}");
        stdout(&output)
    };
    let first = explain(&[]);
    assert_eq!(find_files(&cache, "cfacts").len(), 1);
    assert_eq!(explain(&[]), first);
    assert_eq!(explain(&["--no-cache"]), first);
    let json: serde_json::Value = serde_json::from_str(&explain(&["--json"])).unwrap();
    assert_eq!(
        json["rule"],
        "starter.host.linking.resolve_from_loaded_library"
    );
    assert_eq!(json["total"], 1);
    let found = &json["matches"][0];
    assert_eq!(found["address"], "0x4016c1");
    assert_eq!(found["function"], "0x4016b0");
    let derivation = found["derivation"].as_array().unwrap();
    assert_eq!(derivation[0]["depth"], 0);
    assert!(
        derivation
            .iter()
            .any(|fact| fact["fact"] == "call_api(0x4016b5, \"kernel32.dll\", \"LoadLibraryA\")"),
        "{derivation:?}"
    );
    assert!(found["values"].as_array().unwrap().iter().any(|value| {
        value["description"]
            .as_str()
            .unwrap()
            .contains("result of the call at 0x4016b5")
    }));
}

#[cfg(feature = "mcp")]
#[test]
fn serves_mcp_over_standard_input_and_output() {
    capibara_testdata::require!();
    use std::io::Write;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let pack = starter_pack();
    let mut child = Command::new(env!("CARGO_BIN_EXE_capibara"))
        .args([
            "mcp",
            "--no-installed",
            "--pack",
            pack.to_str().unwrap(),
            "--root",
            root.to_str().unwrap(),
        ])
        .env("CAPIBARA_CACHE_MB", "0")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let meta = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;
    let file = corpus("obfuscated-pe-x86_64.exe");
    let messages = [
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{{{meta}}}}}"#),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{{meta},"name":"analyze","arguments":{{"path":{:?}}}}}}}"#,
            file.to_str().unwrap()
        ),
    ];
    let mut stdin = child.stdin.take().unwrap();
    for message in messages {
        writeln!(stdin, "{message}").unwrap();
    }
    // Closing the input ends the session after the answers.
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    // Standard output has only messages, one per line.
    let answers: Vec<serde_json::Value> = stdout(&output)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0]["result"]["supportedVersions"][0], "2026-07-28");
    let report = &answers[1]["result"]["structuredContent"];
    assert_eq!(report["schema_version"], "1.1.0");
    assert!(
        report["analysis"]["verdicts"]["confirmed"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("8 rules from 1 packs"));
}

#[cfg(feature = "mcp")]
#[test]
fn mcp_needs_the_directories_that_it_may_read() {
    let output = capibara(&["mcp", "--no-installed"]);
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("--root"), "{error}");
}
