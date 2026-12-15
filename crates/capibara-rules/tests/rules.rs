//! Tests of checking, compiling, and running rules.

use capibara_facts::{Facts, Term, Type};
use capibara_rules::{
    Compiled, DEFAULT_BUDGET, Diagnostic, PackSource, QUERY_FILE, QueryResults, Severity, compile,
    compile_query, explain, run, run_query,
};

fn pack(name: &str, files: &[(&str, &str)]) -> PackSource {
    PackSource {
        name: name.into(),
        files: files
            .iter()
            .map(|(file, text)| (file.to_string(), text.to_string()))
            .collect(),
        facts: Vec::new(),
    }
}

fn compile_ok(packs: &[PackSource]) -> (Compiled, Vec<Diagnostic>) {
    let (compiled, diagnostics) = compile(packs);
    match compiled {
        Some(compiled) => (compiled, diagnostics),
        None => panic!("{diagnostics:#?}"),
    }
}

fn errors(text: &str) -> Vec<String> {
    let (compiled, diagnostics) = compile(&[pack("test", &[("test.rule", text)])]);
    assert!(compiled.is_none(), "expected errors in {text}");
    diagnostics
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| diagnostic.message)
        .collect()
}

fn warnings(text: &str) -> Vec<String> {
    let (_, diagnostics) = compile_ok(&[pack("test", &[("test.rule", text)])]);
    diagnostics
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Warning)
        .map(|diagnostic| diagnostic.message)
        .collect()
}

/// Facts for two functions: 0x100 allocates executable memory and creates
/// a process; 0x200 only allocates.
fn sample() -> Facts {
    let mut facts = Facts::new();
    let mut add = |predicate: &str, terms: Vec<Term>| facts.insert(predicate, terms).unwrap();
    add("file", vec!["00".into(), "pe".into(), "x86".into()]);
    add("os", vec!["windows".into()]);
    for (site, function) in [
        (0x101, 0x100),
        (0x102, 0x100),
        (0x103, 0x100),
        (0x201, 0x200),
    ] {
        add("in_function", vec![Term::Int(site), Term::Int(function)]);
        add("insn", vec![Term::Int(site), "call".into()]);
    }
    add("function", vec![Term::Int(0x100)]);
    add("function", vec![Term::Int(0x200)]);
    add(
        "call_api",
        vec![
            Term::Int(0x101),
            "kernel32.dll".into(),
            "VirtualAlloc".into(),
        ],
    );
    add(
        "operand_number",
        vec![Term::Int(0x102), Term::Int(1), Term::Int(0x40)],
    );
    add(
        "call_api",
        vec![
            Term::Int(0x103),
            "kernel32.dll".into(),
            "CreateProcessA".into(),
        ],
    );
    add(
        "call_api",
        vec![
            Term::Int(0x201),
            "KERNEL32.DLL".into(),
            "VirtualAlloc".into(),
        ],
    );
    add("calls", vec![Term::Int(0x200), Term::Int(0x100)]);
    facts
}

const RULES: &str = r#"
# Allocates memory that can be written and run.
rule host.memory.allocate_rwx {
  meta {
    name = "allocate memory that can be written and run"
    scope = function
    attack = ["T1055"]
  }
  match(F) :-
    in_function(A, F),
    call_api(A, Library, "VirtualAlloc"),
    iequal(Library, "kernel32.dll"),
    in_function(N, F),
    operand_number(N, _, 0x40).
}

rule host.process.create {
  meta { name = "create a process" scope = instruction }
  match(S) :- call_api(S, _, Name), prefix(Name, "CreateProcess").
}

# A function that injects: it allocates executable memory and creates a
# process, possibly in a function that it calls.
rule host.process.inject {
  meta { name = "allocate memory and start a process" scope = function }
  match(F) :-
    capability(host.memory.allocate_rwx, F),
    within(S, F),
    capability(host.process.create, S).
}

# Functions that call nothing but are called.
leaf(F) :- function(F), not calls(F, _).
called(F) :- calls(_, F).

rule shape.called_leaf {
  meta { name = "a leaf that something calls" scope = function }
  match(F) :- leaf(F), called(F).
}

rule shape.busy {
  meta { name = "at least three calls" scope = function }
  match(F) :- function(F), count(S; in_function(S, F), insn(S, "call")) >= 3.
}

rule file.windows {
  meta { name = "a Windows file" scope = file }
  match() :- os("windows"), file(_, Format, _), regex(Format, "^p[e]$").
}
"#;

fn matches(compiled: &Compiled, facts: &Facts) -> Vec<(String, u64)> {
    let result = run(compiled, facts, DEFAULT_BUDGET).unwrap();
    assert!(!result.outcome.partial);
    result
        .matches
        .iter()
        .map(|found| (compiled.rules[found.rule].name.clone(), found.location))
        .collect()
}

#[test]
fn runs_rules_over_facts() {
    let (compiled, diagnostics) = compile_ok(&[pack("core", &[("core.rule", RULES)])]);
    assert!(diagnostics.is_empty(), "{diagnostics:#?}");
    assert_eq!(
        matches(&compiled, &sample()),
        [
            ("core.host.memory.allocate_rwx".into(), 0x100),
            ("core.host.process.create".into(), 0x103),
            ("core.host.process.inject".into(), 0x100),
            ("core.shape.called_leaf".into(), 0x100),
            ("core.shape.busy".into(), 0x100),
            ("core.file.windows".into(), 0),
        ]
    );
    let inject = &compiled.rules[2];
    assert_eq!(
        inject.meta_strings("name"),
        ["allocate memory and start a process"]
    );
    assert_eq!(compiled.rules[0].meta_strings("attack"), ["T1055"]);
}

#[test]
fn rules_refer_to_rules_in_other_packs() {
    let extra = r#"
rule rwx_and_more {
  meta { name = "uses a core rule" scope = function }
  match(F) :- capability(core.host.memory.allocate_rwx, F), function(F).
}
"#;
    let (compiled, _) = compile_ok(&[
        pack("core", &[("core.rule", RULES)]),
        pack("extra", &[("extra.rule", extra)]),
    ]);
    assert!(matches(&compiled, &sample()).contains(&("extra.rwx_and_more".into(), 0x100)));
}

#[test]
fn explains_matches() {
    let (compiled, _) = compile_ok(&[pack("core", &[("core.rule", RULES)])]);
    let result = run(&compiled, &sample(), DEFAULT_BUDGET).unwrap();
    let inject = result
        .matches
        .iter()
        .find(|found| compiled.rules[found.rule].name == "core.host.process.inject")
        .unwrap();
    let lines = explain(&compiled, &result, inject);
    let text = lines.join("\n");
    // Integers below 4096 print in decimal, as in snapshots.
    assert!(
        text.starts_with("rule:core.host.process.inject(256)"),
        "{text}"
    );
    assert!(
        text.contains("by core.host.process.inject clause 1"),
        "{text}"
    );
    assert!(
        text.contains("call_api(257, \"kernel32.dll\", \"VirtualAlloc\")"),
        "{text}"
    );
    assert!(
        text.contains("rule:core.host.process.create(259)"),
        "{text}"
    );
}

#[test]
fn reports_errors() {
    for (text, expected) in [
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- nonsense(F). }",
            "unknown predicate nonsense",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F, F). }",
            "function takes 1 arguments, not 2",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F), insn(F, F). }",
            "F is used as both int and string",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- insn(F, 3). }",
            "insn expects string where 3 is given",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- not function(F). }",
            "F in the head must appear in a positive literal",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F), not insn(S, \"x\"). }",
            "S in a negated literal",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F), X < 3. }",
            "X in a comparison",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- capability(nope, F). }",
            "unknown rule nope",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F), insn(S, M), regex(M, \"(\"). }",
            "bad regular expression",
        ),
        (
            "rule a { meta { name = \"a\" } match(F) :- function(F). }",
            "needs scope",
        ),
        (
            "rule a { meta { scope = function } match(F) :- function(F). }",
            "needs name",
        ),
        (
            "rule a { meta { name = \"a\" scope = galaxy } match(F) :- function(F). }",
            "unknown scope galaxy",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } other(F) :- function(F). }",
            "clauses of a rule define match",
        ),
        (
            "rule a { meta { name = \"a\" scope = file } match(F) :- function(F). }",
            "match of a file rule takes 0 arguments",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F). }\nrule a { meta { name = \"a\" scope = function } match(F) :- function(F). }",
            "rule test.a is defined twice",
        ),
        (
            "p(X) :- function(X), not q(X).\nq(X) :- function(X), not p(X).",
            "depends on itself through negation",
        ),
        ("function(1).", "a pack can't define it"),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F)",
            "expected .",
        ),
    ] {
        let found = errors(text);
        assert!(
            found.iter().any(|message| message.contains(expected)),
            "{text}\nexpected {expected:?}, found {found:#?}"
        );
    }
}

#[test]
fn reports_warnings() {
    let found = warnings(
        "rule a { meta { name = \"a\" scope = function unknown = 1 } match(F) :- function(F), insn(S, \"nop\"), insn(T, \"ret\"), T > 0. }",
    );
    assert!(
        found
            .iter()
            .any(|message| message.contains("unknown metadata key unknown")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|message| message.contains("variable S appears only once")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|message| message.contains("share no variable")),
        "{found:?}"
    );
}

#[test]
fn diagnostics_name_files_and_positions() {
    let (_, diagnostics) = compile(&[pack(
        "test",
        &[(
            "rules/a.rule",
            "rule a {\n  meta { name = \"a\" scope = function }\n  match(F) :- nope(F).\n}\n",
        )],
    )]);
    let error = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.severity == Severity::Error)
        .unwrap();
    assert_eq!(
        error.to_string(),
        "rules/a.rule:3:15: error: unknown predicate nope"
    );
}

#[test]
fn derived_predicates_follow_calls() {
    let mut facts = sample();
    facts
        .insert("calls", vec![Term::Int(0x300), Term::Int(0x200)])
        .unwrap();
    facts.insert("function", vec![Term::Int(0x300)]).unwrap();
    let rule = r#"
rule deep {
  meta { name = "reaches VirtualAlloc through calls" scope = function }
  match(F) :- calls_transitively(F, G), in_function(S, G), call_api(S, _, "VirtualAlloc").
}
"#;
    let (compiled, _) = compile_ok(&[pack("test", &[("test.rule", rule)])]);
    let found: Vec<u64> = matches(&compiled, &facts)
        .into_iter()
        .map(|(_, location)| location)
        .collect();
    assert_eq!(found, [0x200, 0x300]);
}

#[test]
fn budgets_stop_evaluation() {
    let (compiled, _) = compile_ok(&[pack("core", &[("core.rule", RULES)])]);
    let result = run(&compiled, &sample(), 3).unwrap();
    assert!(result.outcome.partial);
}

#[test]
fn computes_only_the_predicates_that_rules_need() {
    let (compiled, diagnostics) = compile(&[]);
    let compiled = compiled.unwrap_or_else(|| panic!("{diagnostics:?}"));
    assert!(compiled.program.rules.is_empty());

    let source = pack(
        "core",
        &[(
            "a.rule",
            "unused(F) :- function(F).\nrule nested { meta { name = \"nested\" scope = function } match(F) :- within(S, F), insn(S, \"cpuid\"). }",
        )],
    );
    let (compiled, diagnostics) = compile(&[source]);
    let compiled = compiled.unwrap_or_else(|| panic!("{diagnostics:?}"));
    let labels: Vec<&str> = compiled
        .program
        .rules
        .iter()
        .map(|rule| rule.label.as_str())
        .collect();
    // The rule, two clauses of within and two of calls_transitively, each
    // computed only for the sites and functions that the rule asks about,
    // and the rules that pass on the demand, but not the unused helper.
    assert_eq!(labels.len(), 8, "{labels:?}");
    for label in [
        "core.nested clause 1",
        "demand of within from core.nested clause 1",
        "within clause 1 for magic:within:bf",
        "within clause 2 for magic:within:bf",
        "calls_transitively clause 2 for magic:calls_transitively:fb",
    ] {
        assert!(labels.contains(&label), "{labels:?}");
    }
    assert!(
        !labels.iter().any(|label| label.contains("unused")),
        "{labels:?}"
    );
}

/// Data flow facts for two callers of an identity function G at 0x3000 and
/// of a function H at 0x4000 that returns a key:
///
/// - 0x1000 passes a secret through G and writes the result, and sends the
///   key that H returns;
/// - 0x2000 passes something else through G and writes the result, and
///   sends the key too;
/// - G logs its parameter.
fn flow_sample() -> Facts {
    let mut facts = Facts::new();
    let mut add = |predicate: &str, terms: Vec<Term>| facts.insert(predicate, terms).unwrap();
    let int = Term::Int;
    for (value, function) in [
        (1, 0x1000),
        (2, 0x1000),
        (3, 0x2000),
        (4, 0x2000),
        (5, 0x3000),
        (6, 0x3000),
        (7, 0x4000),
        (8, 0x4000),
        (9, 0x1000),
        (10, 0x2000),
    ] {
        add("value", vec![int(value), int(function)]);
    }
    for (site, name) in [
        (0x1005, "GetSecret"),
        (0x1020, "WriteFile"),
        (0x1040, "Send"),
        (0x2020, "WriteFile"),
        (0x2040, "Send"),
        (0x3005, "Log"),
        (0x4005, "GetKey"),
    ] {
        add(
            "call_api",
            vec![int(site), "kernel32.dll".into(), name.into()],
        );
    }
    add("ret", vec![int(0x1005), int(1)]);
    add("ret", vec![int(0x4005), int(7)]);
    // G passes its parameter to its return value and to Log.
    add("param", vec![int(0x3000), int(0), int(5)]);
    add("return_value", vec![int(0x3000), int(6)]);
    add("flow", vec![int(5), int(6)]);
    add("arg", vec![int(0x3005), int(0), int(5)]);
    // H returns the key.
    add("return_value", vec![int(0x4000), int(8)]);
    add("flow", vec![int(7), int(8)]);
    for (call, argument, result) in [(0x1010, 1, 2), (0x2010, 3, 4)] {
        add("call", vec![int(call), int(0x3000)]);
        add("arg", vec![int(call), int(0), int(argument)]);
        add("ret", vec![int(call), int(result)]);
        add("call_flow", vec![int(call), int(argument), int(5)]);
        add("return_flow", vec![int(call), int(6), int(result)]);
    }
    for (call, result) in [(0x1030, 9), (0x2030, 10)] {
        add("call", vec![int(call), int(0x4000)]);
        add("ret", vec![int(call), int(result)]);
        add("return_flow", vec![int(call), int(8), int(result)]);
    }
    add("arg", vec![int(0x1020), int(1), int(2)]);
    add("arg", vec![int(0x2020), int(1), int(4)]);
    add("arg", vec![int(0x1040), int(0), int(9)]);
    add("arg", vec![int(0x2040), int(0), int(10)]);
    facts
}

#[test]
fn flows_return_only_to_the_call_they_entered_from() {
    let source = pack(
        "flow",
        &[(
            "flow.rule",
            r#"
            rule leak {
              meta { name = "write a secret" scope = instruction }
              match(S) :-
                call_api(Source, _, "GetSecret"), ret(Source, A),
                call_api(S, _, "WriteFile"), arg(S, 1, B), flows(A, B).
            }
            rule log {
              meta { name = "log a secret" scope = instruction }
              match(S) :-
                call_api(Source, _, "GetSecret"), ret(Source, A),
                call_api(S, _, "Log"), arg(S, 0, B), flows(A, B).
            }
            rule send {
              meta { name = "send a key" scope = instruction }
              match(S) :-
                call_api(Source, _, "GetKey"), ret(Source, A),
                call_api(S, _, "Send"), arg(S, 0, B), flows(A, B).
            }
            "#,
        )],
    );
    let (compiled, _) = compile_ok(&[source]);
    let found = matches(&compiled, &flow_sample());
    assert_eq!(
        found,
        [
            // The secret passes through G back to its own caller only.
            ("flow.leak".to_string(), 0x1020),
            // It also reaches the call that G makes.
            ("flow.log".to_string(), 0x3005),
            // The key leaves H for both of its callers.
            ("flow.send".to_string(), 0x1040),
            ("flow.send".to_string(), 0x2040),
        ]
    );
}

/// Facts for a program whose entry 0x100 calls 0x200, which calls 0x300.
/// 0x400 is called by nothing, and 0x500 only by 0x400. 0x600 is a
/// callback whose address the program takes.
///
/// 0x100 has blocks 0x100 -> 0x110, with a call to 0x200 at 0x112, then a
/// write at 0x114. 0x200 has one block with a call to 0x300 at 0x201.
fn reach_sample() -> Facts {
    let mut facts = Facts::new();
    let mut add = |predicate: &str, terms: Vec<Term>| facts.insert(predicate, terms).unwrap();
    let int = Term::Int;
    for function in [0x100, 0x200, 0x300, 0x400, 0x500, 0x600] {
        add("function", vec![int(function)]);
    }
    add("entry", vec![int(0x100), "program".into()]);
    add("address_taken", vec![int(0x600)]);
    let blocks: &[(u64, u64, &[u64])] = &[
        (0x100, 0x100, &[0x100, 0x101]),
        (0x110, 0x100, &[0x110, 0x112, 0x114]),
        (0x200, 0x200, &[0x200, 0x201, 0x202]),
        (0x300, 0x300, &[0x300]),
        (0x400, 0x400, &[0x400, 0x401]),
        (0x500, 0x500, &[0x500]),
        (0x600, 0x600, &[0x600]),
    ];
    for &(block, function, sites) in blocks {
        add("block", vec![int(block), int(function)]);
        for &site in sites {
            add("in_block", vec![int(site), int(block)]);
            add("in_function", vec![int(site), int(function)]);
        }
    }
    add("edge", vec![int(0x100), int(0x110), "fall_through".into()]);
    for (site, caller, callee) in [
        (0x112, 0x100, 0x200),
        (0x201, 0x200, 0x300),
        (0x401, 0x400, 0x500),
    ] {
        add("call", vec![int(site), int(callee)]);
        add("calls", vec![int(caller), int(callee)]);
    }
    for (site, name) in [
        (0x101, "Open"),
        (0x114, "Write"),
        (0x300, "Create"),
        (0x202, "Close"),
        (0x500, "Hidden"),
        (0x600, "Callback"),
    ] {
        add(
            "call_api",
            vec![int(site), "kernel32.dll".into(), name.into()],
        );
    }
    facts
}

#[test]
fn finds_what_execution_reaches() {
    let source = pack(
        "reach",
        &[(
            "reach.rule",
            r#"
            rule live {
              meta { name = "reachable call" scope = instruction }
              match(S) :- call_api(S, _, _), reachable(S).
            }
            rule dead {
              meta { name = "unreachable call" scope = instruction }
              match(S) :- call_api(S, _, _), not reachable(S).
            }
            rule then_create {
              meta { name = "open, then create" scope = instruction }
              match(B) :- call_api(A, _, "Open"), call_api(B, _, "Create"), reaches(A, B).
            }
            rule then_close {
              meta { name = "create, then close" scope = instruction }
              match(B) :- call_api(A, _, "Create"), call_api(B, _, "Close"), reaches(A, B).
            }
            rule then_write {
              meta { name = "create, then write" scope = instruction }
              match(B) :- call_api(A, _, "Create"), call_api(B, _, "Write"), reaches(A, B).
            }
            rule backward {
              meta { name = "write, then open" scope = instruction }
              match(B) :- call_api(A, _, "Write"), call_api(B, _, "Open"), reaches(A, B).
            }
            "#,
        )],
    );
    let (compiled, _) = compile_ok(&[source]);
    let found = matches(&compiled, &reach_sample());
    let named = |rule: &str| -> Vec<u64> {
        found
            .iter()
            .filter(|(name, _)| name == &format!("reach.{rule}"))
            .map(|(_, location)| *location)
            .collect()
    };
    assert_eq!(named("live"), [0x101, 0x114, 0x202, 0x300, 0x600]);
    assert_eq!(named("dead"), [0x500]);
    // Into a callee of a callee.
    assert_eq!(named("then_create"), [0x300]);
    // Out of 0x300 to the rest of its caller.
    assert_eq!(named("then_close"), [0x202]);
    // Out through two returns.
    assert_eq!(named("then_write"), [0x114]);
    // Nothing goes back.
    assert!(named("backward").is_empty());
}

#[test]
fn atoms_can_restrict_the_sources_of_facts() {
    let rules = r#"
rule any_alloc {
  meta { name = "allocate" scope = instruction }
  match(S) :- call_api(S, _, "VirtualAlloc").
}
rule hidden_alloc {
  meta { name = "allocate where only normalization sees it" scope = instruction }
  match(S) :- call_api(S, _, "VirtualAlloc") from [runtime_imports, api_hashing].
}
rule visible_alloc {
  meta { name = "allocate where extraction sees it" scope = instruction }
  match(S) :- call_api(S, _, "VirtualAlloc") from original.
}
rule hashed_in_function {
  meta { name = "a function that hashes an allocation" scope = function }
  match(F) :-
    in_function(S, F),
    call_api(S, _, Name) from api_hashing,
    not call_api(S, _, Name) from original,
    Name = "VirtualAlloc".
}
"#;
    let (compiled, diagnostics) = compile_ok(&[pack("t", &[("t.rule", rules)])]);
    assert!(diagnostics.is_empty(), "{diagnostics:#?}");
    let mut facts = Facts::new();
    let call = |site: u64| {
        vec![
            Term::Int(site),
            "kernel32.dll".into(),
            "VirtualAlloc".into(),
        ]
    };
    facts.insert("call_api", call(0x101)).unwrap();
    facts
        .insert_from("api_hashing", "call_api", call(0x201))
        .unwrap();
    facts
        .insert_from("runtime_imports", "call_api", call(0x301))
        .unwrap();
    for (site, function) in [(0x101, 0x100), (0x201, 0x200), (0x301, 0x300)] {
        facts
            .insert("in_function", vec![Term::Int(site), Term::Int(function)])
            .unwrap();
    }
    assert_eq!(
        matches(&compiled, &facts),
        [
            ("t.any_alloc".into(), 0x101),
            ("t.any_alloc".into(), 0x201),
            ("t.any_alloc".into(), 0x301),
            ("t.hidden_alloc".into(), 0x201),
            ("t.hidden_alloc".into(), 0x301),
            ("t.visible_alloc".into(), 0x101),
            ("t.hashed_in_function".into(), 0x200),
        ]
    );
    // Explanations name the predicate, not the relation of the sources.
    let result = run(&compiled, &facts, DEFAULT_BUDGET).unwrap();
    let found = result
        .matches
        .iter()
        .find(|found| compiled.rules[found.rule].name == "t.hidden_alloc")
        .unwrap();
    let lines = explain(&compiled, &result, found);
    assert!(
        lines.iter().any(|line| line.contains("    call_api(513, ")),
        "{lines:#?}"
    );
}

#[test]
fn reports_bad_source_restrictions() {
    for (text, expected) in [
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F) from nowhere. }",
            "unknown source nowhere",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F), within(S, F) from original, insn(S, _). }",
            "within isn't a predicate of the fact schema",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) from original :- function(F). }",
            "only atoms in the body",
        ),
        (
            "rule a { meta { name = \"a\" scope = function } match(F) :- function(F) from [original. }",
            "expected ] after the sources",
        ),
    ] {
        let found = errors(text);
        assert!(
            found.iter().any(|message| message.contains(expected)),
            "{text}: {found:#?}"
        );
    }
}

fn query(packs: &[PackSource], text: &str) -> QueryResults {
    let (compiled, diagnostics) = compile_query(packs, text);
    let Some(compiled) = compiled else {
        panic!("{diagnostics:#?}")
    };
    run_query(&compiled, &sample(), DEFAULT_BUDGET).unwrap()
}

fn query_errors(text: &str) -> Vec<String> {
    let (compiled, diagnostics) = compile_query(&[pack("core", &[("core.rule", RULES)])], text);
    assert!(compiled.is_none(), "expected errors in {text}");
    diagnostics
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .inspect(|diagnostic| assert_eq!(diagnostic.file, QUERY_FILE))
        .map(|diagnostic| format!("{}: {}", diagnostic.position, diagnostic.message))
        .collect()
}

#[test]
fn answers_queries_over_facts() {
    let packs = [pack("core", &[("core.rule", RULES)])];
    let results = query(
        &packs,
        r#"call_api(S, Library, Name), iequal(Library, "kernel32.dll")"#,
    );
    assert_eq!(results.columns, ["S", "Library", "Name"]);
    assert_eq!(results.types, [Type::Int, Type::String, Type::String]);
    assert_eq!(
        results.rows,
        [
            vec![
                Term::Int(0x101),
                "kernel32.dll".into(),
                "VirtualAlloc".into()
            ],
            vec![
                Term::Int(0x103),
                "kernel32.dll".into(),
                "CreateProcessA".into()
            ],
            vec![
                Term::Int(0x201),
                "KERNEL32.DLL".into(),
                "VirtualAlloc".into()
            ],
        ]
    );
    assert!(!results.partial);

    // Wildcards leave values out, and the rows are distinct.
    let results = query(&packs, "in_function(_, F).");
    assert_eq!(results.columns, ["F"]);
    assert_eq!(
        results.rows,
        [vec![Term::Int(0x100)], vec![Term::Int(0x200)]]
    );

    // Derived predicates, rules, helpers, negation, and comparisons.
    let results = query(
        &packs,
        "capability(core.host.process.create, S), within(S, F), not leaf(F), S > 0x100",
    );
    assert_eq!(results.columns, ["S", "F"]);
    // 0x100 calls nothing, so it is a leaf, and only its caller remains.
    assert_eq!(results.rows, [vec![Term::Int(0x103), Term::Int(0x200)]]);

    // A query without variables has one empty row when it holds.
    let results = query(&packs, r#"os("windows")"#);
    assert!(results.columns.is_empty());
    assert_eq!(results.rows, [Vec::<Term>::new()]);
    assert!(query(&packs, r#"os("linux")"#).rows.is_empty());

    // Queries need no packs.
    let results = query(&[], "function(F), count(S; in_function(S, F)) >= 3");
    assert_eq!(results.rows, [vec![Term::Int(0x100)]]);

    // A variable that only a comparison binds takes the type of its value.
    let results = query(&[], r#"os(Name), Kind = "windows", Name = Kind"#);
    assert_eq!(results.columns, ["Name", "Kind"]);
    assert_eq!(results.types, [Type::String, Type::String]);
}

#[test]
fn queries_can_restrict_atoms_to_sources() {
    let mut facts = sample();
    facts
        .insert_from(
            "api_hashing",
            "call_api",
            vec![Term::Int(0x202), "kernel32.dll".into(), "WinExec".into()],
        )
        .unwrap();
    let (compiled, diagnostics) = compile_query(&[], "call_api(S, _, Name) from api_hashing");
    let Some(compiled) = compiled else {
        panic!("{diagnostics:#?}")
    };
    let results = run_query(&compiled, &facts, DEFAULT_BUDGET).unwrap();
    assert_eq!(results.rows, [vec![Term::Int(0x202), "WinExec".into()]]);
}

#[test]
fn queries_see_helpers_that_one_pack_defines() {
    let other = "leaf(F) :- function(F).\n";
    let packs = [
        pack("core", &[("core.rule", RULES)]),
        pack("other", &[("other.rule", other)]),
    ];
    let (compiled, diagnostics) = compile_query(&packs, "leaf(F)");
    assert!(compiled.is_none());
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message
                == "leaf is a helper predicate of more than one pack"),
        "{diagnostics:#?}"
    );
    assert_eq!(query(&packs, "called(F)").rows, [vec![Term::Int(0x100)]]);
}

#[test]
fn reports_errors_in_queries() {
    assert_eq!(query_errors(""), ["1:1: the query is empty"]);
    assert_eq!(
        query_errors("insn(S, M) insn(S, N)"),
        ["1:12: expected , or the end of the query, found \"insn\""]
    );
    assert_eq!(
        query_errors("nothing(X)"),
        ["1:1: unknown predicate nothing"]
    );
    assert_eq!(
        query_errors("insn(S, 3)"),
        ["1:1: insn expects string where 3 is given"]
    );
    assert!(
        query_errors("not insn(S, _)")
            .iter()
            .any(|error| error.contains("S")),
    );
    assert_eq!(
        query_errors("capability(nothing.here, S)"),
        ["1:1: unknown rule nothing.here"]
    );
}

#[test]
fn rules_use_the_facts_of_plugins() {
    let mut source = pack(
        "net",
        &[(
            "net.rule",
            "rule contacts_server {\n  meta { name = \"contact a configured server\" scope = function }\n  match(F) :- config_server(A, H), suffix(H, \".example\"), reference(S, A), in_function(S, F).\n}\n",
        )],
    );
    source.facts = vec![(
        "config_server".into(),
        vec![capibara_facts::Type::Int, capibara_facts::Type::String],
    )];
    let (compiled, diagnostics) = compile(std::slice::from_ref(&source));
    let compiled = compiled.unwrap_or_else(|| panic!("{diagnostics:?}"));
    let mut facts = Facts::new();
    facts
        .insert("in_function", vec![0x401010.into(), 0x401000.into()])
        .unwrap();
    facts
        .insert("reference", vec![0x401010.into(), 0x403000.into()])
        .unwrap();
    facts
        .insert_extension(
            "net.config_server",
            vec![0x403000.into(), "c2.example".into()],
        )
        .unwrap();
    let result = run(&compiled, &facts, DEFAULT_BUDGET).unwrap();
    assert_eq!(result.matches.len(), 1);
    // A fact with the wrong number of arguments, as a snapshot can hold,
    // is left out.
    facts
        .insert_extension("net.config_server", vec![0x403000.into()])
        .unwrap();
    let result = run(&compiled, &facts, DEFAULT_BUDGET).unwrap();
    assert_eq!(result.matches.len(), 1);

    // The types come from the declaration, and clauses can't define the
    // fact.
    let mut bad = source.clone();
    bad.files[0].1 = "config_server(1, 2).\n".into();
    let (_, diagnostics) = compile(&[bad]);
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("a plugin of the pack adds")),
        "{diagnostics:?}"
    );
    // Queries see the facts of every pack's plugins.
    let (query, diagnostics) = compile_query(&[source], "config_server(A, H)");
    let query = query.unwrap_or_else(|| panic!("{diagnostics:?}"));
    let results = run_query(&query, &facts, DEFAULT_BUDGET).unwrap();
    assert_eq!(results.rows.len(), 1);
}
