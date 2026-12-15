//! Tests of the plugin sandbox, with plugins written in the WebAssembly
//! text format.

use std::path::{Path, PathBuf};

use capibara_facts::{Facts, Term};
use capibara_loader::{Arch, load_raw};
use capibara_plugins::{Limits, Plugins};
use capibara_rules::{Pack, parse_manifest};

/// A pack named demo with one plugin, which declares the facts `found`
/// (int, int) and `sum` (int).
fn pack(wat: &str) -> Pack {
    let manifest = parse_manifest(
        r#"
[pack]
name = "demo"
version = "1.0.0"
schema = "^1.0"

[[plugin]]
name = "probe"
file = "plugins/probe.wasm"

[[plugin.fact]]
name = "found"
arguments = ["function: int", "first_byte: int"]

[[plugin.fact]]
name = "sum"
arguments = ["value: int"]

[[plugin.fact]]
name = "note"
arguments = ["text: string"]
"#,
        Path::new("pack.toml"),
    )
    .unwrap();
    Pack {
        root: PathBuf::from("demo"),
        manifest,
        files: Vec::new(),
        signatures: Vec::new(),
        modules: vec![wat::parse_str(wat).unwrap()],
    }
}

/// Raw x86-64 code at 0x400000: a function that returns the sum of its
/// first two arguments in either calling convention, since the registers
/// of the other one start at zero.
const CODE: &[u8] = &[
    0x48, 0x8d, 0x04, 0x11, // lea rax, [rcx + rdx]
    0x48, 0x01, 0xf8, // add rax, rdi
    0x48, 0x01, 0xf0, // add rax, rsi
    0xc3, // ret
];

fn facts() -> Facts {
    let mut facts = Facts::new();
    for function in [0x400000u64, 0x400004] {
        facts.insert("function", vec![function.into()]).unwrap();
    }
    facts
}

const IMPORTS: &str = r#"
  (import "capibara" "read_memory" (func $read (param i64 i32 i32) (result i32)))
  (import "capibara" "query" (func $query (param i32 i32) (result i32)))
  (import "capibara" "query_rows" (func $rows (param i32) (result i32)))
  (import "capibara" "query_row" (func $row (param i32 i32 i32 i32) (result i32)))
  (import "capibara" "add_fact" (func $add (param i32 i32 i32 i32) (result i32)))
  (import "capibara" "log" (func $log (param i32 i32) (result i32)))
  (import "capibara" "scratch" (func $scratch (result i64)))
  (import "capibara" "call" (func $call (param i64 i32 i32 i32 i32) (result i32)))
  (import "capibara" "call_result" (func $result (param i32 i32) (result i32)))
  (import "capibara" "call_read" (func $call_read (param i32 i64 i32 i32) (result i32)))
  (import "capibara" "error" (func $error (param i32 i32) (result i32)))
  (memory (export "memory") 1)
"#;

/// For each function, reads its first byte and adds found(function, byte);
/// then calls the function at 0x400000 with 3 and 4, checks that the input
/// it wrote to the scratch memory reads back, and adds sum(result).
const PROBE: &str = r#"
  (data (i32.const 0) "function(F)")
  (data (i32.const 32) "found")
  (data (i32.const 48) "sum")
  (data (i32.const 64) "probing")
  (data (i32.const 96) "XYZ")
  (func (export "run") (result i32)
    (local $query i32) (local $count i32) (local $index i32) (local $call i32)
    (drop (call $log (i32.const 64) (i32.const 7)))
    (local.set $query (call $query (i32.const 0) (i32.const 11)))
    (if (i32.lt_s (local.get $query) (i32.const 0)) (then (return (i32.const 1))))
    (local.set $count (call $rows (local.get $query)))
    (block $done
      (loop $next
        (br_if $done (i32.ge_s (local.get $index) (local.get $count)))
        ;; The row, [0, F], at 256; then [0, byte] after it.
        (if (i32.ne (call $row (local.get $query) (local.get $index) (i32.const 256) (i32.const 64))
                    (i32.const 9))
          (then (return (i32.const 2))))
        (if (i32.ne (call $read (i64.load (i32.const 257)) (i32.const 300) (i32.const 1))
                    (i32.const 1))
          (then (return (i32.const 3))))
        (i32.store8 (i32.const 265) (i32.const 0))
        (i64.store (i32.const 266) (i64.load8_u (i32.const 300)))
        (if (call $add (i32.const 32) (i32.const 5) (i32.const 256) (i32.const 18))
          (then (return (i32.const 4))))
        (local.set $index (i32.add (local.get $index) (i32.const 1)))
        (br $next)))
    ;; Arguments 3 and 4 at 400, the call, and its result at 420.
    (i64.store (i32.const 400) (i64.const 3))
    (i64.store (i32.const 408) (i64.const 4))
    (local.set $call (call $call (i64.const 0x400000) (i32.const 400) (i32.const 2)
                                 (i32.const 96) (i32.const 3)))
    (if (i32.lt_s (local.get $call) (i32.const 0)) (then (return (i32.const 5))))
    (drop (call $result (local.get $call) (i32.const 420)))
    (if (i32.ne (call $call_read (local.get $call) (call $scratch) (i32.const 500) (i32.const 3))
                (i32.const 3))
      (then (return (i32.const 6))))
    (if (i32.ne (i32.load8_u (i32.const 502)) (i32.const 90))
      (then (return (i32.const 7))))
    (i32.store8 (i32.const 440) (i32.const 0))
    (i64.store (i32.const 441) (i64.load (i32.const 420)))
    (if (call $add (i32.const 48) (i32.const 3) (i32.const 440) (i32.const 9))
      (then (return (i32.const 8))))
    (i32.const 0))
"#;

fn module(body: &str) -> String {
    format!("(module {IMPORTS} {body})")
}

#[test]
fn plugins_read_memory_query_call_and_add_facts() {
    let image = load_raw(CODE, Arch::X86_64, 0x400000);
    let plugins = Plugins::new(&[pack(&module(PROBE))]).unwrap();
    assert_eq!(plugins.names(), ["demo.probe"]);
    let mut facts = facts();
    let outcomes = plugins.run(&image, &mut facts);
    assert_eq!(outcomes[0].failure, None, "{outcomes:?}");
    assert_eq!(outcomes[0].messages, ["probing"]);
    assert_eq!(outcomes[0].facts, 3);
    let found: Vec<Vec<Term>> = facts.relation("demo.found").map(<[Term]>::to_vec).collect();
    assert_eq!(
        found,
        [
            vec![Term::Int(0x400000), Term::Int(0x48)],
            vec![Term::Int(0x400004), Term::Int(0x48)],
        ]
    );
    let sum: Vec<Vec<Term>> = facts.relation("demo.sum").map(<[Term]>::to_vec).collect();
    assert_eq!(sum, [vec![Term::Int(7)]]);
}

#[test]
fn limits_stop_plugins() {
    let image = load_raw(CODE, Arch::X86_64, 0x400000);
    let run = |body: &str, limits: Limits| {
        let plugins = Plugins::with_limits(&[pack(&module(body))], limits).unwrap();
        let mut facts = facts();
        let outcome = plugins.run(&image, &mut facts).remove(0);
        (outcome, facts)
    };
    let small = Limits {
        fuel: 100_000,
        ..Limits::default()
    };
    // A loop that never ends runs out of fuel.
    let (outcome, _) = run(
        r#"(func (export "run") (result i32) (loop $forever (br $forever)) (i32.const 0))"#,
        small,
    );
    assert_eq!(
        outcome.failure.as_deref(),
        Some("the plugin ran out of fuel")
    );

    // Memory can't grow past the limit.
    let (outcome, _) = run(
        r#"(func (export "run") (result i32)
             (if (i32.eq (memory.grow (i32.const 8192)) (i32.const -1))
               (then (return (i32.const 9))))
             (i32.const 0))"#,
        Limits::default(),
    );
    assert_eq!(outcome.failure.as_deref(), Some("run returned 9"));

    // A fact that doesn't match its declaration fails, and a plugin that
    // fails adds nothing, even the facts it added before.
    let (outcome, after) = run(
        r#"(data (i32.const 32) "found") (data (i32.const 48) "sum")
           (func (export "run") (result i32)
             (i32.store8 (i32.const 100) (i32.const 0))
             (i64.store (i32.const 101) (i64.const 7))
             (if (call $add (i32.const 48) (i32.const 3) (i32.const 100) (i32.const 9))
               (then (return (i32.const 1))))
             (call $add (i32.const 32) (i32.const 5) (i32.const 100) (i32.const 9)))"#,
        Limits::default(),
    );
    assert_eq!(
        outcome.failure.as_deref(),
        Some("run returned -4: the values don't match the arguments that found declares")
    );
    assert_eq!(after.relation("demo.sum").count(), 0);

    // A query with an error.
    let (outcome, _) = run(
        r#"(data (i32.const 0) "no_such_thing(X)")
           (func (export "run") (result i32)
             (call $query (i32.const 0) (i32.const 16)))"#,
        Limits::default(),
    );
    assert!(
        outcome
            .failure
            .as_deref()
            .is_some_and(|failure| failure.starts_with("run returned -2: unknown predicate")),
        "{outcome:?}"
    );

    // A function that doesn't return within the limit of instructions.
    let spin = load_raw(&[0xeb, 0xfe], Arch::X86_64, 0x400000);
    let plugins = Plugins::with_limits(
        &[pack(&module(
            r#"(func (export "run") (result i32)
                 (call $call (i64.const 0x400000) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))"#,
        ))],
        Limits {
            call_steps: 1000,
            ..Limits::default()
        },
    )
    .unwrap();
    let outcome = plugins.run(&spin, &mut facts()).remove(0);
    assert!(
        outcome
            .failure
            .as_deref()
            .is_some_and(|failure| failure.contains("didn't return")),
        "{outcome:?}"
    );
}

#[test]
fn plugins_get_nothing_else() {
    let image = load_raw(CODE, Arch::X86_64, 0x400000);
    let plugins = Plugins::new(&[pack(
        r#"(module
             (import "wasi_snapshot_preview1" "fd_write"
               (func $write (param i32 i32 i32 i32) (result i32)))
             (memory (export "memory") 1)
             (func (export "run") (result i32) (i32.const 0)))"#,
    )])
    .unwrap();
    let outcome = plugins.run(&image, &mut facts()).remove(0);
    assert!(
        outcome.failure.as_deref().is_some_and(
            |failure| failure.contains("imports something that Capibara doesn't provide")
        ),
        "{outcome:?}"
    );
    // A module that isn't WebAssembly doesn't compile.
    let mut broken = pack("(module)");
    broken.modules = vec![b"not wasm".to_vec()];
    let error = Plugins::new(&[broken]).unwrap_err().to_string();
    assert!(
        error.contains("isn't a valid WebAssembly module"),
        "{error}"
    );
}

#[test]
fn host_work_and_memory_have_limits() {
    let image = load_raw(CODE, Arch::X86_64, 0x400000);
    let run = |body: &str, limits: Limits| {
        let plugins = Plugins::with_limits(&[pack(&module(body))], limits).unwrap();
        plugins.run(&image, &mut facts()).remove(0)
    };
    // Facts that Capibara keeps count against the limit of memory, here
    // a megabyte: a string of 60,000 bytes fits 17 times.
    let outcome = run(
        r#"(data (i32.const 0) "note")
           (func (export "run") (result i32)
             (local $i i32) (local $code i32)
             (i32.store8 (i32.const 16) (i32.const 1))
             (i32.store (i32.const 17) (i32.const 60000))
             (loop $next
               (local.set $code (call $add (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 60005)))
               (if (local.get $code) (then (return (local.get $code))))
               (local.set $i (i32.add (local.get $i) (i32.const 1)))
               (br_if $next (i32.lt_u (local.get $i) (i32.const 100))))
             (i32.const 0))"#,
        Limits {
            held: 1 << 20,
            ..Limits::default()
        },
    );
    assert_eq!(
        outcome.failure.as_deref(),
        Some("run returned -3: the plugin added too many facts")
    );

    // Reads cost fuel by their length, so many large reads run out.
    let outcome = run(
        r#"(func (export "run") (result i32)
             (local $i i32)
             (loop $next
               (drop (call $read (i64.const 0x400000) (i32.const 0) (i32.const 60000)))
               (local.set $i (i32.add (local.get $i) (i32.const 1)))
               (br_if $next (i32.lt_u (local.get $i) (i32.const 1000))))
             (i32.const 0))"#,
        Limits {
            fuel: 100_000,
            ..Limits::default()
        },
    );
    assert_eq!(
        outcome.failure.as_deref(),
        Some("the plugin ran out of fuel")
    );

    // A length beyond the plugin's memory is refused, not allocated.
    let outcome = run(
        r#"(data (i32.const 0) "note")
           (func (export "run") (result i32)
             (call $add (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 0x7fffffff)))"#,
        Limits::default(),
    );
    assert_eq!(
        outcome.failure.as_deref(),
        Some("run returned -1: the name or the row isn't valid")
    );
}
