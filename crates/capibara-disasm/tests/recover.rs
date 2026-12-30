//! Tests of code recovery on hand-written code and on the test corpus.

use std::collections::BTreeSet;
use std::path::PathBuf;

use capibara_disasm::{
    CallTarget, EdgeKind, Flow, FunctionSource, Options, Program, classify, constants, recover,
};
use capibara_ir::Lifter;
use capibara_loader::{Arch, EntryKind, Image, ImportName, load, load_raw};
use capibara_sleigh::{Language, Sleigh};

fn sleigh(arch: Arch) -> Sleigh {
    Sleigh::new(Language::by_id(arch.sleigh_language()).unwrap()).unwrap()
}

fn recover_image(image: &Image) -> Program {
    recover(image, &mut sleigh(image.arch), &Options::default())
}

fn corpus(name: &str) -> Image {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    load(&std::fs::read(path).unwrap()).unwrap()
}

/// Returns the address of a symbol.
fn symbol(image: &Image, name: &str) -> u64 {
    image
        .symbols
        .iter()
        .find(|symbol| symbol.name == name)
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

/// Follows thunks from a call target to the function or import that does
/// the work.
fn through_thunks(program: &Program, mut target: CallTarget) -> CallTarget {
    for _ in 0..8 {
        match target {
            CallTarget::Function(entry) => match program.functions[&entry].thunk {
                Some(next) => target = next,
                None => return target,
            },
            other => return other,
        }
    }
    target
}

/// Returns the name of the import whose slot is `slot`.
fn import_name(image: &Image, slot: u64) -> String {
    match &image.import_at(slot).unwrap().name {
        ImportName::Name(name) => name.clone(),
        ImportName::Ordinal(ordinal) => format!("#{ordinal}"),
    }
}

fn flow_of(arch: Arch, bytes: &[u8]) -> Flow {
    let mut sleigh = sleigh(arch);
    let lifted = sleigh.lift(0x1000, bytes, 1);
    classify(&lifted.instructions[0], sleigh.language())
}

#[test]
fn classifies_control_flow() {
    let cases: &[(&[u8], Flow)] = &[
        (&[0x90], Flow::FallThrough),
        (&[0xc3], Flow::Return),
        (&[0xcc], Flow::Stop),
        (&[0x0f, 0x0b], Flow::Stop),
        (&[0xf4], Flow::Stop),
        (&[0xeb, 0xfe], Flow::Stop),
        (&[0xcd, 0x29], Flow::Stop),
        (&[0xcd, 0x80], Flow::FallThrough),
        (&[0x0f, 0x05], Flow::FallThrough),
        (&[0xf3, 0xa4], Flow::FallThrough),
        (&[0xeb, 0x10], Flow::Jump(0x1012)),
        (&[0x74, 0x10], Flow::Branch(0x1012)),
        (&[0x74, 0x00], Flow::FallThrough),
        (&[0xe8, 0x10, 0, 0, 0], Flow::Call(0x1015)),
        (&[0xe8, 0, 0, 0, 0], Flow::FallThrough),
        (&[0xff, 0xd0], Flow::IndirectCall),
        (&[0xff, 0x15, 0x10, 0, 0, 0], Flow::IndirectCall),
        (&[0xff, 0xe0], Flow::IndirectJump),
    ];
    for (bytes, expected) in cases {
        assert_eq!(flow_of(Arch::X86_64, bytes), *expected, "{bytes:02x?}");
    }
    assert!(Flow::Branch(1).falls_through());
    assert!(!Flow::Jump(1).falls_through());
}

/// Builds raw 32-bit code at 0x1000 from pieces placed at given offsets,
/// with int3 padding between them.
fn raw_x86(pieces: &[(usize, &[u8])]) -> Image {
    let mut bytes = vec![0xcc; 0x200];
    for (offset, piece) in pieces {
        bytes[*offset..*offset + piece.len()].copy_from_slice(piece);
    }
    load_raw(&bytes, Arch::X86, 0x1000)
}

#[test]
fn resolves_a_bounded_jump_table() {
    let image = raw_x86(&[
        // cmp eax, 2; ja 0x1020; jmp [eax*4 + 0x1100]
        (
            0x00,
            &[
                0x83, 0xf8, 0x02, 0x77, 0x1b, 0xff, 0x24, 0x85, 0x00, 0x11, 0x00, 0x00,
            ],
        ),
        // The default case and three cases, each a return.
        (0x20, &[0xc3]),
        (0x30, &[0xc3]),
        (0x40, &[0xc3]),
        (0x50, &[0xc3]),
        // The table.
        (
            0x100,
            &[0x30, 0x10, 0, 0, 0x40, 0x10, 0, 0, 0x50, 0x10, 0, 0],
        ),
    ]);
    let program = recover_image(&image);
    let function = &program.functions[&0x1000];
    assert_eq!(function.jump_tables.len(), 1);
    let table = &function.jump_tables[0];
    assert!(table.bounded);
    assert_eq!(table.jump, 0x1005);
    assert_eq!(table.cases, [(0, 0x1030), (1, 0x1040), (2, 0x1050)]);
    assert_eq!(table.data, [(0x1100, 0x110c)]);
    let jump = function.block(0x1005).unwrap();
    let cases: BTreeSet<u64> = jump
        .successors
        .iter()
        .filter(|edge| edge.kind == EdgeKind::Case)
        .map(|edge| edge.target)
        .collect();
    assert_eq!(cases, BTreeSet::from([0x1030, 0x1040, 0x1050]));
    assert!(function.unresolved_jumps.is_empty());
}

#[test]
fn bounds_tables_with_an_offset_index() {
    // lea ecx, [eax - 3]; cmp ecx, 1; ja 0x1020; jmp [ecx*4 + 0x1100]
    let image = raw_x86(&[
        (
            0x00,
            &[
                0x8d, 0x48, 0xfd, 0x83, 0xf9, 0x01, 0x77, 0x18, 0xff, 0x24, 0x8d, 0x00, 0x11, 0x00,
                0x00,
            ],
        ),
        (0x20, &[0xc3]),
        (0x30, &[0xc3]),
        (0x40, &[0xc3]),
        (0x100, &[0x30, 0x10, 0, 0, 0x40, 0x10, 0, 0]),
    ]);
    let program = recover_image(&image);
    // The case values are the values of the register that the code tests,
    // as in the source switch statement.
    let table = &program.functions[&0x1000].jump_tables[0];
    assert_eq!(table.cases, [(3, 0x1030), (4, 0x1040)]);
}

#[test]
fn keeps_overlapping_instructions() {
    // A jump into the middle of its own encoding: `eb ff` jumps to the
    // 0xff byte, which starts `ff c0` (inc eax). Then a return.
    let image = raw_x86(&[(0x00, &[0xeb, 0xff, 0xc0, 0xc3])]);
    let program = recover_image(&image);
    let addresses: Vec<u64> = program.instructions.keys().copied().collect();
    assert_eq!(addresses, [0x1000, 0x1001, 0x1003]);
    assert_eq!(program.overlapping_instructions(), 1);
}

#[test]
fn calls_to_functions_that_never_return_end_the_block() {
    let image = raw_x86(&[
        // 0x1000: call 0x1010; nop; ret
        (0x00, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0x90, 0xc3]),
        // 0x1010: hlt
        (0x10, &[0xf4]),
    ]);
    let program = recover_image(&image);
    let callee = &program.functions[&0x1010];
    assert!(!callee.returns);
    assert_eq!(callee.sources, BTreeSet::from([FunctionSource::Call]));
    let caller = &program.functions[&0x1000];
    assert!(
        !caller.returns,
        "the only path through the caller ends in the call"
    );
    assert_eq!(caller.instructions().collect::<Vec<_>>(), [0x1000]);
    assert!(!program.instructions.contains_key(&0x1005));
}

#[test]
fn jumps_to_known_functions_are_tail_calls() {
    let image = raw_x86(&[
        // 0x1000: call 0x1010; jmp 0x1010
        (0x00, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xeb, 0x09]),
        // 0x1010: ret
        (0x10, &[0xc3]),
    ]);
    let program = recover_image(&image);
    let caller = &program.functions[&0x1000];
    let calls: Vec<(u64, CallTarget, bool)> = caller
        .calls
        .iter()
        .map(|call| (call.address, call.target, call.tail))
        .collect();
    assert_eq!(
        calls,
        [
            (0x1000, CallTarget::Function(0x1010), false),
            (0x1005, CallTarget::Function(0x1010), true),
        ]
    );
    assert!(caller.returns, "the tail call returns for it");
    assert!(!caller.instructions().any(|address| address == 0x1010));
}

#[test]
fn resolves_calls_through_registers_loaded_with_constants() {
    let image = raw_x86(&[
        // mov eax, 0x1010; call eax; ret
        (0x00, &[0xb8, 0x10, 0x10, 0x00, 0x00, 0xff, 0xd0, 0xc3]),
        (0x10, &[0xc3]),
    ]);
    let program = recover_image(&image);
    let call = program.functions[&0x1000].calls[0];
    assert_eq!(call.target, CallTarget::Function(0x1010));
    assert!(call.indirect);
    assert!(program.functions.contains_key(&0x1010));
}

#[test]
fn stops_when_the_budget_runs_out() {
    capibara_testdata::require!();
    let image = corpus("features-elf-x86_64");
    let options = Options {
        max_instructions: 10,
        ..Options::default()
    };
    let program = recover(&image, &mut sleigh(image.arch), &options);
    assert!(program.partial);
    assert!(program.decoded <= 10 + 256);
}

#[test]
fn drops_rejected_guesses_at_the_round_limit() {
    let image = raw_x86(&[
        // push 0x1040; call 0x1020; ret
        (
            0x00,
            &[
                0x68, 0x40, 0x10, 0x00, 0x00, 0xe8, 0x16, 0x00, 0x00, 0x00, 0xc3,
            ],
        ),
        (0x20, &[0xc3]),
        // call 0x1060; jmp 0x9000, out of the image, so the guess is rejected.
        (
            0x40,
            &[0xe8, 0x1b, 0x00, 0x00, 0x00, 0xe9, 0xb6, 0x7f, 0x00, 0x00],
        ),
        (0x60, &[0xc3]),
    ]);
    for max_rounds in 1..=3 {
        let options = Options {
            max_rounds,
            ..Options::default()
        };
        let program = recover(&image, &mut sleigh(image.arch), &options);
        assert!(program.functions.contains_key(&0x1020));
        assert!(
            !program.functions.contains_key(&0x1040),
            "max_rounds {max_rounds}"
        );
        // What only the rejected guess called goes with it.
        assert!(
            !program.functions.contains_key(&0x1060),
            "max_rounds {max_rounds}"
        );
    }
}

#[test]
fn a_chain_of_rejected_guesses_takes_few_rounds() {
    // Code that pushes the addresses of guesses that each branch out of
    // the image and call the next. A call confirms the guess it reaches,
    // so each round rejects only the first of the chain.
    const GUESSES: u32 = 200;
    let guess = |index: u32| 0x2000 + 16 * index;
    let mut code = vec![0xcc; 0x1000 + 16 * GUESSES as usize + 16];
    for index in 0..GUESSES {
        let push = 5 * index as usize;
        code[push] = 0x68;
        code[push + 1..push + 5].copy_from_slice(&guess(index).to_le_bytes());
        let start = guess(index) as usize - 0x1000;
        // je out of the image; call the next guess; ret
        code[start..start + 12].copy_from_slice(&[
            0x0f, 0x84, 0x00, 0x00, 0x10, 0x00, 0xe8, 0x05, 0x00, 0x00, 0x00, 0xc3,
        ]);
    }
    code[5 * GUESSES as usize] = 0xc3;
    code[0x1000 + 16 * GUESSES as usize] = 0xc3;
    let image = load_raw(&code, Arch::X86, 0x1000);
    let options = Options::default();
    let program = recover(&image, &mut sleigh(image.arch), &options);
    // The rounds until the starts are stable, at most four for pointer and
    // pattern starts, and as many again to leave out rejected guesses.
    assert!(
        program.rounds <= 2 * options.max_rounds + 4,
        "{} rounds",
        program.rounds
    );
}

#[test]
fn finds_every_function_in_the_elf_corpus() {
    capibara_testdata::require!();
    for name in [
        "features-elf-x86_64",
        "features-elf-x86_64-O0",
        "features-elf-i386",
    ] {
        let image = corpus(name);
        let program = recover_image(&image);
        assert!(!program.partial);
        for symbol in &image.symbols {
            assert!(
                program.functions.contains_key(&symbol.address),
                "{name}: missed {}",
                symbol.name
            );
        }
        // The program ends with an exit system call, so neither the entry
        // point nor the function that makes the call returns.
        let start = &program.functions[&image.entry.unwrap()];
        assert!(!start.returns, "{name}");
        assert!(
            start
                .sources
                .contains(&FunctionSource::Entry(EntryKind::Program))
        );
        assert!(
            !program.functions[&symbol(&image, "finish")].returns,
            "{name}"
        );
        assert!(
            program.functions[&symbol(&image, "factorial")].returns,
            "{name}"
        );
        for function in program.functions.values() {
            assert!(function.invalid.is_empty(), "{name}: {function:?}");
        }
        assert_eq!(program.overlapping_instructions(), 0, "{name}");
    }
}

#[test]
fn resolves_the_switch_in_every_build() {
    capibara_testdata::require!();
    // The compilers that build the corpus turn the switch in `dispatch`
    // into a jump table, except GCC without optimization.
    for name in [
        "features-elf-x86_64",
        "features-elf-i386",
        "features-pe-x86_64.exe",
        "features-pe-i386.exe",
    ] {
        let image = corpus(name);
        let program = recover_image(&image);
        let tables: Vec<_> = program
            .functions
            .values()
            .flat_map(|function| &function.jump_tables)
            .collect();
        assert_eq!(tables.len(), 1, "{name}");
        let table = tables[0];
        assert!(table.bounded, "{name}");
        assert_eq!(table.cases.len(), 9, "{name}: {table:?}");
        assert_eq!(
            table.cases.iter().map(|case| case.0).collect::<Vec<_>>(),
            (0..9).collect::<Vec<_>>()
        );
    }
}

#[test]
fn resolves_calls_to_windows_imports() {
    capibara_testdata::require!();
    for name in ["features-pe-x86_64.exe", "features-pe-i386.exe"] {
        let image = corpus(name);
        let program = recover_image(&image);
        let mut called = BTreeSet::new();
        for function in program.functions.values() {
            for call in &function.calls {
                if let CallTarget::Import(slot) = call.target {
                    called.insert(import_name(&image, slot));
                }
            }
        }
        // GetProcAddress is called through a pointer that LoadLibraryA's
        // module provides, so it appears as an import call too.
        assert_eq!(
            called,
            BTreeSet::from(
                [
                    "ExitProcess",
                    "GetProcAddress",
                    "GetTickCount",
                    "LoadLibraryA",
                    "VirtualAlloc"
                ]
                .map(String::from)
            ),
            "{name}"
        );
        // Code after the call to ExitProcess isn't explored.
        let start = &program.functions[&image.entry.unwrap()];
        assert!(!start.returns, "{name}");
    }
}

#[test]
fn resolves_plt_stubs_to_imports() {
    capibara_testdata::require!();
    for (name, function) in [
        ("hello-elf-x86_64", "main"),
        ("library-elf-x86_64.so", "call_external"),
        ("library-elf-i386.so", "call_external"),
    ] {
        let image = corpus(name);
        let program = recover_image(&image);
        let caller = &program.functions[&symbol(&image, function)];
        // The call goes to a PLT stub, which is a thunk for the import.
        let mut imports = Vec::new();
        for call in &caller.calls {
            match through_thunks(&program, call.target) {
                CallTarget::Import(slot) => imports.push(import_name(&image, slot)),
                other => panic!("{name}: call to {other:?} isn't an import"),
            }
        }
        let expected: &[&str] = if name.starts_with("hello") {
            &["qsort", "__printf_chk", "malloc", "puts", "free"]
        } else {
            &["external_function"]
        };
        assert_eq!(imports, expected, "{name}");
    }
}

#[test]
fn library_entry_points_become_functions() {
    capibara_testdata::require!();
    for name in ["library-pe-x86_64.dll", "library-pe-i386.dll"] {
        let image = corpus(name);
        let program = recover_image(&image);
        for entry in &image.entry_points {
            assert!(
                program.functions.contains_key(&entry.address),
                "{name}: {entry:?}"
            );
        }
        // `beep` calls MessageBeep, which user32.dll provides on first use.
        let beep = image
            .exports
            .iter()
            .find(|export| export.name.as_deref() == Some("beep"))
            .unwrap()
            .address
            .unwrap();
        let calls = &program.functions[&beep].calls;
        assert!(
            calls
                .iter()
                .any(|call| matches!(through_thunks(&program, call.target),
                CallTarget::Import(slot) if import_name(&image, slot) == "MessageBeep")),
            "{name}: {calls:?}"
        );
    }
}

#[test]
fn merges_cold_parts_and_follows_landing_pads() {
    capibara_testdata::require!();
    let full = corpus("unwind-elf-x86_64");
    let stripped = corpus("unwind-elf-x86_64-stripped");
    let program = recover_image(&stripped);
    for name in ["main", "_Z5parsePKc"] {
        let entry = symbol(&full, name);
        let cold = symbol(&full, &format!("{name}.cold"));
        // The unwind data describes the cold part, as a part of a function.
        assert!(
            stripped
                .function_starts
                .iter()
                .any(|start| start.address == cold && start.fragment),
            "{name}"
        );
        assert!(!program.functions.contains_key(&cold), "{name}");
        let function = &program.functions[&entry];
        assert!(
            function.instructions().any(|address| address == cold),
            "{name} doesn't include its cold part"
        );
        // Landing pads, which only the unwinder reaches, are part of the
        // function too.
        assert!(
            function
                .blocks
                .iter()
                .flat_map(|block| &block.successors)
                .any(|edge| edge.kind == EdgeKind::Exception),
            "{name} has no landing pad"
        );
    }
}

#[test]
fn finds_functions_without_symbols() {
    capibara_testdata::require!();
    // Without symbols or unwind data, functions come from calls, from jumps
    // to code that starts with endbr64, and from addresses that the code
    // passes around. Only the two unreferenced functions are missing.
    let full = corpus("features-elf-x86_64");
    let program = recover_image(&corpus("features-elf-x86_64-nosections"));
    let missing: Vec<&str> = full
        .symbols
        .iter()
        .filter(|symbol| !program.functions.contains_key(&symbol.address))
        .map(|symbol| symbol.name.as_str())
        .collect();
    assert_eq!(missing, ["memcpy", "memset"]);
    assert_eq!(program.functions.len(), full.symbols.len() - 2);
}

#[test]
fn finds_functions_from_constants_in_code() {
    let image = raw_x86(&[
        // push 0x1010; call 0x1020; ret
        (
            0x00,
            &[
                0x68, 0x10, 0x10, 0x00, 0x00, 0xe8, 0x16, 0x00, 0x00, 0x00, 0xc3,
            ],
        ),
        // A callback: push ebp; mov ebp, esp; pop ebp; ret
        (0x10, &[0x55, 0x89, 0xe5, 0x5d, 0xc3]),
        // A function that takes it: ret
        (0x20, &[0xc3]),
        // Text, which decodes as instructions but isn't code.
        (0x40, b"Attempted a typeid\0"),
        // push 0x1040; call 0x1020; ret, at 0x1060, called by nothing.
        (
            0x60,
            &[
                0x68, 0x40, 0x10, 0x00, 0x00, 0xe8, 0xb6, 0xff, 0xff, 0xff, 0xc3,
            ],
        ),
    ]);
    let program = recover_image(&image);
    assert_eq!(
        program.functions[&0x1010].sources,
        BTreeSet::from([FunctionSource::Reference])
    );
    assert!(!program.functions.contains_key(&0x1040));
    // The return address of the call isn't taken for a function.
    assert!(!program.functions.contains_key(&0x100a));
}

#[test]
fn doesnt_explore_text_that_code_points_to() {
    // UTF-16 text, as 32-bit Windows files keep in .text, decodes as
    // instructions.
    let text: Vec<u8> = "RasInitializeNoWait failed"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let recover_pushing = |value: [u8; 4]| {
        // push value; call 0x1020; ret
        let mut code = vec![0x68];
        code.extend(value);
        code.extend([0xe8, 0x16, 0x00, 0x00, 0x00, 0xc3]);
        recover_image(&raw_x86(&[(0x00, &code), (0x20, &[0xc3]), (0x40, &text)]))
    };
    let pointing = recover_pushing([0x40, 0x10, 0x00, 0x00]);
    let not_pointing = recover_pushing([0x00; 4]);
    assert!(!pointing.functions.contains_key(&0x1040));
    assert_eq!(pointing.decoded, not_pointing.decoded);
}

#[test]
fn rejects_guesses_that_run_into_zeros() {
    // A short string, zeros, and UTF-16 text, which doesn't start like text.
    let mut data = b"Name\0\0\0\0\0\0\0\0".to_vec();
    data.extend(
        "ReceiveIndication"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    let image = raw_x86(&[
        // push 0x1040; call 0x1020; ret
        (
            0x00,
            &[
                0x68, 0x40, 0x10, 0x00, 0x00, 0xe8, 0x16, 0x00, 0x00, 0x00, 0xc3,
            ],
        ),
        (0x20, &[0xc3]),
        (0x40, &data),
    ]);
    let program = recover_image(&image);
    assert!(!program.functions.contains_key(&0x1040));
}

#[test]
fn rejects_guesses_that_jump_back_into_data() {
    let image = raw_x86(&[
        // push 0x1064; push 0x1080; push 0x10a0; call 0x1020; ret
        (
            0x00,
            &[
                0x68, 0x64, 0x10, 0x00, 0x00, 0x68, 0x80, 0x10, 0x00, 0x00, 0x68, 0xa0, 0x10, 0x00,
                0x00, 0xe8, 0x0c, 0x00, 0x00, 0x00, 0xc3,
            ],
        ),
        (0x20, &[0xc3]),
        // mov eax, 1; ret, which only the guess at 0x10a0 jumps to.
        (0x40, &[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]),
        // Zeros, and data after them that decodes as a jump back to them,
        // jmp 0x1060. The jump makes the zeros a function, which would
        // confirm the guess if it weren't a guess too.
        (0x60, &[0x00, 0x00, 0x00, 0x00, 0xeb, 0xfa]),
        // A guess that tail-calls a known function before it: jmp 0x1020.
        (0x80, &[0xeb, 0x9e]),
        // A guess that tail-calls code before it that nothing else
        // reaches, as the stubs of a C library do: jmp 0x1040.
        (0xa0, &[0xeb, 0x9e]),
    ]);
    let program = recover_image(&image);
    assert!(!program.functions.contains_key(&0x1060));
    assert!(!program.functions.contains_key(&0x1064));
    let tail_calls = |entry: u64, target: u64| {
        program.functions[&entry].calls.iter().any(|call| {
            call.tail && matches!(call.target, CallTarget::Function(found) if found == target)
        })
    };
    assert!(tail_calls(0x1080, 0x1020));
    assert!(tail_calls(0x10a0, 0x1040));
    assert_eq!(program.functions[&0x1040].instructions().count(), 2);
}

/// Inputs that once broke code recovery, found by the fuzzer in fuzz/. The
/// first byte selects the architecture, as in the fuzz target, and the
/// rest is code at 0x1000.
#[test]
fn fuzz_regressions_recover_consistently() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/regressions");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        let Some((&selector, code)) = data.split_first() else {
            continue;
        };
        count += 1;
        let arch = if selector & 1 == 0 {
            Arch::X86
        } else {
            Arch::X86_64
        };
        let image = load_raw(code, arch, 0x1000);
        let options = Options {
            max_instructions: 20_000,
            ..Options::default()
        };
        let program = recover(&image, &mut sleigh(arch), &options);
        for function in program.functions.values() {
            let starts: Vec<u64> = function.blocks.iter().map(|block| block.start).collect();
            for block in &function.blocks {
                assert_eq!(block.instructions.first(), Some(&block.start));
                for address in &block.instructions {
                    assert!(program.instructions.contains_key(address));
                }
                for edge in &block.successors {
                    assert!(starts.contains(&edge.target));
                }
            }
        }
    }
    assert!(count > 0);
}

const ARM64: [&str; 2] = ["features-elf-aarch64", "library-elf-aarch64.so"];

/// Joins ARM64 instructions.
fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn classifies_arm64_control_flow() {
    let cases: &[(u32, Flow)] = &[
        (0xd503_201f, Flow::FallThrough),    // nop
        (0xd503_245f, Flow::FallThrough),    // bti c
        (0xd65f_03c0, Flow::Return),         // ret
        (0xd65f_0bff, Flow::Return),         // retaa
        (0x1400_0002, Flow::Jump(0x1008)),   // b
        (0x1400_0000, Flow::Stop),           // b to itself
        (0x5400_0040, Flow::Branch(0x1008)), // b.eq
        (0xb400_0040, Flow::Branch(0x1008)), // cbz
        (0x3600_0040, Flow::Branch(0x1008)), // tbz
        (0x9400_0002, Flow::Call(0x1008)),   // bl
        (0xd63f_0100, Flow::IndirectCall),   // blr x8
        (0xd61f_0100, Flow::IndirectJump),   // br x8
        (0xd420_0020, Flow::Stop),           // brk #1
        (0x0000_0000, Flow::Stop),           // udf #0
        (0xd400_0001, Flow::FallThrough),    // svc #0
        (0x1a81_0000, Flow::FallThrough),    // csel
    ];
    for &(word, flow) in cases {
        assert_eq!(
            flow_of(Arch::Aarch64, &word.to_le_bytes()),
            flow,
            "{word:#010x}"
        );
    }
}

#[test]
fn recovers_arm64_programs() {
    capibara_testdata::require!();
    for name in ARM64 {
        let image = corpus(name);
        let program = recover_image(&image);
        for function in program.functions.values() {
            let at = function.name.as_deref().unwrap_or("?");
            assert!(function.unresolved_jumps.is_empty(), "{name}: {at}");
            assert!(function.invalid.is_empty(), "{name}: {at}");
        }
        // The compiler's table of offsets.
        let dispatch = &program.functions[&symbol(&image, "dispatch")];
        assert_eq!(dispatch.jump_tables.len(), 1, "{name}");
        assert_eq!(dispatch.jump_tables[0].cases.len(), 16, "{name}");
        // Code after brk isn't part of the function.
        let require = &program.functions[&symbol(&image, "require")];
        assert_eq!(require.instructions().count(), 3, "{name}");
        // The table of code addresses, which the library's file doesn't hold.
        let interpret = &program.functions[&symbol(&image, "interpret")];
        assert_eq!(interpret.jump_tables.len(), 4, "{name}");
        for table in &interpret.jump_tables {
            let targets: BTreeSet<u64> = table.cases.iter().map(|&(_, target)| target).collect();
            assert_eq!(targets.len(), 4, "{name}: {targets:x?}");
        }
    }
}

#[test]
fn follows_arm64_linkage_tables_to_imports() {
    capibara_testdata::require!();
    let image = corpus("library-elf-aarch64.so");
    let program = recover_image(&image);
    for (function, import, tail) in [("announce", "puts", false), ("run_shell", "system", true)] {
        let calls = &program.functions[&symbol(&image, function)].calls;
        assert_eq!(calls.len(), 1, "{function}: {calls:?}");
        assert_eq!(calls[0].tail, tail, "{function}");
        match through_thunks(&program, calls[0].target) {
            CallTarget::Import(slot) => assert_eq!(import_name(&image, slot), import),
            other => panic!("{function}: {other:?}"),
        }
    }
}

#[test]
fn damaged_arm64_code_is_safe() {
    // An instruction cut short, and one that no processor has.
    for bytes in [
        vec![0xc0, 0x03],
        words(&[0xd503_201f, 0xffff_ffff]),
        words(&[0xd503_201f])[..3].to_vec(),
    ] {
        let mut image = load_raw(&bytes, Arch::Aarch64, 0x1000);
        image.entry = Some(0x1000);
        recover_image(&image);
    }
}

#[test]
fn constants_stay_out_of_system_registers() {
    // mov x0, #5; msr tpidr_el0, x0; cbz w6, +8; nop; mrs x1, tpidr_el0;
    // add x2, x0, #1; ret. ARM64 has hundreds of system registers, and
    // following them all would let a small file take hours.
    let words: [u32; 7] = [
        0xd280_00a0,
        0xd51b_d040,
        0x3400_0046,
        0xd503_201f,
        0xd53b_d041,
        0x9100_0402,
        0xd65f_03c0,
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let image = load_raw(&code, Arch::Aarch64, 0x1000);
    let mut sleigh = Sleigh::new(Language::by_id(Language::AARCH64).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let function = &program.functions[&0x1000];
    let found = constants(
        &image,
        &program,
        sleigh.language(),
        function,
        &["sp", "x29"],
    );
    let value = |site: u64| found[&site].registers.first().unwrap().1;
    assert_eq!(value(0x1010), None);
    assert_eq!(value(0x1014), Some(6));
}

#[test]
fn finds_functions_from_arm64_addresses() {
    // The first half of a large constant is the address of the first return,
    // adr and a pair of adrp and add compute those of the next two, and
    // another instruction overwrites the page for the last one.
    let code = words(&[
        0xd282_0500, // mov x0, #0x1028
        0xf2b3_6780, // movk x0, #0x9b3c, lsl #16
        0x1000_0121, // adr x1, 0x102c
        0x9000_0002, // adrp x2, 0x1000
        0xd503_201f, // nop
        0x9100_c042, // add x2, x2, #0x30
        0x9000_0003, // adrp x3, 0x1000
        0xaa04_03e3, // mov x3, x4
        0x9100_d063, // add x3, x3, #0x34
        0xd65f_03c0, // ret
        0xd65f_03c0,
        0xd65f_03c0,
        0xd65f_03c0,
        0xd65f_03c0,
    ]);
    let program = recover_image(&load_raw(&code, Arch::Aarch64, 0x1000));
    let entries: Vec<u64> = program.functions.keys().copied().collect();
    assert_eq!(entries, [0x1000, 0x102c, 0x1030]);
}
