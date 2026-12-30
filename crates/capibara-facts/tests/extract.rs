//! Tests of fact extraction on the test corpus and on raw code.

use std::collections::BTreeSet;
use std::path::PathBuf;

use capibara_disasm::{Options, recover};
use capibara_facts::{Facts, Metadata, Term, extract, read_snapshot, schema, write_snapshot};
use capibara_ir::Lifter;
use capibara_loader::{Arch, Format, Image, load, load_raw};
use capibara_sleigh::{Language, Sleigh};

fn facts_of(name: &str) -> Facts {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    let data = std::fs::read(path).unwrap();
    let image = load(&data).unwrap();
    facts_of_image(&data, &image)
}

fn facts_of_image(data: &[u8], image: &Image) -> Facts {
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(image, &mut sleigh, &Options::default());
    extract(data, image, &program, sleigh.language())
}

/// Returns the string arguments at `index` of every fact of a predicate.
fn strings(facts: &Facts, predicate: &str, index: usize) -> BTreeSet<String> {
    facts
        .relation(predicate)
        .filter_map(|terms| terms[index].as_str().map(str::to_string))
        .collect()
}

/// Returns the functions that contain a site.
fn function_of(facts: &Facts, site: u64) -> Vec<u64> {
    facts
        .relation("in_function")
        .filter(|terms| terms[0] == Term::Int(site))
        .map(|terms| terms[1].as_int().unwrap())
        .collect()
}

/// Returns the sites in a function with a fact of a predicate whose
/// argument at `index` equals `value`.
fn sites_with(facts: &Facts, predicate: &str, index: usize, value: &Term) -> Vec<u64> {
    facts
        .relation(predicate)
        .filter(|terms| &terms[index] == value)
        .map(|terms| terms[0].as_int().unwrap())
        .collect()
}

#[test]
fn extracts_windows_features() {
    capibara_testdata::require!();
    for name in ["features-pe-i386.exe", "features-pe-x86_64.exe"] {
        let facts = facts_of(name);
        assert_eq!(strings(&facts, "os", 0), BTreeSet::from(["windows".into()]));
        assert_eq!(
            strings(&facts, "call_api", 2),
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
        // The strings that the code passes to functions.
        let referenced = strings(&facts, "string", 1);
        for text in ["kernel32.dll", "GetTickCount", "VirtualAlloc"] {
            assert!(referenced.contains(text), "{name}: {referenced:?}");
        }
        // VirtualAlloc(0, size, MEM_COMMIT | MEM_RESERVE,
        // PAGE_EXECUTE_READWRITE): both constants are numbers in the
        // function that makes the call.
        let call = sites_with(&facts, "call_api", 2, &Term::str("VirtualAlloc"))[0];
        let function = function_of(&facts, call)[0];
        for number in [0x3000u64, 0x40] {
            let sites = sites_with(&facts, "operand_number", 2, &Term::Int(number));
            assert!(
                sites
                    .iter()
                    .any(|site| function_of(&facts, *site).contains(&function)),
                "{name}: {number:#x}"
            );
        }
        check_common(&facts, name);
    }
}

#[test]
fn extracts_linux_system_calls() {
    capibara_testdata::require!();
    for name in ["features-elf-x86_64", "features-elf-i386"] {
        let facts = facts_of(name);
        assert_eq!(
            strings(&facts, "syscall", 1),
            BTreeSet::from(["exit".into()]),
            "{name}"
        );
        check_common(&facts, name);
    }
}

/// Checks the facts that every build of features.c has.
fn check_common(facts: &Facts, name: &str) {
    // FNV-1a hashing: its constants, an exclusive or, and a loop.
    for number in [0x811c_9dc5u64, 0x0100_0193] {
        assert!(
            !sites_with(facts, "operand_number", 2, &Term::Int(number)).is_empty(),
            "{name}: {number:#x}"
        );
    }
    let nzxor = sites_with(facts, "insn_characteristic", 1, &Term::str("nzxor"));
    assert!(!nzxor.is_empty(), "{name}");
    assert!(facts.relation("loop").count() >= 3, "{name}");
    let callother = strings(facts, "callother", 1);
    for operation in ["cpuid", "rdtsc"] {
        assert!(callother.contains(operation), "{name}: {callother:?}");
    }
    let mnemonics = strings(facts, "insn", 1);
    for mnemonic in ["aesenc", "crc32", "xor", "call"] {
        assert!(mnemonics.contains(mnemonic), "{name}: {mnemonic}");
    }
    // Every instruction of every function has a mnemonic.
    let sites: BTreeSet<u64> = facts
        .relation("in_function")
        .map(|terms| terms[0].as_int().unwrap())
        .collect();
    let named: BTreeSet<u64> = facts
        .relation("insn")
        .map(|terms| terms[0].as_int().unwrap())
        .collect();
    assert_eq!(sites, named, "{name}");
}

#[test]
fn sign_extended_immediates_are_also_32_bit_numbers() {
    let code = [
        // mov rcx, 0xffffffff80000002: HKEY_LOCAL_MACHINE, as a 32-bit
        // immediate that the instruction sign-extends.
        0x48, 0xc7, 0xc1, 0x02, 0x00, 0x00, 0x80, //
        // or rax, -1, from an 8-bit immediate.
        0x48, 0x83, 0xc8, 0xff, //
        // mov rdx, 0x10: not negative, so only one number.
        0x48, 0xc7, 0xc2, 0x10, 0x00, 0x00, 0x00, //
        // mov rax, 0xffffffff80000001, with a 64-bit immediate.
        0x48, 0xb8, 0x01, 0x00, 0x00, 0x80, 0xff, 0xff, 0xff, 0xff, //
        // ret
        0xc3,
    ];
    let image = load_raw(&code, Arch::X86_64, 0x1000);
    let facts = facts_of_image(&code, &image);
    let numbers = |site: u64| -> BTreeSet<u64> {
        facts
            .relation("operand_number")
            .filter(|terms| terms[0] == Term::Int(site) && terms[1] == Term::Int(1))
            .map(|terms| terms[2].as_int().unwrap())
            .collect()
    };
    assert_eq!(
        numbers(0x1000),
        BTreeSet::from([0x8000_0002, 0xffff_ffff_8000_0002])
    );
    assert_eq!(numbers(0x1007), BTreeSet::from([0xffff_ffff, u64::MAX]));
    assert_eq!(numbers(0x100b), BTreeSet::from([0x10]));
    assert_eq!(numbers(0x1012), BTreeSet::from([0xffff_ffff_8000_0001]));
}

#[test]
fn every_fact_fits_the_schema_and_snapshots_round_trip() {
    capibara_testdata::require!();
    for name in [
        "hello-elf-x86_64",
        "library-pe-x86_64.dll",
        "library-elf-i386.so",
        "unwind-elf-x86_64",
    ] {
        let facts = facts_of(name);
        for predicate in facts.predicates() {
            for terms in facts.relation(predicate) {
                capibara_facts::check(schema(), predicate, terms).unwrap();
            }
        }
        let mut metadata = Metadata::default();
        metadata
            .entries
            .insert("schema".into(), schema().version.clone());
        let mut text = Vec::new();
        write_snapshot(&facts, &metadata, &mut text).unwrap();
        let (read, read_metadata) = read_snapshot(&mut text.as_slice()).unwrap();
        assert_eq!(read, facts, "{name}");
        assert_eq!(read_metadata, metadata);
        // Extraction is deterministic.
        let mut again = Vec::new();
        write_snapshot(&facts_of(name), &metadata, &mut again).unwrap();
        assert_eq!(text, again, "{name}");
    }
}

#[test]
fn extracts_exports_and_library_structure() {
    capibara_testdata::require!();
    let facts = facts_of("library-pe-x86_64.dll");
    let exports = strings(&facts, "export", 0);
    assert!(
        exports.contains("add") && exports.contains("#7"),
        "{exports:?}"
    );
    assert_eq!(
        strings(&facts, "forwarded_export", 1),
        BTreeSet::from(["kernel32.GetTickCount".into()])
    );
    assert!(strings(&facts, "entry", 1).contains("tls_callback"));
    // The thunks for imports are functions that only jump.
    assert!(facts.relation("thunk").count() >= 2);
    assert!(strings(&facts, "call_api", 2).contains("MessageBeep"));
}

/// Returns the integers at argument 2 of the facts of a predicate in the
/// function with a name.
fn numbers_in(facts: &Facts, predicate: &str, name: &str) -> BTreeSet<u64> {
    let entries = sites_with(facts, "function_name", 1, &Term::str(name));
    facts
        .relation(predicate)
        .filter(|terms| {
            function_of(facts, terms[0].as_int().unwrap())
                .iter()
                .any(|function| entries.contains(function))
        })
        .filter_map(|terms| terms.last().unwrap().as_int())
        .collect()
}

#[test]
fn extracts_arm64_features() {
    capibara_testdata::require!();
    for name in ["features-elf-aarch64", "library-elf-aarch64.so"] {
        let facts = facts_of(name);
        let architecture = strings(&facts, "file", 2);
        assert_eq!(architecture, BTreeSet::from(["aarch64".into()]), "{name}");
        // Constants that take several instructions are one number each, with
        // no facts for their parts.
        let numbers = |function: &str| numbers_in(&facts, "operand_number", function);
        assert_eq!(
            numbers("wide_constant"),
            BTreeSet::from([0x0123_4567_89ab_cdef]),
            "{name}"
        );
        assert_eq!(
            numbers("interleaved"),
            BTreeSet::from([0x6745_2301, 0x98ba_dcfe]),
            "{name}"
        );
        for number in [0x811c_9dc5, 0x0100_0193] {
            assert!(
                numbers("hash_name").contains(&number),
                "{name}: {number:#x}"
            );
        }
        // A field, and no offsets from the stack pointer.
        assert_eq!(
            numbers_in(&facts, "operand_offset", "thread_guard"),
            BTreeSet::from([0x28]),
            "{name}"
        );
        assert!(
            numbers_in(&facts, "operand_offset", "fibonacci").is_empty(),
            "{name}"
        );
        assert_eq!(
            strings(&facts, "syscall", 1),
            BTreeSet::from(["exit".into(), "write".into()]),
            "{name}"
        );
        let in_function = |characteristic: &str, function: &str| {
            let entry = sites_with(&facts, "function_name", 1, &Term::str(function));
            sites_with(&facts, "insn_characteristic", 1, &Term::str(characteristic))
                .iter()
                .any(|&site| function_of(&facts, site) == entry)
        };
        assert!(in_function("nzxor", "xor_decode"), "{name}");
        assert!(!in_function("nzxor", "fibonacci"), "{name}");
        assert!(
            in_function("indirect_call", "call_through_pointer"),
            "{name}"
        );
        assert!(facts.relation("loop").count() >= 2, "{name}");
        assert_eq!(
            strings(&facts, "block_characteristic", 1),
            BTreeSet::from(["stack_string".into(), "tight_loop".into()]),
            "{name}"
        );
        // Every instruction of every function has a mnemonic.
        let sites: BTreeSet<u64> = facts
            .relation("in_function")
            .map(|terms| terms[0].as_int().unwrap())
            .collect();
        let named: BTreeSet<u64> = facts
            .relation("insn")
            .map(|terms| terms[0].as_int().unwrap())
            .collect();
        assert_eq!(sites, named, "{name}");
    }
    let facts = facts_of("library-elf-aarch64.so");
    assert_eq!(
        strings(&facts, "call_api", 2),
        BTreeSet::from(["puts".into(), "system".into()])
    );
    let referenced = strings(&facts, "string", 1);
    for text in ["hello from ARM64", "/system/bin/sh"] {
        assert!(referenced.contains(text), "{referenced:?}");
    }
}

#[test]
fn arm64_constants_follow_the_code() {
    let words: [u32; 12] = [
        0xd282_4680, // 1000: mov x0, #0x1234
        0x1280_0001, // 1004: mov w1, #-1
        0xf2aa_cf00, // 1008: movk x0, #0x5678, lsl #16
        0x9100_03e2, // 100c: mov x2, sp
        0xd100_83ff, // 1010: sub sp, sp, #0x20
        0x3100_041f, // 1014: cmn w0, #1
        0x5282_4683, // 1018: mov w3, #0x1234
        0xb900_1043, // 101c: str w3, [x2, #0x10]
        0x72aa_cf03, // 1020: movk w3, #0x5678, lsl #16
        0x9280_0064, // 1024: mov x4, #-4
        0x5290_0005, // 1028: mov w5, #0x8000
        0xd65f_03c0, // 102c: ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let image = load_raw(&code, Arch::Aarch64, 0x1000);
    let facts = facts_of_image(&code, &image);
    let numbers: BTreeSet<(u64, u64)> = facts
        .relation("operand_number")
        .map(|terms| (terms[0].as_int().unwrap(), terms[2].as_int().unwrap()))
        .collect();
    assert_eq!(
        numbers,
        BTreeSet::from([
            (0x1004, 0xffff_ffff),
            (0x1008, 0x5678_1234),
            // The comparison is with -1.
            (0x1014, 0xffff_ffff),
            // The store uses the first part before movk extends it.
            (0x1018, 0x1234),
            (0x1020, 0x5678_1234),
            (0x1024, 0xffff_fffc),
            (0x1024, 0xffff_ffff_ffff_fffc),
            (0x1028, 0x8000),
        ])
    );
}

#[test]
fn arm64_facts_look_past_blocks_and_adjustments() {
    let words: [u32; 7] = [
        0xd280_1ba8, // 1000: mov x8, #221
        0xd400_0001, // 1004: svc #0
        0xb100_101f, // 1008: cmn x0, #4
        0x54ff_ffc0, // 100c: b.eq 1004
        0x9400_0001, // 1010: bl 1014
        0xa8c3_7bfd, // 1014: ldp x29, x30, [sp], #48
        0xd65f_03c0, // 1018: ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut image = load_raw(&code, Arch::Aarch64, 0x1000);
    image.format = Format::Elf;
    let facts = facts_of_image(&code, &image);
    // The number is set before the loop that repeats the system call.
    assert_eq!(
        sites_with(&facts, "syscall", 1, &Term::from("execve")),
        [0x1004]
    );
    assert_eq!(
        sites_with(&facts, "insn_characteristic", 1, &Term::from("call_next")),
        [0x1010]
    );
    let numbers: BTreeSet<u64> = facts
        .relation("operand_number")
        .map(|terms| terms[0].as_int().unwrap())
        .collect();
    assert!(!numbers.contains(&0x1014), "{numbers:x?}");
}
