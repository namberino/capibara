//! Tests of the emulator and the process model on the obfuscated test
//! programs.

use std::collections::HashSet;
use std::path::PathBuf;

use capibara_disasm::{Options, Program, recover};
use capibara_interp::{Emulation, EmulationLimits, Emulator, End, FoundBy, StringKind};
use capibara_ir::Lifter;
use capibara_loader::{Image, load};
use capibara_sleigh::{Language, Sleigh};

struct Loaded {
    image: Image,
    program: Program,
    sleigh: Sleigh,
}

fn loaded(name: &str) -> Loaded {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    Loaded {
        image,
        program,
        sleigh,
    }
}

/// Returns the address of a function by its name in the symbol table,
/// with or without the underscore that 32-bit names have.
fn function(loaded: &Loaded, name: &str) -> u64 {
    loaded
        .image
        .symbols
        .iter()
        .find(|symbol| symbol.name == name || symbol.name == format!("_{name}"))
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

fn emulate(loaded: &mut Loaded, name: &str) -> Emulation {
    let entry = function(loaded, name);
    let language = loaded.sleigh.language().clone();
    let mut emulator = Emulator::new(
        &loaded.image,
        &loaded.program,
        &language,
        &mut loaded.sleigh,
        HashSet::new(),
    );
    emulator.run(entry, &EmulationLimits::default())
}

fn calls(emulation: &Emulation) -> Vec<(String, FoundBy)> {
    emulation
        .calls
        .iter()
        .map(|call| (call.name.clone(), call.found_by))
        .collect()
}

#[test]
fn resolves_functions_by_hashes_of_export_names() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "allocate_executable");
        assert_eq!(emulation.end, Some(End::Returned), "{name}");
        assert_eq!(
            calls(&emulation),
            [("VirtualAlloc".to_string(), FoundBy::ExportTable)],
            "{name}"
        );
        let emulation = emulate(&mut loaded, "debugger_present");
        assert_eq!(
            calls(&emulation),
            [("IsDebuggerPresent".to_string(), FoundBy::ExportTable)],
            "{name}"
        );
    }
}

#[test]
fn resolves_functions_by_names_built_at_run_time() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "find_create_mutex");
        assert_eq!(emulation.end, Some(End::Returned), "{name}");
        // The address of CreateMutexA goes to a global variable.
        assert_eq!(emulation.slots.len(), 1, "{name}: {:?}", emulation.slots);
        assert_eq!(emulation.slots[0].name, "CreateMutexA");
        assert_eq!(emulation.slots[0].found_by, FoundBy::Name);
        let stack: Vec<&str> = emulation
            .strings
            .iter()
            .filter(|string| string.kind == StringKind::Stack)
            .map(|string| string.text.as_str())
            .collect();
        assert_eq!(stack, ["CreateMutexA"], "{name}");

        let emulation = emulate(&mut loaded, "persist");
        assert_eq!(
            calls(&emulation),
            [
                ("LoadLibraryA".to_string(), FoundBy::ExportTable),
                ("GetProcAddress".to_string(), FoundBy::Import),
                ("GetProcAddress".to_string(), FoundBy::Import),
                ("RegOpenKeyExA".to_string(), FoundBy::Name),
                ("RegSetValueExA".to_string(), FoundBy::Name),
            ],
            "{name}"
        );
        let decoded: HashSet<&str> = emulation
            .strings
            .iter()
            .filter(|string| string.kind == StringKind::Decoded)
            .map(|string| string.text.as_str())
            .collect();
        for text in [
            "advapi32.dll",
            "RegOpenKeyExA",
            "RegSetValueExA",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "C:\\ProgramData\\capibara.exe",
        ] {
            assert!(decoded.contains(text), "{name}: {text} in {decoded:?}");
        }
    }
}

#[test]
fn finds_strings_built_on_the_stack() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "in_virtual_machine");
        let texts: Vec<(&str, StringKind)> = emulation
            .strings
            .iter()
            .map(|string| (string.text.as_str(), string.kind))
            .collect();
        assert!(
            texts.contains(&("VBoxService.exe", StringKind::Stack)),
            "{name}: {texts:?}"
        );
        assert!(
            texts.contains(&("vmtoolsd.exe", StringKind::Stack)),
            "{name}: {texts:?}"
        );
    }
}

#[test]
fn the_entry_point_runs_to_the_end() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "start");
        assert_eq!(emulation.end, Some(End::Exited), "{name}");
        let names: Vec<&str> = emulation
            .calls
            .iter()
            .map(|call| call.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "IsDebuggerPresent",
                "GetModuleHandleA",
                "GetProcAddress",
                "CreateMutexA",
                "LoadLibraryA",
                "GetProcAddress",
                "GetProcAddress",
                "RegOpenKeyExA",
                "RegSetValueExA",
                "VirtualAlloc",
                "CreateProcessA",
                "ExitProcess",
            ],
            "{name}"
        );
    }
}

#[test]
fn shellcode_finds_functions_in_the_windows_model() {
    capibara_testdata::require!();
    for (name, arch) in [
        ("shellcode-x86_64.bin", capibara_loader::Arch::X86_64),
        ("shellcode-i386.bin", capibara_loader::Arch::X86),
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/bin")
            .join(name);
        let image = capibara_loader::load_raw(&std::fs::read(path).unwrap(), arch, 0);
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let program = recover(&image, &mut sleigh, &Options::default());
        let language = sleigh.language().clone();
        let mut emulator = Emulator::new(&image, &program, &language, &mut sleigh, HashSet::new());
        let emulation = emulator.run(0, &EmulationLimits::default());
        assert_eq!(emulation.end, Some(End::Returned), "{name}");
        assert_eq!(
            calls(&emulation),
            [
                ("VirtualAlloc".to_string(), FoundBy::ExportTable),
                ("Sleep".to_string(), FoundBy::ExportTable),
            ],
            "{name}"
        );
    }
}

#[test]
fn calls_functions_with_arguments() {
    capibara_testdata::require!();
    let limits = EmulationLimits::default();
    let buffer = 0x5000_0000;
    // System V x86-64 passes arguments in registers, and 32-bit cdecl on
    // the stack.
    for name in ["features-elf-x86_64", "features-elf-i386"] {
        let mut loaded = loaded(name);
        let factorial = function(&loaded, "factorial");
        let minimum = function(&loaded, "minimum");
        let xor_decode = function(&loaded, "xor_decode");
        let language = loaded.sleigh.language().clone();
        let mut emulator = Emulator::new(
            &loaded.image,
            &loaded.program,
            &language,
            &mut loaded.sleigh,
            HashSet::new(),
        );
        let outcome = emulator.call_function(factorial, &[5], &[], &limits);
        assert_eq!(
            outcome.result.map(|value| value as u32),
            Some(120),
            "{name}"
        );
        let outcome = emulator.call_function(minimum, &[7, 3], &[], &limits);
        assert_eq!(outcome.result.map(|value| value as u32), Some(3), "{name}");
        // xor_decode(buffer, size, key) decodes the buffer in place.
        let outcome = emulator.call_function(
            xor_decode,
            &[buffer, 4, 0x42],
            &[(buffer, b"ABCD".to_vec())],
            &limits,
        );
        assert_eq!(outcome.emulation.end, Some(End::Returned), "{name}");
        let decoded: Vec<u8> = (0..4)
            .map(|offset| outcome.written[&(buffer + offset)])
            .collect();
        assert_eq!(decoded, b"ABCD".map(|byte| byte ^ 0x42), "{name}");
    }
    // Windows x64 passes arguments in other registers, and 32-bit Windows
    // on the stack.
    let export_hash = |name: &[u8]| {
        name.iter().fold(0x9e37_79b9u32, |hash, byte| {
            hash.rotate_left(7) ^ u32::from(*byte)
        })
    };
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let hash = function(&loaded, "export_hash");
        let decrypt = function(&loaded, "decrypt");
        let language = loaded.sleigh.language().clone();
        let mut emulator = Emulator::new(
            &loaded.image,
            &loaded.program,
            &language,
            &mut loaded.sleigh,
            HashSet::new(),
        );
        let outcome = emulator.call_function(
            hash,
            &[buffer],
            &[(buffer, b"VirtualAlloc\0".to_vec())],
            &limits,
        );
        assert_eq!(
            outcome.result.map(|value| value as u32),
            Some(export_hash(b"VirtualAlloc")),
            "{name}"
        );
        // decrypt(out, in, size) reads its key, 0x5a, from a global
        // variable of the image.
        let output = buffer + 0x100;
        let outcome = emulator.call_function(
            decrypt,
            &[output, buffer, 3],
            &[(buffer, vec![0x10, 0x20, 0x30])],
            &limits,
        );
        let decrypted: Vec<u8> = (0..3)
            .map(|offset| outcome.written[&(output + offset)])
            .collect();
        assert_eq!(decrypted, [0x10 ^ 0x5a, 0x20 ^ 0x5b, 0x30 ^ 0x5c], "{name}");
    }
}

#[test]
fn emulates_arm64() {
    capibara_testdata::require!();
    let limits = EmulationLimits::default();
    let buffer = 0x5000_0000;
    for name in ["features-elf-aarch64", "library-elf-aarch64.so"] {
        let mut loaded = loaded(name);
        let addresses: std::collections::HashMap<String, u64> = loaded
            .image
            .symbols
            .iter()
            .map(|symbol| (symbol.name.clone(), symbol.address))
            .collect();
        let language = loaded.sleigh.language().clone();
        let mut emulator = Emulator::new(
            &loaded.image,
            &loaded.program,
            &language,
            &mut loaded.sleigh,
            HashSet::new(),
        );
        let mut call = |function: &str, arguments: &[u64], memory: &[(u64, Vec<u8>)]| {
            let outcome = emulator.call_function(addresses[function], arguments, memory, &limits);
            assert_eq!(
                outcome.emulation.end,
                Some(End::Returned),
                "{name}: {function}"
            );
            outcome
        };
        let hash = b"capibara".iter().fold(0x811c_9dc5u32, |hash, &byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
        });
        let text = vec![(buffer, b"capibara\0".to_vec())];
        let wide = |value: Option<u64>| value.unwrap();
        assert_eq!(
            wide(call("wide_constant", &[5], &[]).result),
            5 ^ 0x0123_4567_89ab_cdef
        );
        assert_eq!(
            wide(call("interleaved", &[], &[]).result),
            0x6745_2301 + 0x98ba_dcfe
        );
        assert_eq!(
            wide(call("hash_name", &[buffer], &text).result) as u32,
            hash
        );
        // Every call saves the return address in its own frame.
        for (n, expected) in [(1, 1), (2, 1), (6, 8), (9, 34)] {
            assert_eq!(
                wide(call("fibonacci", &[n], &[]).result),
                expected,
                "{name}: {n}"
            );
        }
        let value = 0x1357i32;
        let expected = [
            value + 3,
            value * 5,
            value - 7,
            value ^ 11,
            value << 2,
            value / 13,
            !value,
            value % 17,
            value | 0x4000,
            value & 0xff,
            value * value,
            value >> 6,
            1000 - value,
            value + 0x12345,
            value * 97,
            value ^ (value >> 3),
            -1,
        ];
        for (operation, expected) in expected.into_iter().enumerate() {
            let outcome = call("dispatch", &[operation as u64, value as u64], &[]);
            assert_eq!(
                wide(outcome.result) as i32,
                expected,
                "{name}: operation {operation}"
            );
        }
        // Increment, double, and invert, through the table of addresses.
        let steps = vec![(buffer, vec![1, 2, 3, 2, 0])];
        assert_eq!(
            wide(call("interpret", &[buffer, 20], &steps).result) as i32,
            !(21 * 2) * 2
        );
        let minimum = addresses["minimum"];
        for (value, expected) in [(7u64, 8), (90, 43)] {
            let outcome = call("call_through_pointer", &[minimum, value], &[]);
            assert_eq!(wide(outcome.result) as u32, expected, "{name}");
        }
        // The thread block has a stack protector value.
        assert_ne!(wide(call("thread_guard", &[], &[]).result), 0, "{name}");
        let outcome = call(
            "xor_decode",
            &[buffer, 4, 0x42],
            &[(buffer, b"ABCD".to_vec())],
        );
        let decoded: Vec<u8> = (0..4)
            .map(|offset| outcome.written[&(buffer + offset)])
            .collect();
        assert_eq!(decoded, b"ABCD".map(|byte| byte ^ 0x42), "{name}");
        let outcome = call("stack_text", &[], &[]);
        let built: Vec<&str> = outcome
            .emulation
            .strings
            .iter()
            .map(|string| string.text.as_str())
            .collect();
        assert_eq!(built, ["/data/local/tmp"], "{name}");
    }
    // Calls and jumps to imports go through the procedure linkage table.
    let mut library = loaded("library-elf-aarch64.so");
    for (function, import) in [("announce", "puts"), ("run_shell", "system")] {
        let emulation = emulate(&mut library, function);
        assert_eq!(emulation.end, Some(End::Returned), "{function}");
        assert_eq!(
            calls(&emulation),
            [(import.to_string(), FoundBy::Import)],
            "{function}"
        );
    }
}
