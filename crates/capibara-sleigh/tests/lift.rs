//! Tests of the Sleigh bridge on known instructions.

use capibara_ir::{LanguageInfo, LiftErrorKind, Lifted, Lifter, Opcode, SpaceKind, Stop};
use capibara_sleigh::{Language, Sleigh};

fn x86_64() -> Sleigh {
    Sleigh::new(Language::by_id(Language::X86_64).unwrap()).unwrap()
}

fn x86() -> Sleigh {
    Sleigh::new(Language::by_id(Language::X86).unwrap()).unwrap()
}

/// Formats every operation of a lift result, one per line.
fn pcode(lifted: &Lifted, language: &LanguageInfo) -> Vec<String> {
    lifted
        .instructions
        .iter()
        .flat_map(|instruction| &instruction.ops)
        .map(|op| op.display(language).to_string())
        .collect()
}

#[test]
fn every_language_loads_with_the_expected_spaces() {
    let ids: Vec<&str> = Language::all().map(|language| language.id()).collect();
    assert_eq!(ids, [Language::X86, Language::X86_64, Language::AARCH64]);
    for language in Language::all() {
        let sleigh = Sleigh::new(language).unwrap();
        let info = sleigh.language();
        assert_eq!(info.id, language.id());
        for name in ["const", "ram", "register", "unique"] {
            assert!(info.space_by_name(name).is_some(), "{name} missing");
        }
        assert_eq!(
            info.space(info.constant_space).unwrap().kind,
            SpaceKind::Constant
        );
        assert_eq!(info.space(info.code_space).unwrap().name, "ram");
        assert_eq!(
            info.space(info.unique_space).unwrap().kind,
            SpaceKind::Internal
        );
        assert!(info.registers.by_name(&info.program_counter).is_some());
        let operation = if info.id == Language::AARCH64 {
            "CallSupervisor"
        } else {
            "cpuid"
        };
        assert!(info.user_ops.iter().any(|name| name == operation));
    }
}

#[test]
fn lifts_arm64() {
    let mut sleigh = Sleigh::new(Language::by_id(Language::AARCH64).unwrap()).unwrap();
    let opcodes = |lifted: &Lifted| -> Vec<Opcode> {
        lifted.instructions[0]
            .ops
            .iter()
            .map(|op| op.opcode)
            .collect()
    };
    // ret
    let lifted = sleigh.lift(0x1000, &[0xc0, 0x03, 0x5f, 0xd6], 1);
    assert_eq!(lifted.instructions[0].length, 4);
    assert_eq!(opcodes(&lifted).last(), Some(&Opcode::Return));
    // bl 0x1008 leaves the return address in x30.
    let lifted = sleigh.lift(0x1000, &[0x02, 0x00, 0x00, 0x94], 1);
    assert_eq!(
        pcode(&lifted, sleigh.language()),
        ["x30 = INT_ADD 0x1000:8, 0x4:8", "CALL ram[0x1008]:8"]
    );
    // The bytes of an instruction can run out.
    let lifted = sleigh.lift(0x1000, &[0xc0, 0x03], 1);
    assert!(lifted.instructions.is_empty());
    let text = sleigh
        .disassemble(0x1000, &[0x81, 0x46, 0x82, 0xd2])
        .unwrap();
    assert_eq!(
        (text.mnemonic.as_str(), text.operands.as_str()),
        ("mov", "x1, #0x1234")
    );
}

#[test]
fn address_sizes_match_the_language() {
    let wide = x86_64();
    let narrow = x86();
    let ram = |sleigh: &Sleigh| sleigh.language().space_by_name("ram").unwrap().address_size;
    assert_eq!(ram(&wide), 8);
    assert_eq!(ram(&narrow), 4);
    assert_eq!(wide.language().program_counter, "RIP");
    assert_eq!(narrow.language().program_counter, "EIP");
}

#[test]
fn opcode_names_match_ghidra() {
    // Ghidra's C++ name table uses Sleigh-internal names for four slots that
    // only its decompiler uses, and it has no entry for the last code.
    let sleigh_internal = [60, 61, 65, 66, 74];
    for &opcode in Opcode::ALL {
        if sleigh_internal.contains(&opcode.raw()) {
            continue;
        }
        assert_eq!(
            capibara_sleigh::ghidra_opcode_name(opcode.raw()),
            opcode.name(),
            "opcode {}",
            opcode.raw()
        );
    }
}

#[test]
fn lifts_push() {
    let mut sleigh = x86_64();
    let lifted = sleigh.lift(0x1000, &[0x55], 8);
    assert_eq!(lifted.stop, Stop::EndOfBytes);
    let text = pcode(&lifted, sleigh.language());
    assert_eq!(text.len(), 3);
    assert!(text[0].ends_with("= COPY RBP"), "{text:?}");
    assert_eq!(text[1], "RSP = INT_SUB RSP, 0x8:8");
    assert!(text[2].starts_with("STORE ram(RSP), $U"), "{text:?}");
}

#[test]
fn lifts_32_bit_code() {
    let mut sleigh = x86();
    // push ebp; mov ebp, esp
    let lifted = sleigh.lift(0x401000, &[0x55, 0x89, 0xe5], 8);
    assert_eq!(lifted.stop, Stop::EndOfBytes);
    assert_eq!(lifted.instructions.len(), 2);
    let text = pcode(&lifted, sleigh.language());
    assert_eq!(text[1], "ESP = INT_SUB ESP, 0x4:4");
    assert_eq!(text.last().unwrap(), "EBP = COPY ESP");
}

#[test]
fn load_and_store_name_the_ram_space() {
    let mut sleigh = x86_64();
    // mov rax, [rbx+8]; mov [rbx], rax
    let lifted = sleigh.lift(0x1000, &[0x48, 0x8b, 0x43, 0x08, 0x48, 0x89, 0x03], 8);
    let info = sleigh.language().clone();
    let mut seen = 0;
    for op in lifted.instructions.iter().flat_map(|i| &i.ops) {
        if matches!(op.opcode, Opcode::Load | Opcode::Store) {
            let space = info.space(capibara_ir::SpaceId(op.inputs[0].offset as u32));
            assert_eq!(space.unwrap().name, "ram");
            seen += 1;
        }
    }
    assert_eq!(seen, 2);
}

#[test]
fn stops_after_control_flow() {
    let mut sleigh = x86_64();
    let cases: &[(&str, &[u8])] = &[
        ("call", &[0xe8, 0, 0, 0, 0, 0x90]),
        ("jmp", &[0xeb, 0x00, 0x90]),
        ("jz", &[0x74, 0x00, 0x90]),
        ("ret", &[0xc3, 0x90]),
        ("call rax", &[0xff, 0xd0, 0x90]),
        ("jmp rax", &[0xff, 0xe0, 0x90]),
        ("hlt", &[0xf4, 0x90]),
        ("ud2", &[0x0f, 0x0b, 0x90]),
        // REP instructions jump to their own start and to the next
        // instruction, which counts as leaving the instruction.
        ("rep movsb", &[0xf3, 0xa4, 0x90]),
    ];
    for (name, bytes) in cases {
        let lifted = sleigh.lift(0x1000, bytes, 8);
        assert_eq!(lifted.stop, Stop::ControlFlow, "{name}");
        assert_eq!(lifted.instructions.len(), 1, "{name}");
    }
}

#[test]
fn branches_inside_an_instruction_dont_stop_lifting() {
    let mut sleigh = x86_64();
    // cpuid branches between its own p-code operations; nop follows.
    let lifted = sleigh.lift(0x1000, &[0x0f, 0xa2, 0x90], 8);
    assert_eq!(lifted.stop, Stop::EndOfBytes);
    assert_eq!(lifted.instructions.len(), 2);
    let text = pcode(&lifted, sleigh.language());
    assert!(
        text.iter().any(|line| line.starts_with("CBRANCH +")),
        "{text:?}"
    );
}

#[test]
fn instructions_without_semantics_become_callother() {
    let mut sleigh = x86_64();
    let cases: &[(&[u8], &str)] = &[
        (&[0x0f, 0xa2], "cpuid"),
        (&[0x0f, 0x31], "rdtsc"),
        (&[0x66, 0x0f, 0x38, 0xdc, 0xc1], "aesenc"),
        (&[0x0f, 0x05], "syscall"),
    ];
    for (bytes, name) in cases {
        let lifted = sleigh.lift(0x1000, bytes, 1);
        let info = sleigh.language();
        let found = lifted.instructions[0].ops.iter().any(|op| {
            op.opcode == Opcode::CallOther && info.user_ops[op.inputs[0].offset as usize] == *name
        });
        assert!(found, "{name}: {:?}", pcode(&lifted, info));
    }
}

#[test]
fn keeps_instructions_before_an_invalid_one() {
    let mut sleigh = x86_64();
    // nop; push es, which doesn't exist in 64-bit mode
    let lifted = sleigh.lift(0x1000, &[0x90, 0x06], 8);
    assert_eq!(lifted.instructions.len(), 1);
    match &lifted.stop {
        Stop::Error(error) => {
            assert_eq!(error.kind, LiftErrorKind::InvalidInstruction);
            assert_eq!(error.address, 0x1001);
        }
        other => panic!("unexpected stop {other:?}"),
    }
    // The same byte is valid in 32-bit mode.
    let lifted = x86().lift(0x1000, &[0x90, 0x06], 8);
    assert_eq!(lifted.stop, Stop::EndOfBytes);
}

#[test]
fn reports_truncated_instructions() {
    let mut sleigh = x86_64();
    // nop; the first two bytes of mov rbp, rsp
    let lifted = sleigh.lift(0x1000, &[0x90, 0x48, 0x89], 8);
    assert_eq!(lifted.instructions.len(), 1);
    match &lifted.stop {
        Stop::Error(error) => {
            assert_eq!(error.kind, LiftErrorKind::Truncated);
            assert_eq!(error.address, 0x1001);
        }
        other => panic!("unexpected stop {other:?}"),
    }
    let error = sleigh.disassemble(0x1000, &[0x48, 0x89]).unwrap_err();
    assert_eq!(error.kind, LiftErrorKind::Truncated);
}

#[test]
fn rejects_instructions_longer_than_the_processor_allows() {
    let arm64 = Language::by_id(Language::AARCH64).unwrap();
    assert_eq!(arm64.max_instruction_length(), 4);
    for language in Language::all().filter(|language| language.id() != Language::AARCH64) {
        assert_eq!(language.max_instruction_length(), 15);
        let mut sleigh = Sleigh::new(language).unwrap();
        // 14 operand-size prefixes and NOP make 15 bytes, which is allowed.
        let mut bytes = vec![0x66; 14];
        bytes.push(0x90);
        let lifted = sleigh.lift(0x1000, &bytes, 1);
        assert_eq!(lifted.instructions.len(), 1, "{}", language.id());
        assert_eq!(lifted.instructions[0].length, 15);
        // One more prefix makes 16 bytes, which processors reject.
        bytes.insert(0, 0x66);
        let lifted = sleigh.lift(0x1000, &bytes, 1);
        match &lifted.stop {
            Stop::Error(error) => assert_eq!(error.kind, LiftErrorKind::InvalidInstruction),
            other => panic!("unexpected stop {other:?}"),
        }
        let error = sleigh.disassemble(0x1000, &bytes).unwrap_err();
        assert_eq!(error.kind, LiftErrorKind::InvalidInstruction);
    }
}

#[test]
fn respects_limits_and_empty_input() {
    let mut sleigh = x86_64();
    let nops = [0x90; 4];
    let lifted = sleigh.lift(0x1000, &nops, 2);
    assert_eq!(lifted.stop, Stop::Limit);
    assert_eq!(lifted.instructions.len(), 2);
    assert_eq!(lifted.instructions[1].address, 0x1001);

    let lifted = sleigh.lift(0x1000, &nops, 0);
    assert_eq!(lifted.stop, Stop::Limit);
    assert!(lifted.instructions.is_empty());

    let lifted = sleigh.lift(0x1000, &[], 4);
    assert_eq!(lifted.stop, Stop::EndOfBytes);
    assert!(lifted.instructions.is_empty());
}

#[test]
fn rejects_addresses_outside_the_code_space() {
    let mut narrow = x86();
    let lifted = narrow.lift(0x1_0000_0000, &[0x90], 1);
    match &lifted.stop {
        Stop::Error(error) => assert_eq!(error.kind, LiftErrorKind::AddressOutOfRange),
        other => panic!("unexpected stop {other:?}"),
    }
    // A two-byte instruction at the last address crosses the end.
    let lifted = narrow.lift(0xffff_ffff, &[0x0f, 0x0b], 1);
    match &lifted.stop {
        Stop::Error(error) => assert_eq!(error.kind, LiftErrorKind::AddressOutOfRange),
        other => panic!("unexpected stop {other:?}"),
    }
    // A one-byte instruction at the last address is fine.
    let lifted = narrow.lift(0xffff_ffff, &[0x90], 1);
    assert_eq!(lifted.instructions.len(), 1);

    let mut wide = x86_64();
    let lifted = wide.lift(u64::MAX, &[0x90, 0x90], 2);
    assert_eq!(lifted.instructions.len(), 1);
    match &lifted.stop {
        Stop::Error(error) => assert_eq!(error.kind, LiftErrorKind::AddressOutOfRange),
        other => panic!("unexpected stop {other:?}"),
    }
}

#[test]
fn disassembles() {
    let mut sleigh = x86_64();
    let asm = sleigh
        .disassemble(0x1000, &[0x48, 0x89, 0xe5, 0x90])
        .unwrap();
    assert_eq!(asm.length, 3);
    assert_eq!(asm.mnemonic, "MOV");
    assert_eq!(asm.operands, "RBP,RSP");
    let asm = sleigh.disassemble(0x1000, &[0xe8, 0x10, 0, 0, 0]).unwrap();
    assert_eq!(asm.mnemonic, "CALL");
    assert_eq!(asm.operands, "0x1015");
    let error = sleigh.disassemble(0x1000, &[0x06]).unwrap_err();
    assert_eq!(error.kind, LiftErrorKind::InvalidInstruction);
    let error = sleigh.disassemble(0x1000, &[]).unwrap_err();
    assert_eq!(error.kind, LiftErrorKind::Truncated);
}

#[test]
fn new_bytes_at_a_cached_address_are_decoded_again() {
    let mut sleigh = x86_64();
    let first = sleigh.lift(0x1000, &[0x90], 1);
    let second = sleigh.lift(0x1000, &[0xc3], 1);
    assert_eq!(first.stop, Stop::EndOfBytes);
    assert_eq!(second.stop, Stop::ControlFlow);
    assert_eq!(
        sleigh.disassemble(0x1000, &[0x55]).unwrap().mnemonic,
        "PUSH"
    );
    assert_eq!(sleigh.disassemble(0x1000, &[0x90]).unwrap().mnemonic, "NOP");
}

#[test]
fn reuses_caches_when_the_bytes_agree() {
    let mut sleigh = x86_64();
    let code: Vec<u8> = [0x48, 0x8b, 0x43, 0x08, 0x48, 0x01, 0xc8]
        .iter()
        .cycle()
        .take(7 * 100)
        .copied()
        .collect();
    let mut offset = 0;
    let mut last = 0;
    while offset < code.len() {
        last = 0x1000 + offset as u64;
        let lifted = sleigh.lift(last, &code[offset..], 1);
        offset += usize::from(lifted.instructions[0].length);
    }
    // One reset applies the context defaults. Lifting consistent bytes one
    // instruction at a time needs no more.
    assert_eq!(sleigh.cache_resets(), 1);
    // The first address left Sleigh's small cache long ago, so new bytes
    // there need no reset. New bytes at a recent address do.
    sleigh.lift(0x1000, &[0x90], 1);
    assert_eq!(sleigh.cache_resets(), 1);
    let lifted = sleigh.lift(last, &[0x90], 1);
    assert_eq!(sleigh.disassemble(last, &[0x90]).unwrap().mnemonic, "NOP");
    assert_eq!(lifted.instructions[0].length, 1);
    assert_eq!(sleigh.cache_resets(), 2);
}

#[test]
fn set_context_changes_decoding() {
    let mut sleigh = x86_64();
    // 0x48 is a REX prefix in 64-bit mode and dec eax in 32-bit mode.
    let bytes = [0x48, 0x89, 0xe5];
    assert_eq!(sleigh.disassemble(0x1000, &bytes).unwrap().length, 3);
    sleigh.set_context("longMode", 0).unwrap();
    sleigh.set_context("addrsize", 1).unwrap();
    sleigh.set_context("opsize", 1).unwrap();
    let asm = sleigh.disassemble(0x1000, &bytes).unwrap();
    assert_eq!((asm.mnemonic.as_str(), asm.length), ("DEC", 1));
    assert!(sleigh.set_context("noSuchVariable", 1).is_err());
}

/// A small deterministic random number generator for tests.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Lifting must give the same result as a translator whose caches were just
/// discarded, whatever the earlier calls were.
#[test]
fn results_never_depend_on_earlier_calls() {
    // Bytes that start common instructions, prefixes, and invalid encodings.
    const ALPHABET: &[u8] = &[
        0x90, 0xc3, 0x55, 0x48, 0x89, 0xe5, 0x0f, 0x05, 0x06, 0xe8, 0x00, 0xff, 0x66, 0xf3, 0xa4,
        0x8b, 0x43, 0x08, 0x74, 0x31,
    ];
    for language in Language::all() {
        let mut cached = Sleigh::new(language).unwrap();
        let mut fresh = Sleigh::new(language).unwrap();
        let default = language.context_defaults()[0];
        let mut rng = SplitMix(0x5eed);
        for _ in 0..3000 {
            let address = 0x1000 + rng.below(24);
            let length = 1 + rng.below(24) as usize;
            let bytes: Vec<u8> = (0..length)
                .map(|_| ALPHABET[rng.below(ALPHABET.len() as u64) as usize])
                .collect();
            let max = 1 + rng.below(6) as usize;
            // Setting a context value forces the next call to reset.
            fresh.set_context(default.0, default.1).unwrap();
            if rng.below(4) == 0 {
                let expected = fresh.disassemble(address, &bytes);
                assert_eq!(
                    cached.disassemble(address, &bytes),
                    expected,
                    "{bytes:02x?}"
                );
            } else {
                let expected = fresh.lift(address, &bytes, max);
                assert_eq!(cached.lift(address, &bytes, max), expected, "{bytes:02x?}");
            }
        }
        assert!(cached.cache_resets() < fresh.cache_resets());
    }
}

#[test]
fn translators_work_on_separate_threads() {
    let code: Vec<u8> = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x43, 0x08, 0x0f, 0xa2, 0x90,
    ]
    .iter()
    .cycle()
    .take(11 * 200)
    .copied()
    .collect();
    let expected = x86_64().lift(0x1000, &code, usize::MAX);
    assert_eq!(expected.stop, Stop::EndOfBytes);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let mut sleigh = x86_64();
                    (0..20).all(|_| sleigh.lift(0x1000, &code, usize::MAX) == expected)
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().unwrap());
        }
    });
}

#[test]
fn a_translator_can_move_between_threads() {
    let mut sleigh = x86_64();
    let before = sleigh.lift(0x1000, &[0x55], 1);
    let after = std::thread::spawn(move || sleigh.lift(0x1000, &[0x55], 1))
        .join()
        .unwrap();
    assert_eq!(before, after);
}
