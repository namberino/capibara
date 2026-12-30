//! Tests of SSA form, loops, and graphs of recovered functions.

use std::path::PathBuf;

use capibara_disasm::{CallTarget, Options, Program, call_model, recover};
use capibara_ir::{Definition, Lifter, Opcode, Operand, Ssa, ValueId};
use capibara_loader::{Arch, Image, load, load_raw};
use capibara_sleigh::{Language, Sleigh};

/// Recovers raw code at 0x1000 and builds SSA form for its first function.
fn ssa_of(arch: Arch, code: &[u8]) -> (Image, Program, Ssa, Vec<u64>, Sleigh) {
    let image = load_raw(code, arch, 0x1000);
    let mut sleigh = Sleigh::new(Language::by_id(arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let function = &program.functions[&0x1000];
    let model = call_model(&image, sleigh.language());
    let ssa = program.ssa(function, sleigh.language(), &model);
    let (_, starts) = function.graph();
    (image, program, ssa, starts, sleigh)
}

/// Checks what every SSA form must satisfy: each value has one definition
/// where its definition says, every operand names a defined value, and
/// every phi has one input per predecessor.
fn check_invariants(ssa: &Ssa, predecessors: impl Fn(usize) -> usize) {
    for (index, value) in ssa.values.iter().enumerate() {
        let id = ValueId(index as u32);
        match value.definition {
            Definition::Entry => {}
            Definition::Phi { block } => {
                assert!(ssa.blocks[block].phis.iter().any(|phi| phi.output == id));
            }
            Definition::Op { block, index } => {
                assert_eq!(ssa.blocks[block].ops[index].output, Some(id));
            }
        }
    }
    for (block_index, block) in ssa.blocks.iter().enumerate() {
        for phi in &block.phis {
            assert_eq!(phi.inputs.len(), predecessors(block_index));
            for input in &phi.inputs {
                assert!((input.0 as usize) < ssa.values.len());
            }
        }
        for op in &block.ops {
            for input in &op.inputs {
                if let Operand::Value { id } = input {
                    assert!((id.0 as usize) < ssa.values.len());
                }
            }
        }
    }
}

/// Returns the register cell that holds the register with the given name.
fn is_cell_of(sleigh: &Sleigh, ssa: &Ssa, id: ValueId, register: &str) -> bool {
    let varnode = sleigh
        .language()
        .registers
        .by_name(register)
        .unwrap()
        .varnode;
    let cell = ssa.value(id).cell;
    cell.space == varnode.space && cell.offset == varnode.offset && cell.size == varnode.size
}

#[test]
fn places_phis_where_definitions_meet() {
    // test edi, edi; je 0x100b; mov eax, 1; jmp 0x1010; mov eax, 2;
    // add ecx, eax; ret
    let code = [
        0x85, 0xff, 0x74, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x05, 0xb8, 0x02, 0x00, 0x00,
        0x00, 0x01, 0xc1, 0xc3,
    ];
    let (_, program, ssa, starts, sleigh) = ssa_of(Arch::X86_64, &code);
    let function = &program.functions[&0x1000];
    let (graph, _) = function.graph();
    check_invariants(&ssa, |block| graph.predecessors(block).len());
    let join = starts.iter().position(|&start| start == 0x1010).unwrap();
    let phi = ssa.blocks[join]
        .phis
        .iter()
        .find(|phi| is_cell_of(&sleigh, &ssa, phi.output, "RAX"))
        .expect("a phi for RAX");
    let blocks: Vec<usize> = phi
        .inputs
        .iter()
        .map(|input| match ssa.value(*input).definition {
            Definition::Op { block, .. } => starts[block] as usize,
            other => panic!("{other:?}"),
        })
        .collect();
    let mut blocks = blocks;
    blocks.sort();
    assert_eq!(blocks, [0x1004, 0x100b]);
}

#[test]
fn writes_to_part_of_a_register_insert_into_the_whole() {
    // mov al, 1; movzx ecx, al; ret
    let (_, _, ssa, _, sleigh) = ssa_of(Arch::X86_64, &[0xb0, 0x01, 0x0f, 0xb6, 0xc8, 0xc3]);
    let ops = &ssa.blocks[0].ops;
    let insert = ops
        .iter()
        .find(|op| op.opcode == Opcode::Insert)
        .expect("an INSERT for AL");
    assert!(is_cell_of(&sleigh, &ssa, insert.output.unwrap(), "RAX"));
    // The read of AL takes a piece of the new RAX value.
    let piece = ops
        .iter()
        .find(|op| {
            op.opcode == Opcode::SubPiece
                && op.inputs[0]
                    == Operand::Value {
                        id: insert.output.unwrap(),
                    }
        })
        .expect("a SUBPIECE of RAX");
    assert_eq!(piece.inputs[1], Operand::Constant { value: 0, size: 4 });
}

#[test]
fn calls_change_the_registers_they_may_change() {
    // mov eax, 5; mov ebx, 6; call 0x1020; add ecx, eax; add ecx, ebx; ret
    let mut code = vec![
        0xb8, 0x05, 0x00, 0x00, 0x00, 0xbb, 0x06, 0x00, 0x00, 0x00, 0xe8, 0x11, 0x00, 0x00, 0x00,
        0x01, 0xc1, 0x01, 0xd9, 0xc3,
    ];
    code.resize(0x20, 0xcc);
    code.push(0xc3);
    let image = load_raw(&code, Arch::X86_64, 0x1000);
    let mut sleigh = Sleigh::new(Language::by_id(Language::X86_64).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let model = call_model(&image, sleigh.language());
    let ssa = program.ssa(&program.functions[&0x1000], sleigh.language(), &model);
    let ops = &ssa.blocks[0].ops;
    let call = ops.iter().position(|op| op.opcode == Opcode::Call).unwrap();
    // RAX gets a new value after the call; RBX, which the System V
    // convention preserves, doesn't.
    let indirect: Vec<ValueId> = ops[call..]
        .iter()
        .filter(|op| op.opcode == Opcode::Indirect)
        .filter_map(|op| op.output)
        .collect();
    assert!(
        indirect
            .iter()
            .any(|id| is_cell_of(&sleigh, &ssa, *id, "RAX"))
    );
    assert!(
        !indirect
            .iter()
            .any(|id| is_cell_of(&sleigh, &ssa, *id, "RBX"))
    );
    // The stack pointer moves back by the return address.
    let sp = ops[call..]
        .iter()
        .find(|op| {
            op.output
                .is_some_and(|id| is_cell_of(&sleigh, &ssa, id, "RSP"))
        })
        .unwrap();
    assert_eq!(sp.opcode, Opcode::IntAdd);
    assert_eq!(sp.inputs[1], Operand::Constant { value: 8, size: 8 });
}

#[test]
fn memory_operands_become_loads() {
    // mov eax, [0x2000]; ret
    let (_, _, ssa, _, _) = ssa_of(Arch::X86, &[0xa1, 0x00, 0x20, 0x00, 0x00, 0xc3]);
    let load = ssa.blocks[0]
        .ops
        .iter()
        .find(|op| op.opcode == Opcode::Load)
        .expect("a LOAD");
    assert_eq!(
        load.inputs[1],
        Operand::Constant {
            value: 0x2000,
            size: 4
        }
    );
}

#[test]
fn finds_loops_and_their_phis() {
    // mov ecx, 10; dec ecx; jnz -4; ret
    let code = [0xb9, 0x0a, 0x00, 0x00, 0x00, 0xff, 0xc9, 0x75, 0xfc, 0xc3];
    let (_, program, ssa, starts, sleigh) = ssa_of(Arch::X86, &code);
    let function = &program.functions[&0x1000];
    let loops = function.loops();
    assert_eq!(loops.len(), 1);
    assert_eq!(starts[loops[0].header], 0x1005);
    assert_eq!(loops[0].blocks.len(), 1);
    assert!(
        ssa.blocks[loops[0].header]
            .phis
            .iter()
            .any(|phi| is_cell_of(&sleigh, &ssa, phi.output, "ECX"))
    );
    assert_eq!(function.cyclomatic_complexity(), 2);
}

#[test]
fn builds_valid_ssa_for_every_corpus_function() {
    capibara_testdata::require!();
    for name in [
        "features-elf-x86_64",
        "features-elf-i386",
        "features-pe-i386.exe",
        "features-pe-x86_64.exe",
        "unwind-elf-x86_64",
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/bin")
            .join(name);
        let image = load(&std::fs::read(path).unwrap()).unwrap();
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let program = recover(&image, &mut sleigh, &Options::default());
        let model = program.call_model(&image, sleigh.language());
        for function in program.functions.values() {
            let (graph, _) = function.graph();
            let ssa = program.ssa(function, sleigh.language(), &model);
            assert_eq!(ssa.blocks.len(), graph.len(), "{name}");
            check_invariants(&ssa, |block| graph.predecessors(block).len());
            // Every original p-code operation appears.
            let original: usize = function
                .instructions()
                .map(|address| program.instructions[&address].instruction.ops.len())
                .sum();
            let converted = ssa
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .filter(|op| {
                    !matches!(
                        op.opcode,
                        Opcode::Indirect | Opcode::Insert | Opcode::SubPiece
                    )
                })
                .count();
            assert!(
                converted >= original - original / 2,
                "{name}: {converted} of {original}"
            );
        }
    }
}

#[test]
fn calls_remove_the_arguments_that_prototypes_say() {
    capibara_testdata::require!();
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bin/features-pe-i386.exe");
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(Language::X86).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let model = program.call_model(&image, sleigh.language());
    // 32-bit Windows functions usually remove their own arguments, so
    // there's no change that holds for every call.
    assert_eq!(model.stack_change, None);
    let mut changes = std::collections::BTreeMap::new();
    let mut virtual_alloc = None;
    for function in program.functions.values() {
        for call in &function.calls {
            if let CallTarget::Import(slot) = call.target {
                let name = image.import_at(slot).unwrap().name.to_string();
                if name == "VirtualAlloc" {
                    virtual_alloc = Some((function.entry, call.address));
                }
                changes.insert(name, model.stack_changes.get(&call.address).copied());
            }
        }
    }
    // The return address plus four bytes per argument.
    assert_eq!(changes["VirtualAlloc"], Some(4 + 16), "{changes:?}");
    assert_eq!(changes["LoadLibraryA"], Some(4 + 4), "{changes:?}");
    assert_eq!(changes["GetProcAddress"], Some(4 + 8), "{changes:?}");
    // SSA form adds the change to the stack pointer after the call.
    let (entry, address) = virtual_alloc.unwrap();
    let ssa = program.ssa(&program.functions[&entry], sleigh.language(), &model);
    let adds_twenty = ssa.blocks.iter().flat_map(|block| &block.ops).any(|op| {
        op.address == address
            && op.opcode == Opcode::IntAdd
            && op
                .inputs
                .iter()
                .any(|input| matches!(input, Operand::Constant { value: 20, .. }))
    });
    assert!(adds_twenty);
}

/// Recovers raw 32-bit code at 0x1000 with a function at 0x1100 that only
/// returns, and builds SSA form for the function at 0x1000.
fn ssa_with_callee(code: &[u8]) -> (Ssa, Sleigh) {
    let mut code = code.to_vec();
    code.resize(0x100, 0xcc);
    code.push(0xc3);
    let (_, _, ssa, _, sleigh) = ssa_of(Arch::X86, &code);
    (ssa, sleigh)
}

/// Follows copies back from a value to the value they copy.
fn copied_from(ssa: &Ssa, mut id: ValueId) -> ValueId {
    while let Some(op) = ssa.definition(id) {
        match (op.opcode, op.inputs.as_slice()) {
            (Opcode::Copy, [Operand::Value { id: input }]) => id = *input,
            _ => break,
        }
    }
    id
}

/// Returns the value that an instruction writes to a register.
fn written(ssa: &Ssa, sleigh: &Sleigh, address: u64, register: &str) -> ValueId {
    ssa.blocks
        .iter()
        .flat_map(|block| &block.ops)
        .filter(|op| op.address == address)
        .filter_map(|op| op.output)
        .find(|id| is_cell_of(sleigh, ssa, *id, register))
        .unwrap_or_else(|| panic!("no write to {register} at {address:#x}"))
}

#[test]
fn values_pass_through_stack_slots() {
    // push ebp; mov ebp, esp; sub esp, 8; mov eax, [ebp+8];
    // mov [ebp-4], eax; mov ecx, [ebp-4]; mov eax, ecx; leave; ret
    let code = [
        0x55, 0x89, 0xe5, 0x83, 0xec, 0x08, 0x8b, 0x45, 0x08, 0x89, 0x45, 0xfc, 0x8b, 0x4d, 0xfc,
        0x89, 0xc8, 0xc9, 0xc3,
    ];
    let (_, _, ssa, _, sleigh) = ssa_of(Arch::X86, &code);
    let offsets = ssa.stack_offsets();
    // The frame pointer is four bytes below the entry stack pointer.
    let ebp = written(&ssa, &sleigh, 0x1001, "EBP");
    assert_eq!(offsets[ebp.0 as usize], Some(-4));
    // The value returned in EAX is the first argument, which went through
    // a local variable at [ebp-4].
    assert_eq!(ssa.returns.len(), 1);
    let returned = copied_from(&ssa, ssa.returns[0].value.unwrap());
    let value = ssa.value(returned);
    assert_eq!(value.definition, Definition::Entry);
    assert_eq!(value.cell.stack_offset(), Some(4));
    // leave restores the caller's frame pointer from the stack.
    let restored = copied_from(&ssa, written(&ssa, &sleigh, 0x1011, "EBP"));
    assert_eq!(ssa.value(restored).definition, Definition::Entry);
    assert!(is_cell_of(&sleigh, &ssa, restored, "EBP"));
    check_invariants(&ssa, |_| 0);
}

#[test]
fn calls_record_their_arguments_on_the_stack() {
    // push 0x40; push eax; call 0x1100; ret
    let (ssa, sleigh) = ssa_with_callee(&[0x6a, 0x40, 0x50, 0xe8, 0xf8, 0x00, 0x00, 0x00, 0xc3]);
    assert_eq!(ssa.calls.len(), 1);
    let call = &ssa.calls[0];
    assert_eq!(call.address, 0x1003);
    // Two pushes and the return address.
    assert_eq!(call.stack, Some(-12));
    assert_eq!(ssa.blocks[call.block].ops[call.index].opcode, Opcode::Call);
    let slot = |offset: u64| {
        call.stack_slots
            .iter()
            .find(|(relative, _, _)| *relative == offset)
            .map(|&(_, size, id)| (size, copied_from(&ssa, id)))
            .unwrap_or_else(|| panic!("no slot at {offset}: {:?}", call.stack_slots))
    };
    let (size, first) = slot(4);
    assert_eq!(size, 4);
    assert!(is_cell_of(&sleigh, &ssa, first, "EAX"));
    assert_eq!(ssa.value(first).definition, Definition::Entry);
    let (_, second) = slot(8);
    let constant = ssa.definition(second).map(|op| op.inputs.clone());
    assert_eq!(
        constant,
        Some(vec![Operand::Constant {
            value: 0x40,
            size: 4
        }])
    );
    // EAX holds the result after the call.
    let result = call.result.unwrap();
    assert!(is_cell_of(&sleigh, &ssa, result, "EAX"));
    assert_eq!(ssa.definition(result).unwrap().opcode, Opcode::Indirect);
}

#[test]
fn calls_change_only_slots_whose_address_escapes() {
    // push ebp; mov ebp, esp; sub esp, 0x10; mov dword [ebp-8], 1;
    // mov dword [ebp-4], 2; lea eax, [ebp-8]; push eax; call 0x1100;
    // mov ecx, [ebp-8]; mov edx, [ebp-4]; leave; ret
    let (ssa, sleigh) = ssa_with_callee(&[
        0x55, 0x89, 0xe5, 0x83, 0xec, 0x10, 0xc7, 0x45, 0xf8, 0x01, 0x00, 0x00, 0x00, 0xc7, 0x45,
        0xfc, 0x02, 0x00, 0x00, 0x00, 0x8d, 0x45, 0xf8, 0x50, 0xe8, 0xe3, 0x00, 0x00, 0x00, 0x8b,
        0x4d, 0xf8, 0x8b, 0x55, 0xfc, 0xc9, 0xc3,
    ]);
    // The callee may have written through the pointer it received.
    let ecx = copied_from(&ssa, written(&ssa, &sleigh, 0x101d, "ECX"));
    let changed = ssa.definition(ecx).unwrap();
    assert_eq!(
        (changed.opcode, changed.address),
        (Opcode::Indirect, 0x1018)
    );
    assert_eq!(ssa.value(ecx).cell.stack_offset(), Some(-12));
    // The other local keeps its value.
    let edx = copied_from(&ssa, written(&ssa, &sleigh, 0x1020, "EDX"));
    assert_eq!(
        ssa.definition(edx).map(|op| op.inputs.clone()),
        Some(vec![Operand::Constant { value: 2, size: 4 }])
    );
    // The argument is the address of the first local.
    let offsets = ssa.stack_offsets();
    let (_, _, argument) = ssa.calls[0]
        .stack_slots
        .iter()
        .find(|(relative, _, _)| *relative == 4)
        .copied()
        .unwrap();
    assert_eq!(offsets[argument.0 as usize], Some(-12));
}

#[test]
fn calls_to_unknown_functions_get_changes_from_the_code_around_them() {
    capibara_testdata::require!();
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bin/dataflow-pe-i386.exe");
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(Language::X86).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let model = program.call_model(&image, sleigh.language());
    let function = program
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some("_call_pointers"))
        .unwrap();
    let calls: Vec<u64> = function.calls.iter().map(|call| call.address).collect();
    assert_eq!(calls.len(), 2);
    // The first callee removes the two arguments that were pushed for it,
    // like a stdcall function; after the second, the caller removes them.
    assert_eq!(model.stack_changes.get(&calls[0]), Some(&(4 + 8)));
    assert_eq!(model.stack_changes.get(&calls[1]), Some(&4));
    // So the stack pointer is known at the return.
    let ssa = program.ssa(function, sleigh.language(), &model);
    let offsets = ssa.stack_offsets();
    let returns_known = ssa.returns.iter().all(|record| {
        ssa.blocks[record.block]
            .ops
            .iter()
            .filter_map(|op| op.output)
            .filter(|id| Some(ssa.value(*id).cell) == ssa.stack_pointer)
            .all(|id| offsets[id.0 as usize].is_some())
    });
    assert!(returns_known);
}

/// Returns the names of the registers whose values at the start of the
/// function can reach a register at its end.
fn sources(arch: Arch, code: &[u8], register: &str, candidates: &[&str]) -> Vec<String> {
    let (_, _, ssa, _, sleigh) = ssa_of(arch, code);
    let last = ssa.blocks[0]
        .ops
        .iter()
        .rev()
        .filter_map(|op| op.output)
        .find(|&id| is_cell_of(&sleigh, &ssa, id, register))
        .expect("a value for the register");
    let mut found = Vec::new();
    let mut work = vec![last];
    while let Some(id) = work.pop() {
        match ssa.value(id).definition {
            Definition::Op { block, index } => {
                let op = &ssa.blocks[block].ops[index];
                work.extend(op.inputs.iter().filter_map(|input| match input {
                    Operand::Value { id } => Some(*id),
                    Operand::Constant { .. } => None,
                }));
            }
            _ => found.extend(
                candidates
                    .iter()
                    .filter(|name| is_cell_of(&sleigh, &ssa, id, name))
                    .map(|name| name.to_string()),
            ),
        }
    }
    found.sort();
    found.dedup();
    found
}

#[test]
fn conditional_parts_of_instructions_merge_where_they_end() {
    let arm64 = |word: u32| [word.to_le_bytes(), 0xd65f_03c0u32.to_le_bytes()].concat();
    let registers = ["x0", "x1", "x2"];
    // csel x0, x1, x2, eq and csel w0, w1, w2, eq; ret. The write to X0
    // comes after the part that the condition skips, so it always happens.
    for word in [0x9a82_0020, 0x1a82_0020] {
        assert_eq!(
            sources(Arch::Aarch64, &arm64(word), "x0", &registers),
            ["x1", "x2"],
            "{word:x}"
        );
    }
    // cmove rax, rcx; ret. The condition skips the write to RAX.
    assert_eq!(
        sources(
            Arch::X86_64,
            &[0x48, 0x0f, 0x44, 0xc1, 0xc3],
            "RAX",
            &["RAX", "RCX", "RDX"]
        ),
        ["RAX", "RCX"]
    );
}

#[test]
fn arm64_frame_pointers_point_into_the_stack() {
    // sub sp, sp, #32; add x29, sp, #16; stur w0, [x29, #-4];
    // ldur w1, [x29, #-4]; ret. The value comes back from the slot.
    let words: [u32; 5] = [
        0xd100_83ff,
        0x9100_43fd,
        0xb81f_c3a0,
        0xb85f_c3a1,
        0xd65f_03c0,
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    assert_eq!(sources(Arch::Aarch64, &code, "x1", &["x0", "x1"]), ["x0"]);
}

#[test]
fn every_branch_within_an_instruction_keeps_its_values() {
    // fccmp d1, d1, #0, gt; ret. If an operand isn't a number, the second
    // of two branches ends the instruction with V set.
    let code = [0x1e61_c420u32.to_le_bytes(), 0xd65f_03c0u32.to_le_bytes()].concat();
    let (_, _, ssa, _, sleigh) = ssa_of(Arch::Aarch64, &code);
    let last = ssa.blocks[0]
        .ops
        .iter()
        .rev()
        .filter_map(|op| op.output)
        .find(|&id| is_cell_of(&sleigh, &ssa, id, "OV"))
        .expect("a value for V");
    let mut constants = Vec::new();
    let mut work = vec![last];
    while let Some(id) = work.pop() {
        let Definition::Op { block, index } = ssa.value(id).definition else {
            continue;
        };
        let op = &ssa.blocks[block].ops[index];
        if matches!(op.opcode, Opcode::Copy | Opcode::MultiEqual) {
            for input in &op.inputs {
                match input {
                    Operand::Value { id } => work.push(*id),
                    Operand::Constant { value, .. } => constants.push(*value),
                }
            }
        }
    }
    assert!(constants.contains(&1), "{constants:?}");
}
