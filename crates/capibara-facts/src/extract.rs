//! Extracts facts from a loaded file and its recovered code.

use std::collections::{BTreeMap, BTreeSet};

use capibara_disasm::{
    CallTarget, DataValue, EdgeKind, Flow, Function, FunctionSource, Insn, Program, ValueKind,
    data_flow,
};
use capibara_ir::{LanguageInfo, Opcode};
use capibara_loader::{Arch, Format, Image, ImportName};
use capibara_platform::{linux_syscall_name, ordinal_name};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

use crate::aarch64;
use crate::db::Facts;
use crate::signatures::{Signatures, identify};

/// Strings shorter than this aren't facts.
const MIN_STRING: usize = 4;
/// Strings in the file's bytes shorter than this aren't facts.
const MIN_FILE_STRING: usize = 6;
/// Strings longer than this are cut short.
const MAX_STRING: usize = 1024;
/// The most bytes of referenced data in a fact.
const MAX_BYTES: usize = 128;
/// The most strings that a file scan produces.
const MAX_FILE_STRINGS: usize = 200_000;
/// The printable bytes that a block must write to the stack to build a
/// stack string.
pub(crate) const STACK_STRING_BYTES: usize = 8;

/// Extracts the facts of a file. `data` is the file's bytes, `image` the
/// loaded file, `program` its recovered code, and `language` the lifter's
/// language, for the names of user operations.
pub fn extract(data: &[u8], image: &Image, program: &Program, language: &LanguageInfo) -> Facts {
    extract_with_signatures(data, image, program, language, &Signatures::new())
}

/// Extracts the facts of a file like [`extract`], and identifies library
/// functions with `signatures` too.
pub fn extract_with_signatures(
    data: &[u8],
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    signatures: &Signatures,
) -> Facts {
    let mut facts = Facts::new();
    file_facts(&mut facts, data, image);
    file_strings(&mut facts, data);
    let mut references = BTreeSet::new();
    for function in program.functions.values() {
        function_facts(&mut facts, image, program, function);
    }
    match image.arch {
        Arch::X86 | Arch::X86_64 => {
            instruction_facts(&mut facts, image, program, language, &mut references);
        }
        Arch::Aarch64 => {
            aarch64::instruction_facts(&mut facts, image, program, language, &mut references);
        }
    }
    data_facts(&mut facts, image, program, &references);
    address_taken_facts(&mut facts, image, program, &references);
    for found in identify(image, program, signatures) {
        facts.add(
            "library_function",
            vec![
                found.function.into(),
                found.library.into(),
                found.name.into(),
            ],
        );
    }
    data_flow_facts(&mut facts, image, program, language);
    facts
}

/// Returns the number that identifies a value of the data flow graph: a
/// hash of its function and what it is. The same value gets the same number
/// in every extraction of a file, even when code recovery finds more code,
/// so the facts of two extractions can be combined.
fn value_number(value: &DataValue) -> u64 {
    let (kind, first, second) = match value.kind {
        ValueKind::Parameter(index) => (1u8, index as u64, 0),
        ValueKind::Result(site) => (2, site, 0),
        ValueKind::Argument(site, index) => (3, site, index as u64),
        ValueKind::Return => (4, 0, 0),
        ValueKind::StackAddress(offset) => (5, offset as u64, 0),
        ValueKind::Memory(address) => (6, address, 0),
    };
    // FNV-1a, 64 bits.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let bytes = value
        .function
        .to_le_bytes()
        .into_iter()
        .chain([kind])
        .chain(first.to_le_bytes())
        .chain(second.to_le_bytes());
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Keep numbers positive as 64-bit two's complement and above the
    // numbers that print in decimal, so they don't look like counts.
    (hash >> 1) | 0x1000
}

/// Adds the facts of the data flow graph.
fn data_flow_facts(facts: &mut Facts, image: &Image, program: &Program, language: &LanguageInfo) {
    let flow = data_flow(image, program, language);
    let numbers: Vec<u64> = flow.values.iter().map(value_number).collect();
    let id = |value: usize| numbers[value].into();
    for (index, value) in flow.values.iter().enumerate() {
        facts.add("value", vec![id(index), value.function.into()]);
        match value.kind {
            ValueKind::StackAddress(offset) => facts.add(
                "stack_address",
                vec![id(index), value.function.into(), (offset as u64).into()],
            ),
            ValueKind::Memory(address) => facts.add("memory", vec![id(index), address.into()]),
            _ => {}
        }
    }
    for &(site, index, value) in &flow.arguments {
        facts.add("arg", vec![site.into(), (index as u64).into(), id(value)]);
    }
    for &(site, value) in &flow.results {
        facts.add("ret", vec![site.into(), id(value)]);
    }
    for &(function, index, value) in &flow.parameters {
        facts.add(
            "param",
            vec![function.into(), (index as u64).into(), id(value)],
        );
    }
    for &(function, value) in &flow.returns {
        facts.add("return_value", vec![function.into(), id(value)]);
    }
    for &(from, to) in &flow.flows {
        facts.add("flow", vec![id(from), id(to)]);
    }
    for &(site, argument, parameter) in &flow.call_flows {
        facts.add("call_flow", vec![site.into(), id(argument), id(parameter)]);
    }
    for &(site, returned, result) in &flow.return_flows {
        facts.add("return_flow", vec![site.into(), id(returned), id(result)]);
    }
    for &(value, number) in &flow.constants {
        facts.add("const", vec![id(value), number.into()]);
    }
}

fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 => "x86",
        Arch::X86_64 => "x86_64",
        Arch::Aarch64 => "aarch64",
    }
}

fn format_name(format: Format) -> &'static str {
    match format {
        Format::Pe => "pe",
        Format::Elf => "elf",
        Format::Raw => "raw",
    }
}

/// Returns the names of an import: its name, or for an import by ordinal,
/// `#N` and the name that the ordinal stands for, if known.
fn import_names(library: &str, name: &ImportName) -> Vec<String> {
    match name {
        ImportName::Name(name) => vec![name.clone()],
        ImportName::Ordinal(ordinal) => {
            let mut names = vec![format!("#{ordinal}")];
            if let Some(known) = ordinal_name(library, *ordinal) {
                names.push(known.to_string());
            }
            names
        }
    }
}

fn file_facts(facts: &mut Facts, data: &[u8], image: &Image) {
    facts.add(
        "file",
        vec![
            image.sha256.as_str().into(),
            format_name(image.format).into(),
            arch_name(image.arch).into(),
        ],
    );
    facts.add("os", vec![image.os.to_string().into()]);
    for section in &image.sections {
        facts.add(
            "section",
            vec![
                section.name.as_str().into(),
                section.address.into(),
                section.address.saturating_add(section.size).into(),
                section.permissions.to_string().into(),
                ((section.entropy * 1000.0).round() as u64).into(),
            ],
        );
    }
    for library in &image.libraries {
        facts.add("library", vec![library.as_str().into()]);
    }
    for import in &image.imports {
        // Normalization gives functions that the program calls without a
        // slot in memory a slot outside the image, which isn't an address
        // that the file has.
        let slot = if image.region_containing(import.address).is_some() {
            import.address
        } else {
            0
        };
        for name in import_names(&import.library, &import.name) {
            facts.add(
                "import",
                vec![import.library.as_str().into(), name.into(), slot.into()],
            );
        }
    }
    for export in &image.exports {
        let name = match (&export.name, export.ordinal) {
            (Some(name), _) => name.clone(),
            (None, Some(ordinal)) => format!("#{ordinal}"),
            (None, None) => continue,
        };
        match (&export.forward, export.address) {
            (Some(target), _) => facts.add(
                "forwarded_export",
                vec![name.into(), target.as_str().into()],
            ),
            (None, Some(address)) => facts.add("export", vec![name.into(), address.into()]),
            (None, None) => {}
        }
    }
    for entry in &image.entry_points {
        facts.add(
            "entry",
            vec![entry.address.into(), entry.kind.to_string().into()],
        );
    }
    for sign in &image.packing_signs {
        facts.add(
            "packing_sign",
            vec![sign.kind.to_string().into(), sign.detail.as_str().into()],
        );
    }
    if let Some(clr) = &image.clr {
        let kind = if clr.il_only { "il_only" } else { "mixed_mode" };
        facts.add("dotnet", vec![kind.into()]);
    }
    if contains_embedded_pe(data) {
        facts.add("file_characteristic", vec!["embedded_pe".into()]);
    }
}

/// Returns true if the file holds a PE file after its start: an MZ header
/// whose e_lfanew field points at a PE signature.
fn contains_embedded_pe(data: &[u8]) -> bool {
    let mut start = 1;
    while let Some(found) = data
        .get(start..)
        .and_then(|rest| rest.windows(2).position(|window| window == b"MZ"))
    {
        let offset = start + found;
        start = offset + 1;
        let Some(lfanew) = data.get(offset + 0x3c..offset + 0x40) else {
            return false;
        };
        let lfanew = u32::from_le_bytes(lfanew.try_into().unwrap()) as usize;
        if !(0x40..=0x1000).contains(&lfanew) {
            continue;
        }
        if data.get(offset + lfanew..offset + lfanew + 4) == Some(b"PE\0\0") {
            return true;
        }
    }
    false
}

fn printable(byte: u8) -> bool {
    (0x20..0x7f).contains(&byte) || matches!(byte, b'\t' | b'\n' | b'\r')
}

/// Finds runs of printable ASCII and UTF-16 characters in the file.
fn file_strings(facts: &mut Facts, data: &[u8]) {
    let mut count = 0;
    let mut start = None;
    for (index, &byte) in data.iter().chain(std::iter::once(&0)).enumerate() {
        match (printable(byte), start) {
            (true, None) => start = Some(index),
            (false, Some(begin)) => {
                if index - begin >= MIN_FILE_STRING && count < MAX_FILE_STRINGS {
                    let end = index.min(begin + MAX_STRING);
                    let text = String::from_utf8_lossy(&data[begin..end]).into_owned();
                    facts.add("file_string", vec![text.into(), "ascii".into()]);
                    count += 1;
                }
                start = None;
            }
            _ => {}
        }
    }
    for parity in 0..2 {
        let mut text = String::new();
        for pair in data
            .get(parity..)
            .unwrap_or(&[])
            .chunks(2)
            .chain(std::iter::once(&[0, 0][..]))
        {
            if pair.len() == 2 && pair[1] == 0 && printable(pair[0]) {
                if text.len() < MAX_STRING {
                    text.push(pair[0] as char);
                }
                continue;
            }
            if text.len() >= MIN_FILE_STRING && count < MAX_FILE_STRINGS {
                facts.add(
                    "file_string",
                    vec![std::mem::take(&mut text).into(), "utf16".into()],
                );
                count += 1;
            }
            text.clear();
        }
    }
}

fn source_name(source: FunctionSource) -> &'static str {
    match source {
        FunctionSource::Entry(_) => "entry",
        FunctionSource::Symbol => "symbol",
        FunctionSource::ExceptionData => "exception_data",
        FunctionSource::Call => "call",
        FunctionSource::Jump => "jump",
        FunctionSource::Pointer => "pointer",
        FunctionSource::Reference => "reference",
        FunctionSource::Pattern => "pattern",
    }
}

fn edge_name(kind: EdgeKind) -> &'static str {
    match kind {
        EdgeKind::FallThrough => "fall_through",
        EdgeKind::Jump => "jump",
        EdgeKind::Taken => "taken",
        EdgeKind::NotTaken => "not_taken",
        EdgeKind::Case => "case",
        EdgeKind::Exception => "exception",
    }
}

/// Follows thunks from a call target to the import that does the work.
fn resolve_target(program: &Program, mut target: CallTarget) -> CallTarget {
    for _ in 0..8 {
        match target {
            CallTarget::Function(entry) => {
                match program.functions.get(&entry).and_then(|f| f.thunk) {
                    Some(next) => target = next,
                    None => return target,
                }
            }
            other => return other,
        }
    }
    target
}

fn function_facts(facts: &mut Facts, image: &Image, program: &Program, function: &Function) {
    let entry = function.entry;
    facts.add("function", vec![entry.into()]);
    if let Some(name) = &function.name {
        facts.add("function_name", vec![entry.into(), name.as_str().into()]);
    }
    for export in image
        .exports
        .iter()
        .filter(|export| export.address == Some(entry))
    {
        if let Some(name) = &export.name {
            facts.add("function_name", vec![entry.into(), name.as_str().into()]);
        }
    }
    for source in &function.sources {
        facts.add(
            "function_source",
            vec![entry.into(), source_name(*source).into()],
        );
    }
    if function.thunk.is_some() {
        facts.add("thunk", vec![entry.into()]);
    }
    if !function.returns {
        facts.add("no_return", vec![entry.into()]);
    }
    for block in &function.blocks {
        facts.add("block", vec![block.start.into(), entry.into()]);
        for edge in &block.successors {
            facts.add(
                "edge",
                vec![
                    block.start.into(),
                    edge.target.into(),
                    edge_name(edge.kind).into(),
                ],
            );
        }
        for &site in &block.instructions {
            facts.add("in_block", vec![site.into(), block.start.into()]);
            facts.add("in_function", vec![site.into(), entry.into()]);
        }
        if block
            .successors
            .iter()
            .any(|edge| edge.target == block.start)
        {
            facts.add(
                "block_characteristic",
                vec![block.start.into(), "tight_loop".into()],
            );
        }
    }
    let (_, starts) = function.graph();
    for found in function.loops() {
        let header = starts[found.header];
        facts.add("loop", vec![header.into(), entry.into()]);
        for &block in &found.blocks {
            facts.add("in_loop", vec![starts[block].into(), header.into()]);
        }
    }
    for call in &function.calls {
        let site = call.address;
        if call.tail {
            facts.add("tail_call", vec![site.into()]);
        }
        if let CallTarget::Function(target) = call.target {
            facts.add("call", vec![site.into(), target.into()]);
            facts.add("calls", vec![entry.into(), target.into()]);
        }
        match resolve_target(program, call.target) {
            CallTarget::Import(slot) => {
                if let Some(import) = image.import_at(slot) {
                    for name in import_names(&import.library, &import.name) {
                        facts.add(
                            "call_api",
                            vec![site.into(), import.library.as_str().into(), name.into()],
                        );
                    }
                }
            }
            CallTarget::Unknown if !call.tail => {
                facts.add("call_indirect", vec![site.into()]);
            }
            _ => {}
        }
    }
}

/// The registers that point into the stack frame.
fn is_stack_register(register: Register) -> bool {
    matches!(
        register,
        Register::ESP | Register::EBP | Register::RSP | Register::RBP
    )
}

/// Returns the value of an immediate operand at its operand size.
fn immediate(instruction: &iced_x86::Instruction, operand: u32) -> Option<u64> {
    if operand >= instruction.op_count() {
        return None;
    }
    let bits = match instruction.op_kind(operand) {
        OpKind::Immediate8 => 8,
        OpKind::Immediate16 | OpKind::Immediate8to16 => 16,
        OpKind::Immediate32 | OpKind::Immediate8to32 => 32,
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => 64,
        _ => return None,
    };
    let value = instruction.immediate(operand);
    Some(if bits == 64 {
        value
    } else {
        value & ((1u64 << bits) - 1)
    })
}

/// Returns the number at 32 bits of a negative immediate that the
/// instruction sign-extends to 64 bits, such as 0x80000002 for `mov rcx,
/// 0xffffffff80000002`. Windows headers and rules write such constants at
/// 32 bits: HKEY_LOCAL_MACHINE is 0x80000002, and -4 is 0xfffffffc.
fn sign_extended_number(instruction: &iced_x86::Instruction, operand: u32) -> Option<u64> {
    if operand >= instruction.op_count()
        || !matches!(
            instruction.op_kind(operand),
            OpKind::Immediate8to64 | OpKind::Immediate32to64
        )
    {
        return None;
    }
    let value = instruction.immediate(operand);
    (value >> 63 == 1).then_some(value & 0xffff_ffff)
}

/// Adds the names of the user operations of an instruction.
pub(crate) fn user_operation_facts(facts: &mut Facts, language: &LanguageInfo, insn: &Insn) {
    for op in &insn.instruction.ops {
        if op.opcode == Opcode::CallOther
            && let Some(name) = op
                .inputs
                .first()
                .and_then(|index| language.user_ops.get(index.offset as usize))
        {
            let site = insn.instruction.address;
            facts.add("callother", vec![site.into(), name.as_str().into()]);
        }
    }
}

/// Returns the sites of the indirect calls to imports.
pub(crate) fn indirect_imports(program: &Program) -> BTreeSet<u64> {
    program
        .functions
        .values()
        .flat_map(|function| &function.calls)
        .filter(|call| {
            call.indirect && matches!(resolve_target(program, call.target), CallTarget::Import(_))
        })
        .map(|call| call.address)
        .collect()
}

/// Returns true if a call or jump goes to another section, other than to
/// reach an import.
pub(crate) fn crosses_sections(image: &Image, program: &Program, site: u64, target: u64) -> bool {
    let section = |address| {
        image
            .section_containing(address)
            .map(|section| section.address)
    };
    let to_import = matches!(
        resolve_target(program, CallTarget::Function(target)),
        CallTarget::Import(_)
    );
    let (here, there) = (section(site), section(target));
    here.is_some() && there.is_some() && here != there && !to_import
}

fn instruction_facts(
    facts: &mut Facts,
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    references: &mut BTreeSet<u64>,
) {
    let bitness = match image.arch {
        Arch::X86 => 32,
        Arch::X86_64 | Arch::Aarch64 => 64,
    };
    // The block of each instruction that starts or ends a function's flow,
    // for telling stack cookie checks from other exclusive ors.
    let mut edge_blocks: BTreeSet<u64> = BTreeSet::new();
    let mut block_of: BTreeMap<u64, u64> = BTreeMap::new();
    let indirect_imports = indirect_imports(program);
    for function in program.functions.values() {
        for block in &function.blocks {
            let last = *block.instructions.last().unwrap_or(&block.start);
            let returns = program
                .instructions
                .get(&last)
                .is_some_and(|insn| insn.flow == Flow::Return);
            if block.start == function.entry || returns {
                edge_blocks.insert(block.start);
            }
            for &site in &block.instructions {
                block_of.entry(site).or_insert(block.start);
            }
        }
    }
    let linux = image.format == Format::Elf;
    let mut stack_bytes: BTreeMap<u64, usize> = BTreeMap::new();

    for (&site, insn) in &program.instructions {
        user_operation_facts(facts, language, insn);
        let Some(bytes) = image.bytes_from(site) else {
            continue;
        };
        let length = usize::from(insn.instruction.length).min(bytes.len());
        let mut decoder = Decoder::with_ip(bitness, &bytes[..length], site, DecoderOptions::NONE);
        let decoded = decoder.decode();
        if decoded.is_invalid() {
            continue;
        }
        let mnemonic = format!("{:?}", decoded.mnemonic()).to_lowercase();
        facts.add("insn", vec![site.into(), mnemonic.as_str().into()]);
        if decoded.has_rep_prefix() {
            facts.add("insn_prefix", vec![site.into(), "rep".into()]);
        }
        if decoded.has_repne_prefix() {
            facts.add("insn_prefix", vec![site.into(), "repne".into()]);
        }
        if decoded.has_lock_prefix() {
            facts.add("insn_prefix", vec![site.into(), "lock".into()]);
        }

        let stack_adjust = matches!(decoded.mnemonic(), Mnemonic::Add | Mnemonic::Sub)
            && decoded.op_kind(0) == OpKind::Register
            && matches!(decoded.op0_register(), Register::ESP | Register::RSP);
        let mut register_operands = Vec::new();
        for operand in 0..decoded.op_count() {
            match decoded.op_kind(operand) {
                OpKind::Register => register_operands.push(decoded.op_register(operand)),
                OpKind::Memory => {
                    let segment = decoded.segment_prefix();
                    let base = decoded.memory_base();
                    let index = decoded.memory_index();
                    let displacement = decoded.memory_displacement64();
                    if segment == Register::FS {
                        facts.add("insn_characteristic", vec![site.into(), "fs_access".into()]);
                    }
                    if segment == Register::GS {
                        facts.add("insn_characteristic", vec![site.into(), "gs_access".into()]);
                    }
                    let no_registers = base == Register::None && index == Register::None;
                    let peb = match image.arch {
                        Arch::X86 => segment == Register::FS && displacement == 0x30,
                        Arch::X86_64 | Arch::Aarch64 => {
                            segment == Register::GS && displacement == 0x60
                        }
                    };
                    if peb && no_registers {
                        facts.add(
                            "insn_characteristic",
                            vec![site.into(), "peb_access".into()],
                        );
                    }
                    if decoded.is_ip_rel_memory_operand() {
                        let address = decoded.ip_rel_memory_address();
                        facts.add("reference", vec![site.into(), address.into()]);
                        references.insert(address);
                    } else if no_registers {
                        if segment == Register::FS || segment == Register::GS {
                            continue;
                        }
                        if image.region_containing(displacement).is_some() {
                            facts.add("reference", vec![site.into(), displacement.into()]);
                            references.insert(displacement);
                        }
                    } else if !is_stack_register(base) {
                        facts.add(
                            "operand_offset",
                            vec![site.into(), u64::from(operand).into(), displacement.into()],
                        );
                        // lea computes base + displacement, so a displacement
                        // that isn't an address is also a number, as capa
                        // treats it.
                        if decoded.mnemonic() == Mnemonic::Lea
                            && operand == 1
                            && image.region_containing(displacement).is_none()
                        {
                            let size = decoded.op0_register().size();
                            let value = if size == 8 {
                                displacement
                            } else {
                                displacement & ((1u64 << (8 * size)) - 1)
                            };
                            facts.add(
                                "operand_number",
                                vec![site.into(), 1u64.into(), value.into()],
                            );
                        }
                    }
                }
                _ => {
                    let Some(value) = immediate(&decoded, operand) else {
                        continue;
                    };
                    if image.region_containing(value).is_some() && value >= 0x10000 {
                        facts.add("reference", vec![site.into(), value.into()]);
                        references.insert(value);
                    } else if !stack_adjust {
                        facts.add(
                            "operand_number",
                            vec![site.into(), u64::from(operand).into(), value.into()],
                        );
                        if let Some(number) = sign_extended_number(&decoded, operand) {
                            facts.add(
                                "operand_number",
                                vec![site.into(), u64::from(operand).into(), number.into()],
                            );
                        }
                        // Adding a small constant to a register often steps a
                        // pointer to a field, so it's also an offset, as capa
                        // treats it.
                        if decoded.mnemonic() == Mnemonic::Add && (1..0x10000).contains(&value) {
                            facts.add(
                                "operand_offset",
                                vec![site.into(), u64::from(operand).into(), value.into()],
                            );
                        }
                    }
                }
            }
        }

        // Stack strings: printable immediates written to the stack.
        if decoded.mnemonic() == Mnemonic::Mov
            && decoded.op_count() == 2
            && decoded.op_kind(0) == OpKind::Memory
            && is_stack_register(decoded.memory_base())
            && let Some(value) = immediate(&decoded, 1)
        {
            let size = decoded.memory_size().size().min(8);
            let printable_bytes = value.to_le_bytes()[..size]
                .iter()
                .filter(|&&byte| (0x20..0x7f).contains(&byte))
                .count();
            if let Some(&block) = block_of.get(&site) {
                *stack_bytes.entry(block).or_default() += printable_bytes;
            }
        }

        // Exclusive or of different operands, except stack cookie checks.
        let xor = matches!(
            decoded.mnemonic(),
            Mnemonic::Xor
                | Mnemonic::Pxor
                | Mnemonic::Xorps
                | Mnemonic::Xorpd
                | Mnemonic::Vpxor
                | Mnemonic::Vpxord
                | Mnemonic::Vpxorq
                | Mnemonic::Vxorps
                | Mnemonic::Vxorpd
        );
        if xor {
            let sources: Vec<String> = (0..decoded.op_count())
                .skip(if decoded.op_count() == 3 { 1 } else { 0 })
                .map(|operand| match decoded.op_kind(operand) {
                    OpKind::Register => format!("{:?}", decoded.op_register(operand)),
                    other => format!("{other:?}{operand}"),
                })
                .collect();
            let same = sources.len() >= 2 && sources[0] == sources[1];
            let cookie = register_operands
                .iter()
                .any(|&register| is_stack_register(register))
                && block_of
                    .get(&site)
                    .is_some_and(|block| edge_blocks.contains(block));
            if !same && !cookie {
                facts.add("insn_characteristic", vec![site.into(), "nzxor".into()]);
            }
        }

        // Calls and jumps.
        let next = site.wrapping_add(decoded.len() as u64);
        if decoded.mnemonic() == Mnemonic::Call
            && matches!(
                decoded.op_kind(0),
                OpKind::NearBranch32 | OpKind::NearBranch64
            )
            && decoded.near_branch_target() == next
        {
            facts.add("insn_characteristic", vec![site.into(), "call_next".into()]);
        }
        if decoded.mnemonic() == Mnemonic::Call
            && matches!(decoded.op_kind(0), OpKind::Register | OpKind::Memory)
            && !indirect_imports.contains(&site)
        {
            facts.add(
                "insn_characteristic",
                vec![site.into(), "indirect_call".into()],
            );
        }
        if matches!(
            decoded.op_kind(0),
            OpKind::NearBranch32 | OpKind::NearBranch64
        ) && matches!(decoded.mnemonic(), Mnemonic::Call | Mnemonic::Jmp)
        {
            let target = decoded.near_branch_target();
            if crosses_sections(image, program, site, target) {
                facts.add(
                    "insn_characteristic",
                    vec![site.into(), "cross_section_flow".into()],
                );
            }
        }

        // Linux system calls with a constant number.
        if linux
            && let Some(number) = system_call_number(image, program, site, &decoded, bitness)
            && let Some(name) = linux_syscall_name(image.arch, number)
        {
            facts.add("syscall", vec![site.into(), name.into()]);
        }
    }
    for (block, count) in stack_bytes {
        if count >= STACK_STRING_BYTES {
            facts.add(
                "block_characteristic",
                vec![block.into(), "stack_string".into()],
            );
        }
    }
}

/// Returns the number of a Linux system call at `site`, if the
/// instructions before it in straight-line code set the accumulator to a
/// constant.
fn system_call_number(
    image: &Image,
    program: &Program,
    site: u64,
    decoded: &iced_x86::Instruction,
    bitness: u32,
) -> Option<u64> {
    let is_call = match decoded.mnemonic() {
        Mnemonic::Syscall => true,
        Mnemonic::Int => decoded.immediate8() == 0x80,
        Mnemonic::Sysenter => true,
        _ => false,
    };
    if !is_call {
        return None;
    }
    // Walk back through the instructions that fall through to this one.
    let mut current = site;
    for _ in 0..16 {
        let (&previous, insn) = program.instructions.range(..current).next_back()?;
        if insn.instruction.next_address() != current || !insn.flow.falls_through() {
            return None;
        }
        let bytes = image.bytes_from(previous)?;
        let length = usize::from(insn.instruction.length).min(bytes.len());
        let mut decoder =
            Decoder::with_ip(bitness, &bytes[..length], previous, DecoderOptions::NONE);
        let instruction = decoder.decode();
        let writes_accumulator = instruction.op_count() > 0
            && instruction.op_kind(0) == OpKind::Register
            && matches!(
                instruction.op0_register().full_register(),
                Register::RAX | Register::EAX
            );
        if writes_accumulator {
            return match instruction.mnemonic() {
                Mnemonic::Mov => immediate(&instruction, 1),
                Mnemonic::Xor if instruction.op1_register() == instruction.op0_register() => {
                    Some(0)
                }
                _ => None,
            };
        }
        current = previous;
    }
    None
}

/// Reads a string at `address`: ASCII or UTF-16, at least
/// [`MIN_STRING`] characters, ending with a zero.
fn read_string(image: &Image, address: u64) -> Option<(String, &'static str)> {
    let bytes = image.bytes_from(address)?;
    let ascii = bytes
        .iter()
        .take(MAX_STRING + 1)
        .take_while(|&&byte| printable(byte))
        .count();
    if ascii >= MIN_STRING && bytes.get(ascii).is_none_or(|&byte| byte == 0) {
        return Some((
            String::from_utf8_lossy(&bytes[..ascii.min(MAX_STRING)]).into_owned(),
            "ascii",
        ));
    }
    let wide: String = bytes
        .chunks(2)
        .take(MAX_STRING + 1)
        .take_while(|pair| pair.len() == 2 && pair[1] == 0 && printable(pair[0]))
        .map(|pair| pair[0] as char)
        .collect();
    let end = wide.len() * 2;
    if wide.len() >= MIN_STRING && bytes.get(end..end + 2).is_none_or(|pair| pair == [0, 0]) {
        return Some((wide.chars().take(MAX_STRING).collect(), "utf16"));
    }
    None
}

/// Adds the strings, pointers, and bytes at the addresses that code refers
/// to.
fn data_facts(facts: &mut Facts, image: &Image, program: &Program, references: &BTreeSet<u64>) {
    for &address in references {
        if let Some((text, encoding)) = read_string(image, address) {
            facts.add("string", vec![address.into(), text.into(), encoding.into()]);
            continue;
        }
        // A pointer to a string, as tables of strings hold.
        if let Some(target) = image
            .read_pointer(address)
            .filter(|&target| target >= 0x10000 && image.region_containing(target).is_some())
        {
            facts.add("pointer", vec![address.into(), target.into()]);
            if let Some((text, encoding)) = read_string(image, target) {
                facts.add("string", vec![target.into(), text.into(), encoding.into()]);
            }
            continue;
        }
        // Other data that isn't code.
        if program.instructions.contains_key(&address) || image.is_executable(address) {
            continue;
        }
        if let Some(bytes) = image.bytes_from(address)
            && !bytes.is_empty()
        {
            let bytes = &bytes[..bytes.len().min(MAX_BYTES)];
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            facts.add("bytes", vec![address.into(), hex.into()]);
        }
    }
}

/// Adds the functions whose address the program takes: an instruction
/// refers to it, a relocation stores it, or a pointer-sized word of data
/// holds it. Files without relocations, such as executables that aren't
/// position independent, keep tables of function pointers in data that
/// only the scan of data finds.
fn address_taken_facts(
    facts: &mut Facts,
    image: &Image,
    program: &Program,
    references: &BTreeSet<u64>,
) {
    let is_function = |address: u64| program.functions.contains_key(&address);
    let mut taken: BTreeSet<u64> = references
        .iter()
        .copied()
        .filter(|&address| is_function(address))
        .collect();
    taken.extend(
        image
            .pointers
            .iter()
            .map(|pointer| pointer.target)
            .filter(|&target| is_function(target)),
    );
    let size = u64::from(image.arch.pointer_size());
    for section in image
        .sections
        .iter()
        .filter(|section| !section.permissions.execute)
    {
        let mut bytes = vec![0u8; section.file_size.min(section.size) as usize];
        if !image.read(section.address, &mut bytes) {
            continue;
        }
        let start = section.address.next_multiple_of(size) - section.address;
        let Some(aligned) = bytes.get(start as usize..) else {
            continue;
        };
        for word in aligned.chunks_exact(size as usize) {
            let value = match size {
                4 => u64::from(u32::from_le_bytes(word.try_into().expect("four bytes"))),
                _ => u64::from_le_bytes(word.try_into().expect("eight bytes")),
            };
            if is_function(value) {
                taken.insert(value);
            }
        }
    }
    for function in taken {
        facts.add("address_taken", vec![function.into()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_embedded_pe_files() {
        let mut data = vec![0u8; 0x400];
        data[0] = b'M';
        data[1] = b'Z';
        assert!(!contains_embedded_pe(&data));
        data[0x100] = b'M';
        data[0x101] = b'Z';
        data[0x13c..0x140].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x180..0x184].copy_from_slice(b"PE\0\0");
        assert!(contains_embedded_pe(&data));
    }

    #[test]
    fn finds_file_strings() {
        let mut facts = Facts::new();
        let mut data = b"\x00\x01hello world\x00ab\x00\x00\x01".to_vec();
        data.extend("wide string".encode_utf16().flat_map(u16::to_le_bytes));
        file_strings(&mut facts, &data);
        let strings: Vec<(String, String)> = facts
            .relation("file_string")
            .map(|terms| {
                (
                    terms[0].as_str().unwrap().to_string(),
                    terms[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert!(strings.contains(&("hello world".into(), "ascii".into())));
        assert!(strings.contains(&("wide string".into(), "utf16".into())));
        assert!(!strings.iter().any(|(text, _)| text == "ab"));
    }
}
