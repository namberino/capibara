//! Instruction facts and signature masks for ARM64.
//!
//! x86 facts come from iced-x86's operands. For ARM64, the mnemonics and the
//! operands come from Sleigh's assembly text, and the constants that code
//! builds with several instructions come from [`constants`].

use std::collections::BTreeSet;

use capibara_disasm::{Constants, Flow, Insn, Program, constants};
use capibara_ir::{LanguageInfo, Opcode, Varnode};
use capibara_loader::{Format, Image};
use capibara_platform::linux_syscall_name;

use crate::db::Facts;
use crate::extract::{
    STACK_STRING_BYTES, crosses_sections, indirect_imports, user_operation_facts,
};

/// The registers that point into the stack frame.
const FRAME_REGISTERS: [&str; 2] = ["sp", "x29"];
/// Numbers below this are never taken for addresses.
const MIN_ADDRESS: u64 = 0x10000;

/// One operand, from its assembly text.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Operand {
    Immediate(u64),
    /// A memory operand with a base register and a displacement.
    Memory(String, u64),
    /// Anything else, such as a register with a shift.
    Other(String),
}

/// Parses the operands of an instruction.
fn operands(text: &str) -> Vec<Operand> {
    let mut parts: Vec<String> = Vec::new();
    let mut depth = 0;
    let mut start = true;
    for character in text.chars() {
        match character {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            _ => {}
        }
        if character == ',' && depth == 0 {
            start = true;
            continue;
        }
        if start && character.is_whitespace() {
            continue;
        }
        // Registers are in lowercase. LSL #12 and UXTW belong to the operand
        // before them.
        if start && !(character.is_ascii_uppercase() && !parts.is_empty()) {
            parts.push(String::new());
        } else if start {
            parts.last_mut().expect("an operand").push(' ');
        }
        start = false;
        parts.last_mut().expect("an operand").push(character);
    }
    parts.iter().map(|part| operand(part.trim_end())).collect()
}

fn operand(text: &str) -> Operand {
    if let Some(value) = immediate(text) {
        return Operand::Immediate(value);
    }
    if let Some((inside, _)) = text.strip_prefix('[').and_then(|text| text.split_once(']')) {
        let mut parts = inside.split(',').map(str::trim);
        let base = parts.next().unwrap_or_default().to_string();
        let offset = parts.next().and_then(immediate).unwrap_or(0);
        return Operand::Memory(base, offset);
    }
    Operand::Other(text.to_string())
}

/// Parses an immediate, such as `#0x10`, `#-0x8`, or `#0x1 LSL #12`.
fn immediate(text: &str) -> Option<u64> {
    let (number, shift) = match text.strip_prefix('#')?.split_once(" LSL #") {
        Some((number, shift)) => (number, immediate(&format!("#{shift}"))?),
        None => (text.strip_prefix('#')?, 0),
    };
    let (negative, number) = match number.strip_prefix('-') {
        Some(number) => (true, number),
        None => (false, number),
    };
    let value = match number.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).ok()?,
        None => number.parse().ok()?,
    };
    let value = value.checked_shl(shift.try_into().ok()?)?;
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// Returns true for instructions whose immediates aren't numbers that the
/// program computes with: exceptions, hints, barriers, system registers, and
/// encoded floating-point numbers.
fn has_no_numbers(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "svc"
            | "brk"
            | "udf"
            | "hlt"
            | "hint"
            | "bti"
            | "dmb"
            | "dsb"
            | "isb"
            | "prfm"
            | "prfum"
            | "msr"
            | "mrs"
            | "sys"
            | "sysl"
            | "fmov"
    )
}

/// A constant that a block has built in a register so far.
struct Pending {
    register: Varnode,
    site: u64,
    value: u64,
}

/// Collects the facts of the instructions of a program.
struct Collector<'a> {
    facts: &'a mut Facts,
    references: &'a mut BTreeSet<u64>,
    image: &'a Image,
}

impl Collector<'_> {
    fn reference(&mut self, site: u64, address: u64) {
        self.facts
            .add("reference", vec![site.into(), address.into()]);
        self.references.insert(address);
    }

    fn number(&mut self, site: u64, index: usize, value: u64) {
        let index = index as u64;
        self.facts.add(
            "operand_number",
            vec![site.into(), index.into(), value.into()],
        );
        // Headers and rules write small negative numbers at 32 bits.
        if value >> 31 == 0x1_ffff_ffff {
            let value = value & 0xffff_ffff;
            self.facts.add(
                "operand_number",
                vec![site.into(), index.into(), value.into()],
            );
        }
    }

    fn offset(&mut self, site: u64, index: usize, value: u64) {
        self.facts.add(
            "operand_offset",
            vec![site.into(), (index as u64).into(), value.into()],
        );
    }

    fn characteristic(&mut self, site: u64, name: &str) {
        self.facts
            .add("insn_characteristic", vec![site.into(), name.into()]);
    }

    fn is_mapped(&self, address: u64) -> bool {
        self.image.region_containing(address).is_some()
    }

    /// Adds a constant that code built in a register.
    fn built(&mut self, pending: &Pending) {
        if pending.value >= MIN_ADDRESS && self.is_mapped(pending.value) {
            self.reference(pending.site, pending.value);
        } else {
            self.number(pending.site, 1, pending.value);
        }
    }

    /// Adds the numbers, offsets, and addresses in the operands of an
    /// instruction that doesn't build a constant.
    fn operands(&mut self, site: u64, mnemonic: &str, operands: &[Operand], found: &Constants) {
        let value = found.registers.first().and_then(|&(_, value)| value);
        if mnemonic == "adr" {
            if let Some(address) = value.filter(|&address| self.is_mapped(address)) {
                self.reference(site, address);
            }
            return;
        }
        if let Some(&address) = found.addresses.first() {
            if self.is_mapped(address) {
                self.reference(site, address);
            }
            return;
        }
        if has_no_numbers(mnemonic) {
            return;
        }
        let adds = matches!(mnemonic, "add" | "adds" | "sub" | "subs");
        let frame = operands.iter().take(2).any(|operand| {
            matches!(operand, Operand::Other(name) if FRAME_REGISTERS.contains(&name.as_str()))
        });
        if adds && frame {
            return;
        }
        for (index, operand) in operands.iter().enumerate() {
            match operand {
                Operand::Memory(base, offset) if !FRAME_REGISTERS.contains(&base.as_str()) => {
                    self.offset(site, index, *offset);
                }
                Operand::Immediate(immediate) => {
                    // The stack adjustment of ldp x29, x30, [sp], #48.
                    if let Some(Operand::Memory(base, _)) = operands[..index].last()
                        && FRAME_REGISTERS.contains(&base.as_str())
                    {
                        continue;
                    }
                    // The second instruction of adrp and add.
                    if mnemonic == "add" && found.reads_page {
                        if let Some(address) = value.filter(|&address| self.is_mapped(address)) {
                            self.reference(site, address);
                        }
                        continue;
                    }
                    // The condition flags of a conditional comparison.
                    if mnemonic.starts_with("ccm") && index > 1 {
                        continue;
                    }
                    let number = match mnemonic {
                        // These compare with the negative number.
                        "cmn" | "ccmn" => negated(operands, *immediate),
                        _ => *immediate,
                    };
                    self.number(site, index, number);
                    if mnemonic == "add" && (1..0x10000).contains(immediate) {
                        self.offset(site, index, *immediate);
                    }
                }
                _ => {}
            }
        }
    }

    /// Adds the facts about where an instruction transfers control.
    fn control(&mut self, program: &Program, insn: &Insn, imports: &BTreeSet<u64>) {
        let site = insn.instruction.address;
        // The flow of such a call is to fall through.
        let next = insn.instruction.next_address();
        if insn.instruction.ops.iter().any(|op| {
            op.opcode == Opcode::Call && op.inputs.first().is_some_and(|to| to.offset == next)
        }) {
            self.characteristic(site, "call_next");
        }
        if insn.flow == Flow::IndirectCall && !imports.contains(&site) {
            self.characteristic(site, "indirect_call");
        }
        if let Flow::Call(target) | Flow::Jump(target) = insn.flow
            && crosses_sections(self.image, program, site, target)
        {
            self.characteristic(site, "cross_section_flow");
        }
    }
}

/// Returns the negative of an immediate at the size of the first operand.
fn negated(operands: &[Operand], immediate: u64) -> u64 {
    let value = immediate.wrapping_neg();
    match operands.first() {
        Some(Operand::Other(register)) if register.starts_with('w') => value & 0xffff_ffff,
        _ => value,
    }
}

/// Adds the facts of every instruction, and the addresses that the
/// instructions refer to to `references`.
pub(crate) fn instruction_facts(
    facts: &mut Facts,
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    references: &mut BTreeSet<u64>,
) {
    let imports = indirect_imports(program);
    let mut collector = Collector {
        facts,
        references,
        image,
    };
    let none = Constants::default();
    for function in program.functions.values() {
        let found = constants(image, program, language, function, &FRAME_REGISTERS);
        for block in &function.blocks {
            let mut pending: Vec<Pending> = Vec::new();
            let mut stack_bytes = 0;
            for &site in &block.instructions {
                let (Some(insn), Some(text)) =
                    (program.instructions.get(&site), program.assembly.get(&site))
                else {
                    continue;
                };
                let found = found.get(&site).unwrap_or(&none);
                let mnemonic = text.mnemonic.to_ascii_lowercase();
                let operands = operands(&text.operands);
                user_operation_facts(collector.facts, language, insn);
                collector
                    .facts
                    .add("insn", vec![site.into(), mnemonic.as_str().into()]);
                collector.control(program, insn, &imports);

                // A constant is whole when anything but another movk uses
                // its register.
                let extends = mnemonic == "movk";
                pending.retain(|constant| {
                    let register = &constant.register;
                    let written = found.registers.iter().any(|(known, _)| known == register);
                    if !written && !found.reads.contains(register) {
                        return true;
                    }
                    if !extends {
                        collector.built(constant);
                    }
                    false
                });
                let loads_number = mnemonic == "mov"
                    && match operands.get(1) {
                        Some(Operand::Immediate(_)) => true,
                        Some(Operand::Other(name)) => name == "wzr" || name == "xzr",
                        _ => false,
                    };
                if extends || loads_number {
                    if let Some(&(register, Some(value))) = found.registers.first() {
                        pending.push(Pending {
                            register,
                            site,
                            value,
                        });
                    }
                } else {
                    collector.operands(site, &mnemonic, &operands, found);
                }

                if matches!(mnemonic.as_str(), "eor" | "eon" | "eor3")
                    && operands.get(1) != operands.get(2)
                {
                    collector.characteristic(site, "nzxor");
                }
                for &(value, size) in &found.frame_stores {
                    stack_bytes += value.to_le_bytes()[..size.min(8) as usize]
                        .iter()
                        .filter(|&&byte| (0x20..0x7f).contains(&byte))
                        .count();
                }

                if image.format == Format::Elf
                    && let Some(name) = found
                        .system_call
                        .and_then(|number| linux_syscall_name(image.arch, number))
                {
                    collector
                        .facts
                        .add("syscall", vec![site.into(), name.into()]);
                }
            }
            for constant in &pending {
                collector.built(constant);
            }
            if stack_bytes >= STACK_STRING_BYTES {
                collector.facts.add(
                    "block_characteristic",
                    vec![block.start.into(), "stack_string".into()],
                );
            }
        }
    }
}

/// Returns the bits of an instruction that depend on where the linker puts
/// code and data. `far` is true for a branch out of its run of code, and
/// `addresses` for an instruction that computes an address in the image.
fn relocated_bits(word: u32, far: bool, address: bool) -> u32 {
    const IMM26: u32 = 0x03ff_ffff;
    const IMM19: u32 = 0x00ff_ffe0;
    const IMM14: u32 = 0x0007_ffe0;
    const IMM12: u32 = 0x003f_fc00;
    const PAGES: u32 = 0x60ff_ffe0;
    if word & 0x1f00_0000 == 0x1000_0000 {
        PAGES // adr and adrp
    } else if word & 0x3b00_0000 == 0x1800_0000 {
        IMM19 // ldr of a literal
    } else if far && word & 0x7c00_0000 == 0x1400_0000 {
        IMM26 // b and bl
    } else if far && (word & 0xff00_0000 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000) {
        IMM19 // b.cond, cbz, and cbnz
    } else if far && word & 0x7e00_0000 == 0x3600_0000 {
        IMM14 // tbz and tbnz
    } else if address && (word & 0x7f80_0000 == 0x1100_0000 || word & 0x3b00_0000 == 0x3900_0000) {
        IMM12 // add, and loads and stores with an unsigned offset
    } else {
        0
    }
}

/// Clears the parts of a function's instructions that depend on where the
/// linker puts code and data.
#[derive(Default)]
pub(crate) struct Masks {
    /// The registers that hold a page from adrp.
    pages: Vec<Varnode>,
}

impl Masks {
    /// Clears the parts of one instruction. The instructions of a function
    /// must come in order of address. `same_run` tells whether two addresses
    /// are in the same run of code.
    pub(crate) fn apply(
        &mut self,
        insn: &Insn,
        bytes: &mut [u8],
        same_run: impl Fn(u64, u64) -> bool,
    ) -> Option<()> {
        let word = u32::from_le_bytes((&*bytes).try_into().ok()?);
        let far = match insn.flow {
            Flow::Call(target) | Flow::Jump(target) | Flow::Branch(target) => {
                !same_run(insn.instruction.address, target)
            }
            _ => false,
        };
        let ops = &insn.instruction.ops;
        let address = ops
            .iter()
            .flat_map(|op| &op.inputs)
            .any(|input| self.pages.contains(input));
        let written: Vec<Varnode> = ops.iter().filter_map(|op| op.output).collect();
        self.pages.retain(|page| !written.contains(page));
        if word & 0x9f00_0000 == 0x9000_0000 {
            self.pages.extend(written);
        }
        bytes.copy_from_slice(&(word & !relocated_bits(word, far, address)).to_le_bytes());
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn other(text: &str) -> Operand {
        Operand::Other(text.into())
    }

    #[test]
    fn parses_operands() {
        assert_eq!(operands(""), []);
        assert_eq!(
            operands("w8,#0x1234"),
            [other("w8"), Operand::Immediate(0x1234)]
        );
        assert_eq!(
            operands("x0,x1,#0x10, LSL #12"),
            [other("x0"), other("x1"), Operand::Immediate(0x10000)]
        );
        assert_eq!(
            operands("x0,x1,x2, LSL #3"),
            [other("x0"), other("x1"), other("x2 LSL #3")]
        );
        assert_eq!(
            operands("x0,x1,[x2, #0x10]!"),
            [other("x0"), other("x1"), Operand::Memory("x2".into(), 0x10)]
        );
        assert_eq!(
            operands("w0,[x1, #-0x8]"),
            [
                other("w0"),
                Operand::Memory("x1".into(), 8u64.wrapping_neg())
            ]
        );
        assert_eq!(
            operands("w0,[x1, x2, LSL #2]"),
            [other("w0"), Operand::Memory("x1".into(), 0)]
        );
    }

    #[test]
    fn masks_only_what_the_linker_changes() {
        // adrp x0, page and add x0, x0, #0x123.
        assert_eq!(
            0xb000_0120 & !relocated_bits(0xb000_0120, false, true),
            0x9000_0000
        );
        assert_eq!(
            0x9104_8c00 & !relocated_bits(0x9104_8c00, false, true),
            0x9100_0000
        );
        // An add that doesn't make an address keeps its number.
        assert_eq!(relocated_bits(0x9104_8c00, false, false), 0);
        // bl to another function, and b.eq within one.
        assert_eq!(
            0x9400_0012 & !relocated_bits(0x9400_0012, true, false),
            0x9400_0000
        );
        assert_eq!(relocated_bits(0x5400_0040, false, false), 0);
    }
}
