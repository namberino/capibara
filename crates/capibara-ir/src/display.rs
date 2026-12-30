//! Text formatting for p-code.
//!
//! The format follows Ghidra's p-code listings closely:
//!
//! - Registers appear by name, such as `RSP`.
//! - Constants appear as a value and a size, such as `0x8:8`.
//! - Temporary values appear as `$U` and an offset, such as `$U3a80:8`.
//! - Other locations appear as the space name, the offset, and the size,
//!   such as `ram[0x401000]:8`.
//! - `LOAD` and `STORE` name the address space, such as `LOAD ram(RSP)`.
//! - `CALLOTHER` names the user-defined operation, such as
//!   `CALLOTHER "cpuid", EAX`.
//! - Branches within an instruction show the relative operation index, such
//!   as `CBRANCH +3, ZF`.

use std::fmt;

use crate::{LanguageInfo, Opcode, PcodeOp, SpaceKind, Varnode};

/// Formats a varnode with the names that a language defines.
pub struct VarnodeDisplay<'a> {
    varnode: &'a Varnode,
    language: &'a LanguageInfo,
}

impl Varnode {
    /// Returns an object that formats the varnode for `language`.
    pub fn display<'a>(&'a self, language: &'a LanguageInfo) -> VarnodeDisplay<'a> {
        VarnodeDisplay {
            varnode: self,
            language,
        }
    }
}

impl fmt::Display for VarnodeDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let vn = self.varnode;
        if let Some(register) = self.language.registers.at(vn) {
            return f.write_str(&register.name);
        }
        match self.language.space(vn.space) {
            Some(space) if space.kind == SpaceKind::Constant => {
                write!(f, "{:#x}:{}", vn.offset, vn.size)
            }
            Some(space) if space.id == self.language.unique_space => {
                write!(f, "$U{:x}:{}", vn.offset, vn.size)
            }
            Some(space) => write!(f, "{}[{:#x}]:{}", space.name, vn.offset, vn.size),
            None => write!(f, "space{}[{:#x}]:{}", vn.space.0, vn.offset, vn.size),
        }
    }
}

/// Formats a p-code operation with the names that a language defines.
pub struct PcodeOpDisplay<'a> {
    op: &'a PcodeOp,
    language: &'a LanguageInfo,
}

impl PcodeOp {
    /// Returns an object that formats the operation for `language`.
    pub fn display<'a>(&'a self, language: &'a LanguageInfo) -> PcodeOpDisplay<'a> {
        PcodeOpDisplay { op: self, language }
    }
}

impl fmt::Display for PcodeOpDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = self.op;
        let language = self.language;
        if let Some(output) = &op.output {
            write!(f, "{} = ", output.display(language))?;
        }
        write!(f, "{}", op.opcode)?;

        let mut inputs = op.inputs.iter();
        let mut first = true;
        let mut separator = |f: &mut fmt::Formatter<'_>| -> fmt::Result {
            let text = if first { " " } else { ", " };
            first = false;
            f.write_str(text)
        };

        match op.opcode {
            Opcode::Load | Opcode::Store => {
                if let (Some(space), Some(address)) = (inputs.next(), inputs.next()) {
                    separator(f)?;
                    let name = language
                        .space(crate::SpaceId(space.offset as u32))
                        .map_or("?", |space| space.name.as_str());
                    write!(f, "{}({})", name, address.display(language))?;
                }
            }
            Opcode::CallOther => {
                if let Some(index) = inputs.next() {
                    separator(f)?;
                    match usize::try_from(index.offset)
                        .ok()
                        .and_then(|i| language.user_ops.get(i))
                    {
                        Some(name) => write!(f, "\"{name}\"")?,
                        None => write!(f, "{}", index.display(language))?,
                    }
                }
            }
            Opcode::Branch | Opcode::CBranch => {
                if let Some(target) = inputs.next() {
                    separator(f)?;
                    if language.is_constant(target) {
                        write!(f, "{:+}", relative_offset(target))?;
                    } else {
                        write!(f, "{}", target.display(language))?;
                    }
                }
            }
            _ => {}
        }
        for input in inputs {
            separator(f)?;
            write!(f, "{}", input.display(language))?;
        }
        Ok(())
    }
}

/// Returns the signed operation index of a branch within an instruction.
/// Sleigh stores the index in the constant's size, so negative indexes of
/// small constants need sign extension.
pub(crate) fn relative_offset(target: &Varnode) -> i64 {
    let bits = target.size.saturating_mul(8);
    if bits == 0 || bits >= 64 {
        return target.offset as i64;
    }
    let shift = 64 - bits;
    ((target.offset << shift) as i64) >> shift
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AddressSpace, Register, Registers, SpaceId};

    fn language() -> LanguageInfo {
        let space = |id: u32, name: &str, kind: SpaceKind| AddressSpace {
            id: SpaceId(id),
            name: name.into(),
            kind,
            address_size: 8,
            word_size: 1,
            big_endian: false,
        };
        LanguageInfo {
            id: "test".into(),
            spaces: vec![
                space(0, "const", SpaceKind::Constant),
                space(1, "ram", SpaceKind::Processor),
                space(2, "register", SpaceKind::Processor),
                space(3, "unique", SpaceKind::Internal),
            ],
            code_space: SpaceId(1),
            unique_space: SpaceId(3),
            constant_space: SpaceId(0),
            registers: Registers::new(vec![Register {
                name: "RSP".into(),
                varnode: Varnode::new(SpaceId(2), 0x20, 8),
            }]),
            user_ops: vec!["cpuid".into()],
            program_counter: "RIP".into(),
        }
    }

    fn vn(space: u32, offset: u64, size: u32) -> Varnode {
        Varnode::new(SpaceId(space), offset, size)
    }

    #[test]
    fn formats_arithmetic() {
        let language = language();
        let op = PcodeOp {
            opcode: Opcode::IntSub,
            output: Some(vn(2, 0x20, 8)),
            inputs: vec![vn(2, 0x20, 8), vn(0, 8, 8)],
        };
        assert_eq!(
            op.display(&language).to_string(),
            "RSP = INT_SUB RSP, 0x8:8"
        );
    }

    #[test]
    fn formats_memory_access() {
        let language = language();
        let store = PcodeOp {
            opcode: Opcode::Store,
            output: None,
            inputs: vec![vn(0, 1, 8), vn(2, 0x20, 8), vn(3, 0x3a80, 8)],
        };
        assert_eq!(
            store.display(&language).to_string(),
            "STORE ram(RSP), $U3a80:8"
        );
        let load = PcodeOp {
            opcode: Opcode::Load,
            output: Some(vn(2, 0x28, 4)),
            inputs: vec![vn(0, 1, 8), vn(1, 0x401000, 8)],
        };
        assert_eq!(
            load.display(&language).to_string(),
            "register[0x28]:4 = LOAD ram(ram[0x401000]:8)"
        );
    }

    #[test]
    fn formats_user_ops_and_relative_branches() {
        let language = language();
        let callother = PcodeOp {
            opcode: Opcode::CallOther,
            output: None,
            inputs: vec![vn(0, 0, 4), vn(2, 0x20, 8)],
        };
        assert_eq!(
            callother.display(&language).to_string(),
            "CALLOTHER \"cpuid\", RSP"
        );
        let branch = PcodeOp {
            opcode: Opcode::CBranch,
            output: None,
            inputs: vec![vn(0, (-2i64) as u64, 8), vn(3, 0x10, 1)],
        };
        assert_eq!(branch.display(&language).to_string(), "CBRANCH -2, $U10:1");
        let short = PcodeOp {
            opcode: Opcode::Branch,
            output: None,
            inputs: vec![vn(0, 0xffff_fffd, 4)],
        };
        assert_eq!(short.display(&language).to_string(), "BRANCH -3");
    }

    #[test]
    fn leaves_instruction_ignores_relative_branches() {
        let language = language();
        let relative = PcodeOp {
            opcode: Opcode::Branch,
            output: None,
            inputs: vec![vn(0, 2, 8)],
        };
        let absolute = PcodeOp {
            opcode: Opcode::Branch,
            output: None,
            inputs: vec![vn(1, 0x401000, 8)],
        };
        assert!(!language.leaves_instruction(&relative));
        assert!(language.leaves_instruction(&absolute));
    }
}
