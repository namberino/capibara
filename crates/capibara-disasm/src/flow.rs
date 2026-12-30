//! How control leaves an instruction, from its p-code.

use capibara_ir::{Instruction, LanguageInfo, Opcode};
use serde::{Deserialize, Serialize};

/// How control leaves an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "target")]
pub enum Flow {
    /// Control continues with the next instruction.
    FallThrough,
    /// An unconditional jump to a fixed address.
    Jump(u64),
    /// A conditional jump to a fixed address. Otherwise control continues
    /// with the next instruction.
    Branch(u64),
    /// A jump to a computed address.
    IndirectJump,
    /// A call to a fixed address. Control continues with the next
    /// instruction if the callee returns.
    Call(u64),
    /// A call to a computed address.
    IndirectCall,
    /// A return from the function.
    Return,
    /// Control doesn't continue: a breakpoint, an undefined instruction, a
    /// halt, a jump to itself, or a fast-fail interrupt.
    Stop,
}

impl Flow {
    /// Returns true if control can continue with the next instruction.
    pub fn falls_through(self) -> bool {
        matches!(
            self,
            Flow::FallThrough | Flow::Branch(_) | Flow::Call(_) | Flow::IndirectCall
        )
    }
}

/// Software interrupt numbers that never return: `int3` and the Windows
/// fast-fail interrupt `int 0x29`.
const STOP_INTERRUPTS: &[u64] = &[3, 0x29];

/// Works out how control leaves an instruction.
pub fn classify(instruction: &Instruction, language: &LanguageInfo) -> Flow {
    let address = instruction.address;
    let next = instruction.next_address();
    let mut interrupt = None;
    for op in &instruction.ops {
        if op.opcode != Opcode::CallOther {
            continue;
        }
        let name = op
            .inputs
            .first()
            .and_then(|index| language.user_ops.get(index.offset as usize))
            .map(String::as_str);
        match name {
            Some("swi") => {
                interrupt = Some(op.inputs.get(1).map_or(u64::MAX, |number| number.offset));
            }
            Some("invalidInstructionException") => return Flow::Stop,
            // brk, udf, and hlt on ARM64. Compilers end code that can't be
            // reached with them.
            Some("SoftwareBreakpoint" | "UndefinedInstructionException" | "HaltBreakPoint") => {
                return Flow::Stop;
            }
            _ => {}
        }
    }
    if let Some(number) = interrupt {
        // Sleigh models a software interrupt as a call through the
        // interrupt vector. The other interrupts, such as system calls,
        // return.
        return if STOP_INTERRUPTS.contains(&number) {
            Flow::Stop
        } else {
            Flow::FallThrough
        };
    }

    let mut targets = Vec::new();
    let mut flow = None;
    for op in instruction
        .ops
        .iter()
        .filter(|op| language.leaves_instruction(op))
    {
        let target = op.inputs.first().map(|target| target.offset);
        let this = match (op.opcode, target) {
            (Opcode::Branch, Some(target)) => {
                targets.push(target);
                Flow::Jump(target)
            }
            (Opcode::CBranch, Some(target)) => {
                targets.push(target);
                Flow::Branch(target)
            }
            (Opcode::Call, Some(target)) => Flow::Call(target),
            (Opcode::CallInd, _) => Flow::IndirectCall,
            (Opcode::BranchInd, _) => Flow::IndirectJump,
            (Opcode::Return, _) => Flow::Return,
            _ => continue,
        };
        flow.get_or_insert(this);
    }
    // Repeated string instructions branch back to themselves until done,
    // then on to the next instruction. Control continues as usual.
    if !targets.is_empty()
        && targets.contains(&next)
        && targets
            .iter()
            .all(|&target| target == next || target == address)
    {
        return Flow::FallThrough;
    }
    match flow {
        None => Flow::FallThrough,
        Some(Flow::Jump(target)) if target == address => Flow::Stop,
        Some(Flow::Branch(target)) if target == next => Flow::FallThrough,
        // A call to the next instruction pushes its own address, as
        // position-independent 32-bit code does to find itself.
        Some(Flow::Call(target)) if target == next => Flow::FallThrough,
        Some(flow) => flow,
    }
}
