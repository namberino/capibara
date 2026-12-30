//! Recovers functions and control-flow graphs from machine code.
//!
//! Sleigh describes single instructions. This crate finds the code: it
//! starts from the entry points, symbols, and exception-handling data that
//! the loader found, follows jumps, branches, and calls through the p-code
//! of each instruction, resolves jump tables and calls through import
//! tables with a small value analysis, and builds a control-flow graph for
//! each function.
//!
//! Recovery runs in rounds. The first round assumes that every local
//! function returns. After each round, Capibara works out which functions
//! can't return, and the next round doesn't fall through after calls to
//! them. Rounds stop when nothing changes.
//!
//! Instructions are keyed by address, so instructions that overlap at
//! different offsets coexist.
//!
//! The crate also builds SSA form for recovered functions and summarizes
//! the data flow between the values that rules care about, such as the
//! arguments and results of calls.

mod constants;
mod dataflow;
mod explore;
mod flow;
mod patterns;
mod value;

use std::collections::{BTreeMap, BTreeSet};

use capibara_ir::{
    CallModel, Disassembly, Dominators, Graph, Instruction, LanguageInfo, Loop, Ssa, build_ssa,
    find_loops,
};
use capibara_loader::{EntryKind, Image, ImportName};
use serde::{Deserialize, Serialize};

pub use constants::{Constants, constants};
pub use dataflow::{DataFlow, DataValue, ValueKind, data_flow};
pub use explore::recover;

/// Returns what calls do to registers in a file, from the default calling
/// convention of its platform.
pub fn call_model(image: &Image, language: &LanguageInfo) -> CallModel {
    let convention =
        capibara_platform::compiler_spec(image.arch, image.format).default_convention();
    let register = |name: &str| {
        language
            .registers
            .by_name(name)
            .map(|register| register.varnode)
    };
    CallModel {
        unaffected: convention
            .unaffected
            .iter()
            .filter_map(|name| register(name))
            .collect(),
        stack_pointer: register(image.arch.stack_pointer()),
        stack_change: convention.extrapop,
        stack_changes: Default::default(),
        argument_registers: convention
            .inputs
            .iter()
            .filter(|entry| entry.class == capibara_platform::ValueClass::General)
            .filter_map(|entry| match &entry.location {
                capibara_platform::Location::Register(name) => register(name),
                _ => None,
            })
            .collect(),
        return_register: convention
            .outputs
            .iter()
            .filter(|entry| entry.class == capibara_platform::ValueClass::General)
            .find_map(|entry| match &entry.location {
                capibara_platform::Location::Register(name) => register(name),
                _ => None,
            }),
        tail_calls: Default::default(),
    }
}

/// Returns the name of the import in a slot, resolving ordinals that
/// Capibara knows.
pub(crate) fn import_name(image: &Image, slot: u64) -> Option<String> {
    let import = image.import_at(slot)?;
    match &import.name {
        ImportName::Name(name) => Some(name.clone()),
        ImportName::Ordinal(ordinal) => {
            capibara_platform::ordinal_name(&import.library, *ordinal).map(str::to_string)
        }
    }
}

/// Returns the number of bytes that a call to the import in a slot adds to
/// the stack pointer, counting the return address, if Capibara knows it.
pub(crate) fn import_stack_change(image: &Image, slot: u64) -> Option<u64> {
    let import = image.import_at(slot)?;
    let name = import_name(image, slot)?;
    capibara_platform::import_stack_change(image.arch, image.format, &import.library, &name)
}
pub use flow::{Flow, classify};

/// Limits on the work that recovery does.
#[derive(Clone, Debug)]
pub struct Options {
    /// The most instructions to decode. Recovery stops and marks the result
    /// as partial when it runs out.
    pub max_instructions: usize,
    /// The most rounds until the function starts are stable. Starts that
    /// pointers and patterns suggest add up to four rounds, and leaving out
    /// rejected guesses at most as many as this again.
    pub max_rounds: usize,
    /// The most cases in one jump table.
    pub max_jump_table_cases: usize,
    /// Import slots for indirect calls and jumps whose targets normalization
    /// found at run time, by the address of the call or jump. Recovery treats
    /// such a call as a call to the import in the slot.
    pub call_hints: BTreeMap<u64, u64>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            max_instructions: 4_000_000,
            max_rounds: 6,
            max_jump_table_cases: 4096,
            call_hints: BTreeMap::new(),
        }
    }
}

/// A decoded instruction and how control leaves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Insn {
    /// The instruction and its p-code.
    pub instruction: Instruction,
    /// How control leaves the instruction.
    pub flow: Flow,
}

/// Why Capibara thinks that code starts a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "entry")]
pub enum FunctionSource {
    /// An entry point of the file.
    Entry(EntryKind),
    /// A function symbol.
    Symbol,
    /// Exception-handling or Control Flow Guard data.
    ExceptionData,
    /// The target of a call.
    Call,
    /// The target of a jump from another function, which is a tail call.
    Jump,
    /// An address that a relocated pointer holds.
    Pointer,
    /// An address that an instruction loads as a constant, such as a
    /// callback that the code passes to another function.
    Reference,
    /// A function start pattern in a gap between known functions.
    Pattern,
}

impl FunctionSource {
    /// Returns true for sources that only suggest a function, which
    /// recovery checks before it trusts them.
    pub fn is_guess(self) -> bool {
        matches!(
            self,
            FunctionSource::Pointer | FunctionSource::Reference | FunctionSource::Pattern
        )
    }
}

/// The kind of a control-flow edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// To the next instruction, without a branch.
    FallThrough,
    /// An unconditional jump.
    Jump,
    /// A conditional branch that is taken.
    Taken,
    /// A conditional branch that isn't taken.
    NotTaken,
    /// A case of a jump table.
    Case,
    /// From a call to the landing pad that runs if an exception passes
    /// through the call.
    Exception,
}

/// A control-flow edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Edge {
    /// The address of the first instruction of the target block.
    pub target: u64,
    /// The kind of edge.
    pub kind: EdgeKind,
}

/// A basic block: instructions that run one after another, entered only
/// at the first and left only after the last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// The address of the first instruction.
    pub start: u64,
    /// The addresses of the instructions, in order.
    pub instructions: Vec<u64>,
    /// The blocks that control can go to next, within the function.
    pub successors: Vec<Edge>,
}

/// Where a call goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "address")]
pub enum CallTarget {
    /// A function in the file, by entry address.
    Function(u64),
    /// An imported function, by the address of its import slot.
    Import(u64),
    /// A computed address that recovery couldn't resolve.
    Unknown,
}

/// A call, or a jump that leaves the function as a tail call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSite {
    /// The address of the call or jump instruction.
    pub address: u64,
    /// Where it goes.
    pub target: CallTarget,
    /// True for a jump to another function instead of a call.
    pub tail: bool,
    /// True if the target address was computed rather than written in the
    /// instruction.
    pub indirect: bool,
}

/// A resolved jump table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    /// The address of the indirect jump.
    pub jump: u64,
    /// The index values and the targets they select, in order of value. The
    /// index is the value that the code tests before the jump, so the values
    /// are usually the case labels of the source switch statement.
    pub cases: Vec<(u64, u64)>,
    /// True if a comparison on the path bounds the index. Tables without a
    /// bound end at the first entry that isn't code.
    pub bounded: bool,
    /// The memory that the table occupies, as start and end addresses. A
    /// table can have two parts, such as a table of bytes that selects an
    /// entry of a table of addresses.
    pub data: Vec<(u64, u64)>,
}

/// A recovered function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// The address of the first instruction.
    pub entry: u64,
    /// A name from a symbol or an export.
    pub name: Option<String>,
    /// Why Capibara thinks a function starts here.
    pub sources: BTreeSet<FunctionSource>,
    /// The basic blocks, by start address.
    pub blocks: Vec<Block>,
    /// The calls and tail calls, by address.
    pub calls: Vec<CallSite>,
    /// The resolved jump tables.
    pub jump_tables: Vec<JumpTable>,
    /// Indirect jumps whose targets recovery couldn't resolve.
    pub unresolved_jumps: Vec<u64>,
    /// Indirect calls and jumps that recovery couldn't resolve whose
    /// targets are loaded from a fixed address, such as a global variable
    /// that the program fills at run time, by site and address, sorted.
    #[serde(default)]
    pub loads: Vec<(u64, u64)>,
    /// Addresses that control reaches but that don't hold a valid
    /// instruction.
    pub invalid: Vec<u64>,
    /// False if no path through the function returns.
    pub returns: bool,
    /// For a function that only jumps elsewhere, where it goes.
    pub thunk: Option<CallTarget>,
}

impl Function {
    /// Returns the addresses of the instructions, in order.
    pub fn instructions(&self) -> impl Iterator<Item = u64> + '_ {
        let set: BTreeSet<u64> = self
            .blocks
            .iter()
            .flat_map(|block| block.instructions.iter().copied())
            .collect();
        set.into_iter()
    }

    /// Returns the block that starts at `start`.
    pub fn block(&self, start: u64) -> Option<&Block> {
        self.blocks
            .binary_search_by_key(&start, |block| block.start)
            .ok()
            .map(|index| &self.blocks[index])
    }

    /// Returns the control-flow graph, whose block 0 is the entry block,
    /// and the start address of each block of the graph.
    pub fn graph(&self) -> (Graph, Vec<u64>) {
        let mut starts = vec![self.entry];
        starts.extend(
            self.blocks
                .iter()
                .map(|block| block.start)
                .filter(|&start| start != self.entry),
        );
        let index: std::collections::HashMap<u64, usize> = starts
            .iter()
            .enumerate()
            .map(|(position, &start)| (start, position))
            .collect();
        let edges = self.blocks.iter().flat_map(|block| {
            let from = index[&block.start];
            block
                .successors
                .iter()
                .filter_map(|edge| index.get(&edge.target).map(|&to| (from, to)))
                .collect::<Vec<_>>()
        });
        (Graph::new(starts.len(), edges), starts)
    }

    /// Returns the loops, with blocks given by the indices of
    /// [`Function::graph`].
    pub fn loops(&self) -> Vec<Loop> {
        let (graph, _) = self.graph();
        find_loops(&graph, &Dominators::new(&graph))
    }

    /// Returns the cyclomatic complexity: one more than the number of
    /// decisions, where a block with n successors makes n - 1 decisions,
    /// over the blocks that the entry reaches. This equals edges minus
    /// blocks plus two for a function with a single exit, and stays right
    /// for functions that leave from several blocks.
    pub fn cyclomatic_complexity(&self) -> usize {
        let (graph, _) = self.graph();
        let decisions: usize = graph
            .reverse_postorder()
            .iter()
            .map(|&block| graph.successors(block).len().saturating_sub(1))
            .sum();
        decisions + 1
    }
}

/// The code that recovery found.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Program {
    /// The instructions of all functions, by address.
    pub instructions: BTreeMap<u64, Insn>,
    /// The assembly text of the instructions, by address, on architectures
    /// other than x86, where fact extraction needs it.
    #[serde(default)]
    pub assembly: BTreeMap<u64, Disassembly>,
    /// The functions, by entry address.
    pub functions: BTreeMap<u64, Function>,
    /// True if recovery ran out of budget.
    pub partial: bool,
    /// The number of rounds that recovery ran.
    pub rounds: usize,
    /// The number of instructions decoded, including ones that turned out
    /// not to be part of any function.
    pub decoded: usize,
}

impl Program {
    /// Returns the functions whose blocks contain the instruction at
    /// `address`, in order of entry address. Code that functions share, such
    /// as a common error path, belongs to each of them.
    pub fn functions_containing(&self, address: u64) -> impl Iterator<Item = &Function> + '_ {
        self.functions.values().filter(move |function| {
            function
                .blocks
                .iter()
                .any(|block| block.instructions.contains(&address))
        })
    }
    /// Returns the call model for SSA form, with the stack change of each
    /// call to a function that removes its own arguments: imports whose
    /// prototypes Capibara knows, and functions of the file whose returns
    /// all remove the same number of bytes.
    pub fn call_model(&self, image: &Image, language: &LanguageInfo) -> CallModel {
        let mut model = call_model(image, language);
        model.tail_calls = self
            .functions
            .values()
            .flat_map(|function| &function.calls)
            .filter(|call| call.tail)
            .map(|call| call.address)
            .collect();
        if model.stack_change.is_some() {
            // The caller removes the arguments, whatever the callee.
            return model;
        }
        let size = u64::from(image.arch.pointer_size());
        let popped: BTreeMap<u64, u64> = self
            .functions
            .values()
            .filter_map(|function| {
                self.popped(image, function)
                    .map(|bytes| (function.entry, bytes))
            })
            .collect();
        let mut unknown = Vec::new();
        for function in self.functions.values() {
            for call in function.calls.iter().filter(|call| !call.tail) {
                let target = match call.target {
                    CallTarget::Function(entry) => self
                        .functions
                        .get(&entry)
                        .and_then(|callee| callee.thunk)
                        .unwrap_or(call.target),
                    other => other,
                };
                let change = match target {
                    CallTarget::Import(slot) => import_stack_change(image, slot),
                    CallTarget::Function(entry) => popped.get(&entry).map(|bytes| size + bytes),
                    CallTarget::Unknown => None,
                }
                // A caller that removes the arguments itself calls a function
                // that removes only the return address.
                .or_else(|| {
                    (self.caller_removes_arguments(language, &model, call.address)
                        || self.calls_guard_check(image, language, call.address))
                    .then_some(size)
                });
                match change {
                    Some(change) => {
                        model.stack_changes.insert(call.address, change);
                    }
                    None => unknown.push((function.entry, call.address)),
                }
            }
        }
        // A callee that the caller doesn't clean up after removes the
        // arguments that the caller pushed, as stdcall functions do. Calls
        // whose changes are known by now tell which pushes belong to which
        // call.
        for (entry, call) in unknown {
            if let Some(bytes) = self.pushed_bytes(image, &self.functions[&entry], &model, call) {
                model.stack_changes.insert(call, size + bytes);
            }
        }
        model
    }

    /// Returns the number of bytes that the instructions just before a call,
    /// in its block, push: pushes count, and calls that leave the stack
    /// pointer as it was are skipped. Returns `None` if something else
    /// changes the stack pointer first.
    fn pushed_bytes(
        &self,
        image: &Image,
        function: &Function,
        model: &CallModel,
        call: u64,
    ) -> Option<u64> {
        let stack_pointer = model.stack_pointer?;
        let block = function
            .blocks
            .iter()
            .find(|block| block.instructions.contains(&call))?;
        let position = block.instructions.iter().position(|&site| site == call)?;
        let word = u64::from(stack_pointer.size);
        // Pushes in the prologue save registers; they aren't arguments.
        let prologue = if block.start == function.entry {
            self.prologue_length(image, block)
        } else {
            0
        };
        let mut bytes = 0;
        for &site in block.instructions[prologue.min(position)..position]
            .iter()
            .rev()
        {
            let insn = self.instructions.get(&site)?;
            if matches!(insn.flow, Flow::Call(_) | Flow::IndirectCall) {
                if model.stack_changes.get(&site) == Some(&word) {
                    continue;
                }
                return Some(bytes);
            }
            let writes: Vec<&capibara_ir::PcodeOp> = insn
                .instruction
                .ops
                .iter()
                .filter(|op| op.output == Some(stack_pointer))
                .collect();
            match writes.as_slice() {
                [] => continue,
                [op] if op.opcode == capibara_ir::Opcode::IntSub
                    && op.inputs.first() == Some(&stack_pointer)
                    && insn
                        .instruction
                        .ops
                        .iter()
                        .any(|store| store.opcode == capibara_ir::Opcode::Store) =>
                {
                    bytes += op.inputs.get(1).map_or(0, |amount| amount.offset);
                }
                _ => return Some(bytes),
            }
        }
        Some(bytes)
    }

    /// Returns the number of instructions at the start of a function's
    /// entry block that set up a 32-bit frame: pushes of registers, `mov
    /// ebp, esp`, and `sub esp` with an immediate.
    fn prologue_length(&self, image: &Image, block: &Block) -> usize {
        block
            .instructions
            .iter()
            .take_while(|&&site| {
                let mut bytes = [0u8; 2];
                image.read(site, &mut bytes);
                matches!(
                    bytes,
                    [0x50..=0x57, _] | [0x89, 0xe5] | [0x8b, 0xec] | [0x83 | 0x81, 0xec]
                )
            })
            .count()
    }

    /// Returns true if a call goes through a slot of Control Flow Guard,
    /// whose check function removes no arguments: it takes the address to
    /// check in a register.
    fn calls_guard_check(&self, image: &Image, language: &LanguageInfo, call: u64) -> bool {
        if image.guard_slots.is_empty() {
            return false;
        }
        let Some(insn) = self.instructions.get(&call) else {
            return false;
        };
        // The slot is a memory operand, which p-code reads either as a
        // varnode in memory or with a load from a constant address.
        insn.instruction.ops.iter().any(|op| {
            let loads_slot = op.opcode == capibara_ir::Opcode::Load
                && op.inputs.get(1).is_some_and(|address| {
                    language.is_constant(address) && image.guard_slots.contains(&address.offset)
                });
            let reads_slot = op.inputs.iter().any(|input| {
                input.space == language.code_space && image.guard_slots.contains(&input.offset)
            });
            loads_slot || reads_slot
        })
    }

    /// Returns true if the code after a call adds a constant to the stack
    /// pointer before anything else changes it, as callers of functions
    /// with the cdecl convention do to remove the arguments.
    fn caller_removes_arguments(
        &self,
        language: &LanguageInfo,
        model: &CallModel,
        call: u64,
    ) -> bool {
        let Some(stack_pointer) = model.stack_pointer else {
            return false;
        };
        let Some(insn) = self.instructions.get(&call) else {
            return false;
        };
        let mut address = insn.instruction.next_address();
        for _ in 0..6 {
            let Some(insn) = self.instructions.get(&address) else {
                return false;
            };
            for op in &insn.instruction.ops {
                if op.output == Some(stack_pointer) {
                    return op.opcode == capibara_ir::Opcode::IntAdd
                        && op.inputs.first() == Some(&stack_pointer)
                        && op
                            .inputs
                            .get(1)
                            .is_some_and(|amount| language.is_constant(amount));
                }
            }
            if insn.flow != Flow::FallThrough {
                return false;
            }
            address = insn.instruction.next_address();
        }
        false
    }

    /// Returns the number of argument bytes that every return of a function
    /// removes, from the operand of `ret`, or None if they differ or the
    /// function doesn't return.
    fn popped(&self, image: &Image, function: &Function) -> Option<u64> {
        let mut popped = None;
        for block in &function.blocks {
            let Some(&last) = block.instructions.last() else {
                continue;
            };
            if self.instructions.get(&last).map(|insn| insn.flow) != Some(Flow::Return) {
                continue;
            }
            // Skip a BND or REP prefix.
            let mut address = last;
            while matches!(image.read_u8(address), Some(0xf2 | 0xf3)) {
                address += 1;
            }
            let bytes = match image.read_u8(address)? {
                0xc3 => 0,
                0xc2 => u64::from(image.read_u16(address + 1)?),
                _ => return None,
            };
            if popped.is_some_and(|known| known != bytes) {
                return None;
            }
            popped = Some(bytes);
        }
        popped
    }

    /// Builds SSA form for a function. The blocks of the result follow the
    /// order of [`Function::graph`].
    pub fn ssa(&self, function: &Function, language: &LanguageInfo, calls: &CallModel) -> Ssa {
        let (graph, starts) = function.graph();
        let mut by_start: std::collections::HashMap<u64, &Block> = std::collections::HashMap::new();
        for block in &function.blocks {
            by_start.insert(block.start, block);
        }
        let blocks: Vec<Vec<&Instruction>> = starts
            .iter()
            .map(|start| {
                by_start.get(start).map_or_else(Vec::new, |block| {
                    block
                        .instructions
                        .iter()
                        .filter_map(|address| self.instructions.get(address))
                        .map(|insn| &insn.instruction)
                        .collect()
                })
            })
            .collect();
        build_ssa(language, &blocks, &graph, calls)
    }

    /// Returns the number of pairs of instructions that overlap: an
    /// instruction that starts inside another one.
    pub fn overlapping_instructions(&self) -> usize {
        let mut count = 0;
        let mut end = 0u64;
        for (&address, insn) in &self.instructions {
            if address < end {
                count += 1;
            }
            end = end.max(insn.instruction.next_address());
        }
        count
    }
}
