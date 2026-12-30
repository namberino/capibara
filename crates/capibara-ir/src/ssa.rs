//! Static single assignment form over p-code.
//!
//! In SSA form, every value has exactly one definition, so data flow is a
//! graph from definitions to uses. Capibara builds SSA form for registers,
//! p-code temporaries, and stack slots. Other memory stays in loads and
//! stores.
//!
//! A stack slot is memory at a fixed offset from the value that the stack
//! pointer had on entry to the function. Programs keep local variables
//! there, spill registers there, and pass arguments there on 32-bit x86,
//! so data flow through the stack must be visible. Capibara builds SSA
//! form in two passes. The first pass covers registers and temporaries,
//! and finds the offset of every value that is the stack pointer on entry
//! plus a constant. The second pass turns each load and store at such an
//! address into a read or write of a slot in [`STACK_SPACE`], which then
//! gets SSA form like a register.
//!
//! A call can change a slot only if the function let its address escape,
//! by storing the address or keeping it in a register. Capibara assumes
//! that a callee changes only the slot that an escaped address points to,
//! not the slots after it.
//!
//! Registers overlap: on x86-64, a write to EAX changes RAX, and a read of
//! AL reads part of RAX. Capibara groups overlapping registers into storage
//! cells, such as the eight bytes of RAX, and keeps one value per cell. A
//! read of part of a cell becomes a `SUBPIECE` of the cell's value, and a
//! write of part of a cell becomes an `INSERT` that defines a new value for
//! the whole cell. `INSERT` here takes the old value, the new part, and the
//! byte offset of the part.
//!
//! A call may change registers. After each call, every cell that the
//! function reads gets a new value from an `INDIRECT` operation, except the
//! cells that the calling convention preserves. The stack pointer moves by
//! the amount the convention gives, or becomes an `INDIRECT` value when the
//! callee removes an unknown number of bytes.
//!
//! Memory operands at fixed addresses, which p-code writes as varnodes in a
//! memory space, become explicit `LOAD` and `STORE` operations, so that all
//! memory access looks the same.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

/// The address space of stack slots in SSA form. Languages don't have this
/// space: SSA form uses it for memory at a fixed offset from the stack
/// pointer on entry to the function. Offsets in the space come from
/// [`stack_space_offset`].
pub const STACK_SPACE: SpaceId = SpaceId(u32::MAX);

/// The bytes above the stack pointer at a call whose slots a
/// [`CallRecord`] holds, enough for the arguments of almost every
/// function.
const ARGUMENT_WINDOW: u64 = 0x100;

/// Returns the offset in [`STACK_SPACE`] of a signed offset from the stack
/// pointer on entry. The mapping keeps the order of offsets, so slots
/// below and above the entry stack pointer sort as they lie in memory.
pub fn stack_space_offset(offset: i64) -> u64 {
    (offset as u64) ^ (1 << 63)
}

use crate::display::relative_offset;
use crate::graph::{Dominators, Graph};
use crate::{Instruction, LanguageInfo, Opcode, SpaceId, SpaceKind, Varnode};

/// Identifies a value in SSA form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValueId(pub u32);

/// Where a value is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cell {
    /// The address space: registers or temporaries.
    pub space: SpaceId,
    /// The offset of the first byte.
    pub offset: u64,
    /// The size in bytes.
    pub size: u32,
}

impl Cell {
    fn varnode(self) -> Varnode {
        Varnode::new(self.space, self.offset, self.size)
    }

    fn contains(&self, varnode: &Varnode) -> bool {
        varnode.space == self.space
            && varnode.offset >= self.offset
            && varnode.offset + u64::from(varnode.size) <= self.offset + u64::from(self.size)
    }

    /// Returns the offset from the stack pointer on entry of a stack slot,
    /// or `None` for cells in other spaces.
    pub fn stack_offset(&self) -> Option<i64> {
        (self.space == STACK_SPACE).then_some((self.offset ^ (1 << 63)) as i64)
    }
}

/// How a value is defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Definition {
    /// The value that the cell holds when the function starts, such as an
    /// argument in a register.
    Entry,
    /// A phi function at the start of a block.
    Phi {
        /// The block.
        block: usize,
    },
    /// An operation.
    Op {
        /// The block.
        block: usize,
        /// The index of the operation in the block.
        index: usize,
    },
}

/// A value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Value {
    /// The cell that holds the value. Parts of cells that reads produce
    /// have the cell of the part.
    pub cell: Cell,
    /// How the value is defined.
    pub definition: Definition,
}

/// An input of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Operand {
    /// A value.
    Value {
        /// The value.
        id: ValueId,
    },
    /// A constant of a size in bytes. For `LOAD` and `STORE`, input 0 is a
    /// constant that names the address space. For branches, the target is
    /// a constant address.
    Constant {
        /// The value.
        value: u64,
        /// The size in bytes.
        size: u32,
    },
}

/// An operation in SSA form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaOp {
    /// The address of the instruction that the operation comes from.
    pub address: u64,
    /// The operation code.
    pub opcode: Opcode,
    /// The value that the operation defines.
    pub output: Option<ValueId>,
    /// The inputs.
    pub inputs: Vec<Operand>,
}

/// A phi function: the value of a cell at the start of a block, which
/// depends on the predecessor that control came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phi {
    /// The value that the phi defines.
    pub output: ValueId,
    /// The value from each predecessor, in the order of the graph's
    /// predecessor list.
    pub inputs: Vec<ValueId>,
}

/// A block in SSA form.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaBlock {
    /// The phi functions.
    pub phis: Vec<Phi>,
    /// The operations.
    pub ops: Vec<SsaOp>,
}

/// What a call does to registers.
#[derive(Clone, Debug, Default)]
pub struct CallModel {
    /// The registers that calls preserve.
    pub unaffected: Vec<Varnode>,
    /// The stack pointer register.
    pub stack_pointer: Option<Varnode>,
    /// The number of bytes that a call adds to the stack pointer after the
    /// call instruction pushed the return address, counting the return
    /// address. `None` if the callee removes an unknown number of bytes.
    pub stack_change: Option<u64>,
    /// The stack change of particular calls, by the address of the call
    /// instruction, for callees that remove their own arguments.
    pub stack_changes: std::collections::HashMap<u64, u64>,
    /// The registers that can hold arguments, whose values each
    /// [`CallRecord`] holds.
    pub argument_registers: Vec<Varnode>,
    /// The register that holds the value that a function returns.
    pub return_register: Option<Varnode>,
    /// The addresses of jumps that leave a function for another function,
    /// which get a [`CallRecord`] like calls.
    pub tail_calls: std::collections::HashSet<u64>,
}

/// The values that matter for data flow at a call: the possible arguments
/// before it and the result after it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallRecord {
    /// The address of the call instruction.
    pub address: u64,
    /// The block of the call.
    pub block: usize,
    /// The index of the `CALL` or `CALLIND` operation in the block.
    pub index: usize,
    /// The offset of the stack pointer from its value on entry to the
    /// function, at the call, when it points at the return address. `None`
    /// if the offset isn't known.
    pub stack: Option<i64>,
    /// The values of the argument registers that the function set, with
    /// the whole cell of each register.
    pub registers: Vec<(Varnode, ValueId)>,
    /// The stack slots above the stack pointer at the call that the
    /// function set: their offset from the stack pointer at the call, so
    /// that the first stack argument of a 32-bit function is at 4, their
    /// size, and their values.
    pub stack_slots: Vec<(u64, u32, ValueId)>,
    /// The value of the return register after the call. Tail calls have
    /// none, since control doesn't come back.
    pub result: Option<ValueId>,
    /// True for a jump to another function instead of a call.
    pub tail: bool,
}

/// The value of the return register at a return.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnRecord {
    /// The address of the return instruction.
    pub address: u64,
    /// The block of the return.
    pub block: usize,
    /// The value of the return register's cell, if the function set it or
    /// read it.
    pub value: Option<ValueId>,
}

/// A function in SSA form.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssa {
    /// The blocks, in the order of the graph that SSA form was built from.
    pub blocks: Vec<SsaBlock>,
    /// Every value, indexed by its identifier.
    pub values: Vec<Value>,
    /// The calls, in the order of their blocks and operations.
    pub calls: Vec<CallRecord>,
    /// The returns.
    pub returns: Vec<ReturnRecord>,
    /// The cell of the stack pointer.
    pub stack_pointer: Option<Cell>,
}

impl Ssa {
    /// Returns a value.
    pub fn value(&self, id: ValueId) -> &Value {
        &self.values[id.0 as usize]
    }

    /// Returns the operation that defines a value, if an operation does.
    pub fn definition(&self, id: ValueId) -> Option<&SsaOp> {
        match self.value(id).definition {
            Definition::Op { block, index } => Some(&self.blocks[block].ops[index]),
            _ => None,
        }
    }

    /// Follows copies, such as the one that Sleigh makes of the immediate
    /// operand of an ARM64 addition.
    fn copied_from(&self, mut operand: Operand) -> Operand {
        const LONGEST: usize = 4;
        for _ in 0..LONGEST {
            let Operand::Value { id } = operand else {
                break;
            };
            match self.definition(id) {
                Some(op) if op.opcode == Opcode::Copy && op.inputs.len() == 1 => {
                    operand = op.inputs[0];
                }
                _ => break,
            }
        }
        operand
    }

    /// Returns the uses of each value: the block, and the index of the
    /// operation or `None` for a phi.
    pub fn uses(&self) -> Vec<Vec<(usize, Option<usize>)>> {
        let mut uses = vec![Vec::new(); self.values.len()];
        for (block_index, block) in self.blocks.iter().enumerate() {
            for phi in &block.phis {
                for input in &phi.inputs {
                    uses[input.0 as usize].push((block_index, None));
                }
            }
            for (index, op) in block.ops.iter().enumerate() {
                for input in &op.inputs {
                    if let Operand::Value { id } = input {
                        uses[id.0 as usize].push((block_index, Some(index)));
                    }
                }
            }
        }
        uses
    }

    /// Returns the offset from the stack pointer on entry of each value
    /// that is the entry stack pointer plus a constant: the stack pointer
    /// itself, the frame pointer, and addresses of stack slots. The analysis
    /// follows copies, additions and subtractions of constants, and phi
    /// functions whose inputs agree.
    ///
    /// Functions that align the stack, with an AND of a mask such as
    /// `and esp, -16`, lose track of the distance to the entry stack
    /// pointer. The aligned stack pointer gets an offset of its own, from
    /// [`realigned_base`], so that slots relative to it still get
    /// consistent offsets.
    pub fn stack_offsets(&self) -> Vec<Option<i64>> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Offset {
            Unknown,
            Known(i64),
            Varies,
        }
        let mut state = vec![Offset::Unknown; self.values.len()];
        let Some(sp) = self.stack_pointer else {
            return vec![None; self.values.len()];
        };
        for (index, value) in self.values.iter().enumerate() {
            if value.definition == Definition::Entry {
                state[index] = if value.cell == sp {
                    Offset::Known(0)
                } else {
                    Offset::Varies
                };
            }
        }
        let sign_extend = |value: u64, size: u32| -> i64 {
            if size >= 8 {
                value as i64
            } else {
                let shift = 64 - 8 * size;
                ((value << shift) as i64) >> shift
            }
        };
        // Offsets only move from unknown to known to varying, so this
        // reaches a fixed point; the limit guards against long chains.
        for _ in 0..64 {
            let mut changed = false;
            for block in &self.blocks {
                for phi in &block.phis {
                    let mut merged = Offset::Unknown;
                    for input in &phi.inputs {
                        merged = match (merged, state[input.0 as usize]) {
                            (Offset::Unknown, other) | (other, Offset::Unknown) => other,
                            (Offset::Known(a), Offset::Known(b)) if a == b => Offset::Known(a),
                            _ => Offset::Varies,
                        };
                    }
                    let slot = &mut state[phi.output.0 as usize];
                    if *slot != merged {
                        *slot = merged;
                        changed = true;
                    }
                }
                for op in &block.ops {
                    let Some(output) = op.output else {
                        continue;
                    };
                    let value = |operand: &Operand| match operand {
                        Operand::Value { id } => state[id.0 as usize],
                        Operand::Constant { .. } => Offset::Varies,
                    };
                    let constant = |operand: &Operand| match self.copied_from(*operand) {
                        Operand::Constant { value, size } => Some(sign_extend(value, size)),
                        Operand::Value { .. } => None,
                    };
                    let shifted = |base: Offset, delta: i64| match base {
                        Offset::Known(offset) => Offset::Known(offset.wrapping_add(delta)),
                        other => other,
                    };
                    let result = match (op.opcode, op.inputs.as_slice()) {
                        (Opcode::Copy, [input]) => value(input),
                        (Opcode::IntAdd, [a, b]) => match (constant(a), constant(b)) {
                            (None, Some(delta)) => shifted(value(a), delta),
                            (Some(delta), None) => shifted(value(b), delta),
                            _ => Offset::Varies,
                        },
                        (Opcode::IntSub, [a, b]) => match constant(b) {
                            Some(delta) if constant(a).is_none() => {
                                shifted(value(a), delta.wrapping_neg())
                            }
                            _ => Offset::Varies,
                        },
                        (Opcode::IntAnd, [a, b]) => match (value(a), constant(b)) {
                            (Offset::Known(_), Some(mask)) if (-4096..-1).contains(&mask) => {
                                Offset::Known(realigned_base(op.address))
                            }
                            (Offset::Unknown, Some(_)) => Offset::Unknown,
                            _ => Offset::Varies,
                        },
                        _ => Offset::Varies,
                    };
                    let slot = &mut state[output.0 as usize];
                    if *slot != result {
                        *slot = result;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        state
            .into_iter()
            .map(|offset| match offset {
                Offset::Known(offset) => Some(offset),
                _ => None,
            })
            .collect()
    }
}

/// Returns the offset that [`Ssa::stack_offsets`] gives the stack pointer
/// after the instruction at `address` aligns it. The offsets are far from
/// the offsets of slots relative to the entry stack pointer, so that the
/// two kinds of slots never share cells.
pub fn realigned_base(address: u64) -> i64 {
    0x4000_0000_0000_0000 + (((address & 0xffff_ffff) as i64) << 24)
}

/// What the first pass of SSA construction learns about the stack.
#[derive(Default)]
struct StackLayout {
    /// The slot that each load or store accesses, by the address of its
    /// instruction and its index in the instruction: the offset from the
    /// entry stack pointer and the size.
    slots: HashMap<(u64, usize), (i64, u32)>,
    /// The offset of the stack pointer at each call, by the address of
    /// the call instruction.
    calls: HashMap<u64, i64>,
    /// Offsets whose addresses escape, sorted.
    escaped: Vec<i64>,
}

impl StackLayout {
    /// Works out the layout from SSA form without stack slots.
    fn new(
        ssa: &Ssa,
        accesses: &[((u64, usize), Operand, u32)],
        calls: &[(u64, ValueId)],
    ) -> StackLayout {
        let offsets = ssa.stack_offsets();
        let offset_of = |operand: &Operand| match operand {
            Operand::Value { id } => offsets[id.0 as usize],
            Operand::Constant { .. } => None,
        };
        let mut layout = StackLayout::default();
        for (key, address, size) in accesses {
            if let Some(offset) = offset_of(address) {
                layout.slots.insert(*key, (offset, *size));
            }
        }
        for (address, id) in calls {
            if let Some(offset) = offsets[id.0 as usize] {
                layout.calls.insert(*address, offset);
            }
        }
        // An address escapes when the function stores it or keeps it in a
        // register other than the stack pointer.
        let mut escaped = BTreeSet::new();
        for block in &ssa.blocks {
            for op in &block.ops {
                if op.opcode == Opcode::Store
                    && let Some(offset) = op.inputs.get(2).and_then(offset_of)
                {
                    escaped.insert(offset);
                }
            }
        }
        for (index, value) in ssa.values.iter().enumerate() {
            if let Some(offset) = offsets[index]
                && Some(value.cell) != ssa.stack_pointer
                && value.cell.space != STACK_SPACE
                && ssa
                    .stack_pointer
                    .is_some_and(|sp| sp.space == value.cell.space)
            {
                escaped.insert(offset);
            }
        }
        layout.escaped = escaped.into_iter().collect();
        layout
    }

    /// Returns true if a call may change a stack slot.
    fn escapes(&self, cell: &Cell) -> bool {
        let Some(start) = cell.stack_offset() else {
            return false;
        };
        let end = start.saturating_add(i64::from(cell.size));
        let first = self.escaped.partition_point(|&offset| offset < start);
        self.escaped.get(first).is_some_and(|&offset| offset < end)
    }
}

/// Divides the register space and the temporaries into storage cells.
struct Cells {
    /// Cells by space, sorted by offset and not overlapping.
    cells: HashMap<SpaceId, Vec<Cell>>,
}

impl Cells {
    /// Builds cells from the registers, from the temporaries and registers
    /// that the instructions use, and from the stack slots. Overlapping
    /// ranges merge into one cell.
    fn new(language: &LanguageInfo, instructions: &[&Instruction], slots: &[Varnode]) -> Cells {
        let mut ranges: HashMap<SpaceId, Vec<(u64, u64)>> = HashMap::new();
        let mut add = |varnode: &Varnode| {
            if Self::is_ssa_space(language, varnode.space) && varnode.size > 0 {
                ranges
                    .entry(varnode.space)
                    .or_default()
                    .push((varnode.offset, varnode.offset + u64::from(varnode.size)));
            }
        };
        for register in language.registers.all() {
            add(&register.varnode);
        }
        for instruction in instructions {
            for op in &instruction.ops {
                op.output.iter().chain(&op.inputs).for_each(&mut add);
            }
        }
        slots.iter().for_each(&mut add);
        let mut cells = HashMap::new();
        for (space, mut list) in ranges {
            list.sort_unstable();
            let mut merged: Vec<Cell> = Vec::new();
            for (start, end) in list {
                match merged.last_mut() {
                    Some(last) if start < last.offset + u64::from(last.size) => {
                        let last_end = (last.offset + u64::from(last.size)).max(end);
                        last.size = (last_end - last.offset) as u32;
                    }
                    _ => merged.push(Cell {
                        space,
                        offset: start,
                        size: (end - start) as u32,
                    }),
                }
            }
            cells.insert(space, merged);
        }
        Cells { cells }
    }

    fn is_ssa_space(language: &LanguageInfo, space: SpaceId) -> bool {
        space == STACK_SPACE
            || language.space(space).is_some_and(|info| {
                info.kind == SpaceKind::Internal
                    || (info.kind == SpaceKind::Processor && info.name == "register")
            })
    }

    /// Returns the cell that contains a varnode in an SSA space.
    fn cell(&self, varnode: &Varnode) -> Option<Cell> {
        let cells = self.cells.get(&varnode.space)?;
        let index = cells.partition_point(|cell| cell.offset <= varnode.offset);
        let cell = cells.get(index.checked_sub(1)?)?;
        cell.contains(varnode).then_some(*cell)
    }
}

/// Builds SSA form for a function.
///
/// `blocks` holds the instructions of each block, and `graph` the edges
/// between blocks, with block 0 as the entry.
pub fn build_ssa(
    language: &LanguageInfo,
    blocks: &[Vec<&Instruction>],
    graph: &Graph,
    calls: &CallModel,
) -> Ssa {
    let all: Vec<&Instruction> = blocks.iter().flatten().copied().collect();
    let empty = StackLayout::default();
    let first = build_pass(language, blocks, graph, calls, &all, &empty);
    let layout = StackLayout::new(&first.ssa, &first.accesses, &first.call_stacks);
    if layout.slots.is_empty() && layout.calls.is_empty() {
        return first.ssa;
    }
    build_pass(language, blocks, graph, calls, &all, &layout).ssa
}

/// Runs one pass of SSA construction with a stack layout, which is empty
/// in the first pass.
fn build_pass<'a>(
    language: &'a LanguageInfo,
    blocks: &[Vec<&Instruction>],
    graph: &Graph,
    calls: &'a CallModel,
    all: &[&Instruction],
    layout: &'a StackLayout,
) -> Builder<'a> {
    let slots: Vec<Varnode> = layout
        .slots
        .values()
        .map(|&(offset, size)| Varnode::new(STACK_SPACE, stack_space_offset(offset), size))
        .collect();
    let cells = Cells::new(language, all, &slots);
    let stack_pointer = calls.stack_pointer.and_then(|sp| cells.cell(&sp));
    let mut builder = Builder {
        language,
        cells,
        calls,
        layout,
        ssa: Ssa {
            blocks: vec![SsaBlock::default(); blocks.len()],
            values: Vec::new(),
            calls: Vec::new(),
            returns: Vec::new(),
            stack_pointer,
        },
        stacks: HashMap::new(),
        log: Vec::new(),
        entry_values: BTreeMap::new(),
        accesses: Vec::new(),
        call_stacks: Vec::new(),
    };
    builder.run(blocks, graph);
    builder
}

struct Builder<'a> {
    language: &'a LanguageInfo,
    cells: Cells,
    calls: &'a CallModel,
    /// The stack slots of loads and stores, from the first pass.
    layout: &'a StackLayout,
    ssa: Ssa,
    /// The current value of each cell during renaming.
    stacks: HashMap<Cell, Vec<ValueId>>,
    /// The cells pushed during renaming, newest last, so that leaving a
    /// block can pop what the block pushed.
    log: Vec<Cell>,
    /// The value of each cell at the start of the function.
    entry_values: BTreeMap<Cell, ValueId>,
    /// The address operand and size of each load and store, by the address
    /// of its instruction and its index there, for the stack layout.
    accesses: Vec<((u64, usize), Operand, u32)>,
    /// The value of the stack pointer at each call.
    call_stacks: Vec<(u64, ValueId)>,
}

impl Builder<'_> {
    fn new_value(&mut self, cell: Cell, definition: Definition) -> ValueId {
        let id = ValueId(self.ssa.values.len() as u32);
        self.ssa.values.push(Value { cell, definition });
        id
    }

    /// Returns the current value of a cell.
    fn current(&mut self, cell: Cell) -> ValueId {
        if let Some(&id) = self.stacks.get(&cell).and_then(|stack| stack.last()) {
            return id;
        }
        if let Some(&id) = self.entry_values.get(&cell) {
            return id;
        }
        let id = self.new_value(cell, Definition::Entry);
        self.entry_values.insert(cell, id);
        id
    }

    fn push(&mut self, cell: Cell, id: ValueId) {
        self.stacks.entry(cell).or_default().push(id);
        self.log.push(cell);
    }

    fn run(&mut self, blocks: &[Vec<&Instruction>], graph: &Graph) {
        let dominators = Dominators::new(graph);

        // Cells that some block reads before writing need phi functions
        // where definitions meet. Others are local to a block.
        let mut defined_in: HashMap<Cell, BTreeSet<usize>> = HashMap::new();
        let mut live_across = BTreeSet::new();
        let mut read_cells: BTreeSet<Cell> = BTreeSet::new();
        for instruction in blocks.iter().flatten() {
            for (position, op) in instruction.ops.iter().enumerate() {
                read_cells.extend(self.op_cells(instruction.address, position, op).0);
            }
        }
        let clobbered: Vec<Cell> = read_cells
            .iter()
            .copied()
            .filter(|cell| !self.unaffected(cell))
            .collect();
        for (index, block) in blocks.iter().enumerate() {
            let mut written = BTreeSet::new();
            for instruction in block {
                for (position, op) in instruction.ops.iter().enumerate() {
                    let (reads, write) = self.op_cells(instruction.address, position, op);
                    for cell in reads {
                        if !written.contains(&cell) {
                            live_across.insert(cell);
                        }
                    }
                    if let Some(cell) = write {
                        written.insert(cell);
                        defined_in.entry(cell).or_default().insert(index);
                    }
                    if matches!(op.opcode, Opcode::Call | Opcode::CallInd) {
                        for &cell in &clobbered {
                            written.insert(cell);
                            defined_in.entry(cell).or_default().insert(index);
                        }
                        if let Some(sp) =
                            self.calls.stack_pointer.and_then(|sp| self.cells.cell(&sp))
                        {
                            written.insert(sp);
                            defined_in.entry(sp).or_default().insert(index);
                        }
                    }
                }
            }
        }

        // Place phi functions at the iterated dominance frontiers.
        let frontiers = dominators.frontiers(graph);
        let mut phi_cells: Vec<Vec<Cell>> = vec![Vec::new(); blocks.len()];
        for (&cell, sites) in &defined_in {
            if !live_across.contains(&cell) {
                continue;
            }
            let mut work: Vec<usize> = sites.iter().copied().collect();
            let mut placed = BTreeSet::new();
            while let Some(block) = work.pop() {
                for &frontier in &frontiers[block] {
                    if placed.insert(frontier) {
                        phi_cells[frontier].push(cell);
                        if !sites.contains(&frontier) {
                            work.push(frontier);
                        }
                    }
                }
            }
        }
        let mut phi_values: Vec<Vec<(Cell, ValueId)>> = vec![Vec::new(); blocks.len()];
        for (block, list) in phi_cells.iter_mut().enumerate() {
            list.sort();
            for &cell in list.iter() {
                let id = self.new_value(cell, Definition::Phi { block });
                phi_values[block].push((cell, id));
            }
        }
        // Phi inputs, filled in as predecessors are renamed.
        let mut phi_inputs: Vec<Vec<Vec<ValueId>>> = phi_values
            .iter()
            .enumerate()
            .map(|(block, phis)| {
                vec![Vec::with_capacity(graph.predecessors(block).len()); phis.len()]
            })
            .collect();

        // Rename along the dominator tree, iteratively. Each frame is a
        // block and whether control is leaving it.
        let children = dominators.children();
        let mut order = Vec::new();
        if !blocks.is_empty() {
            order.push((0usize, false));
        }
        let mut marks = vec![0usize; blocks.len()];
        let mut visited = vec![false; blocks.len()];
        while let Some((block, leaving)) = order.pop() {
            if leaving {
                while self.log.len() > marks[block] {
                    let cell = self.log.pop().expect("logged");
                    if let Some(stack) = self.stacks.get_mut(&cell) {
                        stack.pop();
                    }
                }
                continue;
            }
            visited[block] = true;
            marks[block] = self.log.len();
            for &(cell, id) in &phi_values[block] {
                self.push(cell, id);
            }
            self.rename_block(block, &blocks[block], &clobbered);
            for &successor in graph.successors(block) {
                let position = graph
                    .predecessors(successor)
                    .iter()
                    .position(|&p| p == block)
                    .expect("edge");
                let cells: Vec<Cell> = phi_values[successor]
                    .iter()
                    .map(|(cell, _)| *cell)
                    .collect();
                for (index, cell) in cells.into_iter().enumerate() {
                    let value = self.current(cell);
                    let inputs = &mut phi_inputs[successor][index];
                    if inputs.len() <= position {
                        inputs.resize(position + 1, ValueId(u32::MAX));
                    }
                    inputs[position] = value;
                }
            }
            order.push((block, true));
            for &child in children[block].iter().rev() {
                order.push((child, false));
            }
        }
        // Blocks that the entry doesn't reach see the entry values.
        for block in 0..blocks.len() {
            if !visited[block] {
                self.stacks.clear();
                self.log.clear();
                for &(cell, id) in &phi_values[block] {
                    self.push(cell, id);
                }
                self.rename_block(block, &blocks[block], &clobbered);
            }
        }
        self.stacks.clear();
        for (block, phis) in phi_values.into_iter().enumerate() {
            let predecessors = graph.predecessors(block).len();
            for ((cell, output), mut inputs) in
                phis.into_iter().zip(std::mem::take(&mut phi_inputs[block]))
            {
                inputs.resize(predecessors, ValueId(u32::MAX));
                // Predecessors that the entry doesn't reach give the entry
                // value.
                for input in &mut inputs {
                    if input.0 == u32::MAX {
                        *input = self.current(cell);
                    }
                }
                self.ssa.blocks[block].phis.push(Phi { output, inputs });
            }
        }
    }

    /// Returns true if calls preserve the cell.
    fn unaffected(&self, cell: &Cell) -> bool {
        if cell.space == STACK_SPACE {
            return !self.layout.escapes(cell);
        }
        if self
            .language
            .space(cell.space)
            .is_some_and(|space| space.kind == SpaceKind::Internal)
        {
            return true;
        }
        let stack = self
            .calls
            .stack_pointer
            .and_then(|sp| self.cells.cell(&sp))
            .is_some_and(|sp| sp == *cell);
        stack
            || self
                .calls
                .unaffected
                .iter()
                .filter_map(|varnode| self.cells.cell(varnode))
                .any(|kept| kept == *cell)
    }

    /// Emits an operation in a block and returns its index.
    fn emit(&mut self, block: usize, op: SsaOp) -> usize {
        let ops = &mut self.ssa.blocks[block].ops;
        ops.push(op);
        ops.len() - 1
    }

    /// Defines a new value for a cell with an operation.
    fn define(
        &mut self,
        block: usize,
        cell: Cell,
        address: u64,
        opcode: Opcode,
        inputs: Vec<Operand>,
    ) -> ValueId {
        let index = self.ssa.blocks[block].ops.len();
        let id = self.new_value(cell, Definition::Op { block, index });
        self.emit(
            block,
            SsaOp {
                address,
                opcode,
                output: Some(id),
                inputs,
            },
        );
        self.push(cell, id);
        id
    }

    /// Returns the operand for reading a varnode, emitting the operations
    /// that the read needs.
    fn read(&mut self, block: usize, address: u64, varnode: &Varnode) -> Operand {
        if self.language.is_constant(varnode) {
            return Operand::Constant {
                value: varnode.offset,
                size: varnode.size,
            };
        }
        if let Some(cell) = self.cells.cell(varnode) {
            let whole = self.current(cell);
            if cell.varnode() == *varnode {
                return Operand::Value { id: whole };
            }
            // A part of the cell.
            let part = Cell {
                space: varnode.space,
                offset: varnode.offset,
                size: varnode.size,
            };
            let index = self.ssa.blocks[block].ops.len();
            let id = self.new_value(part, Definition::Op { block, index });
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode: Opcode::SubPiece,
                    output: Some(id),
                    inputs: vec![
                        Operand::Value { id: whole },
                        Operand::Constant {
                            value: varnode.offset - cell.offset,
                            size: 4,
                        },
                    ],
                },
            );
            return Operand::Value { id };
        }
        // A fixed memory address: an explicit load into a temporary value.
        let part = Cell {
            space: varnode.space,
            offset: varnode.offset,
            size: varnode.size,
        };
        let index = self.ssa.blocks[block].ops.len();
        let id = self.new_value(part, Definition::Op { block, index });
        self.emit(
            block,
            SsaOp {
                address,
                opcode: Opcode::Load,
                output: Some(id),
                inputs: vec![
                    Operand::Constant {
                        value: u64::from(varnode.space.0),
                        size: 4,
                    },
                    Operand::Constant {
                        value: varnode.offset,
                        size: self.address_size(varnode.space),
                    },
                ],
            },
        );
        Operand::Value { id }
    }

    fn address_size(&self, space: SpaceId) -> u32 {
        self.language
            .space(space)
            .map_or(8, |space| space.address_size)
    }

    /// Returns the stack slot that a load or store accesses, if the first
    /// pass found one.
    fn slot(&self, address: u64, position: usize) -> Option<Varnode> {
        let &(offset, size) = self.layout.slots.get(&(address, position))?;
        Some(Varnode::new(STACK_SPACE, stack_space_offset(offset), size))
    }

    /// Returns the cells that an operation reads and the cell it writes,
    /// with loads and stores of stack slots as reads and writes of the
    /// slots.
    fn op_cells(
        &self,
        address: u64,
        position: usize,
        op: &crate::PcodeOp,
    ) -> (Vec<Cell>, Option<Cell>) {
        if let Some(slot) = self.slot(address, position) {
            let slot = self.cells.cell(&slot);
            return match op.opcode {
                Opcode::Load => (
                    slot.into_iter().collect(),
                    op.output
                        .as_ref()
                        .and_then(|output| self.cells.cell(output)),
                ),
                _ => (
                    op.inputs
                        .get(2)
                        .and_then(|input| self.cells.cell(input))
                        .into_iter()
                        .collect(),
                    slot,
                ),
            };
        }
        let mut reads: Vec<Cell> = op
            .inputs
            .iter()
            .filter_map(|input| self.cells.cell(input))
            .collect();
        // Returns read the return register, and calls read the argument
        // registers, without naming them.
        let implicit: &[Varnode] = match op.opcode {
            Opcode::Return => self.calls.return_register.as_slice(),
            Opcode::Call | Opcode::CallInd => &self.calls.argument_registers,
            _ => &[],
        };
        reads.extend(
            implicit
                .iter()
                .filter_map(|register| self.cells.cell(register)),
        );
        (
            reads,
            op.output
                .as_ref()
                .and_then(|output| self.cells.cell(output)),
        )
    }

    /// Returns the current value of a cell without creating an entry
    /// value for it.
    fn existing(&self, cell: Cell) -> Option<ValueId> {
        self.stacks
            .get(&cell)
            .and_then(|stack| stack.last())
            .or_else(|| self.entry_values.get(&cell))
            .copied()
    }

    /// Records the values that a call may use as arguments.
    fn record_call(&mut self, block: usize, address: u64) -> CallRecord {
        let registers = self
            .calls
            .argument_registers
            .iter()
            .filter_map(|register| {
                let cell = self.cells.cell(register)?;
                Some((*register, self.existing(cell)?))
            })
            .collect();
        let stack = self.layout.calls.get(&address).copied();
        let mut stack_slots = Vec::new();
        if let Some(stack) = stack
            && let Some(cells) = self.cells.cells.get(&STACK_SPACE)
        {
            let start = stack_space_offset(stack);
            let first = cells.partition_point(|cell| cell.offset < start);
            for cell in &cells[first..] {
                let relative = cell.offset.wrapping_sub(start);
                if relative >= ARGUMENT_WINDOW {
                    break;
                }
                if let Some(id) = self.existing(*cell) {
                    stack_slots.push((relative, cell.size, id));
                }
            }
        }
        CallRecord {
            address,
            block,
            index: self.ssa.blocks[block].ops.len(),
            stack,
            registers,
            stack_slots,
            result: None,
            tail: false,
        }
    }

    /// Renames the operations of one block.
    fn rename_block(&mut self, block: usize, instructions: &[&Instruction], clobbered: &[Cell]) {
        for instruction in instructions {
            let address = instruction.address;
            // A branch before the end of an instruction, as in CMOV or REP
            // MOVSB, makes the writes that it skips conditional. The values
            // at the branch, by cell, merge with the values where it lands.
            let mut skipped: Vec<(usize, Vec<(Cell, ValueId)>)> = Vec::new();
            for (position, op) in instruction.ops.iter().enumerate() {
                while let Some(index) = skipped.iter().position(|(end, _)| *end == position) {
                    let (_, before) = skipped.swap_remove(index);
                    self.merge(block, address, before);
                }
                if matches!(op.opcode, Opcode::Branch | Opcode::CBranch)
                    && position + 1 < instruction.ops.len()
                {
                    let end = self.skipped_until(instruction, position);
                    let mut later = BTreeSet::new();
                    let ops = instruction.ops.iter().enumerate().take(end);
                    for (index, after) in ops.skip(position + 1) {
                        if let (_, Some(cell)) = self.op_cells(address, index, after) {
                            later.insert(cell);
                        }
                    }
                    let before = later
                        .into_iter()
                        .map(|cell| (cell, self.current(cell)))
                        .collect();
                    skipped.push((end, before));
                }
                if let Some(slot) = self.slot(address, position) {
                    if op.opcode == Opcode::Load {
                        let value = self.read(block, address, &slot);
                        self.write(
                            block,
                            address,
                            Opcode::Copy,
                            op.output.as_ref(),
                            vec![value],
                        );
                    } else if let Some(input) = op.inputs.get(2) {
                        let value = self.read(block, address, input);
                        self.write(block, address, Opcode::Copy, Some(&slot), vec![value]);
                    }
                    continue;
                }
                let mut record = None;
                let tail = matches!(
                    op.opcode,
                    Opcode::Branch | Opcode::CBranch | Opcode::BranchInd
                ) && self.calls.tail_calls.contains(&address);
                if matches!(op.opcode, Opcode::Call | Opcode::CallInd) || tail {
                    if let Some(sp) = self.calls.stack_pointer.and_then(|sp| self.cells.cell(&sp)) {
                        let current = self.current(sp);
                        self.call_stacks.push((address, current));
                    }
                    record = Some(self.record_call(block, address));
                }
                if op.opcode == Opcode::Return {
                    let value = self
                        .calls
                        .return_register
                        .and_then(|register| self.cells.cell(&register))
                        .and_then(|cell| self.existing(cell));
                    self.ssa.returns.push(ReturnRecord {
                        address,
                        block,
                        value,
                    });
                }
                let inputs: Vec<Operand> = op
                    .inputs
                    .iter()
                    .enumerate()
                    .map(|(position, input)| {
                        // Branch targets and the space of loads and stores
                        // are constants, not reads.
                        let target = position == 0
                            && matches!(op.opcode, Opcode::Branch | Opcode::CBranch | Opcode::Call);
                        if target {
                            Operand::Constant {
                                value: input.offset,
                                size: input.size,
                            }
                        } else {
                            self.read(block, address, input)
                        }
                    })
                    .collect();
                if matches!(op.opcode, Opcode::Load | Opcode::Store) && inputs.len() >= 2 {
                    let size = match op.opcode {
                        Opcode::Load => op.output.map_or(0, |output| output.size),
                        _ => op.inputs.get(2).map_or(0, |value| value.size),
                    };
                    self.accesses.push(((address, position), inputs[1], size));
                }
                if let Some(record) = &mut record {
                    record.index = self.ssa.blocks[block].ops.len();
                }
                self.write(block, address, op.opcode, op.output.as_ref(), inputs);
                if matches!(op.opcode, Opcode::Call | Opcode::CallInd) {
                    self.call_effects(block, address, clobbered);
                } else if op.opcode == Opcode::CallOther && self.is_system_call(op) {
                    // Sleigh describes system calls as operations without
                    // outputs, but the kernel returns a result in a
                    // register and may change others, as a call does.
                    for &cell in clobbered {
                        let old = self.current(cell);
                        self.define(
                            block,
                            cell,
                            address,
                            Opcode::Indirect,
                            vec![Operand::Value { id: old }],
                        );
                    }
                }
                if let Some(mut record) = record {
                    if tail {
                        record.tail = true;
                    } else {
                        record.result = self
                            .calls
                            .return_register
                            .and_then(|register| self.cells.cell(&register))
                            .and_then(|cell| self.existing(cell));
                    }
                    self.ssa.calls.push(record);
                }
            }
            for (_, before) in skipped {
                self.merge(block, address, before);
            }
        }
    }

    /// Returns the index of the operation where the branch at `position`
    /// joins the operations that it skips, as in the ARM64 CSEL, which
    /// writes its result after choosing it. A branch that leaves the
    /// instruction or goes back skips everything after it.
    fn skipped_until(&self, instruction: &Instruction, position: usize) -> usize {
        let ops = &instruction.ops;
        ops[position]
            .inputs
            .first()
            .filter(|target| self.language.is_constant(target))
            .and_then(|target| usize::try_from(position as i64 + relative_offset(target)).ok())
            .filter(|&target| target > position)
            .map_or(ops.len(), |target| target.min(ops.len()))
    }

    /// Merges the values that cells had before a conditional part of an
    /// instruction with the values that they have after it.
    fn merge(&mut self, block: usize, address: u64, conditional: Vec<(Cell, ValueId)>) {
        for (cell, before) in conditional {
            let after = self.current(cell);
            if after != before {
                self.define(
                    block,
                    cell,
                    address,
                    Opcode::MultiEqual,
                    vec![Operand::Value { id: before }, Operand::Value { id: after }],
                );
            }
        }
    }

    /// Emits an operation that writes `output`.
    fn write(
        &mut self,
        block: usize,
        address: u64,
        opcode: Opcode,
        output: Option<&Varnode>,
        inputs: Vec<Operand>,
    ) {
        let Some(output) = output else {
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode,
                    output: None,
                    inputs,
                },
            );
            return;
        };
        let Some(cell) = self.cells.cell(output) else {
            // A write to a fixed memory address: compute the value into a
            // temporary, then store it.
            let part = Cell {
                space: output.space,
                offset: output.offset,
                size: output.size,
            };
            let index = self.ssa.blocks[block].ops.len();
            let id = self.new_value(part, Definition::Op { block, index });
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode,
                    output: Some(id),
                    inputs,
                },
            );
            let address_size = self.address_size(output.space);
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode: Opcode::Store,
                    output: None,
                    inputs: vec![
                        Operand::Constant {
                            value: u64::from(output.space.0),
                            size: 4,
                        },
                        Operand::Constant {
                            value: output.offset,
                            size: address_size,
                        },
                        Operand::Value { id },
                    ],
                },
            );
            return;
        };
        if cell.varnode() == *output {
            self.define(block, cell, address, opcode, inputs);
            return;
        }
        // A write to part of a cell computes the part, then inserts it.
        let part = Cell {
            space: output.space,
            offset: output.offset,
            size: output.size,
        };
        let index = self.ssa.blocks[block].ops.len();
        let part_id = self.new_value(part, Definition::Op { block, index });
        self.emit(
            block,
            SsaOp {
                address,
                opcode,
                output: Some(part_id),
                inputs,
            },
        );
        let old = self.current(cell);
        self.define(
            block,
            cell,
            address,
            Opcode::Insert,
            vec![
                Operand::Value { id: old },
                Operand::Value { id: part_id },
                Operand::Constant {
                    value: output.offset - cell.offset,
                    size: 4,
                },
            ],
        );
    }

    /// Defines the values that a call may change.
    /// Returns true if an operation without semantics is a system call.
    fn is_system_call(&self, op: &crate::PcodeOp) -> bool {
        op.inputs
            .first()
            .and_then(|index| self.language.user_ops.get(index.offset as usize))
            .is_some_and(|name| {
                matches!(
                    name.as_str(),
                    "syscall" | "swi" | "sysenter" | "CallSupervisor"
                )
            })
    }

    fn call_effects(&mut self, block: usize, address: u64, clobbered: &[Cell]) {
        for &cell in clobbered {
            let old = self.current(cell);
            self.define(
                block,
                cell,
                address,
                Opcode::Indirect,
                vec![Operand::Value { id: old }],
            );
        }
        let Some(sp) = self.calls.stack_pointer else {
            return;
        };
        let Some(cell) = self.cells.cell(&sp) else {
            return;
        };
        let old = self.current(cell);
        let change = self
            .calls
            .stack_changes
            .get(&address)
            .copied()
            .or(self.calls.stack_change);
        match change {
            Some(change) => {
                self.define(
                    block,
                    cell,
                    address,
                    Opcode::IntAdd,
                    vec![
                        Operand::Value { id: old },
                        Operand::Constant {
                            value: change,
                            size: cell.size,
                        },
                    ],
                );
            }
            None => {
                self.define(
                    block,
                    cell,
                    address,
                    Opcode::Indirect,
                    vec![Operand::Value { id: old }],
                );
            }
        }
    }
}
