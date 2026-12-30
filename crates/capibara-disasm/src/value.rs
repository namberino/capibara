//! Symbolic evaluation of short instruction paths.
//!
//! Code recovery needs to know where indirect jumps and calls go: through
//! a jump table, through an import address table slot, or to a constant
//! address. This module runs the p-code of a path of instructions with
//! symbolic values, which gives the target as an expression over the
//! values that registers and memory held at the start of the path. The
//! expression can then be evaluated with concrete values for those inputs.
//!
//! Values are at most 8 bytes. Anything larger, such as vector registers,
//! is unknown. This is a deliberately small value analysis; the abstract
//! interpreter in capibara-interp generalizes it.

use std::collections::HashMap;
use std::rc::Rc;

use capibara_ir::{LanguageInfo, Opcode, PcodeOp, SpaceId, SpaceKind, Varnode};

/// A symbolic value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Expr {
    /// A constant of the given size in bytes.
    Const(u64, u8),
    /// The value of an input at the start of the path.
    Input(u32, u8),
    /// The value in memory at an address.
    Load(Rc<Expr>, u8),
    /// An operation on other values, with the size of its result.
    Op(Opcode, Vec<Rc<Expr>>, u8),
    /// A value that the evaluator can't describe.
    Unknown,
}

impl Expr {
    /// Returns the size in bytes, or zero for unknown values.
    pub(crate) fn size(&self) -> u8 {
        match self {
            Expr::Const(_, size) | Expr::Input(_, size) | Expr::Load(_, size) => *size,
            Expr::Op(_, _, size) => *size,
            Expr::Unknown => 0,
        }
    }

    /// Returns the constant value, if the expression is a constant.
    pub(crate) fn constant(&self) -> Option<u64> {
        match self {
            Expr::Const(value, _) => Some(*value),
            _ => None,
        }
    }

    /// Returns the number of nodes in the expression as a tree, counting a
    /// shared subexpression once for each use, or `limit + 1` if that is
    /// more than `limit`. Walks stop early, so this takes at most `limit`
    /// steps.
    pub(crate) fn tree_size(&self, limit: usize) -> usize {
        fn walk(expr: &Expr, budget: &mut usize) -> bool {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            match expr {
                Expr::Load(address, _) => walk(address, budget),
                Expr::Op(_, inputs, _) => inputs.iter().all(|input| walk(input, budget)),
                _ => true,
            }
        }
        let mut budget = limit;
        if walk(self, &mut budget) {
            limit - budget
        } else {
            limit + 1
        }
    }

    /// Returns true if the expression contains an unknown value.
    pub(crate) fn has_unknown(&self) -> bool {
        match self {
            Expr::Unknown => true,
            Expr::Const(..) | Expr::Input(..) => false,
            Expr::Load(address, _) => address.has_unknown(),
            Expr::Op(_, inputs, _) => inputs.iter().any(|input| input.has_unknown()),
        }
    }

    /// Returns true if the expression reads memory.
    pub(crate) fn loads_memory(&self) -> bool {
        match self {
            Expr::Load(..) => true,
            Expr::Const(..) | Expr::Input(..) | Expr::Unknown => false,
            Expr::Op(_, operands, _) => operands.iter().any(|operand| operand.loads_memory()),
        }
    }

    /// Adds the inputs that the expression depends on to `inputs`.
    pub(crate) fn inputs(&self, inputs: &mut Vec<u32>) {
        match self {
            Expr::Input(id, _) => {
                if !inputs.contains(id) {
                    inputs.push(*id);
                }
            }
            Expr::Const(..) | Expr::Unknown => {}
            Expr::Load(address, _) => address.inputs(inputs),
            Expr::Op(_, operands, _) => operands.iter().for_each(|operand| operand.inputs(inputs)),
        }
    }

    /// Returns the expression with every occurrence of `from` replaced by
    /// `to`.
    pub(crate) fn replace(self: &Rc<Expr>, from: &Expr, to: &Rc<Expr>) -> Rc<Expr> {
        if **self == *from {
            return to.clone();
        }
        match &**self {
            Expr::Load(address, size) => Rc::new(Expr::Load(address.replace(from, to), *size)),
            Expr::Op(opcode, operands, size) => Rc::new(Expr::Op(
                *opcode,
                operands
                    .iter()
                    .map(|operand| operand.replace(from, to))
                    .collect(),
                *size,
            )),
            _ => self.clone(),
        }
    }

    /// Returns true if the expression loads from an address that depends
    /// on input `id`.
    pub(crate) fn loads_through(&self, id: u32) -> bool {
        match self {
            Expr::Load(address, _) => {
                let mut inputs = Vec::new();
                address.inputs(&mut inputs);
                inputs.contains(&id) || address.loads_through(id)
            }
            Expr::Op(_, operands, _) => operands.iter().any(|operand| operand.loads_through(id)),
            _ => false,
        }
    }

    /// Returns the expression with input `id` replaced by `to`.
    pub(crate) fn replace_input(self: &Rc<Expr>, id: u32, to: &Rc<Expr>) -> Rc<Expr> {
        match &**self {
            Expr::Input(input, size) if *input == id => {
                // Keep the size of the input that is replaced.
                match **to {
                    Expr::Input(new, _) => Rc::new(Expr::Input(new, *size)),
                    _ => to.clone(),
                }
            }
            Expr::Load(address, size) => Rc::new(Expr::Load(address.replace_input(id, to), *size)),
            Expr::Op(opcode, operands, size) => Rc::new(Expr::Op(
                *opcode,
                operands
                    .iter()
                    .map(|operand| operand.replace_input(id, to))
                    .collect(),
                *size,
            )),
            _ => self.clone(),
        }
    }

    /// Adds the loads whose address depends on an input to `loads`, inner
    /// loads first.
    pub(crate) fn symbolic_loads(self: &Rc<Expr>, loads: &mut Vec<Rc<Expr>>) {
        match &**self {
            Expr::Load(address, _) => {
                address.symbolic_loads(loads);
                let mut inputs = Vec::new();
                address.inputs(&mut inputs);
                if !inputs.is_empty() && !loads.contains(self) {
                    loads.push(self.clone());
                }
            }
            Expr::Op(_, operands, _) => operands
                .iter()
                .for_each(|operand| operand.symbolic_loads(loads)),
            _ => {}
        }
    }

    /// Evaluates the expression. `input` gives the values of inputs and
    /// `load` reads memory; either can fail, which fails the evaluation.
    pub(crate) fn eval(
        &self,
        input: &dyn Fn(u32) -> Option<u64>,
        load: &dyn Fn(u64, u8) -> Option<u64>,
    ) -> Option<u64> {
        match self {
            Expr::Const(value, _) => Some(*value),
            Expr::Input(id, size) => input(*id).map(|value| value & mask(*size)),
            Expr::Load(address, size) => {
                let address = address.eval(input, load)?;
                load(address, *size).map(|value| value & mask(*size))
            }
            Expr::Op(opcode, operands, size) => {
                let mut values = [0u64; 3];
                let mut sizes = [0u8; 3];
                if operands.len() > 3 {
                    return None;
                }
                for (index, operand) in operands.iter().enumerate() {
                    values[index] = operand.eval(input, load)?;
                    sizes[index] = operand.size();
                }
                apply(
                    *opcode,
                    &values[..operands.len()],
                    &sizes[..operands.len()],
                    *size,
                )
            }
            Expr::Unknown => None,
        }
    }
}

/// Returns a mask of the low `size` bytes.
pub(crate) fn mask(size: u8) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (u32::from(size) * 8)) - 1
    }
}

/// Sign-extends a value of `size` bytes to 64 bits.
fn sign_extend(value: u64, size: u8) -> u64 {
    if size == 0 || size >= 8 {
        return value;
    }
    let shift = 64 - u32::from(size) * 8;
    (((value << shift) as i64) >> shift) as u64
}

/// Applies an operation to concrete values. Returns `None` for operations
/// that the evaluator doesn't model and for division by zero.
pub(crate) fn apply(opcode: Opcode, values: &[u64], sizes: &[u8], size: u8) -> Option<u64> {
    let m = mask(size);
    let a = values.first().copied().unwrap_or(0);
    let b = values.get(1).copied().unwrap_or(0);
    let sa = sizes.first().copied().unwrap_or(size);
    let bool_of = |value: bool| u64::from(value);
    let result = match opcode {
        Opcode::Copy => a,
        Opcode::IntAdd => a.wrapping_add(b),
        Opcode::IntSub => a.wrapping_sub(b),
        Opcode::IntMult => a.wrapping_mul(b),
        Opcode::IntDiv => a.checked_div(b)?,
        Opcode::IntRem => a.checked_rem(b)?,
        Opcode::IntSDiv => {
            let (x, y) = (sign_extend(a, sa) as i64, sign_extend(b, sa) as i64);
            x.checked_div(y)? as u64
        }
        Opcode::IntSRem => {
            let (x, y) = (sign_extend(a, sa) as i64, sign_extend(b, sa) as i64);
            x.checked_rem(y)? as u64
        }
        Opcode::IntAnd => a & b,
        Opcode::IntOr => a | b,
        Opcode::IntXor => a ^ b,
        Opcode::IntNegate => !a,
        Opcode::Int2Comp => a.wrapping_neg(),
        Opcode::IntLeft => {
            if b >= u64::from(size) * 8 {
                0
            } else {
                a << b
            }
        }
        Opcode::IntRight => {
            if b >= 64 {
                0
            } else {
                (a & mask(sa)) >> b
            }
        }
        Opcode::IntSRight => {
            let shift = b.min(63);
            ((sign_extend(a, sa) as i64) >> shift) as u64
        }
        Opcode::IntZext => a & mask(sa),
        Opcode::IntSext => sign_extend(a, sa),
        Opcode::IntEqual => bool_of(a & mask(sa) == b & mask(sa)),
        Opcode::IntNotEqual => bool_of(a & mask(sa) != b & mask(sa)),
        Opcode::IntLess => bool_of(a & mask(sa) < b & mask(sa)),
        Opcode::IntLessEqual => bool_of(a & mask(sa) <= b & mask(sa)),
        Opcode::IntSLess => bool_of((sign_extend(a, sa) as i64) < (sign_extend(b, sa) as i64)),
        Opcode::IntSLessEqual => {
            bool_of((sign_extend(a, sa) as i64) <= (sign_extend(b, sa) as i64))
        }
        Opcode::IntCarry => {
            let (x, y) = (a & mask(sa), b & mask(sa));
            bool_of(x.wrapping_add(y) & mask(sa) < x)
        }
        Opcode::IntSCarry => {
            let (x, y) = (sign_extend(a, sa) as i128, sign_extend(b, sa) as i128);
            let sum = x + y;
            let bits = u32::from(sa) * 8;
            let (low, high) = (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1);
            bool_of(sum < low || sum > high)
        }
        Opcode::IntSBorrow => {
            let (x, y) = (sign_extend(a, sa) as i128, sign_extend(b, sa) as i128);
            let difference = x - y;
            let bits = u32::from(sa) * 8;
            let (low, high) = (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1);
            bool_of(difference < low || difference > high)
        }
        Opcode::BoolNegate => bool_of(a & 1 == 0),
        Opcode::BoolAnd => a & b & 1,
        Opcode::BoolOr => (a | b) & 1,
        Opcode::BoolXor => (a ^ b) & 1,
        Opcode::PopCount => u64::from((a & mask(sa)).count_ones()),
        Opcode::LzCount => {
            let bits = u32::from(sa) * 8;
            u64::from((a & mask(sa)).leading_zeros() - (64 - bits))
        }
        Opcode::SubPiece => {
            if b >= 8 {
                0
            } else {
                (a & mask(sa)) >> (b * 8)
            }
        }
        Opcode::Piece => {
            let low_size = sizes.get(1).copied().unwrap_or(0);
            if u32::from(low_size) >= 8 {
                b
            } else {
                (a << (u32::from(low_size) * 8)) | (b & mask(low_size))
            }
        }
        _ => return None,
    };
    Some(result & m)
}

/// Where an input comes from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum InputSource {
    /// A register by space, offset, and size, at the start of the path
    /// (epoch 0) or after the given number of calls on the path changed it.
    Register(SpaceId, u64, u32, u32),
}

/// A conditional branch on the path, and which way the path goes.
#[derive(Clone, Debug)]
pub(crate) struct Guard {
    /// The branch condition.
    pub(crate) condition: Rc<Expr>,
    /// True if the path follows the branch, false if it falls through.
    pub(crate) taken: bool,
}

/// The registers that a call leaves unchanged, by location.
#[derive(Clone, Debug, Default)]
pub(crate) struct CallEffects {
    pub(crate) unaffected: Vec<Varnode>,
}

/// Runs p-code with symbolic values.
#[derive(Clone)]
pub(crate) struct Evaluator<'a> {
    language: &'a LanguageInfo,
    register_space: Option<SpaceId>,
    /// The value of each byte of each register or temporary that the path
    /// wrote: the expression and the index of the byte within it.
    bytes: HashMap<(SpaceId, u64), (Rc<Expr>, u8)>,
    /// Stores on the path, newest last.
    stores: Vec<(Rc<Expr>, u8, Rc<Expr>)>,
    /// The number of calls on the path so far. Registers that a call
    /// changes become new inputs of the next epoch.
    epoch: u32,
    effects: CallEffects,
    /// The inputs, indexed by identifier.
    pub(crate) inputs: Vec<InputSource>,
    /// One shared expression for each input, so that bytes of the same
    /// input can be recognized by pointer.
    input_exprs: Vec<Rc<Expr>>,
    /// The conditional branches on the path.
    pub(crate) guards: Vec<Guard>,
    /// The largest register that contains each register byte.
    bases: &'a RegisterBases,
}

/// The largest register that contains each byte of the register space, for
/// registers of at most 8 bytes. Bytes of larger registers, such as vector
/// registers, aren't in the map.
#[derive(Debug, Default)]
pub(crate) struct RegisterBases(HashMap<u64, (u64, u32)>);

impl RegisterBases {
    pub(crate) fn new(language: &LanguageInfo) -> RegisterBases {
        let mut registers: Vec<&Varnode> = language
            .registers
            .all()
            .iter()
            .map(|register| &register.varnode)
            .collect();
        registers.sort_by_key(|varnode| std::cmp::Reverse(varnode.size));
        let mut largest: HashMap<u64, (u64, u32)> = HashMap::new();
        for varnode in registers {
            for byte in 0..u64::from(varnode.size) {
                largest
                    .entry(varnode.offset.wrapping_add(byte))
                    .or_insert((varnode.offset, varnode.size));
            }
        }
        largest.retain(|_, (_, size)| *size <= 8);
        RegisterBases(largest)
    }

    /// Returns the whole pointer-sized register that a varnode is part of,
    /// or `None` for flags, the program counter, and everything else.
    pub(crate) fn general(&self, language: &LanguageInfo, varnode: &Varnode) -> Option<Varnode> {
        let space = language.space_by_name("register")?.id;
        let &(offset, size) = self.0.get(&varnode.offset)?;
        let whole = Varnode::new(space, offset, size);
        let counter = language.registers.by_name(&language.program_counter)?;
        (varnode.space == space && size == 8 && counter.varnode != whole).then_some(whole)
    }
}

impl<'a> Evaluator<'a> {
    pub(crate) fn new(
        language: &'a LanguageInfo,
        bases: &'a RegisterBases,
        effects: CallEffects,
    ) -> Evaluator<'a> {
        Evaluator {
            language,
            register_space: language.space_by_name("register").map(|space| space.id),
            bytes: HashMap::new(),
            stores: Vec::new(),
            epoch: 0,
            effects,
            inputs: Vec::new(),
            input_exprs: Vec::new(),
            guards: Vec::new(),
            bases,
        }
    }

    /// Returns the identifier of an input, adding it if it is new.
    fn input(&mut self, source: InputSource, size: u8) -> Rc<Expr> {
        match self.inputs.iter().position(|known| *known == source) {
            Some(id) => self.input_exprs[id].clone(),
            None => {
                self.inputs.push(source);
                let expr = Rc::new(Expr::Input((self.inputs.len() - 1) as u32, size));
                self.input_exprs.push(expr.clone());
                expr
            }
        }
    }

    /// Returns the largest register that contains the register byte at
    /// `offset`, if it is at most 8 bytes.
    fn base_register(&self, offset: u64) -> Option<(u64, u32)> {
        self.bases.0.get(&offset).copied()
    }

    /// Returns true if a call leaves the register byte at `offset` alone.
    fn unaffected(&self, offset: u64) -> bool {
        self.effects.unaffected.iter().any(|varnode| {
            varnode.offset <= offset && offset - varnode.offset < u64::from(varnode.size)
        })
    }

    /// Returns the value of one byte that the path hasn't written.
    fn initial_byte(&mut self, space: SpaceId, offset: u64) -> (Rc<Expr>, u8) {
        if Some(space) != self.register_space {
            return (Rc::new(Expr::Unknown), 0);
        }
        let epoch = if self.unaffected(offset) {
            0
        } else {
            self.epoch
        };
        match self.base_register(offset) {
            Some((base, size)) => {
                let input = self.input(InputSource::Register(space, base, size, epoch), size as u8);
                (input, (offset - base) as u8)
            }
            None => (Rc::new(Expr::Unknown), 0),
        }
    }

    /// Reads a varnode.
    pub(crate) fn read(&mut self, varnode: &Varnode) -> Rc<Expr> {
        let Some(space) = self.language.space(varnode.space) else {
            return Rc::new(Expr::Unknown);
        };
        if varnode.size == 0 || varnode.size > 8 {
            return Rc::new(Expr::Unknown);
        }
        let size = varnode.size as u8;
        match space.kind {
            SpaceKind::Constant => Rc::new(Expr::Const(varnode.offset & mask(size), size)),
            SpaceKind::Processor if Some(space.id) != self.register_space => {
                // A memory operand at a fixed address.
                let address = Rc::new(Expr::Const(varnode.offset, space.address_size as u8));
                self.load(address, size)
            }
            SpaceKind::Processor | SpaceKind::Internal => {
                let mut pieces: Vec<(Rc<Expr>, u8, u8)> = Vec::new();
                for index in 0..u64::from(varnode.size) {
                    let offset = varnode.offset.wrapping_add(index);
                    let (expr, byte) = match self.bytes.get(&(space.id, offset)) {
                        Some((expr, byte)) => (expr.clone(), *byte),
                        None => self.initial_byte(space.id, offset),
                    };
                    match pieces.last_mut() {
                        Some((last, start, count))
                            if Rc::ptr_eq(last, &expr) && *start + *count == byte =>
                        {
                            *count += 1
                        }
                        _ => pieces.push((expr, byte, 1)),
                    }
                }
                // Little-endian: the first piece holds the least significant
                // bytes.
                let mut result: Option<Rc<Expr>> = None;
                for (expr, start, count) in pieces {
                    let part = subpiece(expr, start, count);
                    result = Some(match result {
                        None => part,
                        Some(low) => {
                            let size = low.size() + count;
                            op(Opcode::Piece, vec![part, low], size)
                        }
                    });
                }
                result.unwrap_or_else(|| Rc::new(Expr::Unknown))
            }
            _ => Rc::new(Expr::Unknown),
        }
    }

    /// Writes a varnode.
    fn write(&mut self, varnode: &Varnode, value: Rc<Expr>) {
        let Some(space) = self.language.space(varnode.space) else {
            return;
        };
        if space.kind == SpaceKind::Processor && Some(space.id) != self.register_space {
            let address = Rc::new(Expr::Const(varnode.offset, space.address_size as u8));
            self.store(address, varnode.size.min(255) as u8, value);
            return;
        }
        let value = if varnode.size > 8 || value.size() as u32 != varnode.size {
            Rc::new(Expr::Unknown)
        } else {
            value
        };
        for index in 0..u64::from(varnode.size) {
            let offset = varnode.offset.wrapping_add(index);
            self.bytes
                .insert((space.id, offset), (value.clone(), index.min(255) as u8));
        }
    }

    fn load(&mut self, address: Rc<Expr>, size: u8) -> Rc<Expr> {
        if address.has_unknown() {
            return Rc::new(Expr::Unknown);
        }
        if let Some((_, _, value)) = self
            .stores
            .iter()
            .rev()
            .find(|(stored, stored_size, _)| *stored == address && *stored_size == size)
        {
            return value.clone();
        }
        // Loads stay loads: fixed addresses read the file's data when
        // evaluated, and computed addresses can become concrete once an
        // input has a value.
        if address.tree_size(MAX_TREE_SIZE) >= MAX_TREE_SIZE {
            return Rc::new(Expr::Unknown);
        }
        Rc::new(Expr::Load(address, size))
    }

    fn store(&mut self, address: Rc<Expr>, size: u8, value: Rc<Expr>) {
        if address.has_unknown() {
            // A store to an unknown address could change anything in memory.
            self.stores.clear();
            return;
        }
        self.stores.retain(|(stored, _, _)| *stored != address);
        let value = if value.size() == size {
            value
        } else {
            Rc::new(Expr::Unknown)
        };
        self.stores.push((address, size, value));
    }

    /// Makes everything that a call can change unknown.
    pub(crate) fn clobber(&mut self) {
        let register_space = self.register_space;
        let unaffected = self.effects.unaffected.clone();
        self.bytes.retain(|(space, offset), _| {
            Some(*space) != register_space
                || unaffected.iter().any(|varnode| {
                    varnode.offset <= *offset && *offset - varnode.offset < u64::from(varnode.size)
                })
        });
        self.stores.clear();
        self.epoch += 1;
    }

    /// Gives a register a new, unknown value that stays the same until the
    /// path writes it, such as the stack pointer after a call that removes
    /// an unknown number of bytes from the stack.
    pub(crate) fn renew(&mut self, varnode: &Varnode) {
        if varnode.size == 0 || varnode.size > 8 {
            return;
        }
        let source = InputSource::Register(varnode.space, varnode.offset, varnode.size, self.epoch);
        let input = self.input(source, varnode.size as u8);
        self.write(varnode, input);
    }

    /// Sets a register to a value, for calls whose effect is known.
    pub(crate) fn set(&mut self, varnode: &Varnode, value: Rc<Expr>) {
        self.write(varnode, value);
    }

    /// Runs the operations of one instruction, up to but not including the
    /// first operation that leaves the instruction. Returns that operation.
    ///
    /// Instructions that branch within their own p-code, such as string
    /// instructions with a repeat prefix, can't run in a straight line.
    /// Everything they write becomes unknown.
    pub(crate) fn run<'op>(
        &mut self,
        ops: &'op [PcodeOp],
        address: u64,
        length: u8,
    ) -> Option<&'op PcodeOp> {
        let next = address.wrapping_add(u64::from(length));
        let loops = ops.iter().any(|op| {
            matches!(op.opcode, Opcode::Branch | Opcode::CBranch)
                && op.inputs.first().is_some_and(|target| {
                    self.language.is_constant(target)
                        || target.offset == address
                        || target.offset == next
                })
        });
        if loops {
            for op in ops {
                if let Some(output) = &op.output {
                    self.write(output, Rc::new(Expr::Unknown));
                }
                if op.opcode == Opcode::Store {
                    self.stores.clear();
                }
            }
            return None;
        }
        for op in ops {
            if self.language.leaves_instruction(op) {
                return Some(op);
            }
            self.step(op);
        }
        None
    }

    /// Runs one operation that stays within the instruction.
    fn step(&mut self, op: &PcodeOp) {
        let Some(output) = &op.output else {
            if op.opcode == Opcode::Store && op.inputs.len() == 3 {
                let address = self.read(&op.inputs[1]);
                let value = self.read(&op.inputs[2]);
                self.store(address, op.inputs[2].size.min(255) as u8, value);
            }
            return;
        };
        let size = output.size.min(255) as u8;
        let value = match op.opcode {
            Opcode::Load if op.inputs.len() == 2 => {
                let address = self.read(&op.inputs[1]);
                self.load(address, size)
            }
            Opcode::Copy => self.read(&op.inputs[0]),
            Opcode::SubPiece if op.inputs.len() == 2 => {
                let value = self.read(&op.inputs[0]);
                let offset = op.inputs[1].offset.min(255) as u8;
                subpiece(value, offset, size)
            }
            opcode if is_modeled(opcode) && size <= 8 => {
                let inputs: Vec<Rc<Expr>> =
                    op.inputs.iter().map(|input| self.read(input)).collect();
                op_folded(opcode, inputs, size)
            }
            _ => Rc::new(Expr::Unknown),
        };
        self.write(output, value);
    }
}

/// Returns true if [`apply`] models the operation.
fn is_modeled(opcode: Opcode) -> bool {
    apply(opcode, &[1, 1], &[1, 1], 1).is_some()
        || matches!(
            opcode,
            Opcode::IntDiv | Opcode::IntRem | Opcode::IntSDiv | Opcode::IntSRem
        )
}

/// Builds an operation node.
fn op(opcode: Opcode, inputs: Vec<Rc<Expr>>, size: u8) -> Rc<Expr> {
    op_folded(opcode, inputs, size)
}

/// Builds an operation node, folding constants and unknown values.
fn op_folded(opcode: Opcode, inputs: Vec<Rc<Expr>>, size: u8) -> Rc<Expr> {
    if size == 0 || size > 8 || inputs.iter().any(|input| matches!(**input, Expr::Unknown)) {
        return Rc::new(Expr::Unknown);
    }
    if inputs.iter().all(|input| input.constant().is_some()) && inputs.len() <= 3 {
        let values: Vec<u64> = inputs
            .iter()
            .map(|input| input.constant().unwrap())
            .collect();
        let sizes: Vec<u8> = inputs.iter().map(|input| input.size()).collect();
        if let Some(value) = apply(opcode, &values, &sizes, size) {
            return Rc::new(Expr::Const(value, size));
        }
    }
    if opcode == Opcode::Copy && inputs.len() == 1 {
        return inputs[0].clone();
    }
    // The idioms that clear a register: x ^ x and x - x.
    if matches!(opcode, Opcode::IntXor | Opcode::IntSub)
        && inputs.len() == 2
        && inputs[0] == inputs[1]
    {
        return Rc::new(Expr::Const(0, size));
    }
    let mut total = 1;
    for input in &inputs {
        total += input.tree_size(MAX_TREE_SIZE);
        if total > MAX_TREE_SIZE {
            return Rc::new(Expr::Unknown);
        }
    }
    Rc::new(Expr::Op(opcode, inputs, size))
}

/// The most nodes that an expression may have as a tree. Expressions share
/// subexpressions, so code such as a run of `add eax, eax` doubles the tree
/// with each instruction, and every walk over the tree would take
/// exponential time. Larger expressions become unknown; jump table
/// addresses take a few dozen nodes.
const MAX_TREE_SIZE: usize = 128;

/// Returns `count` bytes of `value` starting at byte `start`.
fn subpiece(value: Rc<Expr>, start: u8, count: u8) -> Rc<Expr> {
    if matches!(*value, Expr::Unknown) || count == 0 || count > 8 {
        return Rc::new(Expr::Unknown);
    }
    if start == 0 && count == value.size() {
        return value;
    }
    match &*value {
        // The low bytes of a zero or sign extension come from the value
        // that it extends.
        Expr::Op(Opcode::IntZext | Opcode::IntSext, inputs, _)
            if start == 0 && count <= inputs[0].size() =>
        {
            return subpiece(inputs[0].clone(), 0, count);
        }
        // A piece puts its second input in the low bytes and its first input
        // above them.
        Expr::Op(Opcode::Piece, inputs, _) if inputs.len() == 2 => {
            let low = inputs[1].size();
            if start + count <= low {
                return subpiece(inputs[1].clone(), start, count);
            }
            if start >= low {
                return subpiece(inputs[0].clone(), start - low, count);
            }
        }
        _ => {}
    }
    let offset = Rc::new(Expr::Const(u64::from(start), 4));
    op_folded(Opcode::SubPiece, vec![value, offset], count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_arithmetic_with_sizes() {
        assert_eq!(apply(Opcode::IntAdd, &[0xff, 1], &[1, 1], 1), Some(0));
        assert_eq!(apply(Opcode::IntSext, &[0x80], &[1], 4), Some(0xffff_ff80));
        assert_eq!(
            apply(Opcode::IntZext, &[0x1_0000_0080], &[1], 8),
            Some(0x80)
        );
        assert_eq!(apply(Opcode::IntLess, &[3, 8], &[4, 4], 1), Some(1));
        assert_eq!(
            apply(Opcode::IntSLess, &[0xffff_ffff, 0], &[4, 4], 1),
            Some(1)
        );
        assert_eq!(
            apply(Opcode::IntCarry, &[0xffff_ffff, 1], &[4, 4], 1),
            Some(1)
        );
        assert_eq!(
            apply(Opcode::IntSBorrow, &[0x8000_0000, 1], &[4, 4], 1),
            Some(1)
        );
        assert_eq!(
            apply(Opcode::IntSCarry, &[0x7fff_ffff, 1], &[4, 4], 1),
            Some(1)
        );
        assert_eq!(
            apply(Opcode::SubPiece, &[0x1122_3344, 2], &[4, 4], 2),
            Some(0x1122)
        );
        assert_eq!(
            apply(Opcode::Piece, &[0x11, 0x2233], &[1, 2], 3),
            Some(0x11_2233)
        );
        assert_eq!(apply(Opcode::IntDiv, &[1, 0], &[4, 4], 4), None);
        assert_eq!(apply(Opcode::PopCount, &[0xff], &[4], 1), Some(8));
        assert_eq!(apply(Opcode::LzCount, &[1], &[4], 4), Some(31));
        assert_eq!(apply(Opcode::IntLeft, &[1, 40], &[4, 4], 4), Some(0));
        assert_eq!(apply(Opcode::FloatAdd, &[1, 1], &[4, 4], 4), None);
    }

    #[test]
    fn bounds_expressions_that_double() {
        // Each step adds the value to itself, as `add eax, eax` does, which
        // shares the previous value twice.
        let mut value = Rc::new(Expr::Input(0, 4));
        for _ in 0..64 {
            value = op(Opcode::IntAdd, vec![value.clone(), value], 4);
        }
        assert_eq!(*value, Expr::Unknown);
        let small = op(
            Opcode::IntAdd,
            vec![Rc::new(Expr::Input(0, 4)), Rc::new(Expr::Const(1, 4))],
            4,
        );
        assert_eq!(small.tree_size(MAX_TREE_SIZE), 3);
    }

    #[test]
    fn folds_constants() {
        let three = Rc::new(Expr::Const(3, 4));
        let four = Rc::new(Expr::Const(4, 4));
        assert_eq!(
            *op_folded(Opcode::IntMult, vec![three, four], 4),
            Expr::Const(12, 4)
        );
        let input = Rc::new(Expr::Input(0, 4));
        let unknown = Rc::new(Expr::Unknown);
        assert_eq!(
            *op_folded(Opcode::IntAdd, vec![input, unknown], 4),
            Expr::Unknown
        );
    }

    #[test]
    fn evaluates_with_inputs_and_memory() {
        // Load(0x1000 + input * 4) + 0x1000
        let index = Rc::new(Expr::Input(0, 8));
        let scaled = op(Opcode::IntMult, vec![index, Rc::new(Expr::Const(4, 8))], 8);
        let address = op(
            Opcode::IntAdd,
            vec![Rc::new(Expr::Const(0x1000, 8)), scaled],
            8,
        );
        let entry = Rc::new(Expr::Load(address, 4));
        let target = op(
            Opcode::IntAdd,
            vec![
                op(Opcode::IntSext, vec![entry], 8),
                Rc::new(Expr::Const(0x1000, 8)),
            ],
            8,
        );
        let memory = |address: u64, _size: u8| match address {
            0x1000 => Some(0x10),
            0x1004 => Some(0xffff_fff0),
            _ => None,
        };
        assert_eq!(target.eval(&|_| Some(0), &memory), Some(0x1010));
        assert_eq!(target.eval(&|_| Some(1), &memory), Some(0x0ff0));
        assert_eq!(target.eval(&|_| Some(2), &memory), None);
        let mut inputs = Vec::new();
        target.inputs(&mut inputs);
        assert_eq!(inputs, [0]);
    }
}
