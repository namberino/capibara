//! Slices: the expression that computes a value within its function.
//!
//! A slice follows a value of a function in SSA form back through the
//! operations that compute it, and stops at values that come from outside
//! the expression: the function's parameters and other values on entry,
//! values that merge at a join of control flow, memory that the function
//! reads, and the results of calls. These are the slice's inputs, and the
//! slice describes the value as a function of them, the same on every path.
//! Constants are folded, read-only memory at known addresses is read, and
//! the identities that the abstract interpreter uses, such as `x ^ x = 0`,
//! remove inputs that don't matter.
//!
//! A slice evaluates over any [`Domain`]: with numbers, to sample how the
//! value behaves, and with terms, to ask Z3 about it.

use std::collections::HashMap;

use capibara_ir::{Definition, Opcode, Operand, Ssa, ValueId};
use capibara_loader::Image;

use crate::absint::ReadOnly;
use crate::ssa_tools::{Extracted, extract, remainder, same_value};
use crate::value::{Domain, MAX_CONCRETE, evaluate};

/// Where an input of a slice comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InputKind {
    /// A value on entry to the function, such as a parameter.
    Entry,
    /// A value that merges at a join of control flow, such as a loop
    /// counter.
    Join,
    /// Memory that the function reads.
    Memory,
    /// The result of a call, or a value that a call may change.
    Call,
    /// The result of an operation that slices don't model, such as a
    /// floating-point operation.
    Unmodeled,
}

/// A node of a slice.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Node {
    /// An input, of `size` bytes.
    Input {
        /// The size in bytes.
        size: u32,
        /// Where it comes from.
        kind: InputKind,
        /// The SSA value, so that equal values are one input.
        value: ValueId,
    },
    /// A constant of up to 16 bytes.
    Constant {
        /// The number.
        value: u128,
        /// The size in bytes.
        size: u32,
    },
    /// An operation on earlier nodes.
    Operation {
        /// The operation.
        opcode: Opcode,
        /// The nodes that are its inputs.
        inputs: Vec<usize>,
        /// The size of its result in bytes.
        size: u32,
    },
}

impl Node {
    /// Returns the size of the node's value in bytes.
    pub fn size(&self) -> u32 {
        match self {
            Node::Input { size, .. }
            | Node::Constant { size, .. }
            | Node::Operation { size, .. } => *size,
        }
    }
}

/// The expression that computes a value, as a graph of nodes in which
/// every node comes after its inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slice {
    /// The nodes.
    pub nodes: Vec<Node>,
    /// The node of the value.
    pub root: usize,
}

/// Limits on building a slice.
#[derive(Clone, Copy, Debug)]
pub struct SliceLimits {
    /// The most nodes in a slice.
    pub max_nodes: usize,
}

impl Default for SliceLimits {
    fn default() -> SliceLimits {
        SliceLimits { max_nodes: 2048 }
    }
}

impl Slice {
    /// Builds the slice of an operand of a function, or returns `None` if
    /// it would exceed the limits.
    pub fn build(
        ssa: &Ssa,
        image: &Image,
        operand: Operand,
        limits: &SliceLimits,
    ) -> Option<Slice> {
        let memory = ReadOnly::new(image);
        let mut builder = Builder {
            ssa,
            memory: &memory,
            nodes: Vec::new(),
            interned: HashMap::new(),
            built: HashMap::new(),
            limit: limits.max_nodes,
        };
        let root = builder.operand(operand, 0)?;
        Some(Slice {
            nodes: builder.nodes,
            root,
        })
    }

    /// Returns the indices of the input nodes, in order.
    pub fn inputs(&self) -> Vec<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| matches!(node, Node::Input { .. }))
            .map(|(index, _)| index)
            .collect()
    }

    /// Returns the total size of the inputs in bits.
    pub fn input_bits(&self) -> u64 {
        self.nodes
            .iter()
            .filter_map(|node| match node {
                Node::Input { size, .. } => Some(8 * u64::from(*size)),
                _ => None,
            })
            .sum()
    }

    /// Returns the number of operations.
    pub fn operations(&self) -> usize {
        self.nodes
            .iter()
            .filter(|node| matches!(node, Node::Operation { .. }))
            .count()
    }

    /// Returns the constant that the slice is, if it is one.
    pub fn constant(&self) -> Option<u128> {
        match self.nodes[self.root] {
            Node::Constant { value, .. } => Some(value),
            _ => None,
        }
    }

    /// Returns, for each input in the order of [`Slice::inputs`], the bits
    /// that can change the low bit of the root, which is the outcome of a
    /// branch condition. A function's parameters arrive in whole registers,
    /// but code often uses only their low half; the other bits don't
    /// matter, and counting them would make every count larger. The
    /// analysis is conservative: arithmetic demands every bit below the
    /// highest demanded one, and comparisons demand every bit.
    pub fn demanded_bits(&self) -> Vec<u128> {
        let full = |size: u32| {
            if size >= 16 {
                u128::MAX
            } else {
                (1u128 << (8 * size)) - 1
            }
        };
        let up_to = |demand: u128| {
            if demand == 0 {
                0
            } else {
                u128::MAX >> demand.leading_zeros()
            }
        };
        let mut demand = vec![0u128; self.nodes.len()];
        if let Some(root) = demand.get_mut(self.root) {
            *root = 1;
        }
        for index in (0..self.nodes.len()).rev() {
            let wanted = demand[index];
            if wanted == 0 {
                continue;
            }
            let Node::Operation {
                opcode,
                inputs,
                size,
            } = &self.nodes[index]
            else {
                continue;
            };
            let constant = |position: usize| match inputs.get(position).map(|&at| &self.nodes[at]) {
                Some(Node::Constant { value, .. }) => Some(*value),
                _ => None,
            };
            let input_full = |position: usize| full(self.nodes[inputs[position]].size());
            let mut wants: Vec<u128> = vec![0; inputs.len()];
            match (opcode, inputs.len()) {
                (Opcode::IntZext, 1) => wants[0] = wanted & input_full(0),
                (Opcode::IntSext, 1) => {
                    let width = 8 * self.nodes[inputs[0]].size();
                    let sign = if width == 0 { 0 } else { 1u128 << (width - 1) };
                    wants[0] = (wanted & input_full(0))
                        | if wanted & !input_full(0) != 0 {
                            sign
                        } else {
                            0
                        };
                }
                (Opcode::SubPiece, 2) => {
                    let offset = constant(1).unwrap_or(0).min(16) as u32;
                    wants[0] = wanted.checked_shl(8 * offset).unwrap_or(0) & input_full(0);
                }
                (Opcode::Piece, 2) => {
                    let low_size = self.nodes[inputs[1]].size();
                    wants[1] = wanted & input_full(1);
                    wants[0] = wanted.checked_shr(8 * low_size).unwrap_or(0) & input_full(0);
                }
                (Opcode::IntAnd, 2) => match (constant(0), constant(1)) {
                    (_, Some(mask)) => wants[0] = wanted & mask,
                    (Some(mask), _) => wants[1] = wanted & mask,
                    _ => wants.fill(wanted),
                },
                (Opcode::IntOr | Opcode::IntXor, 2) | (Opcode::IntNegate, 1) => {
                    for (position, want) in wants.iter_mut().enumerate() {
                        *want = wanted & input_full(position);
                    }
                }
                (Opcode::IntAdd | Opcode::IntSub | Opcode::IntMult, 2) | (Opcode::Int2Comp, 1) => {
                    for (position, want) in wants.iter_mut().enumerate() {
                        *want = up_to(wanted) & input_full(position);
                    }
                }
                (Opcode::IntLeft, 2) if constant(1).is_some() => {
                    let shift = constant(1).unwrap_or(0).min(128) as u32;
                    wants[0] = wanted.checked_shr(shift).unwrap_or(0) & input_full(0);
                }
                (Opcode::IntRight, 2) if constant(1).is_some() => {
                    let shift = constant(1).unwrap_or(0).min(128) as u32;
                    wants[0] = wanted.checked_shl(shift).unwrap_or(0) & input_full(0);
                }
                (Opcode::BoolNegate, 1)
                | (Opcode::BoolAnd | Opcode::BoolOr | Opcode::BoolXor, 2) => {
                    wants.fill(1);
                }
                _ => {
                    for (position, want) in wants.iter_mut().enumerate() {
                        *want = input_full(position);
                    }
                }
            }
            let _ = size;
            for (position, &input) in inputs.iter().enumerate() {
                demand[input] |= wants[position];
            }
        }
        self.inputs().iter().map(|&index| demand[index]).collect()
    }

    /// Returns the number of input bits that can change the outcome of a
    /// branch condition, by [`Slice::demanded_bits`].
    pub fn demanded_input_bits(&self) -> u64 {
        self.demanded_bits()
            .iter()
            .map(|mask| u64::from(mask.count_ones()))
            .sum()
    }

    /// Returns true if every node has at most eight bytes, so that
    /// [`Slice::sample`] can evaluate the slice.
    pub fn is_small(&self) -> bool {
        self.nodes.iter().all(|node| node.size() <= 8)
    }

    /// Returns the constants of the slice that fit in 64 bits, which
    /// sampling tries as inputs: comparisons with constants are often true
    /// for only one input.
    pub fn constants(&self) -> Vec<u64> {
        let mut constants: Vec<u64> = self
            .nodes
            .iter()
            .filter_map(|node| match node {
                Node::Constant { value, .. } => u64::try_from(*value).ok(),
                _ => None,
            })
            .collect();
        constants.sort_unstable();
        constants.dedup();
        constants
    }

    /// Evaluates a small slice with numbers, with one number for each
    /// input in the order of [`Slice::inputs`]. `scratch` holds the values
    /// of the nodes, so that repeated calls don't allocate. Returns `None`
    /// if the slice isn't small or an operation isn't modeled.
    pub fn sample(&self, inputs: &[u64], scratch: &mut Vec<u64>) -> Option<u64> {
        scratch.clear();
        let mut next_input = 0;
        for node in &self.nodes {
            let value = match node {
                Node::Input { size, .. } => {
                    let value = *inputs.get(next_input)? & crate::absint::mask(*size);
                    next_input += 1;
                    value
                }
                Node::Constant { value, .. } => u64::try_from(*value).ok()?,
                Node::Operation {
                    opcode,
                    inputs: operands,
                    size,
                } => {
                    let mut arguments = [(0u64, 0u32); 4];
                    if operands.len() > arguments.len() {
                        return None;
                    }
                    for (slot, &index) in arguments.iter_mut().zip(operands) {
                        *slot = (scratch[index], self.nodes[index].size());
                    }
                    crate::absint::evaluate(*opcode, &arguments[..operands.len()], *size)?
                }
            };
            scratch.push(value);
        }
        scratch.get(self.root).copied()
    }

    /// Evaluates the slice over a domain, with a value for each input in
    /// the order of [`Slice::inputs`]. Returns `None` if the domain doesn't
    /// model an operation.
    pub fn evaluate<D: Domain>(&self, domain: &mut D, inputs: &[D::Value]) -> Option<D::Value> {
        let mut values: Vec<Option<D::Value>> = Vec::with_capacity(self.nodes.len());
        let mut next_input = 0;
        for node in &self.nodes {
            let value = match node {
                Node::Input { .. } => {
                    let value = inputs.get(next_input)?.clone();
                    next_input += 1;
                    value
                }
                Node::Constant { value, size } => domain.constant(*value, *size),
                Node::Operation {
                    opcode,
                    inputs: operands,
                    size,
                } => {
                    let arguments: Vec<D::Value> = operands
                        .iter()
                        .map(|&index| values[index].clone())
                        .collect::<Option<Vec<_>>>()?;
                    domain.operate(*opcode, &arguments, *size)?
                }
            };
            values.push(Some(value));
        }
        values.get(self.root)?.clone()
    }
}

/// The operations that a slice keeps. Others make inputs.
fn modeled(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::IntEqual
            | Opcode::IntNotEqual
            | Opcode::IntSLess
            | Opcode::IntSLessEqual
            | Opcode::IntLess
            | Opcode::IntLessEqual
            | Opcode::IntZext
            | Opcode::IntSext
            | Opcode::IntAdd
            | Opcode::IntSub
            | Opcode::IntCarry
            | Opcode::IntSCarry
            | Opcode::IntSBorrow
            | Opcode::Int2Comp
            | Opcode::IntNegate
            | Opcode::IntXor
            | Opcode::IntAnd
            | Opcode::IntOr
            | Opcode::IntLeft
            | Opcode::IntRight
            | Opcode::IntSRight
            | Opcode::IntMult
            | Opcode::IntDiv
            | Opcode::IntSDiv
            | Opcode::IntRem
            | Opcode::IntSRem
            | Opcode::BoolNegate
            | Opcode::BoolXor
            | Opcode::BoolAnd
            | Opcode::BoolOr
            | Opcode::Piece
            | Opcode::SubPiece
            | Opcode::PopCount
            | Opcode::LzCount
    )
}

/// The deepest chain of definitions that a slice follows.
const MAX_DEPTH: usize = 512;

struct Builder<'a> {
    ssa: &'a Ssa,
    memory: &'a ReadOnly<'a>,
    nodes: Vec<Node>,
    interned: HashMap<Node, usize>,
    built: HashMap<ValueId, usize>,
    limit: usize,
}

impl Builder<'_> {
    fn add(&mut self, node: Node) -> Option<usize> {
        if let Some(&index) = self.interned.get(&node) {
            return Some(index);
        }
        if self.nodes.len() >= self.limit {
            return None;
        }
        // Fold operations on constants.
        let node = match &node {
            Node::Operation {
                opcode,
                inputs,
                size,
            } => {
                let constants: Option<Vec<(u128, u32)>> = inputs
                    .iter()
                    .map(|&index| match self.nodes[index] {
                        Node::Constant { value, size } => Some((value, size)),
                        _ => None,
                    })
                    .collect();
                match constants.and_then(|constants| evaluate(*opcode, &constants, *size)) {
                    Some(value) => Node::Constant { value, size: *size },
                    None => node,
                }
            }
            _ => node,
        };
        if let Some(&index) = self.interned.get(&node) {
            return Some(index);
        }
        let index = self.nodes.len();
        self.nodes.push(node.clone());
        self.interned.insert(node, index);
        Some(index)
    }

    fn constant(&mut self, value: u128, size: u32) -> Option<usize> {
        let value = if size >= 16 {
            value
        } else {
            value & ((1u128 << (8 * size)) - 1)
        };
        self.add(Node::Constant { value, size })
    }

    fn input(&mut self, id: ValueId, kind: InputKind) -> Option<usize> {
        let size = self.ssa.value(id).cell.size;
        self.add(Node::Input {
            size,
            kind,
            value: id,
        })
    }

    fn operation(&mut self, opcode: Opcode, inputs: Vec<usize>, size: u32) -> Option<usize> {
        self.add(Node::Operation {
            opcode,
            inputs,
            size,
        })
    }

    fn known(&self, index: usize) -> Option<u128> {
        match self.nodes[index] {
            Node::Constant { value, .. } => Some(value),
            _ => None,
        }
    }

    fn operand(&mut self, operand: Operand, depth: usize) -> Option<usize> {
        match operand {
            Operand::Constant { value, size } => self.constant(u128::from(value), size),
            Operand::Value { id } => {
                if let Some(&index) = self.built.get(&id) {
                    return Some(index);
                }
                let index = self.value(id, depth)?;
                self.built.insert(id, index);
                Some(index)
            }
        }
    }

    fn value(&mut self, id: ValueId, depth: usize) -> Option<usize> {
        let ssa = self.ssa;
        let value = ssa.value(id);
        let size = value.cell.size;
        if depth > MAX_DEPTH {
            return None;
        }
        let op = match value.definition {
            Definition::Entry => return self.input(id, InputKind::Entry),
            Definition::Phi { .. } => return self.input(id, InputKind::Join),
            Definition::Op { block, index } => &ssa.blocks[block].ops[index],
        };
        let inputs = op.inputs.as_slice();
        match (op.opcode, inputs) {
            (Opcode::Copy, [x]) => return self.operand(*x, depth + 1),
            (Opcode::IntXor | Opcode::IntSub, [a, b]) if same_value(ssa, *a, *b, 0) => {
                return self.constant(0, size);
            }
            (Opcode::IntAnd | Opcode::IntOr, [a, b]) if same_value(ssa, *a, *b, 0) => {
                return self.operand(*a, depth + 1);
            }
            (Opcode::IntSub, [a, b]) => {
                if let Some((opcode, divisor)) = remainder(ssa, *a, *b) {
                    let divisor = self.operand(divisor, depth + 1)?;
                    if self.known(divisor).is_some_and(|divisor| divisor != 0) {
                        let dividend = self.operand(*a, depth + 1)?;
                        return self.operation(opcode, vec![dividend, divisor], size);
                    }
                }
            }
            (Opcode::SubPiece, [whole, Operand::Constant { value: offset, .. }]) => {
                if let Some(part) = extract(ssa, *whole, *offset, size, 0) {
                    return match part {
                        Extracted::Exact(operand) => self.operand(operand, depth + 1),
                        Extracted::Part(operand, at) => {
                            let inner = self.operand(operand, depth + 1)?;
                            let at = self.constant(u128::from(at), 4)?;
                            self.operation(Opcode::SubPiece, vec![inner, at], size)
                        }
                        Extracted::Extended(operand) => {
                            let inner = self.operand(operand, depth + 1)?;
                            self.operation(Opcode::IntZext, vec![inner], size)
                        }
                    };
                }
            }
            (Opcode::Insert, [old, part, Operand::Constant { value: at, .. }]) => {
                // (old & ~field) | (zext(part) << 8 * at).
                let part_size = match part {
                    Operand::Value { id } => ssa.value(*id).cell.size,
                    Operand::Constant { size, .. } => *size,
                };
                if size > MAX_CONCRETE || at + u64::from(part_size) > u64::from(size) {
                    return self.input(id, InputKind::Unmodeled);
                }
                let field_mask = if part_size >= 16 {
                    u128::MAX
                } else {
                    (1u128 << (8 * part_size)) - 1
                };
                let keep = !(field_mask << (8 * at));
                let old = self.operand(*old, depth + 1)?;
                let part = self.operand(*part, depth + 1)?;
                let keep = self.constant(keep, size)?;
                let kept = self.operation(Opcode::IntAnd, vec![old, keep], size)?;
                let widened = self.operation(Opcode::IntZext, vec![part], size)?;
                let shift = self.constant(u128::from(8 * at), 4)?;
                let placed = self.operation(Opcode::IntLeft, vec![widened, shift], size)?;
                return self.operation(Opcode::IntOr, vec![kept, placed], size);
            }
            (Opcode::Load, [_, address]) => {
                let address = self.operand(*address, depth + 1)?;
                if let Some(address) = self.known(address)
                    && let Some(value) = self.memory.read(address as u64, size)
                {
                    return self.constant(u128::from(value), size);
                }
                return self.input(id, InputKind::Memory);
            }
            (Opcode::Indirect | Opcode::Call | Opcode::CallInd, _) => {
                return self.input(id, InputKind::Call);
            }
            _ => {}
        }
        if !modeled(op.opcode)
            || size > MAX_CONCRETE
            || inputs.iter().any(|input| match input {
                Operand::Value { id } => ssa.value(*id).cell.size > MAX_CONCRETE,
                Operand::Constant { .. } => false,
            })
        {
            return self.input(id, InputKind::Unmodeled);
        }
        let mut indices = Vec::with_capacity(inputs.len());
        for input in inputs {
            indices.push(self.operand(*input, depth + 1)?);
        }
        // Identities with constants.
        let constant_at = |builder: &Builder, position: usize| builder.known(indices[position]);
        let same_size =
            |builder: &Builder, position: usize| builder.nodes[indices[position]].size() == size;
        let identity = match (op.opcode, indices.len()) {
            (Opcode::IntAnd | Opcode::IntMult, 2)
                if constant_at(self, 0) == Some(0) || constant_at(self, 1) == Some(0) =>
            {
                return self.constant(0, size);
            }
            (Opcode::IntOr | Opcode::IntXor | Opcode::IntAdd, 2) => {
                if constant_at(self, 1) == Some(0) && same_size(self, 0) {
                    Some(indices[0])
                } else if constant_at(self, 0) == Some(0) && same_size(self, 1) {
                    Some(indices[1])
                } else {
                    None
                }
            }
            (Opcode::IntSub | Opcode::IntLeft | Opcode::IntRight | Opcode::IntSRight, 2)
                if constant_at(self, 1) == Some(0) && same_size(self, 0) =>
            {
                Some(indices[0])
            }
            (Opcode::IntMult, 2) => {
                if constant_at(self, 1) == Some(1) && same_size(self, 0) {
                    Some(indices[0])
                } else if constant_at(self, 0) == Some(1) && same_size(self, 1) {
                    Some(indices[1])
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(index) = identity {
            return Some(index);
        }
        self.operation(op.opcode, indices, size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Numbers;

    #[test]
    fn evaluates_with_numbers() {
        let slice = Slice {
            nodes: vec![
                Node::Input {
                    size: 4,
                    kind: InputKind::Entry,
                    value: ValueId(0),
                },
                Node::Constant { value: 1, size: 4 },
                Node::Operation {
                    opcode: Opcode::IntAdd,
                    inputs: vec![0, 1],
                    size: 4,
                },
                Node::Operation {
                    opcode: Opcode::IntMult,
                    inputs: vec![0, 2],
                    size: 4,
                },
            ],
            root: 3,
        };
        let input = crate::Concrete::from_number(6, 4);
        let result = slice.evaluate(&mut Numbers, &[input]).unwrap();
        assert_eq!(result.number(), Some(42));
        assert_eq!(slice.inputs(), vec![0]);
        assert_eq!(slice.input_bits(), 32);
    }
}
