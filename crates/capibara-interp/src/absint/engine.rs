//! The fixed-point engine that runs an abstract domain over a function.
//!
//! The engine is sparse: in SSA form every value has one definition, so it
//! keeps one description per value for the whole function. Conditions of
//! branches narrow values only where they hold, so each block also has a
//! set of constraints, the narrowed descriptions of some values, that hold
//! in the block because every path to it passed the edges that imposed
//! them. A value's description in a block is its description meet its
//! constraint there.
//!
//! Blocks are processed from a work list in reverse postorder. A block runs
//! when an edge into it first becomes executable, when its constraints
//! change, or when a value that it uses changes. A branch that the domain
//! decides makes only one of its edges executable. At loop headers, phi
//! functions and constraints widen after a few visits, so that the
//! iteration ends. After the fixed point, two passes of narrowing recompute
//! every value from its inputs, which recovers bounds that widening gave
//! up, such as the bound that a loop condition puts on a counter.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use capibara_ir::{Definition, Dominators, Graph, Opcode, Operand, Ssa, SsaOp, ValueId};
use capibara_loader::Image;

use super::condition::{Condition, recover_condition};
use super::{AnalysisLimits, Branch, BranchOutcomes, Lattice, Outcome, relation_of};
use crate::ssa_tools::{Extracted, extract, remainder, same_value};

/// Visits of a loop header after which its values widen.
const WIDEN_AFTER: u32 = 3;
/// Rounds of narrowing after the fixed point.
const NARROWING_ROUNDS: usize = 2;
/// The most constraints that a block keeps.
const MAX_CONSTRAINTS: usize = 64;
/// The deepest chain of definitions that narrowing by a condition follows.
const MAX_REFINE_DEPTH: usize = 6;

/// Memory whose contents are known before the program runs and that it
/// can't change: read-only sections, except the slots that the loader
/// fills, such as import address tables.
pub(crate) struct ReadOnly<'a> {
    image: &'a Image,
    loader_slots: HashSet<u64>,
}

impl<'a> ReadOnly<'a> {
    pub(crate) fn new(image: &'a Image) -> ReadOnly<'a> {
        let loader_slots = image.imports.iter().map(|import| import.address).collect();
        ReadOnly {
            image,
            loader_slots,
        }
    }

    /// Reads a number of `size` bytes, if the memory is read-only.
    pub(crate) fn read(&self, address: u64, size: u32) -> Option<u64> {
        if size == 0 || size > 8 {
            return None;
        }
        let region = self.image.region_containing(address)?;
        if region.permissions.write {
            return None;
        }
        let end = address.checked_add(u64::from(size))?;
        if !region.contains(end - 1) {
            return None;
        }
        // An import slot that overlaps the read.
        let word = u64::from(self.image.arch.pointer_size());
        if (address.saturating_sub(word - 1)..end).any(|slot| self.loader_slots.contains(&slot)) {
            return None;
        }
        let mut buffer = [0u8; 8];
        if !self.image.read(address, &mut buffer[..size as usize]) {
            return None;
        }
        Some(u64::from_le_bytes(buffer))
    }
}

/// Constraints that hold in a block: narrowed descriptions of values.
type Constraints<L> = BTreeMap<ValueId, <L as Lattice>::Value>;

struct Engine<'a, L: Lattice> {
    graph: &'a Graph,
    ssa: &'a Ssa,
    memory: &'a ReadOnly<'a>,
    /// The description of each value; `None` until its definition runs.
    values: Vec<Option<L::Value>>,
    /// The blocks whose operations or branch use each value.
    users: Vec<Vec<usize>>,
    /// The phi functions that use each value: block, phi, and input.
    phi_users: Vec<Vec<(usize, u32, u32)>>,
    /// The branch that ends each block, by index into the branches.
    branch_of: Vec<Option<usize>>,
    branches: &'a [Branch],
    /// The position of each edge in its target's list of predecessors.
    incoming: HashMap<(usize, usize), usize>,
    /// The constraints on each executable edge.
    edges: HashMap<(usize, usize), Constraints<L>>,
    /// The constraints at the start of each reached block; `None` for
    /// blocks that no executable edge reaches yet.
    entries: Vec<Option<Constraints<L>>>,
    /// The edges into each block that changed since it last ran, by
    /// position in its predecessors.
    changed_edges: Vec<Vec<usize>>,
    /// The phi inputs of each block whose values changed since it last
    /// ran: phi and input.
    changed_inputs: Vec<Vec<(u32, u32)>>,
    headers: Vec<bool>,
    visits: Vec<u32>,
    order: Vec<usize>,
    position: Vec<usize>,
    work: BTreeSet<usize>,
    total_visits: usize,
    /// True while narrowing: values only move down, blocks recompute
    /// everything, and edges don't schedule blocks.
    narrowing: bool,
}

/// Runs a domain over a function and decides its branches.
pub(crate) fn run<L: Lattice>(
    graph: &Graph,
    ssa: &Ssa,
    branches: &[Branch],
    memory: &ReadOnly,
    limits: &AnalysisLimits,
) -> BranchOutcomes {
    let unknown = || BranchOutcomes {
        outcomes: vec![Outcome::Unknown; branches.len()],
        complete: false,
        visits: 0,
    };
    if graph.is_empty() || ssa.blocks.len() != graph.len() || graph.len() > limits.max_blocks {
        return unknown();
    }
    let mut engine = Engine::<L>::new(graph, ssa, branches, memory);
    let budget = limits.visits_per_block * graph.len() + 64;
    engine.entries[0] = Some(Constraints::<L>::new());
    engine.schedule(0);
    while let Some(position) = engine.work.pop_first() {
        let block = engine.order[position];
        engine.total_visits += 1;
        if engine.total_visits > budget {
            let mut outcomes = unknown();
            outcomes.visits = engine.total_visits;
            return outcomes;
        }
        engine.visits[block] += 1;
        engine.process(block);
    }
    engine.narrowing = true;
    for _ in 0..NARROWING_ROUNDS {
        for position in 0..engine.order.len() {
            let block = engine.order[position];
            if engine.entries[block].is_some() {
                engine.total_visits += 1;
                engine.process(block);
            }
        }
    }
    let outcomes = branches
        .iter()
        .map(|branch| engine.outcome(branch))
        .collect();
    BranchOutcomes {
        outcomes,
        complete: true,
        visits: engine.total_visits,
    }
}

impl<'a, L: Lattice> Engine<'a, L> {
    fn new(
        graph: &'a Graph,
        ssa: &'a Ssa,
        branches: &'a [Branch],
        memory: &'a ReadOnly<'a>,
    ) -> Engine<'a, L> {
        let mut values: Vec<Option<L::Value>> = vec![None; ssa.values.len()];
        for (index, value) in ssa.values.iter().enumerate() {
            if value.definition == Definition::Entry {
                values[index] = Some(L::top(value.cell.size));
            }
        }
        // The blocks whose operations use each value. Phi functions have
        // their own list.
        let mut users: Vec<Vec<usize>> = vec![Vec::new(); ssa.values.len()];
        for (block, ssa_block) in ssa.blocks.iter().enumerate() {
            for op in &ssa_block.ops {
                for input in op.inputs.iter().chain(&looked_up(ssa, op)) {
                    if let Operand::Value { id } = input {
                        let list = &mut users[id.0 as usize];
                        if list.last() != Some(&block) {
                            list.push(block);
                        }
                    }
                }
            }
        }
        let mut branch_of = vec![None; graph.len()];
        for (index, branch) in branches.iter().enumerate() {
            if branch.block < branch_of.len() {
                branch_of[branch.block] = Some(index);
                // The constraints on a branch's edges depend on every value
                // that its condition is computed from, so the branch runs
                // again when one of them changes.
                for id in condition_inputs(ssa, branch.condition) {
                    let users = &mut users[id.0 as usize];
                    if let Err(position) = users.binary_search(&branch.block) {
                        users.insert(position, branch.block);
                    }
                }
            }
        }
        let dominators = Dominators::new(graph);
        let mut headers = vec![false; graph.len()];
        for block in 0..graph.len() {
            for &successor in graph.successors(block) {
                if dominators.dominates(successor, block) {
                    headers[successor] = true;
                }
            }
        }
        // Reverse postorder, then the blocks that the entry doesn't reach,
        // which never run.
        let mut order = graph.reverse_postorder();
        let reached: HashSet<usize> = order.iter().copied().collect();
        order.extend((0..graph.len()).filter(|block| !reached.contains(block)));
        let mut position = vec![0; graph.len()];
        for (index, &block) in order.iter().enumerate() {
            position[block] = index;
        }
        let mut phi_users = vec![Vec::new(); ssa.values.len()];
        for (block, ssa_block) in ssa.blocks.iter().enumerate() {
            for (phi_index, phi) in ssa_block.phis.iter().enumerate() {
                for (input_index, input) in phi.inputs.iter().enumerate() {
                    phi_users[input.0 as usize].push((block, phi_index as u32, input_index as u32));
                }
            }
        }
        let mut incoming = HashMap::new();
        for block in 0..graph.len() {
            for (position, &predecessor) in graph.predecessors(block).iter().enumerate() {
                incoming.insert((predecessor, block), position);
            }
        }
        Engine {
            graph,
            ssa,
            memory,
            values,
            users,
            phi_users,
            branch_of,
            branches,
            incoming,
            edges: HashMap::new(),
            entries: vec![None; graph.len()],
            changed_edges: vec![Vec::new(); graph.len()],
            changed_inputs: vec![Vec::new(); graph.len()],
            headers,
            visits: vec![0; graph.len()],
            order,
            position,
            work: BTreeSet::new(),
            total_visits: 0,
            narrowing: false,
        }
    }

    fn schedule(&mut self, block: usize) {
        self.work.insert(self.position[block]);
    }

    fn size_of(&self, operand: &Operand) -> u32 {
        match operand {
            Operand::Value { id } => self.ssa.value(*id).cell.size,
            Operand::Constant { size, .. } => *size,
        }
    }

    /// The description of an operand under some constraints.
    fn lookup(&self, constraints: &Constraints<L>, operand: &Operand) -> Option<L::Value> {
        match operand {
            Operand::Constant { value, size } => Some(L::constant(*value, *size)),
            Operand::Value { id } => {
                let value = self.values[id.0 as usize].as_ref()?;
                Some(match constraints.get(id) {
                    Some(constraint) => L::meet(value, constraint),
                    None => value.clone(),
                })
            }
        }
    }

    /// Stores a new description of a value and schedules its users.
    fn update(&mut self, id: ValueId, new: L::Value, widen: bool) {
        let slot = &self.values[id.0 as usize];
        let next = match slot {
            Some(old) if self.narrowing => {
                // Narrowing only moves down; keep the old description if
                // the new one isn't below it.
                let met = L::meet(old, &new);
                if L::is_bottom(&met) { old.clone() } else { met }
            }
            Some(old) if widen => L::widen(old, &new),
            Some(old) => L::join(old, &new),
            None => new,
        };
        if slot.as_ref() == Some(&next) {
            return;
        }
        self.values[id.0 as usize] = Some(next);
        if !self.narrowing {
            for index in 0..self.users[id.0 as usize].len() {
                let user = self.users[id.0 as usize][index];
                if self.entries[user].is_some() {
                    self.schedule(user);
                }
            }
            for index in 0..self.phi_users[id.0 as usize].len() {
                let (block, phi, input) = self.phi_users[id.0 as usize][index];
                if self.entries[block].is_some() {
                    self.changed_inputs[block].push((phi, input));
                    self.schedule(block);
                }
            }
        }
    }

    /// The description of a phi function's input on its edge, if the edge
    /// is executable and the input is known.
    fn phi_input(&self, block: usize, phi: usize, input: usize) -> Option<L::Value> {
        let predecessor = *self.graph.predecessors(block).get(input)?;
        let edge = self.edges.get(&(predecessor, block))?;
        let id = *self.ssa.blocks[block].phis.get(phi)?.inputs.get(input)?;
        self.lookup(edge, &Operand::Value { id })
    }

    fn process(&mut self, block: usize) {
        let (ssa, graph) = (self.ssa, self.graph);
        if self.narrowing {
            // Recompute the constraints at the start from every edge.
            self.entries[block] = self.entry_from_edges(block);
        }
        let Some(constraints) = self.entries[block].clone() else {
            return;
        };
        let widen = self.headers[block] && self.visits[block] > WIDEN_AFTER;
        let changed_edges = std::mem::take(&mut self.changed_edges[block]);
        let changed_inputs = std::mem::take(&mut self.changed_inputs[block]);
        let phis = &ssa.blocks[block].phis;
        if self.narrowing || self.visits[block] <= 1 {
            // Phi functions take the values of all executable edges.
            for (phi_index, phi) in phis.iter().enumerate() {
                let mut merged: Option<L::Value> = None;
                for input in 0..graph.predecessors(block).len() {
                    let Some(value) = self.phi_input(block, phi_index, input) else {
                        continue;
                    };
                    merged = Some(match merged {
                        Some(previous) => L::join(&previous, &value),
                        None => value,
                    });
                }
                if let Some(merged) = merged {
                    self.update(phi.output, merged, widen);
                }
            }
        } else if !phis.is_empty() {
            // Values only grow until narrowing, so joining the inputs that
            // changed into each phi's description is enough.
            let mut joined: Vec<Option<L::Value>> = vec![None; phis.len()];
            let add =
                |engine: &Self, joined: &mut Vec<Option<L::Value>>, phi: usize, input: usize| {
                    if let Some(value) = engine.phi_input(block, phi, input) {
                        joined[phi] = Some(match joined[phi].take() {
                            Some(previous) => L::join(&previous, &value),
                            None => value,
                        });
                    }
                };
            for &input in &changed_edges {
                for phi in 0..phis.len() {
                    add(self, &mut joined, phi, input);
                }
            }
            for &(phi, input) in &changed_inputs {
                add(self, &mut joined, phi as usize, input as usize);
            }
            for (phi, value) in joined.into_iter().enumerate() {
                if let Some(value) = value {
                    self.update(phis[phi].output, value, widen);
                }
            }
        }
        for op in &ssa.blocks[block].ops {
            let Some(output) = op.output else {
                continue;
            };
            let size = ssa.value(output).cell.size;
            if let Some(result) = self.transfer(op, size, &constraints) {
                self.update(output, result, false);
            }
        }
        // The edges out of the block.
        let successors = graph.successors(block);
        match self.branch_of[block] {
            Some(index) => {
                let branches = self.branches;
                let branch = &branches[index];
                for (successor, truth) in [(branch.taken, true), (branch.not_taken, false)] {
                    if let Some(edge) = self.edge_constraints(&constraints, branch, truth) {
                        self.set_edge(block, successor, edge);
                    }
                }
            }
            None => {
                for &successor in successors {
                    self.set_edge(block, successor, constraints.clone());
                }
            }
        }
    }

    /// The constraints on the edge where a branch's condition is `truth`,
    /// or `None` if the domain shows that the edge is never taken.
    fn edge_constraints(
        &self,
        constraints: &Constraints<L>,
        branch: &Branch,
        truth: bool,
    ) -> Option<Constraints<L>> {
        if self.decide(constraints, branch) == Some(!truth) {
            return None;
        }
        let mut edge = constraints.clone();
        let mut refiner = Refiner {
            engine: self,
            constraints: &mut edge,
            feasible: true,
        };
        refiner.boolean(branch.condition, truth, 0);
        let feasible = refiner.feasible;
        feasible.then_some(edge)
    }

    /// Decides a branch's condition from the descriptions, directly and
    /// through the comparison that it tests.
    fn decide(&self, constraints: &Constraints<L>, branch: &Branch) -> Option<bool> {
        let condition = self.lookup(constraints, &branch.condition)?;
        let low_bit = L::operate(Opcode::IntAnd, &[&condition, &L::constant(1, 1)], 1);
        if let Some(value) = L::as_constant(&low_bit) {
            return Some(value == 1);
        }
        let comparison = recover_condition(self.ssa, branch.condition)?;
        let left = self.lookup(constraints, &comparison.left)?;
        let right = self.lookup(constraints, &comparison.right)?;
        if self.size_of(&comparison.left) != self.size_of(&comparison.right) {
            return None;
        }
        L::compare(comparison.relation, &left, &right)
    }

    fn set_edge(&mut self, from: usize, to: usize, mut constraints: Constraints<L>) {
        if self.narrowing {
            self.edges.insert((from, to), constraints);
            return;
        }
        if self.headers[to] && self.visits[to] > WIDEN_AFTER {
            // Widen the constraints into a loop header as well.
            if let Some(old) = self.edges.get(&(from, to)) {
                for (id, value) in constraints.iter_mut() {
                    if let Some(previous) = old.get(id) {
                        *value = L::widen(previous, value);
                    }
                }
            }
        }
        if self.edges.get(&(from, to)) == Some(&constraints) {
            return;
        }
        // The constraints at the start of the target hold on every
        // executable edge into it. Until narrowing they only weaken, so
        // the new edge joins into them.
        let entry = match self.entries[to].take() {
            None => constraints.clone(),
            Some(current) => join_constraints::<L>(current, &constraints),
        };
        self.entries[to] = Some(entry);
        self.edges.insert((from, to), constraints);
        if let Some(&position) = self.incoming.get(&(from, to)) {
            self.changed_edges[to].push(position);
        }
        self.schedule(to);
    }

    /// The constraints that hold on every executable edge into a block.
    fn entry_from_edges(&self, block: usize) -> Option<Constraints<L>> {
        if block == 0 {
            return Some(Constraints::<L>::new());
        }
        let mut entry: Option<Constraints<L>> = None;
        for &predecessor in self.graph.predecessors(block) {
            let Some(edge) = self.edges.get(&(predecessor, block)) else {
                continue;
            };
            entry = Some(match entry {
                None => edge.clone(),
                Some(current) => join_constraints::<L>(current, edge),
            });
        }
        entry
    }

    /// Computes the description of an operation's output.
    fn transfer(&self, op: &SsaOp, size: u32, constraints: &Constraints<L>) -> Option<L::Value> {
        let input =
            |index: usize| -> Option<L::Value> { self.lookup(constraints, op.inputs.get(index)?) };
        if let Some(result) = self.identity(op, size, constraints) {
            return result;
        }
        let result = match op.opcode {
            Opcode::Copy => input(0)?,
            Opcode::MultiEqual => {
                let mut merged: Option<L::Value> = None;
                for index in 0..op.inputs.len() {
                    let value = input(index)?;
                    merged = Some(match merged {
                        Some(previous) => L::join(&previous, &value),
                        None => value,
                    });
                }
                merged?
            }
            Opcode::Insert => {
                // INSERT(old, part, offset) replaces bytes of old.
                let (old, part) = (input(0)?, input(1)?);
                let offset = match op.inputs.get(2)? {
                    Operand::Constant { value, .. } => *value,
                    Operand::Value { .. } => return Some(L::top(size)),
                };
                let part_size = self.size_of(op.inputs.get(1)?);
                if size > 8 || offset + u64::from(part_size) > u64::from(size) {
                    return Some(L::top(size));
                }
                let shift = L::constant(8 * offset, 1);
                let field = super::mask(part_size) << (8 * offset);
                let keep = L::constant(!field, size);
                let kept = L::operate(Opcode::IntAnd, &[&old, &keep], size);
                let widened = L::operate(Opcode::IntZext, &[&part], size);
                let placed = L::operate(Opcode::IntLeft, &[&widened, &shift], size);
                L::operate(Opcode::IntOr, &[&kept, &placed], size)
            }
            Opcode::Load => {
                let address = input(1)?;
                match L::as_constant(&address).and_then(|address| self.memory.read(address, size)) {
                    Some(value) => L::constant(value, size),
                    None => L::top(size),
                }
            }
            Opcode::Indirect
            | Opcode::Call
            | Opcode::CallInd
            | Opcode::CallOther
            | Opcode::New
            | Opcode::Cast
            | Opcode::PtrAdd
            | Opcode::PtrSub
            | Opcode::SegmentOp
            | Opcode::CPoolRef => L::top(size),
            opcode => {
                let mut inputs = Vec::with_capacity(op.inputs.len());
                for index in 0..op.inputs.len() {
                    inputs.push(input(index)?);
                }
                let references: Vec<&L::Value> = inputs.iter().collect();
                L::operate(opcode, &references, size)
            }
        };
        Some(result)
    }

    /// Applies algebraic identities that hold whatever the domain, so that
    /// coarse domains don't lose values that machine code computes in
    /// roundabout ways: `xor edx, edx` is zero, an OR with zero is the
    /// other input, and the low half of a register that was just written
    /// is the value written. Returns `None` if no identity applies, and
    /// `Some(None)` if one applies but an input isn't known yet.
    fn identity(
        &self,
        op: &SsaOp,
        size: u32,
        constraints: &Constraints<L>,
    ) -> Option<Option<L::Value>> {
        let ssa = self.ssa;
        let known = |operand: &Operand| -> Option<u64> {
            L::as_constant(&self.lookup(constraints, operand)?)
        };
        let same_size = |operand: &Operand| self.size_of(operand) == size;
        if let (Opcode::IntSub, [a, b]) = (op.opcode, op.inputs.as_slice())
            && let Some((opcode, divisor)) = remainder(ssa, *a, *b)
            && known(&divisor).is_some_and(|divisor| divisor != 0)
        {
            let divisor = self.lookup(constraints, &divisor)?;
            return Some(
                self.lookup(constraints, a)
                    .map(|dividend| L::operate(opcode, &[&dividend, &divisor], size)),
            );
        }
        match (op.opcode, op.inputs.as_slice()) {
            (Opcode::IntXor | Opcode::IntSub, [a, b]) if same_value(ssa, *a, *b, 0) => {
                Some(Some(L::constant(0, size)))
            }
            (Opcode::IntAnd | Opcode::IntOr, [a, b]) if same_value(ssa, *a, *b, 0) => {
                Some(self.lookup(constraints, a))
            }
            (Opcode::IntOr | Opcode::IntXor | Opcode::IntAdd, [a, b]) => {
                if known(b) == Some(0) && same_size(a) {
                    Some(self.lookup(constraints, a))
                } else if known(a) == Some(0) && same_size(b) {
                    Some(self.lookup(constraints, b))
                } else {
                    None
                }
            }
            (Opcode::IntSub | Opcode::IntLeft | Opcode::IntRight | Opcode::IntSRight, [a, b])
                if known(b) == Some(0) && same_size(a) =>
            {
                Some(self.lookup(constraints, a))
            }
            (Opcode::IntAnd, [a, b]) => {
                let full = super::mask(size);
                if known(b) == Some(full) && same_size(a) {
                    Some(self.lookup(constraints, a))
                } else if known(a) == Some(full) && same_size(b) {
                    Some(self.lookup(constraints, b))
                } else {
                    None
                }
            }
            (Opcode::IntMult, [a, b]) => {
                if known(b) == Some(1) && same_size(a) {
                    Some(self.lookup(constraints, a))
                } else if known(a) == Some(1) && same_size(b) {
                    Some(self.lookup(constraints, b))
                } else {
                    None
                }
            }
            (Opcode::SubPiece, [whole, Operand::Constant { value: offset, .. }]) => {
                let part = extract(ssa, *whole, *offset, size, 0)?;
                Some(match part {
                    Extracted::Exact(operand) => self.lookup(constraints, &operand),
                    Extracted::Part(operand, offset) => {
                        let value = self.lookup(constraints, &operand)?;
                        let at = L::constant(offset, 4);
                        Some(L::operate(Opcode::SubPiece, &[&value, &at], size))
                    }
                    Extracted::Extended(operand) => {
                        let value = self.lookup(constraints, &operand)?;
                        Some(L::operate(Opcode::IntZext, &[&value], size))
                    }
                })
            }
            (opcode, [a, b]) if relation_of(opcode).is_some() && same_value(ssa, *a, *b, 0) => {
                let relation = relation_of(opcode).expect("checked");
                let holds = matches!(
                    relation,
                    super::Relation::Equal
                        | super::Relation::LessEqual
                        | super::Relation::SignedLessEqual
                );
                Some(Some(L::constant(u64::from(holds), size)))
            }
            _ => None,
        }
    }

    fn outcome(&self, branch: &Branch) -> Outcome {
        let Some(constraints) = &self.entries[branch.block] else {
            return Outcome::Unreachable;
        };
        let taken = self.edge_constraints(constraints, branch, true).is_some();
        let not_taken = self.edge_constraints(constraints, branch, false).is_some();
        match (taken, not_taken) {
            (true, false) => Outcome::Taken,
            (false, true) => Outcome::NotTaken,
            // Neither edge can be taken: the block itself can't run.
            (false, false) => Outcome::Unreachable,
            (true, true) => Outcome::Unknown,
        }
    }
}

/// Joins constraints: a value keeps a constraint only if both have one.
fn join_constraints<L: Lattice>(current: Constraints<L>, other: &Constraints<L>) -> Constraints<L> {
    current
        .into_iter()
        .filter_map(|(id, value)| other.get(&id).map(|edge| (id, L::join(&value, edge))))
        .collect()
}

/// The value that the description of an operation depends on besides its
/// inputs, because [`Engine::identity`] looks through them.
fn looked_up(ssa: &Ssa, op: &SsaOp) -> Option<Operand> {
    match (op.opcode, op.inputs.as_slice()) {
        (Opcode::IntSub, [a, b]) => remainder(ssa, *a, *b).map(|(_, divisor)| divisor),
        (Opcode::SubPiece, [whole, Operand::Constant { value: offset, .. }]) => {
            let size = ssa.value(op.output?).cell.size;
            match extract(ssa, *whole, *offset, size, 0)? {
                Extracted::Exact(operand)
                | Extracted::Part(operand, _)
                | Extracted::Extended(operand) => Some(operand),
            }
        }
        _ => None,
    }
}

/// The values that a condition is computed from within its function,
/// through operations but not phi functions, up to a limit.
fn condition_inputs(ssa: &Ssa, condition: Operand) -> Vec<ValueId> {
    const MAX_INPUTS: usize = 256;
    let mut seen = Vec::new();
    let mut stack = vec![(condition, 0usize)];
    while let Some((operand, depth)) = stack.pop() {
        let Operand::Value { id } = operand else {
            continue;
        };
        if seen.contains(&id) || seen.len() >= MAX_INPUTS {
            continue;
        }
        seen.push(id);
        if depth > 2 * MAX_REFINE_DEPTH + 8 {
            continue;
        }
        if let Some(op) = ssa.definition(id) {
            for input in &op.inputs {
                stack.push((*input, depth + 1));
            }
        }
    }
    seen
}

/// Narrows constraints by a condition that holds on an edge.
struct Refiner<'e, 'a, L: Lattice> {
    engine: &'e Engine<'a, L>,
    constraints: &'e mut Constraints<L>,
    feasible: bool,
}

impl<L: Lattice> Refiner<'_, '_, L> {
    /// Narrows by a boolean value being `truth`.
    fn boolean(&mut self, operand: Operand, truth: bool, depth: usize) {
        if depth > MAX_REFINE_DEPTH || !self.feasible {
            return;
        }
        let size = self.engine.size_of(&operand);
        // A p-code boolean is 0 or 1.
        self.narrow(operand, L::constant(u64::from(truth), size), depth);
        let Operand::Value { id } = operand else {
            return;
        };
        if let Some(condition) = recover_condition(self.engine.ssa, operand) {
            self.comparison(condition, truth, depth);
        }
        let Some(op) = self.engine.ssa.definition(id) else {
            return;
        };
        match (op.opcode, op.inputs.as_slice()) {
            (Opcode::BoolNegate, [x]) => self.boolean(*x, !truth, depth + 1),
            (Opcode::BoolAnd, [x, y]) if truth => {
                self.boolean(*x, true, depth + 1);
                self.boolean(*y, true, depth + 1);
            }
            (Opcode::BoolOr, [x, y]) if !truth => {
                self.boolean(*x, false, depth + 1);
                self.boolean(*y, false, depth + 1);
            }
            (opcode, [x, y]) => {
                if let Some(relation) = relation_of(opcode) {
                    self.comparison(
                        Condition {
                            relation,
                            left: *x,
                            right: *y,
                        },
                        truth,
                        depth,
                    );
                }
            }
            _ => {}
        }
    }

    fn comparison(&mut self, condition: Condition, truth: bool, depth: usize) {
        let condition = if truth { condition } else { condition.negate() };
        if self.engine.size_of(&condition.left) != self.engine.size_of(&condition.right) {
            return;
        }
        let (Some(left), Some(right)) = (
            self.engine.lookup(self.constraints, &condition.left),
            self.engine.lookup(self.constraints, &condition.right),
        ) else {
            return;
        };
        let (left, right) = L::refine(condition.relation, &left, &right);
        self.narrow(condition.left, left, depth + 1);
        self.narrow(condition.right, right, depth + 1);
    }

    /// Narrows an operand to a description, and the values that it is
    /// computed from by invertible operations.
    fn narrow(&mut self, operand: Operand, description: L::Value, depth: usize) {
        if !self.feasible {
            return;
        }
        if L::is_bottom(&description) {
            self.feasible = false;
            return;
        }
        let Operand::Value { id } = operand else {
            let Some(current) = self.engine.lookup(self.constraints, &operand) else {
                return;
            };
            if L::is_bottom(&L::meet(&current, &description)) {
                self.feasible = false;
            }
            return;
        };
        let Some(current) = self.engine.lookup(self.constraints, &operand) else {
            return;
        };
        let narrowed = L::meet(&current, &description);
        if L::is_bottom(&narrowed) {
            self.feasible = false;
            return;
        }
        // Record the constraint even when it narrows nothing yet: the value
        // may grow later, and the constraints at the start of a block only
        // keep what every edge into it records.
        let unchanged = self.constraints.get(&id) == Some(&narrowed);
        if self.constraints.len() < MAX_CONSTRAINTS || self.constraints.contains_key(&id) {
            self.constraints.insert(id, narrowed.clone());
        }
        if unchanged {
            return;
        }
        if depth > MAX_REFINE_DEPTH {
            return;
        }
        let ssa = self.engine.ssa;
        let Some(op) = ssa.definition(id) else {
            return;
        };
        let size = ssa.value(id).cell.size;
        let constant = |operand: &Operand| match operand {
            Operand::Constant { value, size } => Some(L::constant(*value, *size)),
            Operand::Value { .. } => None,
        };
        match (op.opcode, op.inputs.as_slice()) {
            (Opcode::Copy, [x]) => self.narrow(*x, narrowed, depth + 1),
            (Opcode::IntZext, [x]) => {
                let inner = self.engine.size_of(x);
                let low = L::operate(Opcode::SubPiece, &[&narrowed, &L::constant(0, 4)], inner);
                self.narrow(*x, low, depth + 1);
            }
            (Opcode::SubPiece, [x, Operand::Constant { value: 0, .. }]) => {
                // The low part of a zero extension or of an insertion at
                // the bottom is the value that was extended or inserted.
                if let Operand::Value { id: whole } = x
                    && let Some(definition) = ssa.definition(*whole)
                {
                    let inner = match (definition.opcode, definition.inputs.as_slice()) {
                        (Opcode::IntZext, [y]) => Some(*y),
                        (Opcode::Insert, [_, y, Operand::Constant { value: 0, .. }]) => Some(*y),
                        _ => None,
                    };
                    if let Some(inner) = inner
                        && self.engine.size_of(&inner) == size
                    {
                        self.narrow(inner, narrowed, depth + 1);
                    }
                }
            }
            (Opcode::IntAdd, [x, c]) | (Opcode::IntAdd, [c, x]) if constant(c).is_some() => {
                let c = constant(c).expect("checked");
                let before = L::operate(Opcode::IntSub, &[&narrowed, &c], size);
                self.narrow(*x, before, depth + 1);
            }
            (Opcode::IntSub, [x, c]) if constant(c).is_some() => {
                let c = constant(c).expect("checked");
                let before = L::operate(Opcode::IntAdd, &[&narrowed, &c], size);
                self.narrow(*x, before, depth + 1);
            }
            _ => {}
        }
    }
}
