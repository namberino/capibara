//! Finding execution witnesses.
//!
//! A witness shows that some code can run: a chain of calls from an entry
//! point of the file to the function that holds the code, a path through
//! each function of the chain, and input values that drive execution along
//! the paths. The search follows the call graph backward from the code to
//! the entry points, instead of exploring every path of the program, and
//! runs each candidate path with symbolic values, asking Z3 at each branch
//! whether the path can still be taken.
//!
//! Calls that aren't on the chain don't run. Their results, and the values
//! of operations that the interpreter doesn't model, are free inputs of the
//! witness, in the order the path meets them. So are the registers on entry
//! and memory that neither the image nor the path wrote. A call that
//! doesn't run may have changed any writable data of the image, such as a
//! global variable, so after it, reads of that data are free inputs too. The witness lists
//! the values that the solver chose for all of them, and
//! [`crate::replay`] checks it by running the same chain with numbers.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use capibara_disasm::{CallTarget, EdgeKind, Function, Program};
use capibara_ir::{CallModel, LanguageInfo};
use capibara_loader::Image;
use z3::ast::{Ast, BV, Bool};
use z3::{Params, SatResult, Solver};

use crate::machine::{Driver, Exit, Machine, Stop};
use crate::smt_log;
use crate::value::{Domain, Terms};

/// Limits on the work of one search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most call chains to try.
    pub chains: usize,
    /// The most paths to try through each function of a chain.
    pub paths: usize,
    /// The most times a path may pass through one block, which bounds how
    /// often it goes around a loop.
    pub visits: usize,
    /// The most instructions that one search runs, over all paths.
    pub steps: usize,
    /// The resource limit of each solver check, in Z3's deterministic units.
    pub solver_resources: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            chains: 4,
            paths: 32,
            visits: 4,
            steps: 50_000,
            solver_resources: 2_000_000,
        }
    }
}

/// What a search looks for: an instruction of a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// The function that holds the instruction.
    pub function: u64,
    /// The instruction. For a match of a function rule, the entry.
    pub site: u64,
}

/// A step of a call chain: a function, and the call or jump that leaves it
/// for the next function, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStep {
    /// The function's entry.
    pub function: u64,
    /// The call or tail jump to the next function of the chain.
    pub leaves_at: Option<u64>,
}

/// A value that the path met and the interpreter didn't compute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeValue {
    /// The instruction that met it: a call that didn't run, or an
    /// instruction without modeled semantics.
    pub site: u64,
    /// The bytes of the value, least significant first.
    pub bytes: Vec<u8>,
}

/// An execution witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    /// The chain of calls from the entry point to the target.
    pub chain: Vec<ChainStep>,
    /// The blocks that the path runs through in each function of the
    /// chain, by block start.
    pub paths: Vec<Vec<u64>>,
    /// The stack pointer on entry.
    pub stack_pointer: u64,
    /// The values of the registers that the path reads before writing, by
    /// name, least significant byte first.
    pub registers: BTreeMap<String, Vec<u8>>,
    /// The bytes of memory that the path reads and that neither the image
    /// nor the path gave a value, by the number of calls that the path
    /// skipped before the read and the address. After a skipped call,
    /// writable data of the image counts too, since the call may have
    /// changed it.
    pub memory: BTreeMap<(u32, u64), u8>,
    /// The free values, in the order the path meets them.
    pub free_values: Vec<FreeValue>,
}

/// The result of a search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Search {
    /// A witness.
    Found(Witness),
    /// No witness within the limits, with the reason.
    NotFound(String),
}

/// What the search and replay need to know about the program.
pub struct Context<'a> {
    /// The image.
    pub image: &'a Image,
    /// The recovered code.
    pub program: &'a Program,
    /// The lifter's language.
    pub language: &'a LanguageInfo,
    /// What calls do to the stack and registers.
    pub calls: CallModel,
    /// The entry points of the search: program entry points first, then
    /// exports and other entries, then functions whose address the program
    /// takes.
    pub roots: Vec<u64>,
    /// The calls and tail jumps to each function: the caller and the site.
    callers: HashMap<u64, Vec<(u64, u64)>>,
}

impl<'a> Context<'a> {
    /// Gathers what searches need. `roots` are the entry points, in the
    /// order to prefer them.
    pub fn new(
        image: &'a Image,
        program: &'a Program,
        language: &'a LanguageInfo,
        roots: Vec<u64>,
    ) -> Context<'a> {
        let mut callers: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for function in program.functions.values() {
            for call in &function.calls {
                if let CallTarget::Function(target) = call.target {
                    callers
                        .entry(target)
                        .or_default()
                        .push((function.entry, call.address));
                }
            }
        }
        Context {
            image,
            program,
            language,
            calls: program.call_model(image, language),
            roots,
            callers,
        }
    }

    /// Returns the address that the stack pointer starts at: high in the
    /// address space, away from the image.
    pub fn stack_top(&self) -> u64 {
        let candidates: &[u64] = match self.image.arch.pointer_size() {
            4 => &[0x7ff0_0000, 0x5ff0_0000, 0x3ff0_0000],
            _ => &[0x7fff_fff0_0000, 0x5fff_fff0_0000],
        };
        candidates
            .iter()
            .copied()
            .find(|&top| {
                self.image.region_containing(top).is_none()
                    && self.image.region_containing(top - 0x10_0000).is_none()
            })
            .unwrap_or(candidates[0])
    }

    /// The name of the stack pointer register.
    pub fn stack_register(&self) -> &'static str {
        self.image.arch.stack_pointer()
    }

    /// Returns call chains from roots to a function, shortest first,
    /// preferring roots that come first in [`Context::roots`].
    pub fn chains(&self, function: u64, limit: usize) -> Vec<Vec<ChainStep>> {
        let rank: HashMap<u64, usize> = self
            .roots
            .iter()
            .enumerate()
            .map(|(index, &root)| (root, index))
            .collect();
        // Breadth-first search backward from the function, remembering the
        // next step toward it.
        let mut next: HashMap<u64, (u64, u64)> = HashMap::new();
        let mut seen = BTreeSet::from([function]);
        let mut queue = VecDeque::from([function]);
        let mut found: Vec<u64> = Vec::new();
        while let Some(current) = queue.pop_front() {
            if rank.contains_key(&current) {
                found.push(current);
            }
            for &(caller, site) in self.callers.get(&current).into_iter().flatten() {
                if seen.insert(caller) {
                    next.insert(caller, (site, current));
                    queue.push_back(caller);
                }
            }
        }
        // Shorter chains first, then preferred roots.
        let length = |mut root: u64| {
            let mut steps = 0;
            while let Some(&(_, callee)) = next.get(&root) {
                root = callee;
                steps += 1;
            }
            steps
        };
        found.sort_by_key(|&root| (rank[&root].min(1), length(root), rank[&root]));
        found
            .into_iter()
            .take(limit)
            .map(|root| {
                let mut chain = Vec::new();
                let mut current = root;
                while let Some(&(site, callee)) = next.get(&current) {
                    chain.push(ChainStep {
                        function: current,
                        leaves_at: Some(site),
                    });
                    current = callee;
                }
                chain.push(ChainStep {
                    function: current,
                    leaves_at: None,
                });
                chain
            })
            .collect()
    }
}

/// Returns paths of blocks from a function's entry to the block that holds
/// `site`, shortest first. A path passes through each block at most
/// `visits` times and reaches the target block only at its end.
pub fn block_paths(function: &Function, site: u64, visits: usize, limit: usize) -> Vec<Vec<u64>> {
    let Some(target) = function
        .blocks
        .iter()
        .find(|block| block.instructions.contains(&site))
        .map(|block| block.start)
    else {
        return Vec::new();
    };
    let successors: HashMap<u64, Vec<u64>> = function
        .blocks
        .iter()
        .map(|block| {
            (
                block.start,
                block
                    .successors
                    .iter()
                    .filter(|edge| edge.kind != EdgeKind::Exception)
                    .map(|edge| edge.target)
                    .filter(|target| function.block(*target).is_some())
                    .collect(),
            )
        })
        .collect();
    // Blocks from which the target can be reached, for pruning.
    let mut predecessors: HashMap<u64, Vec<u64>> = HashMap::new();
    for (&from, targets) in &successors {
        for &to in targets {
            predecessors.entry(to).or_default().push(from);
        }
    }
    let mut reaches = BTreeSet::from([target]);
    let mut work = vec![target];
    while let Some(block) = work.pop() {
        for &from in predecessors.get(&block).into_iter().flatten() {
            if reaches.insert(from) {
                work.push(from);
            }
        }
    }
    if !reaches.contains(&function.entry) {
        return Vec::new();
    }
    let mut paths = Vec::new();
    let mut queue: VecDeque<Vec<u64>> = VecDeque::from([vec![function.entry]]);
    let mut expansions = 0usize;
    while let Some(path) = queue.pop_front() {
        expansions += 1;
        if expansions > 100_000 || paths.len() >= limit {
            break;
        }
        let last = *path.last().expect("paths are never empty");
        if last == target {
            paths.push(path);
            continue;
        }
        for &next in successors.get(&last).into_iter().flatten() {
            let times = path.iter().filter(|&&block| block == next).count();
            if reaches.contains(&next) && times < visits && path.len() < 512 {
                let mut longer = path.clone();
                longer.push(next);
                queue.push_back(longer);
            }
        }
    }
    paths
}

/// The free inputs that a symbolic run creates.
#[derive(Clone, Default)]
struct Inputs {
    registers: BTreeMap<String, BV>,
    memory: BTreeMap<(u32, u64), BV>,
    free_values: Vec<(u64, BV)>,
}

/// Drives symbolic runs: creates inputs and keeps the path constraints in
/// the solver.
struct SymbolicDriver {
    solver: Solver,
    inputs: Inputs,
}

impl SymbolicDriver {
    fn new(limits: &Limits) -> SymbolicDriver {
        let solver = Solver::new();
        let mut params = Params::new();
        params.set_u32("rlimit", limits.solver_resources);
        params.set_u32("random_seed", 0);
        let _ = solver.set_params(&params);
        SymbolicDriver {
            solver,
            inputs: Inputs::default(),
        }
    }

    /// Adds a constraint if the path stays feasible with it, and returns
    /// whether it did.
    /// Fixes every input to the smallest value that keeps the path
    /// feasible, in a fixed order: registers by name, memory by address,
    /// then free values in the order the path met them. Z3 may give
    /// different models for the same constraints in different processes,
    /// but whether constraints can hold doesn't vary, so the witness that
    /// this leaves is the same in every run. Inputs that can be zero, which
    /// are most of them, take one check each. Gives up after `budget`
    /// checks, leaving the rest to the model.
    fn canonicalize(&mut self, budget: usize) {
        let mut values: Vec<BV> = self.inputs.registers.values().cloned().collect();
        values.extend(self.inputs.memory.values().cloned());
        values.extend(
            self.inputs
                .free_values
                .iter()
                .map(|(_, value)| value.clone()),
        );
        let mut checks = 0usize;
        for value in values {
            if !self.minimize(&value, budget, &mut checks) {
                return;
            }
        }
    }

    /// Fixes a value to the smallest number that keeps the constraints
    /// satisfiable: zero if it can be, or else, from the most significant
    /// bit down, each bit zero if it can be. Returns false if the solver
    /// gave up or the checks reached `budget`, which leaves the value
    /// partly free.
    fn minimize(&mut self, value: &BV, budget: usize, checks: &mut usize) -> bool {
        let bits = value.get_size();
        *checks += 1;
        if *checks > budget {
            return false;
        }
        if self.require(&value.eq(BV::from_u64(0, bits))) {
            return true;
        }
        for bit in (0..bits).rev() {
            *checks += 1;
            if *checks > budget {
                return false;
            }
            let zero = value.extract(bit, bit).eq(BV::from_u64(0, 1));
            if !self.require(&zero) && !self.require(&zero.not()) {
                return false;
            }
        }
        true
    }

    fn require(&mut self, condition: &Bool) -> bool {
        if let Some(known) = condition.simplify().as_bool() {
            return known;
        }
        self.solver.push();
        self.solver.assert(condition);
        if smt_log::check(&self.solver, "witness") == SatResult::Sat {
            return true;
        }
        let _ = self.solver.pop(1);
        false
    }
}

impl Driver<Terms> for SymbolicDriver {
    fn initial_register(&mut self, _: &mut Terms, name: &str, size: u32) -> BV {
        self.inputs
            .registers
            .entry(name.to_string())
            .or_insert_with(|| BV::new_const(format!("register_{name}"), 8 * size))
            .clone()
    }

    fn free_memory(&mut self, _: &mut Terms, address: u64, epoch: u32) -> BV {
        self.inputs
            .memory
            .entry((epoch, address))
            .or_insert_with(|| BV::new_const(format!("memory_{epoch}_{address:x}"), 8))
            .clone()
    }

    fn unknown(&mut self, _: &mut Terms, address: u64, size: u32) -> Option<BV> {
        let index = self.inputs.free_values.len();
        let value = BV::new_const(format!("free_{index}_{address:x}"), 8 * size);
        self.inputs.free_values.push((address, value.clone()));
        Some(value)
    }

    fn decide(&mut self, _: &mut Terms, condition: &BV) -> Option<bool> {
        let holds = Terms::is_true(condition);
        if self.require(&holds) {
            return Some(true);
        }
        self.require(&holds.not()).then_some(false)
    }

    fn address(&mut self, domain: &mut Terms, address: &BV) -> Option<u64> {
        if let Some(known) = domain.known(address) {
            return Some(known as u64);
        }
        // A choice that is the same in every run, since it decides what
        // memory the path reads: zero if it is feasible, or else the only
        // feasible address, as when an earlier choice fixed the pointer it
        // is relative to, or else the first of a few round addresses that
        // is feasible, as most addresses only need to be other than zero,
        // or else the smallest feasible address.
        let bits = address.get_size();
        if self.require(&address.eq(BV::from_u64(0, bits))) {
            return Some(0);
        }
        if smt_log::check(&self.solver, "witness") != SatResult::Sat {
            return None;
        }
        let model = self.solver.get_model()?;
        let value = model.eval(address, true)?.as_u64()?;
        self.solver.push();
        self.solver
            .assert(address.eq(BV::from_u64(value, bits)).not());
        let unique = smt_log::check(&self.solver, "witness") == SatResult::Unsat;
        let _ = self.solver.pop(1);
        if unique {
            return Some(value);
        }
        let round = [0x1000u64, 0x10_0000, 0x1000_0000]
            .into_iter()
            .find(|&value| self.require(&address.eq(BV::from_u64(value, bits))));
        if let Some(value) = round {
            return Some(value);
        }
        let mut checks = 0;
        self.minimize(address, ADDRESS_CHECKS, &mut checks);
        if smt_log::check(&self.solver, "witness") != SatResult::Sat {
            return None;
        }
        let model = self.solver.get_model()?;
        let value = model.eval(address, true)?.as_u64()?;
        let fixed = address.eq(BV::from_u64(value, address.get_size()));
        self.require(&fixed).then_some(value)
    }
}

/// Where a symbolic run of one function's path ended.
enum Reached<'a> {
    /// At the target or at the call that leaves for the next function,
    /// before running it.
    Site(Box<Machine<'a, Terms>>),
    /// The path can't be taken.
    Infeasible,
}

/// The most solver checks that making a witness canonical may take.
const CANONICAL_CHECKS: usize = 4096;
/// The most solver checks that choosing one symbolic address may take.
const ADDRESS_CHECKS: usize = 80;

/// Searches for a witness that execution reaches a target.
pub fn find_witness(context: &Context, target: Target, limits: &Limits) -> Search {
    // Code can belong to several functions, as when a conditional jump
    // leads into another function's code. Chains can end at any of them.
    let mut holders = vec![target.function];
    holders.extend(
        context
            .program
            .functions_containing(target.site)
            .map(|function| function.entry)
            .filter(|&entry| entry != target.function),
    );
    let mut chains = Vec::new();
    for holder in holders {
        let room = limits.chains.saturating_sub(chains.len());
        chains.extend(context.chains(holder, room));
    }
    if chains.is_empty() {
        return Search::NotFound("no chain of calls from an entry point reaches the code".into());
    }
    let mut steps = 0usize;
    let mut reasons = Vec::new();
    for chain in chains {
        let mut driver = SymbolicDriver::new(limits);
        let mut domain = Terms;
        let mut machine: Machine<Terms> = Machine::new(context.language, context.image);
        if let Some(register) = context.calls.return_register {
            machine.set_system_call_result(register);
        }
        let top = context.stack_top();
        let stack = domain.constant(
            u128::from(top),
            u32::from(context.image.arch.pointer_size()),
        );
        machine.set_register(&mut domain, context.stack_register(), stack);
        let mut paths = Vec::new();
        match explore(
            context,
            &chain,
            0,
            target,
            limits,
            &mut driver,
            &mut domain,
            machine,
            &mut paths,
            &mut steps,
        ) {
            Ok(true) => {
                driver.canonicalize(CANONICAL_CHECKS);
                if smt_log::check(&driver.solver, "witness") != SatResult::Sat {
                    reasons.push("the solver couldn't give a model".to_string());
                    continue;
                }
                let Some(model) = driver.solver.get_model() else {
                    continue;
                };
                let bytes = |value: &BV| -> Vec<u8> {
                    let size = value.get_size() / 8;
                    (0..size)
                        .map(|index| {
                            model
                                .eval(&value.extract(8 * index + 7, 8 * index), true)
                                .and_then(|byte| byte.as_u64())
                                .unwrap_or(0) as u8
                        })
                        .collect()
                };
                return Search::Found(Witness {
                    chain,
                    paths,
                    stack_pointer: top,
                    registers: driver
                        .inputs
                        .registers
                        .iter()
                        .map(|(name, value)| (name.clone(), bytes(value)))
                        .collect(),
                    memory: driver
                        .inputs
                        .memory
                        .iter()
                        .map(|(&key, value)| (key, bytes(value)[0]))
                        .collect(),
                    free_values: driver
                        .inputs
                        .free_values
                        .iter()
                        .map(|(site, value)| FreeValue {
                            site: *site,
                            bytes: bytes(value),
                        })
                        .collect(),
                });
            }
            Ok(false) => reasons.push(format!(
                "no feasible path among the paths tried along the chain from {:#x}",
                chain[0].function
            )),
            Err(reason) => reasons.push(reason),
        }
        if steps >= limits.steps {
            reasons.push("the search ran out of steps".into());
            break;
        }
    }
    reasons.dedup();
    Search::NotFound(reasons.join("; "))
}

/// Tries the paths of one function of the chain, and recursively the rest
/// of the chain. Returns true when a path reaches the target, with the
/// solver holding its constraints.
#[allow(clippy::too_many_arguments)]
fn explore<'a>(
    context: &Context<'a>,
    chain: &[ChainStep],
    level: usize,
    target: Target,
    limits: &Limits,
    driver: &mut SymbolicDriver,
    domain: &mut Terms,
    machine: Machine<'a, Terms>,
    paths: &mut Vec<Vec<u64>>,
    steps: &mut usize,
) -> Result<bool, String> {
    let step = &chain[level];
    let Some(function) = context.program.functions.get(&step.function) else {
        return Err(format!("no function at {:#x}", step.function));
    };
    let stop = step.leaves_at.unwrap_or(target.site);
    if step.leaves_at.is_none() && stop == function.entry {
        return Ok(true);
    }
    for path in block_paths(function, stop, limits.visits, limits.paths) {
        if *steps >= limits.steps {
            return Ok(false);
        }
        driver.solver.push();
        let saved = driver.inputs.clone();
        let mut attempt = machine.clone();
        let reached = run_path(
            context,
            function,
            &path,
            stop,
            driver,
            domain,
            &mut attempt,
            steps,
        );
        if let Reached::Site(mut at_site) = reached {
            if step.leaves_at.is_none() {
                paths.push(path);
                return Ok(true);
            }
            // Run the call or jump into the next function.
            let next = chain[level + 1].function;
            if enter(context, stop, next, driver, domain, &mut at_site) {
                paths.push(path.clone());
                if explore(
                    context,
                    chain,
                    level + 1,
                    target,
                    limits,
                    driver,
                    domain,
                    *at_site,
                    paths,
                    steps,
                )? {
                    return Ok(true);
                }
                paths.pop();
            }
        }
        let _ = driver.solver.pop(1);
        driver.inputs = saved;
    }
    Ok(false)
}

/// Runs the instruction at `site`, which must call or jump to `next`.
fn enter(
    context: &Context,
    site: u64,
    next: u64,
    driver: &mut SymbolicDriver,
    domain: &mut Terms,
    machine: &mut Machine<Terms>,
) -> bool {
    let Some(insn) = context.program.instructions.get(&site) else {
        return false;
    };
    let size = u32::from(context.image.arch.pointer_size());
    match machine.execute(domain, driver, &insn.instruction) {
        Ok(Exit::Call(target) | Exit::Jump(target)) => target == next,
        Ok(Exit::CallIndirect(value) | Exit::Indirect(value)) => {
            let wanted = domain.constant(u128::from(next), size);
            let value = Terms::fit_to(&value, 8 * size);
            driver.require(&value.eq(wanted))
        }
        _ => false,
    }
}

impl Terms {
    /// Fits a value to `bits` bits.
    pub(crate) fn fit_to(value: &BV, bits: u32) -> BV {
        let size = value.get_size();
        match size.cmp(&bits) {
            std::cmp::Ordering::Equal => value.clone(),
            std::cmp::Ordering::Greater => value.extract(bits - 1, 0),
            std::cmp::Ordering::Less => value.zero_ext(bits - size),
        }
    }
}

/// Runs a path of blocks symbolically up to `stop`, without running it.
#[allow(clippy::too_many_arguments)]
fn run_path<'a>(
    context: &Context<'a>,
    function: &Function,
    path: &[u64],
    stop: u64,
    driver: &mut SymbolicDriver,
    domain: &mut Terms,
    machine: &mut Machine<'a, Terms>,
    steps: &mut usize,
) -> Reached<'a> {
    let size = u32::from(context.image.arch.pointer_size());
    for (position, &start) in path.iter().enumerate() {
        let last = position + 1 == path.len();
        let Some(block) = function.block(start) else {
            return Reached::Infeasible;
        };
        for (index, &address) in block.instructions.iter().enumerate() {
            if last && address == stop {
                return Reached::Site(Box::new(machine.clone()));
            }
            *steps += 1;
            let Some(insn) = context.program.instructions.get(&address) else {
                return Reached::Infeasible;
            };
            let instruction = &insn.instruction;
            let exit = match machine.execute(domain, driver, instruction) {
                Ok(exit) => exit,
                Err(Stop::Abandoned | Stop::TooWide | Stop::Malformed) => {
                    return Reached::Infeasible;
                }
            };
            let end_of_block = index + 1 == block.instructions.len();
            let next_block = path.get(position + 1).copied();
            let next = instruction.next_address();
            let wanted = if end_of_block { next_block } else { Some(next) };
            let feasible = match exit {
                Exit::Next => wanted.is_none_or(|wanted| wanted == next),
                Exit::Jump(target) => wanted.is_none_or(|wanted| wanted == target),
                Exit::Conditional { condition, target } => match wanted {
                    None => true,
                    Some(wanted) if wanted == target && wanted == next => true,
                    Some(wanted) if wanted == target => driver.require(&Terms::is_true(&condition)),
                    Some(wanted) if wanted == next => {
                        driver.require(&Terms::is_true(&condition).not())
                    }
                    Some(_) => false,
                },
                Exit::Indirect(value) => match wanted {
                    None => true,
                    Some(wanted) => {
                        let wanted = domain.constant(u128::from(wanted), size);
                        driver.require(&Terms::fit_to(&value, 8 * size).eq(wanted))
                    }
                },
                Exit::Call(_) | Exit::CallIndirect(_) => {
                    stub_call(context, address, driver, domain, machine)
                        && wanted.is_none_or(|wanted| wanted == next)
                }
                Exit::Return(_) => false,
            };
            if !feasible || *steps > 10_000_000 {
                return Reached::Infeasible;
            }
        }
    }
    Reached::Infeasible
}

/// Finishes a call that doesn't run, after the call instruction pushed the
/// return address: removes the return address and any arguments that the
/// callee removes, and gives the return register a free value.
pub(crate) fn stub_call<D: Domain>(
    context: &Context,
    site: u64,
    driver: &mut dyn Driver<D>,
    domain: &mut D,
    machine: &mut Machine<D>,
) -> bool {
    let size = u32::from(context.image.arch.pointer_size());
    let change = context
        .calls
        .stack_changes
        .get(&site)
        .copied()
        .or(context.calls.stack_change)
        .unwrap_or(u64::from(size));
    let register = context.stack_register();
    let Some(stack) = machine.register(domain, register) else {
        return false;
    };
    let delta = domain.constant(u128::from(change), size);
    let Some(moved) = domain.operate(capibara_ir::Opcode::IntAdd, &[stack, delta], size) else {
        return false;
    };
    machine.set_register(domain, register, moved);
    if let Some(result) = context.calls.return_register {
        let Some(name) = context
            .language
            .registers
            .at(&result)
            .map(|register| register.name.clone())
        else {
            return false;
        };
        let Some(value) = driver.unknown(domain, site, result.size) else {
            return false;
        };
        machine.set_register(domain, &name, value);
    }
    machine.skip_call();
    true
}
