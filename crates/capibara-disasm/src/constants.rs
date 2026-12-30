//! The constants that code computes in registers.
//!
//! ARM64 builds a constant wider than 16 bits, or an address, with two or
//! more instructions, and compilers put other instructions between them. No
//! operand holds the value, so this module follows registers through a
//! function.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use capibara_ir::{LanguageInfo, Opcode, Varnode};
use capibara_loader::Image;
use capibara_platform::compiler_spec;

use crate::value::{CallEffects, Evaluator, Expr, InputSource, RegisterBases};
use crate::{Block, Flow, Function, Insn, Program};

/// What one instruction does with constants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Constants {
    /// The general registers that it writes, with the value if it's a
    /// constant.
    pub registers: Vec<(Varnode, Option<u64>)>,
    /// The general registers that it reads.
    pub reads: Vec<Varnode>,
    /// True if it reads a register that holds a page address from adrp, the
    /// first half of an address.
    pub reads_page: bool,
    /// The constant addresses that it loads from or stores to.
    pub addresses: Vec<u64>,
    /// The constants that it stores in the stack frame, with their sizes.
    pub frame_stores: Vec<(u64, u32)>,
    /// The number of the system call that it makes, if it's a constant.
    pub system_call: Option<u64>,
}

/// The most instructions that one evaluator runs. It searches the earlier
/// stores for each load, so very long blocks continue with a new one.
const MAX_RUN: usize = 1024;

/// The register that holds the number of a Linux system call.
const SYSTEM_CALL_REGISTER: &str = "x8";

/// The registers that hold a constant, with the value and whether it's a
/// page address from adrp.
type Known = HashMap<Varnode, (u64, bool)>;

struct Tracker<'a> {
    program: &'a Program,
    language: &'a LanguageInfo,
    bases: RegisterBases,
    effects: CallEffects,
    /// The registers to follow: x0 to x30 and the stack pointer. Code can
    /// also keep values in hundreds of system registers, and following those
    /// would take hours on a small file made for it.
    general: HashSet<Varnode>,
    frame: Vec<Varnode>,
}

/// Follows the constants in a function: where paths join, a register holds
/// a constant if it holds the same one on every path. `frame` names the
/// registers that point into the stack frame.
pub fn constants(
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    function: &Function,
    frame: &[&str],
) -> BTreeMap<u64, Constants> {
    let named = |names: &mut dyn Iterator<Item = &str>| -> Vec<Varnode> {
        names
            .filter_map(|name| language.registers.by_name(name))
            .map(|register| register.varnode)
            .collect()
    };
    let convention = compiler_spec(image.arch, image.format).default_convention();
    let tracker = Tracker {
        program,
        language,
        bases: RegisterBases::new(language),
        effects: CallEffects {
            unaffected: named(&mut convention.unaffected.iter().map(String::as_str)),
        },
        general: language
            .registers
            .all()
            .iter()
            .filter(|register| {
                let number = register.name.strip_prefix('x');
                register.name == "sp" || number.is_some_and(|number| number.parse::<u8>().is_ok())
            })
            .map(|register| register.varnode)
            .collect(),
        frame: named(&mut frame.iter().copied()),
    };
    let blocks: HashMap<u64, &Block> = function
        .blocks
        .iter()
        .map(|block| (block.start, block))
        .collect();
    let reached: BTreeSet<u64> = function
        .blocks
        .iter()
        .flat_map(|block| &block.successors)
        .map(|edge| edge.target)
        .collect();
    let mut states: HashMap<u64, Known> = HashMap::new();
    let mut work = BTreeSet::new();
    for &start in blocks.keys() {
        if start == function.entry || !reached.contains(&start) {
            states.insert(start, Known::new());
            work.insert(start);
        }
    }
    let mut found = BTreeMap::new();
    // States only lose registers, so this ends.
    while let Some(start) = work.pop_first() {
        let Some(block) = blocks.get(&start) else {
            continue;
        };
        let known = tracker.block(block, states[&start].clone(), &mut found);
        for edge in &block.successors {
            let changed = match states.get_mut(&edge.target) {
                None => {
                    states.insert(edge.target, known.clone());
                    true
                }
                Some(state) => {
                    let before = state.len();
                    state.retain(|register, value| known.get(register) == Some(value));
                    state.len() != before
                }
            };
            if changed {
                work.insert(edge.target);
            }
        }
    }
    // Loops that nothing enters.
    for block in &function.blocks {
        if !states.contains_key(&block.start) {
            tracker.block(block, Known::new(), &mut found);
        }
    }
    found
}

impl Tracker<'_> {
    fn evaluator(&self, known: &Known) -> Evaluator<'_> {
        let mut evaluator = Evaluator::new(self.language, &self.bases, self.effects.clone());
        for (register, &(value, _)) in known {
            evaluator.set(register, Rc::new(Expr::Const(value, register.size as u8)));
        }
        evaluator
    }

    /// Runs a block that starts with the constants in `known`. Records what
    /// its instructions do, and returns the constants at its end.
    fn block(
        &self,
        block: &Block,
        mut known: Known,
        found: &mut BTreeMap<u64, Constants>,
    ) -> Known {
        let mut evaluator = self.evaluator(&known);
        for (index, site) in block.instructions.iter().enumerate() {
            let Some(insn) = self.program.instructions.get(site) else {
                break;
            };
            if index % MAX_RUN == MAX_RUN - 1 {
                evaluator = self.evaluator(&known);
            }
            let mut constants = self.step(&mut evaluator, insn);
            let mnemonic = self.program.assembly.get(site).map(|text| &*text.mnemonic);
            if mnemonic == Some("svc") {
                constants.system_call = self
                    .language
                    .registers
                    .by_name(SYSTEM_CALL_REGISTER)
                    .and_then(|register| known.get(&register.varnode))
                    .map(|&(number, _)| number);
            }
            constants.reads_page = constants
                .reads
                .iter()
                .any(|register| known.get(register).is_some_and(|&(_, page)| page));
            let page = mnemonic == Some("adrp");
            for &(register, value) in &constants.registers {
                match value {
                    Some(value) => known.insert(register, (value, page)),
                    None => known.remove(&register),
                };
            }
            if matches!(insn.flow, Flow::Call(_) | Flow::IndirectCall) {
                evaluator.clobber();
                known.retain(|register, _| {
                    self.effects
                        .unaffected
                        .iter()
                        .any(|kept| kept.space == register.space && kept.offset == register.offset)
                });
            }
            found.insert(*site, constants);
        }
        known
    }

    /// Runs one instruction and collects what it does with constants.
    fn step(&self, evaluator: &mut Evaluator<'_>, insn: &Insn) -> Constants {
        let mut constants = Constants::default();
        let instruction = &insn.instruction;
        let ops = &instruction.ops;
        let general = |varnode: &Varnode| {
            self.bases
                .general(self.language, varnode)
                .filter(|register| self.general.contains(register))
        };
        let mut written: Vec<Varnode> = Vec::new();
        for op in ops {
            for register in op.inputs.iter().filter_map(general) {
                // A register that the instruction wrote first isn't an input.
                if !written.contains(&register) && !constants.reads.contains(&register) {
                    constants.reads.push(register);
                }
            }
            if let Some(register) = op.output.as_ref().and_then(general)
                && !written.contains(&register)
            {
                written.push(register);
            }
        }
        evaluator.run(ops, instruction.address, instruction.length);
        for register in written {
            let value = evaluator.read(&register).constant();
            constants.registers.push((register, value));
        }
        for op in ops {
            let size = match op.opcode {
                Opcode::Load => op.output.map_or(0, |output| output.size),
                Opcode::Store => op.inputs.get(2).map_or(0, |value| value.size),
                _ => continue,
            };
            let Some(address) = op.inputs.get(1).map(|address| evaluator.read(address)) else {
                continue;
            };
            if let Some(address) = address.constant() {
                constants.addresses.push(address);
            } else if op.opcode == Opcode::Store
                && self.in_frame(evaluator, &address)
                && let Some(value) = evaluator.read(&op.inputs[2]).constant()
            {
                constants.frame_stores.push((value, size));
            }
        }
        constants
    }

    /// Returns true if an address is a fixed distance from a frame register.
    fn in_frame(&self, evaluator: &Evaluator<'_>, address: &Rc<Expr>) -> bool {
        let mut inputs = Vec::new();
        address.inputs(&mut inputs);
        let [input] = inputs[..] else {
            return false;
        };
        let Some(InputSource::Register(space, offset, _, _)) = evaluator.inputs.get(input as usize)
        else {
            return false;
        };
        !address.loads_memory()
            && self
                .frame
                .iter()
                .any(|register| register.space == *space && register.offset == *offset)
    }
}
