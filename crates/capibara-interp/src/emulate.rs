//! Emulating functions with numbers, in a model of the process.
//!
//! The emulator runs a function of the file from its entry, follows the
//! calls it makes into the file's code, and runs a stub for each call to a
//! library function of the [`System`] model. It records what normalization
//! needs: the library functions that each call reaches and how the program
//! found them, the stores of function addresses into the file's data, and
//! the strings that the program writes to memory.
//!
//! Inputs that the emulator can't know, such as the arguments of the
//! function it starts in, are zero. Execution follows one path, which the
//! values decide, so the emulator finds what the program computes on that
//! path only.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use capibara_disasm::Program;
use capibara_ir::{CallModel, Instruction, LanguageInfo, Lifter, Varnode};
use capibara_loader::{Arch, Format, Image};
use capibara_platform::{import_stack_change, is_noreturn};

use crate::machine::{Driver, Exit, Machine};
use crate::system::{FoundBy, System};
use crate::value::{Concrete, Domain, Numbers};

/// Limits on one emulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmulationLimits {
    /// The most instructions to run.
    pub steps: usize,
    /// The most nested calls into the file's code. Deeper calls are
    /// skipped and return zero.
    pub depth: usize,
    /// The most instructions to run without finding anything: a call to a
    /// library function, a store of a function's address, or a string.
    pub idle: usize,
}

impl Default for EmulationLimits {
    fn default() -> EmulationLimits {
        EmulationLimits {
            steps: 1_000_000,
            depth: 12,
            idle: 100_000,
        }
    }
}

/// A call that reached a library function of the model.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ApiCall {
    /// The call or jump instruction.
    pub site: u64,
    /// The library, in lowercase.
    pub library: String,
    /// The function.
    pub name: String,
    /// How the program found the function's address.
    pub found_by: FoundBy,
}

/// A store of a library function's address into the file's memory, such as
/// a global variable that later calls go through.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SlotWrite {
    /// The address that the store wrote.
    pub slot: u64,
    /// The library, in lowercase.
    pub library: String,
    /// The function.
    pub name: String,
    /// How the program found the function's address.
    pub found_by: FoundBy,
}

/// How a recovered string came to be in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StringKind {
    /// Built on the stack by instructions outside loops, as from constants.
    Stack,
    /// Written by code in a loop, or anywhere other than the stack, as by a
    /// decoding routine.
    Decoded,
}

/// A string that the program wrote to memory and that the file doesn't
/// contain.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecoveredString {
    /// The instruction where the string was complete: the call that the
    /// function holding the string made next, or for a string that a
    /// called function wrote, the call to that function.
    pub site: u64,
    /// The address of the string in the emulated memory.
    pub address: u64,
    /// The text.
    pub text: String,
    /// `ascii` or `utf16`.
    pub encoding: &'static str,
    /// How the string came to be.
    pub kind: StringKind,
    /// True if the address is in the file's image.
    pub in_image: bool,
}

/// Why an emulation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The function returned.
    Returned,
    /// The program called a function that never returns, such as
    /// `ExitProcess`.
    Exited,
    /// The emulation reached its limit of instructions.
    Steps,
    /// The emulation ran its limit of instructions without finding
    /// anything.
    Idle,
    /// Execution reached an address without code.
    NoCode(u64),
    /// The interpreter couldn't run an instruction.
    Stopped(u64),
}

/// What one emulation found.
#[derive(Clone, Debug, Default)]
pub struct Emulation {
    /// The calls to library functions, in order.
    pub calls: Vec<ApiCall>,
    /// The stores of library function addresses into the file's memory.
    pub slots: Vec<SlotWrite>,
    /// The strings that the program wrote.
    pub strings: Vec<RecoveredString>,
    /// The instructions run.
    pub steps: usize,
    /// Why the emulation ended, if it did.
    pub end: Option<End>,
    /// The conditional jumps that ran, by address, and the directions
    /// they went: bit 0 for taken and bit 1 for not taken.
    pub branches: BTreeMap<u64, u8>,
}

/// What a call of a function with arguments did.
#[derive(Clone, Debug, Default)]
pub struct CallOutcome {
    /// What the run found.
    pub emulation: Emulation,
    /// The function's result, from the result register, if it returned.
    pub result: Option<u64>,
    /// The bytes that the function wrote whose values are known, by
    /// address.
    pub written: BTreeMap<u64, u8>,
}

/// The code to run: the instructions of the recovered program, and others
/// that the emulator lifts when execution reaches them.
struct Code<'a> {
    image: &'a Image,
    program: &'a Program,
    lifter: &'a mut dyn Lifter,
    lifted: HashMap<u64, Instruction>,
}

impl Code<'_> {
    fn load(&mut self, address: u64) -> bool {
        if self.program.instructions.contains_key(&address) || self.lifted.contains_key(&address) {
            return true;
        }
        if !self.image.is_executable(address) {
            return false;
        }
        let Some(bytes) = self.image.bytes_from(address) else {
            return false;
        };
        let lifted = self.lifter.lift(address, bytes, 1);
        match lifted.instructions.into_iter().next() {
            Some(instruction) if instruction.address == address => {
                self.lifted.insert(address, instruction);
                true
            }
            _ => false,
        }
    }

    fn get(&self, address: u64) -> Option<&Instruction> {
        self.program
            .instructions
            .get(&address)
            .map(|insn| &insn.instruction)
            .or_else(|| self.lifted.get(&address))
    }
}

/// Supplies the model's memory and makes every choice from the numbers.
struct SystemDriver<'s> {
    system: &'s mut System,
    /// The seed of the values of registers that a run reads before writing
    /// them, or 0 for zeros.
    seed: u64,
}

impl Driver<Numbers> for SystemDriver<'_> {
    fn initial_register(&mut self, domain: &mut Numbers, name: &str, size: u32) -> Concrete {
        let value = match name {
            "FS_OFFSET" | "GS_OFFSET" | "tpidr_el0" => self.system.thread_block(),
            _ if self.seed != 0 => {
                // FNV-1a over the name, mixed with the seed.
                let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ self.seed;
                for byte in name.bytes() {
                    hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
                }
                hash ^ (hash >> 29)
            }
            _ => 0,
        };
        domain.constant(u128::from(value), size)
    }

    fn free_memory(&mut self, domain: &mut Numbers, address: u64, _: u32) -> Concrete {
        domain.constant(u128::from(self.system.byte(address)), 1)
    }

    fn unknown(&mut self, domain: &mut Numbers, _: u64, size: u32) -> Option<Concrete> {
        Some(domain.constant(0, size))
    }

    fn decide(&mut self, domain: &mut Numbers, condition: &Concrete) -> Option<bool> {
        domain.known(condition).map(|value| value & 1 == 1)
    }

    fn address(&mut self, domain: &mut Numbers, address: &Concrete) -> Option<u64> {
        domain.known(address).map(|value| value as u64)
    }

    fn computes_user_ops(&self) -> bool {
        true
    }

    fn user_op(
        &mut self,
        _: &mut Numbers,
        name: &str,
        inputs: &[Concrete],
        size: u32,
    ) -> Option<Concrete> {
        let inputs: Vec<Vec<u8>> = inputs.iter().map(|value| value.bytes().to_vec()).collect();
        crate::simd::user_op(name, &inputs, size as usize).map(|bytes| Concrete::from_bytes(&bytes))
    }
}

/// Emulates functions of one file.
pub struct Emulator<'a> {
    image: &'a Image,
    /// The format whose process the model imitates.
    format: Format,
    language: &'a LanguageInfo,
    calls: CallModel,
    code: Code<'a>,
    system: System,
    stack_top: u64,
    /// Instructions inside loops, which decoding routines run in, of the
    /// functions that emulations entered.
    loops: HashSet<u64>,
    /// The functions whose loops are in `loops`.
    looked_at: HashSet<u64>,
    /// Strings that the file contains, which the emulator doesn't report.
    known_strings: HashSet<String>,
    /// Every run of [`GRAM`] bytes in the known strings, for telling
    /// strings that the program assembles from its own strings, such as
    /// formatted messages, from hidden ones.
    known_grams: HashSet<[u8; GRAM]>,
    /// The seed of initial register values, or 0 for zeros.
    register_seed: u64,
}

/// The length of the runs of known strings that a recovered string may
/// share.
const GRAM: usize = 8;
/// The shortest string that the emulator reports.
const SHORTEST: usize = 5;

/// The state of one emulation.
struct Run<'m> {
    machine: Machine<'m, Numbers>,
    domain: Numbers,
    system: System,
    /// The call instructions of the functions that are running, with their
    /// return addresses, innermost last.
    frames: Vec<(u64, u64)>,
    /// The last call or jump, and whether it was a call.
    transfer: (u64, bool),
    /// Bytes written since the last scan for strings.
    dirty: BTreeSet<u64>,
    /// The instruction that last wrote each byte, and the number of the
    /// store that wrote it.
    writers: HashMap<u64, (u64, usize)>,
    /// The stores so far.
    stores: usize,
    /// The strings reported, by address and text.
    reported: HashSet<(u64, String)>,
    found: Emulation,
}

impl<'a> Emulator<'a> {
    /// Prepares to emulate functions of a file. `lifter` lifts code that
    /// recovery didn't find, and `known_strings` are the strings that the
    /// file contains, which emulations don't report.
    pub fn new(
        image: &'a Image,
        program: &'a Program,
        language: &'a LanguageInfo,
        lifter: &'a mut dyn Lifter,
        known_strings: HashSet<String>,
    ) -> Emulator<'a> {
        let stack_top = match image.arch {
            Arch::X86 => [0x7ff0_0000u64, 0x5ff0_0000, 0x3ff0_0000],
            Arch::X86_64 | Arch::Aarch64 => [0x7fff_fff0_0000, 0x5fff_fff0_0000, 0x3fff_fff0_0000],
        }
        .into_iter()
        .find(|&top| {
            image.region_containing(top - 1).is_none()
                && image.region_containing(top - 0x10_0000).is_none()
        })
        .unwrap_or(0x7ff0_0000);
        Emulator {
            image,
            format: crate::system::model_format(image),
            language,
            calls: program.call_model(image, language),
            code: Code {
                image,
                program,
                lifter,
                lifted: HashMap::new(),
            },
            system: System::new(image, stack_top),
            stack_top,
            loops: HashSet::new(),
            looked_at: HashSet::new(),
            known_grams: known_strings
                .iter()
                .flat_map(|text| {
                    text.as_bytes()
                        .windows(GRAM)
                        .map(|window| window.try_into().unwrap_or([0; GRAM]))
                        .collect::<Vec<[u8; GRAM]>>()
                })
                .collect(),
            known_strings,
            register_seed: 0,
        }
    }

    /// Returns true if runs of known strings cover at least half of a
    /// string, as when the program formats a message or joins its own
    /// strings.
    fn mostly_known(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        if bytes.len() < GRAM {
            return false;
        }
        let mut covered = vec![false; bytes.len()];
        for (start, window) in bytes.windows(GRAM).enumerate() {
            let window: [u8; GRAM] = window.try_into().unwrap_or([0; GRAM]);
            if self.known_grams.contains(&window) {
                covered[start..start + GRAM]
                    .iter_mut()
                    .for_each(|slot| *slot = true);
            }
        }
        2 * covered.iter().filter(|&&slot| slot).count() >= bytes.len()
    }

    /// Notes the instructions in loops of the function at `entry`.
    fn enter(&mut self, entry: u64) {
        if !self.looked_at.insert(entry) {
            return;
        }
        let Some(function) = self.code.program.functions.get(&entry) else {
            return;
        };
        let (_, starts) = function.graph();
        for found in function.loops() {
            for &block in &found.blocks {
                if let Some(block) = function.block(starts[block]) {
                    self.loops.extend(block.instructions.iter().copied());
                }
            }
        }
    }

    fn pointer(&self) -> u32 {
        u32::from(self.image.arch.pointer_size())
    }

    fn stack_register(&self) -> &'static str {
        self.image.arch.stack_pointer()
    }

    fn result_register(&self) -> &'static str {
        match self.image.arch {
            Arch::X86 => "EAX",
            Arch::X86_64 => "RAX",
            Arch::Aarch64 => "x0",
        }
    }

    /// Gives the registers that a run reads before writing them, such as
    /// a function's arguments, values made from a seed instead of zero.
    /// Tests use it to run functions on different inputs. The stack
    /// pointer and the thread block registers keep their model values.
    pub fn set_register_seed(&mut self, seed: u64) {
        self.register_seed = seed;
    }

    /// Emulates the function at `entry` within `limits`.
    pub fn run(&mut self, entry: u64, limits: &EmulationLimits) -> Emulation {
        let (mut run, ret, _) = self.start(entry);
        self.drive(&mut run, entry, ret, limits);
        run.found
    }

    /// Calls the function at `entry` with integer arguments, placed as the
    /// default calling convention of the file places them, after writing
    /// `input` to memory: pairs of an address and the bytes to write
    /// there. Returns what the run found, the function's result if it
    /// returned, and the bytes that it wrote whose values are known.
    pub fn call_function(
        &mut self,
        entry: u64,
        arguments: &[u64],
        input: &[(u64, Vec<u8>)],
        limits: &EmulationLimits,
    ) -> CallOutcome {
        let (mut run, ret, stack) = self.start(entry);
        for (address, bytes) in input {
            for (offset, byte) in bytes.iter().enumerate() {
                let value = run.domain.constant(u128::from(*byte), 1);
                run.machine
                    .store(&mut run.domain, address.wrapping_add(offset as u64), &value);
            }
        }
        let pointer = self.pointer();
        let convention = capibara_platform::compiler_spec(self.image.arch, self.format)
            .default_convention()
            .clone();
        for (index, argument) in arguments.iter().enumerate() {
            let value = run.domain.constant(u128::from(*argument), pointer);
            match convention.general_argument(index, pointer) {
                capibara_platform::Location::Register(name) => {
                    run.machine.set_register(&mut run.domain, &name, value);
                }
                capibara_platform::Location::Stack(offset) => {
                    run.machine
                        .store(&mut run.domain, stack.wrapping_add(offset), &value);
                }
                capibara_platform::Location::Join(_) => {}
            }
        }
        // The inputs and arguments aren't the function's writes.
        run.machine.take_stores();
        run.writers.clear();
        self.drive(&mut run, entry, ret, limits);
        let result = (run.found.end == Some(End::Returned))
            .then(|| self.read_register(&mut run, self.result_register()));
        let mut written = BTreeMap::new();
        for &address in run.writers.keys() {
            if let Some(byte) = run
                .machine
                .stored_byte(address)
                .and_then(|value| run.domain.known(value))
            {
                written.insert(address, byte as u8);
            }
        }
        CallOutcome {
            emulation: run.found,
            result,
            written,
        }
    }

    /// Prepares a run: the import slots filled, and a return address that
    /// ends it. Returns the run, the return address, and
    /// the stack pointer.
    fn start(&mut self, entry: u64) -> (Run<'a>, u64, u64) {
        let mut run = Run {
            machine: Machine::new(self.language, self.image),
            domain: Numbers,
            system: self.system.clone(),
            frames: Vec::new(),
            transfer: (entry, true),
            dirty: BTreeSet::new(),
            writers: HashMap::new(),
            stores: 0,
            reported: HashSet::new(),
            found: Emulation::default(),
        };
        run.machine.record_stores();
        let pointer = self.pointer();
        // Fill the import slots with the addresses of the model's functions.
        for import in &self.image.imports {
            if import.address == 0 {
                continue;
            }
            if let Some(address) = run.system.import_address(&import.library, &import.name) {
                let value = run.domain.constant(u128::from(address), pointer);
                run.machine.store(&mut run.domain, import.address, &value);
            }
        }
        run.machine.take_stores();
        // Leave the return address that ends the emulation where a call
        // leaves it.
        let stack = self.stack_top - 0x100;
        let ret = run.system.return_address();
        let value = run.domain.constant(u128::from(ret), pointer);
        match self.image.arch.link_register() {
            Some(link) => {
                run.machine.set_register(&mut run.domain, link, value);
            }
            None => {
                run.machine.store(&mut run.domain, stack, &value);
                run.machine.take_stores();
            }
        }
        let stack_value = run.domain.constant(u128::from(stack), pointer);
        run.machine
            .set_register(&mut run.domain, self.stack_register(), stack_value);
        (run, ret, stack)
    }

    /// Runs from `entry` until the run returns to `ret` or ends.
    fn drive(&mut self, run: &mut Run<'a>, entry: u64, ret: u64, limits: &EmulationLimits) {
        self.enter(entry);
        let mut pc = entry;
        // Calls and stores that were seen before don't count as findings,
        // so that a loop that calls a library function doesn't keep an
        // emulation going.
        let mut distinct: HashSet<(u64, String)> = HashSet::new();
        let mut counted = (0, 0, 0);
        let mut last_found = 0;
        let mut module_reads = 0;
        loop {
            if run.found.steps >= limits.steps {
                run.found.end = Some(End::Steps);
                break;
            }
            let now = (
                run.found.calls.len(),
                run.found.slots.len(),
                run.found.strings.len(),
            );
            if now != counted {
                let mut new = now.2 > counted.2;
                for call in &run.found.calls[counted.0..] {
                    new |= distinct.insert((call.site, call.name.clone()));
                }
                for write in &run.found.slots[counted.1..] {
                    new |= distinct.insert((write.slot, write.name.clone()));
                }
                counted = now;
                if new {
                    last_found = run.found.steps;
                }
            }
            // Reading modules, as code that walks export directories does,
            // is progress toward finding functions.
            if run.system.module_reads() != module_reads {
                module_reads = run.system.module_reads();
                last_found = run.found.steps;
            }
            if run.found.steps - last_found >= limits.idle {
                run.found.end = Some(End::Idle);
                break;
            }
            if pc == ret {
                run.found.end = Some(End::Returned);
                break;
            }
            if let Some((module, index, found_by)) = run.system.function_at(pc) {
                run.found.steps += 1;
                let (site, via_call) = run.transfer;
                self.scan(run, site);
                match self.call_library(run, module, index, found_by, site) {
                    Some(next) => {
                        if !via_call {
                            run.frames.pop();
                        }
                        pc = next;
                        continue;
                    }
                    None => {
                        run.found.end = Some(End::Exited);
                        break;
                    }
                }
            }
            if !self.code.load(pc) {
                run.found.end = Some(End::NoCode(pc));
                break;
            }
            let Some(instruction) = self.code.get(pc) else {
                run.found.end = Some(End::NoCode(pc));
                break;
            };
            let address = instruction.address;
            let next = instruction.next_address();
            run.found.steps += 1;
            let exit = {
                let mut driver = SystemDriver {
                    system: &mut run.system,
                    seed: self.register_seed,
                };
                run.machine
                    .execute(&mut run.domain, &mut driver, instruction)
            };
            self.record_stores(run, address);
            let exit = match exit {
                Ok(exit) => exit,
                Err(_) => {
                    run.found.end = Some(End::Stopped(address));
                    break;
                }
            };
            pc = match exit {
                Exit::Next => next,
                Exit::Jump(target) => {
                    run.transfer = (address, false);
                    target
                }
                Exit::Conditional { condition, target } => {
                    let known = run.domain.known(&condition);
                    let taken = known.is_some_and(|value| value & 1 == 1);
                    if known.is_some() {
                        *run.found.branches.entry(address).or_default() |=
                            if taken { 1 } else { 2 };
                    }
                    if taken { target } else { next }
                }
                Exit::Indirect(target) => {
                    run.transfer = (address, false);
                    known(&run.domain, &target)
                }
                Exit::Call(target) => {
                    let pc = self.call(run, address, next, target, limits);
                    self.enter(pc);
                    pc
                }
                Exit::CallIndirect(target) => {
                    let target = known(&run.domain, &target);
                    let pc = self.call(run, address, next, target, limits);
                    self.enter(pc);
                    pc
                }
                Exit::Return(target) => {
                    let target = known(&run.domain, &target);
                    let site = run.frames.last().map_or(address, |frame| frame.0);
                    self.scan(run, site);
                    run.frames.pop();
                    target
                }
            };
        }
        let end_site = run.frames.first().map_or(entry, |frame| frame.0);
        self.scan(run, end_site);
    }

    /// Handles a call instruction at `site` to `target`, and returns where
    /// execution goes next.
    fn call(
        &self,
        run: &mut Run,
        site: u64,
        next: u64,
        target: u64,
        limits: &EmulationLimits,
    ) -> u64 {
        run.transfer = (site, true);
        self.scan(run, site);
        if run.system.function_at(target).is_some() {
            return target;
        }
        let followed = run.frames.len() < limits.depth
            && (self.code.program.instructions.contains_key(&target)
                || self.image.is_executable(target));
        if followed {
            run.frames.push((site, next));
            return target;
        }
        // Skip the call: undo the push of the return address and the
        // arguments that the callee would remove, and return zero.
        let change = self
            .calls
            .stack_changes
            .get(&site)
            .copied()
            .or(self.calls.stack_change)
            .unwrap_or(u64::from(self.pointer()));
        self.move_stack(run, change);
        let zero = run.domain.constant(0, self.pointer());
        run.machine
            .set_register(&mut run.domain, self.result_register(), zero);
        next
    }

    fn move_stack(&self, run: &mut Run, change: u64) {
        let size = self.pointer();
        let stack = self.read_register(run, self.stack_register());
        let moved = run
            .domain
            .constant(u128::from(stack.wrapping_add(change)), size);
        run.machine
            .set_register(&mut run.domain, self.stack_register(), moved);
    }

    fn read_register(&self, run: &mut Run, name: &str) -> u64 {
        let Some(register) = self.language.registers.by_name(name) else {
            return 0;
        };
        let varnode: Varnode = register.varnode;
        let mut driver = SystemDriver {
            system: &mut run.system,
            seed: self.register_seed,
        };
        run.machine
            .read(&mut run.domain, &mut driver, &varnode)
            .ok()
            .and_then(|value| run.domain.known(&value))
            .unwrap_or(0) as u64
    }

    fn read_memory(&self, run: &mut Run, address: u64, size: u32) -> u64 {
        let mut driver = SystemDriver {
            system: &mut run.system,
            seed: self.register_seed,
        };
        run.machine
            .load(&mut run.domain, &mut driver, address, size)
            .ok()
            .and_then(|value| run.domain.known(&value))
            .unwrap_or(0) as u64
    }

    /// Returns a byte of memory without noting reads of the model.
    fn peek(&self, run: &Run, address: u64) -> u8 {
        if let Some(value) = run.machine.stored_byte(address) {
            return value.bytes().first().copied().unwrap_or(0);
        }
        if let Some(byte) = self.image.read_u8(address) {
            return byte;
        }
        run.system.peek(address)
    }

    fn write_memory(&self, run: &mut Run, address: u64, value: u64, size: u32) {
        let value = run.domain.constant(u128::from(value), size);
        run.machine.store(&mut run.domain, address, &value);
    }

    /// Returns argument `index` of a call to a library function, by the
    /// platform's calling convention, when the function starts.
    fn argument(&self, run: &mut Run, index: usize) -> u64 {
        let stack = self.read_register(run, self.stack_register());
        match (self.format, self.image.arch) {
            (Format::Pe, Arch::X86_64) => match index {
                0..=3 => self.read_register(run, ["RCX", "RDX", "R8", "R9"][index]),
                _ => self.read_memory(run, stack + 0x28 + 8 * (index as u64 - 4), 8),
            },
            (_, Arch::X86_64) => match index {
                0..=5 => self.read_register(run, ["RDI", "RSI", "RDX", "RCX", "R8", "R9"][index]),
                _ => self.read_memory(run, stack + 8 + 8 * (index as u64 - 6), 8),
            },
            (_, Arch::X86) => self.read_memory(run, stack + 4 + 4 * index as u64, 4),
            (_, Arch::Aarch64) => match index {
                0..=7 => {
                    let names = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
                    self.read_register(run, names[index])
                }
                _ => self.read_memory(run, stack + 8 * (index as u64 - 8), 8),
            },
        }
    }

    /// Reads a string of bytes or of 16-bit units from emulated memory.
    fn read_string(&self, run: &mut Run, address: u64, wide: bool) -> String {
        let mut text = String::new();
        let unit = if wide { 2 } else { 1 };
        for index in 0..512u64 {
            let value = self.read_memory(run, address + index * unit, unit as u32);
            if value == 0 {
                break;
            }
            text.push(char::from_u32(value as u32).unwrap_or('?'));
        }
        text
    }

    /// Runs the stub of a library function that the call at `site` reached,
    /// and returns the address it returns to, or None if the function never
    /// returns.
    fn call_library(
        &self,
        run: &mut Run,
        module: usize,
        index: usize,
        found_by: FoundBy,
        site: u64,
    ) -> Option<u64> {
        let library = run.system.modules[module].library.clone();
        let name = run.system.modules[module].exports[index].clone();
        run.found.calls.push(ApiCall {
            site,
            library: library.clone(),
            name: name.clone(),
            found_by,
        });
        if is_noreturn(self.format, &name) {
            return None;
        }
        let pointer = self.pointer();
        let result = self.stub(run, &name);
        let back = match self.image.arch.link_register() {
            Some(link) => self.read_register(run, link),
            None => {
                let stack = self.read_register(run, self.stack_register());
                self.read_memory(run, stack, pointer)
            }
        };
        let change = match (self.format, self.image.arch) {
            (_, Arch::Aarch64) => 0,
            (Format::Pe, Arch::X86) => {
                import_stack_change(self.image.arch, self.format, &library, &name)
                    .or_else(|| self.calls.stack_changes.get(&site).copied())
                    .unwrap_or(4)
            }
            _ => u64::from(pointer),
        };
        self.move_stack(run, change);
        let value = run.domain.constant(u128::from(result), pointer);
        run.machine
            .set_register(&mut run.domain, self.result_register(), value);
        Some(back)
    }

    /// Does what a library function does, as far as normalization needs, and
    /// returns its result.
    fn stub(&self, run: &mut Run, name: &str) -> u64 {
        let pointer = self.pointer();
        match name {
            "GetProcAddress" | "dlsym" | "dlvsym" => {
                let handle = self.argument(run, 0);
                let symbol = self.argument(run, 1);
                if name == "GetProcAddress" && symbol < 0x1_0000 {
                    return 0;
                }
                let text = self.read_string(run, symbol, false);
                let module = run.system.module_at(handle).or_else(|| {
                    // dlsym with RTLD_DEFAULT or RTLD_NEXT searches every
                    // library; the C library stands for them.
                    (self.format == Format::Elf).then(|| run.system.load("libc.so.6"))?
                });
                match module.and_then(|module| run.system.function_address(module, &text)) {
                    Some(address) if !text.is_empty() => {
                        run.system.found_by_name(address);
                        address
                    }
                    _ => 0,
                }
            }
            "LdrGetProcedureAddress" => {
                let handle = self.argument(run, 0);
                let string = self.argument(run, 1);
                let out = self.argument(run, 3);
                let buffer = self.read_memory(run, string + u64::from(pointer), pointer);
                let text = self.read_string(run, buffer, false);
                let address = run
                    .system
                    .module_at(handle)
                    .and_then(|module| run.system.function_address(module, &text));
                match address {
                    Some(address) if out != 0 => {
                        run.system.found_by_name(address);
                        self.write_memory(run, out, address, pointer);
                        0
                    }
                    _ => 0xc000_0139,
                }
            }
            "GetModuleHandleA" | "GetModuleHandleW" | "LoadLibraryA" | "LoadLibraryW"
            | "LoadLibraryExA" | "LoadLibraryExW" | "dlopen" => {
                let argument = self.argument(run, 0);
                if argument == 0 {
                    return self.image.base;
                }
                let text = self.read_string(run, argument, name.ends_with('W'));
                let loading = !name.starts_with("GetModuleHandle");
                let module = if loading {
                    run.system.load(&text)
                } else {
                    let key = crate::system::library_key(self.format, &text);
                    run.system.module(&key)
                };
                module.map_or(0, |module| run.system.modules[module].base)
            }
            "LdrLoadDll" => {
                let string = self.argument(run, 2);
                let out = self.argument(run, 3);
                let buffer = self.read_memory(run, string + u64::from(pointer), pointer);
                let text = self.read_string(run, buffer, true);
                match run.system.load(&text) {
                    Some(module) if out != 0 => {
                        let base = run.system.modules[module].base;
                        self.write_memory(run, out, base, pointer);
                        0
                    }
                    _ => 0xc000_0135,
                }
            }
            "VirtualAlloc" | "malloc" | "LocalAlloc" | "GlobalAlloc" | "HeapAlloc"
            | "RtlAllocateHeap" | "calloc" | "VirtualAllocEx" => {
                let size = match name {
                    "VirtualAlloc" | "LocalAlloc" | "GlobalAlloc" => self.argument(run, 1),
                    "HeapAlloc" | "RtlAllocateHeap" => self.argument(run, 2),
                    "VirtualAllocEx" => self.argument(run, 2),
                    "calloc" => self.argument(run, 0).saturating_mul(self.argument(run, 1)),
                    _ => self.argument(run, 0),
                };
                if name == "VirtualAlloc" && self.argument(run, 0) != 0 {
                    return self.argument(run, 0);
                }
                if size > 0x100_0000 {
                    return 0;
                }
                run.system.allocate(size)
            }
            "GetProcessHeap" => run.system.heap_handle(),
            "memcpy" | "memmove" | "RtlMoveMemory" | "RtlCopyMemory" => {
                let destination = self.argument(run, 0);
                let source = self.argument(run, 1);
                let size = self.argument(run, 2).min(0x1_0000);
                let bytes: Vec<u64> = (0..size)
                    .map(|offset| self.read_memory(run, source + offset, 1))
                    .collect();
                for (offset, byte) in bytes.into_iter().enumerate() {
                    self.write_memory(run, destination + offset as u64, byte, 1);
                }
                destination
            }
            "memset" => {
                let destination = self.argument(run, 0);
                let byte = self.argument(run, 1) & 0xff;
                let size = self.argument(run, 2).min(0x1_0000);
                for offset in 0..size {
                    self.write_memory(run, destination + offset, byte, 1);
                }
                destination
            }
            "strlen" | "lstrlenA" => {
                let text = self.argument(run, 0);
                self.read_string(run, text, false).len() as u64
            }
            "wcslen" | "lstrlenW" => {
                let text = self.argument(run, 0);
                self.read_string(run, text, true).encode_utf16().count() as u64
            }
            "strcpy" | "lstrcpyA" => {
                let destination = self.argument(run, 0);
                let source = self.argument(run, 1);
                let text = self.read_string(run, source, false);
                for (offset, byte) in text.bytes().chain([0]).enumerate() {
                    self.write_memory(run, destination + offset as u64, u64::from(byte), 1);
                }
                destination
            }
            // Checks for analysis tools find none.
            "IsDebuggerPresent" => 0,
            "CheckRemoteDebuggerPresent" => {
                let out = self.argument(run, 1);
                if out != 0 {
                    self.write_memory(run, out, 0, 4);
                }
                1
            }
            // Functions that return zero for success.
            name if name.starts_with("Reg") || name.starts_with("Nt") || name.starts_with("Zw") => {
                0
            }
            "WSAStartup" | "connect" | "bind" | "listen" | "setsockopt" => 0,
            _ => 1,
        }
    }

    /// Notes the stores that an instruction made: the bytes it wrote, and
    /// stores of library function addresses into the file's memory.
    fn record_stores(&self, run: &mut Run, site: u64) {
        let pointer = self.pointer();
        for (address, size) in run.machine.take_stores() {
            run.stores += 1;
            for offset in 0..u64::from(size) {
                let byte = address.wrapping_add(offset);
                run.dirty.insert(byte);
                run.writers.insert(byte, (site, run.stores));
            }
            if size == pointer && self.image.region_containing(address).is_some() {
                let mut value = 0u64;
                for offset in (0..u64::from(size)).rev() {
                    value = value << 8 | u64::from(self.peek(run, address + offset));
                }
                if let Some((module, index, found_by)) = run.system.function_at(value) {
                    let module = &run.system.modules[module];
                    run.found.slots.push(SlotWrite {
                        slot: address,
                        library: module.library.clone(),
                        name: module.exports[index].clone(),
                        found_by,
                    });
                }
            }
        }
    }

    /// Looks for strings among the bytes written since the last scan, and
    /// reports new ones at `site`.
    fn scan(&self, run: &mut Run, site: u64) {
        if run.dirty.is_empty() {
            return;
        }
        let dirty = std::mem::take(&mut run.dirty);
        let mut covered = 0u64;
        for &address in &dirty {
            if address < covered {
                continue;
            }
            for wide in [false, true] {
                if let Some((start, end, text)) = self.string_around(run, address, wide) {
                    covered = covered.max(end);
                    self.report(run, site, start, end, text, wide, &dirty);
                }
            }
        }
    }

    /// Returns the string of printable characters that holds the byte at
    /// `address`, with its start and end, if it is long enough and ends
    /// with a zero.
    fn string_around(&self, run: &Run, address: u64, wide: bool) -> Option<(u64, u64, String)> {
        const LONGEST: u64 = 4096;
        let printable =
            |byte: u8| (0x20..0x7f).contains(&byte) || matches!(byte, b'\t' | b'\n' | b'\r');
        if wide {
            // Units of a printable byte and a zero, starting at an even or
            // odd address.
            let unit = |at: u64| printable(self.peek(run, at)) && self.peek(run, at + 1) == 0;
            let first = [address, address.wrapping_sub(1)]
                .into_iter()
                .find(|&at| unit(at))?;
            let mut start = first;
            while first - start < LONGEST && unit(start.wrapping_sub(2)) {
                start -= 2;
            }
            let mut end = first;
            while end - start < LONGEST && unit(end) {
                end += 2;
            }
            if self.peek(run, end) != 0 || self.peek(run, end + 1) != 0 || (end - start) / 2 < 4 {
                return None;
            }
            let text: String = (start..end)
                .step_by(2)
                .map(|at| char::from(self.peek(run, at)))
                .collect();
            Some((start, end, text))
        } else {
            if !printable(self.peek(run, address)) {
                return None;
            }
            let mut start = address;
            while address - start < LONGEST && printable(self.peek(run, start.wrapping_sub(1))) {
                start -= 1;
            }
            let mut end = address;
            while end - start < LONGEST && printable(self.peek(run, end)) {
                end += 1;
            }
            if self.peek(run, end) != 0 || end - start < 4 {
                return None;
            }
            let text: String = (start..end)
                .map(|at| char::from(self.peek(run, at)))
                .collect();
            Some((start, end, text))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        run: &mut Run,
        site: u64,
        start: u64,
        end: u64,
        text: String,
        wide: bool,
        dirty: &BTreeSet<u64>,
    ) {
        // A string starts at the first byte written since the last look.
        // Bytes before it are older: data of the image, such as an array
        // that happens to have no zero at its end, or what a function that
        // returned left on the stack.
        let unit = if wide { 2 } else { 1 };
        let mut start = start;
        let mut text = text;
        while start < end && !dirty.contains(&start) {
            start += unit;
            text.remove(0);
        }
        if text.chars().count() < SHORTEST || self.mostly_known(&text) {
            return;
        }
        // Text is mostly letters and digits; runs of punctuation are usually
        // tables or other binary data in the printable range.
        let alphanumeric = text.chars().filter(char::is_ascii_alphanumeric).count();
        if self.known_strings.contains(&text)
            || alphanumeric < 3
            || 2 * alphanumeric < text.chars().count()
            || !run.reported.insert((start, text.clone()))
        {
            return;
        }
        // A short run that one store wrote is a number whose bytes happen
        // to be printable.
        let single = (start..end)
            .map(|at| run.writers.get(&at).map(|(_, store)| store))
            .collect::<HashSet<_>>()
            .len()
            == 1;
        if single && end - start < 8 {
            return;
        }
        let in_image = self.image.region_containing(start).is_some();
        // A string that the image already holds at the address isn't new.
        if in_image && (start..end).all(|at| self.image.read_u8(at) == Some(self.peek(run, at))) {
            return;
        }
        let on_stack = (self.stack_top - 0x10_0000..self.stack_top).contains(&start);
        let in_loop = (start..end).any(|at| {
            run.writers
                .get(&at)
                .is_some_and(|(writer, _)| self.loops.contains(writer))
        });
        let found = RecoveredString {
            site,
            address: start,
            text,
            encoding: if wide { "utf16" } else { "ascii" },
            kind: if on_stack && !in_loop {
                StringKind::Stack
            } else {
                StringKind::Decoded
            },
            in_image,
        };
        // A string that grew since the last look, as a buffer that a loop
        // fills across calls, replaces the shorter one.
        if let Some(earlier) = run.found.strings.iter_mut().find(|earlier| {
            earlier.address == found.address
                && earlier.encoding == found.encoding
                && found.text.starts_with(&earlier.text)
        }) {
            *earlier = found;
            return;
        }
        run.found.strings.push(found);
    }
}

fn known(domain: &Numbers, value: &Concrete) -> u64 {
    domain.known(value).unwrap_or(0) as u64
}
