//! Recursive descent over p-code.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use capibara_ir::{LanguageInfo, Lifter, Opcode, Stop, Varnode};
use capibara_loader::{Arch, Format, Image};
use capibara_platform::{compiler_spec, is_noreturn};

use crate::flow::{Flow, classify};
use crate::value::{CallEffects, Evaluator, Expr, Guard, RegisterBases};
use crate::{
    Block, CallSite, CallTarget, Edge, EdgeKind, Function, FunctionSource, Insn, JumpTable,
    Options, Program,
};

/// The longest instruction path that the value analysis follows back from
/// an indirect jump or call.
const MAX_PATH: usize = 48;

/// Jump tables without a bounding comparison end after this many entries.
const MAX_UNBOUNDED_CASES: u64 = 512;

/// The most instructions that one lift call decodes.
const LIFT_BATCH: usize = 256;

/// Recovers the functions of a loaded file.
pub fn recover(image: &Image, lifter: &mut dyn Lifter, options: &Options) -> Program {
    let language = lifter.language().clone();
    let mut recovery = Recovery::new(image, lifter, language, options);
    recovery.run();
    recovery.finish()
}

/// What one round of exploration found in one function.
#[derive(Default)]
struct Draft {
    entry: u64,
    instructions: HashSet<u64>,
    edges: HashSet<(u64, u64, EdgeKind)>,
    /// The sources of the edges into each instruction.
    predecessors: HashMap<u64, Vec<u64>>,
    calls: Vec<CallSite>,
    jump_tables: Vec<JumpTable>,
    unresolved_jumps: Vec<u64>,
    /// Unresolved indirect calls and jumps whose targets are loaded from a
    /// fixed address, by site.
    loads: BTreeMap<u64, u64>,
    invalid: BTreeSet<u64>,
    returns_directly: bool,
    /// True if only guesses suggest the function, as far as the round
    /// knows when it explores it: the function has no start of its own
    /// other than a guess, nothing has called it yet, and only guesses have
    /// jumped to it.
    guess: bool,
}

impl Draft {
    /// Adds an edge.
    fn edge(&mut self, from: u64, to: u64, kind: EdgeKind) {
        if self.edges.insert((from, to, kind)) {
            let sources = self.predecessors.entry(to).or_default();
            if !sources.contains(&from) {
                sources.push(from);
            }
        }
    }
}

/// What the value analysis found about an indirect jump or call.
#[derive(Clone)]
enum Resolution {
    /// Nothing.
    Unresolved,
    /// Nothing yet: the target is loaded from a fixed address, such as a
    /// global variable that the program fills at run time.
    Loaded(u64),
    /// A single target.
    Target(CallTarget),
    /// A jump table.
    Table(JumpTable),
}

struct Recovery<'a> {
    image: &'a Image,
    lifter: &'a mut dyn Lifter,
    language: LanguageInfo,
    options: &'a Options,
    /// Every instruction decoded so far, in any round.
    cache: BTreeMap<u64, Insn>,
    /// Addresses where decoding failed.
    failed: HashSet<u64>,
    decoded: usize,
    partial: bool,
    /// Function starts that don't depend on exploration.
    initial: BTreeMap<u64, BTreeSet<FunctionSource>>,
    /// Local functions that can't return.
    noreturn: BTreeSet<u64>,
    /// The function starts of the previous round, for telling tail calls
    /// from jumps.
    known_starts: BTreeSet<u64>,
    /// The functions of the previous round that contain each instruction.
    owners: HashMap<u64, Vec<u64>>,
    /// Guessed starts that turned out not to be functions.
    rejected: HashSet<u64>,
    /// The call and jump targets of the current round that confirm a
    /// function: a call from any function, or a jump from a function that
    /// isn't a guess.
    confirmed_targets: HashSet<u64>,
    /// Starts of the parts of functions that unwind data describes
    /// separately, which aren't functions of their own.
    fragments: HashSet<u64>,
    /// The landing pads of every function, sorted by the start of the calls
    /// they cover.
    landing_pads: Vec<capibara_loader::LandingPad>,
    /// Resolved indirect jumps and calls, by address and the path that the
    /// value analysis followed. Later rounds usually see the same paths.
    resolutions: HashMap<(u64, u64, Vec<u64>), Resolution>,
    /// Jump tables that a comparison bounds, by jump. A jump can be
    /// resolved along several paths, and a path without the comparison may
    /// give a single target or a table that reads past its end, as in
    /// flattened code, whose dispatcher the compiler enters from each case
    /// with a constant. A bounded table found along any path wins, in
    /// every later round too.
    bounded_tables: BTreeMap<u64, JumpTable>,
    drafts: BTreeMap<u64, Draft>,
    sources: BTreeMap<u64, BTreeSet<FunctionSource>>,
    rounds: usize,
    effects: CallEffects,
    bases: RegisterBases,
    stack_pointer: Option<Varnode>,
    /// Bytes that a call removes from the stack in the default convention,
    /// if fixed.
    call_stack_change: Option<u64>,
    /// Functions that load their return address into a register, by the
    /// register they load. 32-bit position-independent code calls them to
    /// find its own address.
    pc_thunks: HashMap<u64, Option<Varnode>>,
    /// The registers that a thunk may change. Empty on x86.
    scratch: Vec<Varnode>,
}

impl<'a> Recovery<'a> {
    fn new(
        image: &'a Image,
        lifter: &'a mut dyn Lifter,
        language: LanguageInfo,
        options: &'a Options,
    ) -> Recovery<'a> {
        let convention = compiler_spec(image.arch, image.format).default_convention();
        let unaffected = convention
            .unaffected
            .iter()
            .filter_map(|name| language.registers.by_name(name))
            .map(|register| register.varnode)
            .collect();
        let stack_pointer = language
            .registers
            .by_name(image.arch.stack_pointer())
            .map(|register| register.varnode);
        let call_stack_change = convention.extrapop;
        let bases = RegisterBases::new(&language);
        let scratch = match image.arch {
            Arch::X86 | Arch::X86_64 => Vec::new(),
            Arch::Aarch64 => ARM64_SCRATCH
                .iter()
                .filter_map(|name| language.registers.by_name(name))
                .map(|register| register.varnode)
                .collect(),
        };

        let mut initial: BTreeMap<u64, BTreeSet<FunctionSource>> = BTreeMap::new();
        for entry in &image.entry_points {
            if image.is_executable(entry.address) {
                initial
                    .entry(entry.address)
                    .or_default()
                    .insert(FunctionSource::Entry(entry.kind));
            }
        }
        for symbol in &image.symbols {
            if image.is_executable(symbol.address) {
                initial
                    .entry(symbol.address)
                    .or_default()
                    .insert(FunctionSource::Symbol);
            }
        }
        for start in &image.function_starts {
            if !start.fragment && image.is_executable(start.address) {
                initial
                    .entry(start.address)
                    .or_default()
                    .insert(FunctionSource::ExceptionData);
            }
        }
        Recovery {
            image,
            lifter,
            language,
            options,
            cache: BTreeMap::new(),
            failed: HashSet::new(),
            decoded: 0,
            partial: false,
            initial,
            noreturn: BTreeSet::new(),
            known_starts: BTreeSet::new(),
            resolutions: HashMap::new(),
            owners: HashMap::new(),
            rejected: HashSet::new(),
            confirmed_targets: HashSet::new(),
            fragments: image
                .function_starts
                .iter()
                .filter(|start| start.fragment)
                .map(|start| start.address)
                .collect(),
            landing_pads: {
                let mut pads: Vec<capibara_loader::LandingPad> = image
                    .function_starts
                    .iter()
                    .flat_map(|start| start.landing_pads.iter().copied())
                    .collect();
                pads.sort_by_key(|pad| (pad.start, pad.end, pad.pad));
                pads.dedup();
                pads
            },
            bounded_tables: BTreeMap::new(),
            drafts: BTreeMap::new(),
            sources: BTreeMap::new(),
            rounds: 0,
            effects: CallEffects { unaffected },
            bases,
            stack_pointer,
            call_stack_change,
            pc_thunks: HashMap::new(),
            scratch,
        }
    }

    /// Runs rounds until the function starts and the functions that can't
    /// return stop changing, then adds functions that only pointers reveal.
    fn run(&mut self) {
        // The first round already knows the starts that don't depend on
        // exploration, so that it can tell tail calls to them from jumps.
        self.known_starts = self.initial.keys().copied().collect();
        let mut pointer_passes = 0;
        let mut pattern_passes = 0;
        let mut cleanup_rounds = 0;
        loop {
            self.rounds += 1;
            let tables = self.bounded_tables.len();
            self.round();
            let rejected = self.reject_guesses();
            let starts: BTreeSet<u64> = self.drafts.keys().copied().collect();
            let noreturn = self.compute_noreturn();
            // A new bounded table may replace a wrong resolution that a
            // function used before it was found, so the round runs again.
            let stable = !rejected
                && starts == self.known_starts
                && noreturn == self.noreturn
                && self.bounded_tables.len() == tables;
            self.known_starts = starts;
            self.noreturn = noreturn;
            if stable || self.rounds >= self.options.max_rounds || self.partial {
                if pointer_passes < 2 && !self.partial && self.add_pointer_starts() {
                    pointer_passes += 1;
                    continue;
                }
                if pattern_passes < 2 && !self.partial && self.add_pattern_starts() {
                    pattern_passes += 1;
                    continue;
                }
                // The drafts still hold the guesses just rejected and what
                // they called, until a round runs without them. That round
                // can reject more: in a chain of guesses that call each
                // other, each round rejects only the first. A file can hold
                // a chain of any length, so the number of these rounds is
                // limited too.
                if rejected && !self.partial && cleanup_rounds < self.options.max_rounds {
                    cleanup_rounds += 1;
                    continue;
                }
                break;
            }
        }
    }

    /// Explores every function once, starting from the initial starts and
    /// adding call targets as they appear.
    fn round(&mut self) {
        self.owners.clear();
        for (entry, draft) in &self.drafts {
            for &address in &draft.instructions {
                self.owners.entry(address).or_default().push(*entry);
            }
        }
        self.drafts.clear();
        self.confirmed_targets.clear();
        self.sources = self.initial.clone();
        let mut queue: BTreeSet<u64> = self.sources.keys().copied().collect();
        while let Some(entry) = queue.pop_first() {
            if self.drafts.contains_key(&entry) {
                continue;
            }
            let draft = self.explore(entry);
            for call in &draft.calls {
                if let CallTarget::Function(target) = call.target {
                    if !call.tail || !draft.guess {
                        self.confirmed_targets.insert(target);
                    }
                    let sources = self.sources.entry(target).or_default();
                    sources.insert(if call.tail {
                        FunctionSource::Jump
                    } else {
                        FunctionSource::Call
                    });
                    if !self.drafts.contains_key(&target) {
                        queue.insert(target);
                    }
                }
            }
            self.drafts.insert(entry, draft);
        }
    }

    /// Adds the addresses that relocated pointers and instruction constants
    /// hold, when they point at code outside every known function. Returns
    /// true if it added any. Addresses that start like data are left out
    /// before exploring them, which `reject_guesses` would do after: text
    /// decodes as long runs of instructions, and 32-bit Windows files keep
    /// it in .text, where every string that code points to would be explored.
    fn add_pointer_starts(&mut self) -> bool {
        let covered: HashSet<u64> = self
            .drafts
            .values()
            .flat_map(|draft| draft.instructions.iter().copied())
            .collect();
        let data = self.data_ranges();
        let mut added = false;
        let references = match self.image.arch {
            Arch::X86 | Arch::X86_64 => self.copied_constants(&covered),
            Arch::Aarch64 => self.computed_addresses(&covered),
        };
        for target in references {
            if covered.contains(&target)
                || in_ranges(&data, target, target.saturating_add(1))
                || self.initial.contains_key(&target)
                || self.rejected.contains(&target)
                || !self.image.is_executable(target)
                || self.inside_instruction(target, &covered)
                || self.starts_like_data(target)
            {
                continue;
            }
            self.initial
                .entry(target)
                .or_default()
                .insert(FunctionSource::Reference);
            added = true;
        }
        for pointer in &self.image.pointers {
            let target = pointer.target;
            if covered.contains(&target)
                || in_ranges(&data, target, target.saturating_add(1))
                || self.initial.contains_key(&target)
                || self.rejected.contains(&target)
                || !self.image.is_executable(target)
                || self.inside_instruction(target, &covered)
                || self.starts_like_data(target)
            {
                continue;
            }
            self.initial
                .entry(target)
                .or_default()
                .insert(FunctionSource::Pointer);
            added = true;
        }
        added
    }

    /// Returns the pointer-sized constants that instructions copy or store.
    fn copied_constants(&self, covered: &HashSet<u64>) -> BTreeSet<u64> {
        // Constants that instructions copy or store, which is how code
        // passes the address of a function.
        let size = u32::from(self.image.arch.pointer_size());
        let mut references = BTreeSet::new();
        for address in covered {
            let Some(insn) = self.cache.get(address) else {
                continue;
            };
            // A call stores its return address, which isn't a reference.
            let call = matches!(insn.flow, Flow::Call(_) | Flow::IndirectCall);
            let next = insn.instruction.next_address();
            for op in &insn.instruction.ops {
                let value = match op.opcode {
                    Opcode::Copy => op.inputs.first(),
                    Opcode::Store => op.inputs.get(2),
                    _ => None,
                };
                if let Some(value) = value
                    && value.size == size
                    && self.language.is_constant(value)
                    && !(call && value.offset == next)
                {
                    references.insert(value.offset);
                }
            }
        }
        references
    }

    /// Returns the addresses that ARM64 code computes, with adr, or with
    /// adrp and an addition. The constants of other instructions are pieces
    /// of numbers, and in a library, which starts at address 0, those often
    /// look like the address of code.
    fn computed_addresses(&self, covered: &HashSet<u64>) -> BTreeSet<u64> {
        let mut sites: Vec<u64> = covered.iter().copied().collect();
        sites.sort_unstable();
        let mut references = BTreeSet::new();
        // The registers that hold a page address from adrp, by number.
        // shortcut: only follows straight code, which is where compilers
        // keep the pair. Use `constants` if they start to split it.
        let mut pages: HashMap<u32, (Varnode, u64)> = HashMap::new();
        let mut expected = None;
        for site in sites {
            if expected != Some(site) {
                pages.clear();
            }
            expected = None;
            let mut bytes = [0u8; 4];
            let Some(insn) = self.cache.get(&site) else {
                continue;
            };
            if !self.image.read(site, &mut bytes) {
                continue;
            }
            if matches!(insn.flow, Flow::FallThrough | Flow::Branch(_)) {
                expected = Some(insn.instruction.next_address());
            }
            let word = u32::from_le_bytes(bytes);
            let ops = &insn.instruction.ops;
            // add xd, xn, #offset
            if word & 0xffc0_0000 == 0x9100_0000
                && let Some((_, page)) = pages.get(&(word >> 5 & 31))
            {
                references.insert(page.wrapping_add(u64::from(word >> 10 & 0xfff)));
            }
            pages.retain(|_, (register, _)| {
                !ops.iter().filter_map(|op| op.output).any(|output| {
                    output.space == register.space && output.offset == register.offset
                })
            });
            let copied = ops
                .iter()
                .filter(|op| op.opcode == Opcode::Copy)
                .find_map(|op| Some((op.output?, *op.inputs.first()?)))
                .filter(|(_, value)| self.language.is_constant(value));
            match (word & 0x9f00_0000, copied) {
                (0x1000_0000, Some((_, address))) => {
                    references.insert(address.offset);
                }
                (0x9000_0000, Some((register, page))) => {
                    pages.insert(word & 31, (register, page.offset));
                }
                _ => {}
            }
        }
        references
    }

    /// Returns true if the function at `entry` has no start of its own, or
    /// only starts that guesses suggest: a pointer, a constant, or a
    /// pattern.
    fn only_guesses_suggest(&self, entry: u64) -> bool {
        self.initial
            .get(&entry)
            .is_none_or(|sources| sources.iter().all(|source| source.is_guess()))
    }

    /// Drops the functions that only guesses suggest, if their code doesn't
    /// look like code: it runs into invalid instructions or two zero bytes,
    /// overlaps the instructions of other functions or a jump table, starts
    /// with a relocated pointer, or starts with text. A function that only
    /// guesses jump to, and that nothing calls, is a guess too: data that a
    /// guess starts at can decode as a jump into other data, and the jump
    /// continues the guess, so the guesses that jump to a function that is
    /// dropped are dropped with it. Returns true if it dropped any.
    fn reject_guesses(&mut self) -> bool {
        let mut jumpers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut jumps: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut called = HashSet::new();
        for (&entry, draft) in &self.drafts {
            for call in &draft.calls {
                if let CallTarget::Function(target) = call.target
                    && target != entry
                {
                    if call.tail {
                        jumpers.entry(target).or_default().insert(entry);
                        jumps.entry(entry).or_default().insert(target);
                    } else {
                        called.insert(target);
                    }
                }
            }
        }
        // A function stops being a guess once something calls it, or a
        // function that isn't a guess jumps to it.
        let mut guesses: BTreeSet<u64> = self
            .drafts
            .keys()
            .copied()
            .filter(|&entry| self.only_guesses_suggest(entry) && !called.contains(&entry))
            .collect();
        let mut work: Vec<u64> = self
            .drafts
            .keys()
            .copied()
            .filter(|entry| !guesses.contains(entry))
            .collect();
        while let Some(entry) = work.pop() {
            for target in jumps.get(&entry).into_iter().flatten() {
                if guesses.remove(target) {
                    work.push(*target);
                }
            }
        }
        if guesses.is_empty() {
            return false;
        }
        let confirmed: HashSet<u64> = self
            .drafts
            .iter()
            .filter(|(entry, _)| !guesses.contains(entry))
            .flat_map(|(_, draft)| draft.instructions.iter().copied())
            .collect();
        let data = self.data_ranges();
        let mut work: Vec<u64> = guesses
            .iter()
            .copied()
            .filter(|&entry| {
                let draft = &self.drafts[&entry];
                !draft.invalid.is_empty()
                    || self.starts_like_data(entry)
                    || draft.instructions.iter().any(|&address| {
                        let end = self
                            .cache
                            .get(&address)
                            .map_or(address, |insn| insn.instruction.next_address());
                        in_ranges(&data, address, end)
                            || (!confirmed.contains(&address)
                                && self.inside_instruction(address, &confirmed))
                    })
            })
            .collect();
        // Every guess that isn't a start of its own is reached by jumps from
        // one that is, so each dropped function removes at least one start,
        // and the rounds end.
        let mut rejected = false;
        let mut seen = BTreeSet::new();
        while let Some(entry) = work.pop() {
            if !seen.insert(entry) {
                continue;
            }
            rejected |= self.initial.remove(&entry).is_some();
            self.rejected.insert(entry);
            for &jumper in jumpers.get(&entry).into_iter().flatten() {
                if guesses.contains(&jumper) {
                    work.push(jumper);
                }
            }
        }
        rejected
    }

    /// Returns true if the bytes at `address` look like data: a relocated
    /// pointer, as in a table of pointers, or text.
    fn starts_like_data(&self, address: u64) -> bool {
        if self
            .image
            .pointers
            .binary_search_by_key(&address, |pointer| pointer.slot)
            .is_ok()
        {
            return true;
        }
        let mut bytes = [0u8; 16];
        if !self.image.read(address, &mut bytes) {
            return false;
        }
        let printable =
            |byte: &u8| (0x20..0x7f).contains(byte) || matches!(byte, b'\t' | b'\n' | b'\r');
        // At least six characters of ASCII, or four of UTF-16.
        let ascii = bytes.iter().take_while(|byte| printable(byte)).count();
        let wide = bytes
            .chunks(2)
            .take_while(|pair| printable(&pair[0]) && pair[1] == 0)
            .count();
        ascii >= 6 || wide >= 4
    }

    /// Adds the function starts that patterns find in the gaps between
    /// known functions. Returns true if it added any.
    fn add_pattern_starts(&mut self) -> bool {
        let rules = crate::patterns::rules(self.image.arch, self.image.format);
        let mut covered: Vec<(u64, u64)> = self
            .drafts
            .values()
            .flat_map(|draft| draft.instructions.iter().copied())
            .filter_map(|address| {
                self.cache
                    .get(&address)
                    .map(|insn| (address, insn.instruction.next_address()))
            })
            .collect();
        covered.extend(self.data_ranges());
        covered.sort_unstable();
        let mut candidates = Vec::new();
        for section in &self.image.code_sections {
            // The stub at the start of an ARM64 procedure linkage table, which
            // only the dynamic linker uses, starts like a function.
            if self.image.arch == Arch::Aarch64 && section.name == ".plt" {
                continue;
            }
            let data = self.image.code_bytes(section);
            let end = section.address.saturating_add(data.len() as u64);
            // Walk the covered ranges that overlap the section.
            let mut cursor = section.address;
            let first = covered.partition_point(|&(_, covered_end)| covered_end <= section.address);
            for &(start, stop) in &covered[first..] {
                if start >= end {
                    break;
                }
                if start > cursor {
                    candidates.extend(crate::patterns::search(
                        rules,
                        data,
                        section.address,
                        (cursor, start),
                    ));
                }
                cursor = cursor.max(stop);
            }
            if cursor < end {
                candidates.extend(crate::patterns::search(
                    rules,
                    data,
                    section.address,
                    (cursor, end),
                ));
            }
        }
        let mut added = false;
        for candidate in candidates {
            if self.initial.contains_key(&candidate.address)
                || self.rejected.contains(&candidate.address)
                || !self.decodes(candidate.address, candidate.valid_code)
            {
                continue;
            }
            self.initial
                .entry(candidate.address)
                .or_default()
                .insert(FunctionSource::Pattern);
            added = true;
        }
        added
    }

    /// Returns true if `count` instructions decode in sequence from
    /// `address`, or fewer if control leaves before then.
    fn decodes(&mut self, address: u64, count: usize) -> bool {
        let mut current = address;
        for _ in 0..count {
            let Some(insn) = self.insn(current) else {
                return false;
            };
            if !insn.flow.falls_through() {
                return true;
            }
            current = insn.instruction.next_address();
        }
        true
    }

    /// Returns the memory that resolved jump tables occupy, sorted.
    fn data_ranges(&self) -> Vec<(u64, u64)> {
        let mut data: Vec<(u64, u64)> = self
            .drafts
            .values()
            .flat_map(|draft| &draft.jump_tables)
            .flat_map(|table| table.data.iter().copied())
            .collect();
        data.sort_unstable();
        data
    }

    /// Returns true if `address` falls inside, not at the start of, an
    /// instruction of a function.
    fn inside_instruction(&self, address: u64, covered: &HashSet<u64>) -> bool {
        self.cache
            .range(..address)
            .next_back()
            .is_some_and(|(start, insn)| {
                address < insn.instruction.next_address() && covered.contains(start)
            })
    }

    /// Returns the instruction at `address`, decoding it if needed.
    fn insn(&mut self, address: u64) -> Option<&Insn> {
        if !self.cache.contains_key(&address) {
            self.decode(address);
        }
        self.cache.get(&address)
    }

    /// Decodes instructions starting at `address`, until control flow.
    fn decode(&mut self, address: u64) {
        if self.failed.contains(&address) || !self.image.is_executable(address) {
            return;
        }
        if self.decoded >= self.options.max_instructions {
            self.partial = true;
            return;
        }
        let Some(bytes) = self.image.bytes_from(address) else {
            self.failed.insert(address);
            return;
        };
        let lifted = self.lifter.lift(address, bytes, LIFT_BATCH);
        self.decoded += lifted.instructions.len();
        if lifted.instructions.is_empty()
            && let Stop::Error(_) | Stop::EndOfBytes = lifted.stop
        {
            self.failed.insert(address);
        }
        for instruction in lifted.instructions {
            let flow = classify(&instruction, &self.language);
            self.cache
                .entry(instruction.address)
                .or_insert(Insn { instruction, flow });
        }
    }

    /// Returns the name of an import, by its slot.
    fn import_name(&self, slot: u64) -> Option<String> {
        crate::import_name(self.image, slot)
    }

    /// Returns the slot of the import that the code at `target` jumps
    /// through, if it starts with such a jump.
    fn thunk_slot(&self, target: u64) -> Option<u64> {
        let insn = self.cache.get(&target)?;
        if insn.flow != Flow::IndirectJump {
            return None;
        }
        let mut evaluator = Evaluator::new(&self.language, &self.bases, self.effects.clone());
        let op = evaluator.run(
            &insn.instruction.ops,
            insn.instruction.address,
            insn.instruction.length,
        )?;
        self.import_slot(&evaluator.read(&op.inputs[0]))
    }

    /// Returns the import slot that an expression loads, if it's a load
    /// from the slot of an import.
    fn import_slot(&self, target: &Expr) -> Option<u64> {
        let Expr::Load(address, size) = target else {
            return None;
        };
        let slot = address.constant()?;
        (*size == self.image.arch.pointer_size() && self.image.import_at(slot).is_some())
            .then_some(slot)
    }

    /// Returns true if a call to `target` can return.
    fn call_returns(&self, target: CallTarget) -> bool {
        match target {
            CallTarget::Function(address) => !self.noreturn.contains(&address),
            CallTarget::Import(slot) => self
                .import_name(slot)
                .is_none_or(|name| !is_noreturn(self.image.format, &name)),
            CallTarget::Unknown => true,
        }
    }

    /// Explores the function that starts at `entry`.
    fn explore(&mut self, entry: u64) -> Draft {
        let mut draft = Draft {
            entry,
            guess: self.only_guesses_suggest(entry) && !self.confirmed_targets.contains(&entry),
            ..Draft::default()
        };
        let mut work = vec![entry];
        let mut indirect = Vec::new();
        let mut handled_calls = HashSet::new();
        // The path that each indirect jump was last resolved along.
        let mut resolved: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut passes = 0;
        loop {
            while let Some(start) = work.pop() {
                self.explore_from(start, &mut draft, &mut work, &mut indirect);
            }
            // Resolve indirect jumps once the code around them is known,
            // which can reveal more code.
            for jump in std::mem::take(&mut indirect) {
                let path = self.path_to(jump, &draft);
                self.resolve_jump(jump, &mut draft, &mut work, false);
                resolved.insert(jump, path);
            }
            // Code found since can change the path to a jump, as when the
            // cases of a dispatcher loop jump back to it, so jumps whose
            // path changed are resolved again.
            if work.is_empty() && passes < 8 {
                passes += 1;
                let changed: Vec<u64> = resolved
                    .iter()
                    .filter(|(jump, path)| self.path_to(**jump, &draft) != **path)
                    .map(|(jump, _)| *jump)
                    .collect();
                for jump in changed {
                    let path = self.path_to(jump, &draft);
                    self.resolve_jump(jump, &mut draft, &mut work, true);
                    resolved.insert(jump, path);
                }
            }
            // Landing pads run when an exception passes through a call.
            let calls: Vec<u64> = draft
                .calls
                .iter()
                .filter(|call| !call.tail && handled_calls.insert(call.address))
                .map(|call| call.address)
                .collect();
            for call in calls {
                for pad in self.landing_pads_for(call) {
                    if self.image.is_executable(pad) {
                        draft.edge(call, pad, EdgeKind::Exception);
                        work.push(pad);
                    }
                }
            }
            if work.is_empty() {
                break;
            }
        }
        draft
    }

    /// Returns the landing pads that cover a call at `address`.
    fn landing_pads_for(&self, address: u64) -> Vec<u64> {
        let first = self
            .landing_pads
            .partition_point(|pad| pad.start <= address);
        self.landing_pads[..first]
            .iter()
            .rev()
            .take(8)
            .filter(|pad| address < pad.end)
            .map(|pad| pad.pad)
            .collect()
    }

    /// Follows straight-line code from `start`.
    fn explore_from(
        &mut self,
        start: u64,
        draft: &mut Draft,
        work: &mut Vec<u64>,
        indirect: &mut Vec<u64>,
    ) {
        let mut address = start;
        loop {
            if draft.instructions.contains(&address) {
                return;
            }
            // Two zero bytes decode as add [rax], al, or add [eax], al in
            // 32-bit code, which compilers don't emit but padding and the
            // ends of strings hold, so a guess that reaches them is data.
            // Stopping there keeps from exploring data that runs on for
            // thousands of instructions. On ARM64, four zero bytes are an
            // undefined instruction, but common ones start with two.
            let mut bytes = [0xffu8; 4];
            let zeros = match self.image.arch {
                Arch::X86 | Arch::X86_64 => &mut bytes[..2],
                Arch::Aarch64 => &mut bytes[..],
            };
            if draft.guess && self.image.read(address, zeros) && zeros.iter().all(|&b| b == 0) {
                draft.invalid.insert(address);
                return;
            }
            let Some(insn) = self.insn(address) else {
                draft.invalid.insert(address);
                return;
            };
            let flow = insn.flow;
            let next = insn.instruction.next_address();
            draft.instructions.insert(address);
            match flow {
                Flow::FallThrough => {
                    draft.edge(address, next, EdgeKind::FallThrough);
                    address = next;
                }
                Flow::Jump(target) => {
                    if target != draft.entry && self.is_tail_call(target, draft.entry) {
                        draft.calls.push(CallSite {
                            address,
                            target: CallTarget::Function(target),
                            tail: true,
                            indirect: false,
                        });
                    } else {
                        draft.edge(address, target, EdgeKind::Jump);
                        work.push(target);
                    }
                    return;
                }
                Flow::Branch(target) => {
                    draft.edge(address, target, EdgeKind::Taken);
                    draft.edge(address, next, EdgeKind::NotTaken);
                    work.push(target);
                    address = next;
                }
                Flow::Call(target) => {
                    let target = if self.image.is_executable(target) {
                        CallTarget::Function(target)
                    } else {
                        CallTarget::Unknown
                    };
                    draft.calls.push(CallSite {
                        address,
                        target,
                        tail: false,
                        indirect: false,
                    });
                    if !self.call_returns(target) {
                        return;
                    }
                    draft.edge(address, next, EdgeKind::FallThrough);
                    address = next;
                }
                Flow::IndirectCall => {
                    let target = self.resolve_call(address, draft);
                    draft.calls.push(CallSite {
                        address,
                        target,
                        tail: false,
                        indirect: true,
                    });
                    if !self.call_returns(target) {
                        return;
                    }
                    draft.edge(address, next, EdgeKind::FallThrough);
                    address = next;
                }
                Flow::IndirectJump => {
                    indirect.push(address);
                    return;
                }
                Flow::Return => {
                    draft.returns_directly = true;
                    return;
                }
                Flow::Stop => return,
            }
        }
    }

    /// Returns the path of instructions that ends at `address`: the longest
    /// chain of instructions, each with a single predecessor outside the
    /// chain, that leads to it. Also finds the functions on the path that load their return
    /// address, which the value analysis needs.
    fn path_to(&mut self, address: u64, draft: &Draft) -> Vec<u64> {
        let predecessors = &draft.predecessors;
        let mut path = vec![address];
        let mut current = address;
        while path.len() < MAX_PATH {
            // A predecessor already on the path is a loop back into it, such
            // as a bound check that jumps to itself, so the path continues
            // through the other one.
            let mut outside = predecessors
                .get(&current)
                .into_iter()
                .flatten()
                .filter(|predecessor| !path.contains(predecessor));
            match (outside.next(), outside.next()) {
                (Some(&only), None) => {
                    path.push(only);
                    current = only;
                }
                _ => break,
            }
        }
        path.reverse();
        for &step in &path {
            if let Some(Insn {
                flow: Flow::Call(target),
                ..
            }) = self.cache.get(&step)
            {
                let target = *target;
                if !self.pc_thunks.contains_key(&target) {
                    let thunk = self.pc_thunk(target);
                    self.pc_thunks.insert(target, thunk);
                }
            }
        }
        path
    }

    /// Returns true if a direct jump to `target` from the function at
    /// `entry` leaves the function: the target is a known function, starts
    /// with an `endbr` instruction, which marks the targets of calls and
    /// indirect jumps in code built for Control-flow Enforcement Technology,
    /// or its ARM64 counterparts, or lies before the function's entry.
    fn is_tail_call(&self, target: u64, entry: u64) -> bool {
        if self.fragments.contains(&target) {
            return false;
        }
        if self.known_starts.contains(&target) {
            return true;
        }
        // A jump to code before the function is a tail call, unless the code
        // is inside a range that unwind data describes, such as the rarely
        // run part of a function that compilers place before the functions.
        if target < entry && !self.in_unwind_range(target) {
            return true;
        }
        let mut bytes = [0u8; 4];
        self.image.read(target, &mut bytes)
            && match self.image.arch {
                Arch::X86 | Arch::X86_64 => matches!(bytes, [0xf3, 0x0f, 0x1e, 0xfa | 0xfb]),
                // bti c, bti jc, paciasp, and pacibsp. bti j marks only the
                // targets of jumps.
                Arch::Aarch64 => matches!(
                    bytes,
                    [0x5f | 0xdf, 0x24, 0x03, 0xd5] | [0x3f | 0x7f, 0x23, 0x03, 0xd5]
                ),
            }
    }

    /// Returns true if exception-handling data describes a range of code
    /// that contains `address`.
    fn in_unwind_range(&self, address: u64) -> bool {
        let starts = &self.image.function_starts;
        let before = starts.partition_point(|start| start.address <= address);
        starts[..before].iter().rev().take(16).any(|start| {
            start
                .size
                .is_some_and(|size| address - start.address < size)
        })
    }

    /// Runs the value analysis along a path that ends at an indirect jump or
    /// call. Returns the target expression and the evaluator, which holds
    /// the inputs and the conditional branches on the path.
    fn evaluate(&self, path: &[u64]) -> Option<(Rc<Expr>, Evaluator<'_>)> {
        let mut evaluator = Evaluator::new(&self.language, &self.bases, self.effects.clone());
        for (index, &step) in path.iter().enumerate() {
            let insn = self.cache.get(&step)?;
            let leaving = evaluator.run(
                &insn.instruction.ops,
                insn.instruction.address,
                insn.instruction.length,
            );
            if index + 1 == path.len() {
                let op = leaving?;
                if !matches!(op.opcode, Opcode::BranchInd | Opcode::CallInd) {
                    return None;
                }
                let target = evaluator.read(&op.inputs[0]);
                return Some((target, evaluator));
            }
            let following = path[index + 1];
            match insn.flow {
                Flow::Branch(target) => {
                    if let Some(op) = leaving
                        && op.opcode == Opcode::CBranch
                        && target != insn.instruction.next_address()
                    {
                        let condition = evaluator.read(&op.inputs[1]);
                        evaluator.guards.push(Guard {
                            condition,
                            taken: following == target,
                        });
                    }
                }
                Flow::Call(target) => {
                    let next = insn.instruction.next_address();
                    let change = self
                        .thunk_slot(target)
                        .and_then(|slot| crate::import_stack_change(self.image, slot));
                    self.after_call(&mut evaluator, Some(target), next, change);
                }
                Flow::IndirectCall => {
                    let next = insn.instruction.next_address();
                    // A call through an import slot changes the stack as the
                    // import's prototype says.
                    let change = leaving
                        .filter(|op| op.opcode == Opcode::CallInd)
                        .and_then(|op| self.import_slot(&evaluator.read(&op.inputs[0])))
                        .and_then(|slot| crate::import_stack_change(self.image, slot));
                    self.after_call(&mut evaluator, None, next, change);
                }
                _ => {}
            }
        }
        None
    }

    /// Updates the evaluator for the effects of a call. `change` is the
    /// stack change of the callee, when it's known and differs from the
    /// default.
    fn after_call(
        &self,
        evaluator: &mut Evaluator<'_>,
        target: Option<u64>,
        next: u64,
        change: Option<u64>,
    ) {
        let size = self.image.arch.pointer_size();
        if let Some(Some(register)) = target.and_then(|target| self.pc_thunks.get(&target)) {
            // The thunk loads the return address and returns, so only the
            // register and the stack pointer change.
            evaluator.set(register, Rc::new(Expr::Const(next, size)));
            if let Some(sp) = self.stack_pointer {
                let value = evaluator.read(&sp);
                let popped = add(value, u64::from(size), size);
                evaluator.set(&sp, popped);
            }
            return;
        }
        let sp = self.stack_pointer;
        let before = sp.map(|sp| evaluator.read(&sp));
        evaluator.clobber();
        if let (Some(sp), Some(before)) = (sp, before) {
            match change.or(self.call_stack_change) {
                Some(change) => evaluator.set(&sp, add(before, change, size)),
                None => evaluator.renew(&sp),
            }
        }
    }

    /// Returns the register that the function at `target` loads its return
    /// address into, if the function does only that and returns.
    fn pc_thunk(&mut self, target: u64) -> Option<Varnode> {
        if self.image.arch != Arch::X86 {
            return None;
        }
        let first = self.insn(target)?.clone();
        let second = self.insn(first.instruction.next_address())?.flow;
        if second != Flow::Return {
            return None;
        }
        let sp = self.stack_pointer?;
        // Look for `register = LOAD [ESP]`, possibly through a temporary.
        let mut loaded = None;
        for op in &first.instruction.ops {
            match op.opcode {
                Opcode::Load if op.inputs.get(1) == Some(&sp) => loaded = op.output,
                Opcode::Copy if loaded.is_some() && op.inputs.first() == loaded.as_ref() => {
                    loaded = op.output;
                }
                _ => {}
            }
        }
        let register_space = self.language.space_by_name("register")?.id;
        loaded.filter(|varnode| varnode.space == register_space && varnode != &sp)
    }

    /// Resolves an indirect jump or call, reusing the result of an earlier
    /// round when the path is the same.
    fn resolve(&mut self, address: u64, draft: &Draft, call: bool) -> Resolution {
        if let Some(&slot) = self.options.call_hints.get(&address)
            && self.image.import_at(slot).is_some()
        {
            return Resolution::Target(CallTarget::Import(slot));
        }
        let path = self.path_to(address, draft);
        // The analysis depends on the function as well as the path, since
        // it substitutes registers that hold a constant on every path into
        // the function's code. Functions can share code, so the key holds
        // the function's entry.
        let key = (draft.entry, address, path);
        if let Some(resolution) = self.resolutions.get(&key) {
            return resolution.clone();
        }
        let resolution = self.analyze(draft, &key.2, address, call);
        self.resolutions.insert(key, resolution.clone());
        resolution
    }

    /// Runs the value analysis for an indirect jump or call.
    fn analyze(&self, draft: &Draft, path: &[u64], address: u64, call: bool) -> Resolution {
        let Some((mut target, evaluator)) = self.evaluate(path) else {
            return Resolution::Unresolved;
        };
        if target.has_unknown() {
            return Resolution::Unresolved;
        }
        let mut guards = evaluator.guards.clone();
        let mut inputs = Vec::new();
        target.inputs(&mut inputs);
        let got = self.got_input(&evaluator.inputs);
        // Registers that hold the same constant on every path into the
        // start of the path, such as a base address set at the start of the
        // function, become constants.
        let mut substituted: Vec<(u32, Rc<Expr>)> = Vec::new();
        if inputs.len() > 1 {
            for &input in &inputs {
                let crate::value::InputSource::Register(space, offset, size, 0) =
                    evaluator.inputs[input as usize]
                else {
                    continue;
                };
                let register = Varnode::new(space, offset, size);
                if let Some(value) = self.reaching_constant(draft, path[0], &register) {
                    substituted.push((input, Rc::new(Expr::Const(value, size as u8))));
                }
            }
        }
        // A jump through a table whose index is a constant on the paths
        // known so far is the dispatcher of flattened code, which the
        // compiler enters from each case with another constant that
        // recovery hasn't seen yet. Leaving the index free finds the whole
        // table.
        if !call && !substituted.is_empty() {
            let all_constant = inputs.iter().all(|input| {
                substituted.iter().any(|(id, _)| id == input)
                    || got.is_some_and(|(id, _)| id == *input)
            });
            if all_constant {
                for &(free_input, _) in &substituted {
                    let mut candidate = target.clone();
                    let mut candidate_guards = guards.clone();
                    for (input, constant) in &substituted {
                        if *input != free_input {
                            candidate = candidate.replace_input(*input, constant);
                            for guard in &mut candidate_guards {
                                guard.condition = guard.condition.replace_input(*input, constant);
                            }
                        }
                    }
                    if let Some(table) = self.find_jump_table(
                        draft.entry,
                        address,
                        &candidate,
                        &[free_input],
                        got,
                        &candidate_guards,
                    ) && table.bounded
                        && table.cases.len() >= 2
                    {
                        return Resolution::Table(table);
                    }
                }
            }
        }
        for (input, constant) in &substituted {
            target = target.replace_input(*input, constant);
            for guard in &mut guards {
                guard.condition = guard.condition.replace_input(*input, constant);
            }
        }
        if !substituted.is_empty() {
            inputs.clear();
            target.inputs(&mut inputs);
        }
        let free: Vec<u32> = inputs
            .iter()
            .copied()
            .filter(|&input| got.is_none_or(|(id, _)| id != input))
            .collect();
        if free.is_empty() {
            // A constant target that a loop on the path leads to may be a
            // dispatcher whose index is constant only on the first pass:
            // from the loop's header, the index is free and the bound check
            // that guards it gives the table.
            if !call
                && target.loads_memory()
                && let Some(header) = (1..path.len()).rev().find(|&position| {
                    draft
                        .predecessors
                        .get(&path[position])
                        .is_some_and(|predecessors| {
                            predecessors
                                .iter()
                                .any(|predecessor| path[position..].contains(predecessor))
                        })
                })
                && let Resolution::Table(table) =
                    self.analyze(draft, &path[header..], address, call)
                && table.bounded
                && table.cases.len() >= 2
            {
                return Resolution::Table(table);
            }
            return match self.constant_target(&target, &inputs, got) {
                CallTarget::Unknown => match self.loaded_from(&target, got) {
                    Some(slot) => Resolution::Loaded(slot),
                    None => Resolution::Unresolved,
                },
                target => Resolution::Target(target),
            };
        }
        if call {
            return Resolution::Unresolved;
        }
        match self.find_jump_table(draft.entry, address, &target, &free, got, &guards) {
            Some(table) => Resolution::Table(table),
            None => Resolution::Unresolved,
        }
    }

    /// Returns the value that `register` holds before the instruction at
    /// `at` runs, if every path through the function to `at` last sets it
    /// to the same constant.
    fn reaching_constant(&self, draft: &Draft, at: u64, register: &Varnode) -> Option<u64> {
        const LIMIT: usize = 512;
        let overlaps = |output: &Varnode| {
            output.space == register.space
                && output.offset < register.offset + u64::from(register.size)
                && register.offset < output.offset + u64::from(output.size)
        };
        let mut value = None;
        let mut visited = HashSet::new();
        let mut stack: Vec<u64> = draft.predecessors.get(&at).cloned().unwrap_or_default();
        if stack.is_empty() {
            return None;
        }
        while let Some(address) = stack.pop() {
            if !visited.insert(address) {
                continue;
            }
            if visited.len() > LIMIT {
                return None;
            }
            let insn = self.cache.get(&address)?;
            let writes = insn
                .instruction
                .ops
                .iter()
                .filter_map(|op| op.output.as_ref())
                .any(overlaps);
            if writes {
                let constant = self.constant_after(draft, address, register)?;
                if value.is_some_and(|known| known != constant) {
                    return None;
                }
                value = Some(constant);
                continue;
            }
            let clobbers = matches!(insn.flow, Flow::Call(_) | Flow::IndirectCall)
                && !self.effects.unaffected.iter().any(|kept| {
                    kept.offset <= register.offset
                        && register.offset < kept.offset + u64::from(kept.size)
                });
            if clobbers {
                return None;
            }
            match draft.predecessors.get(&address) {
                Some(predecessors) if !predecessors.is_empty() => stack.extend(predecessors),
                // The path reaches the start of the function without setting
                // the register.
                _ => return None,
            }
        }
        value
    }

    /// Returns the constant that `register` holds after the instruction at
    /// `address`, which sets it.
    fn constant_after(&self, draft: &Draft, address: u64, register: &Varnode) -> Option<u64> {
        // One x86 instruction sets an address. ARM64 takes two, so follow
        // the only path to the second one.
        let mut path = vec![address];
        while self.image.arch == Arch::Aarch64 && path.len() < MAX_PATH {
            match draft.predecessors.get(path.last()?).map(Vec::as_slice) {
                Some(&[only]) if !path.contains(&only) => path.push(only),
                _ => break,
            }
        }
        let mut evaluator = Evaluator::new(&self.language, &self.bases, self.effects.clone());
        for &step in path.iter().rev() {
            let insn = self.cache.get(&step)?;
            evaluator.run(
                &insn.instruction.ops,
                insn.instruction.address,
                insn.instruction.length,
            );
            if step != address && matches!(insn.flow, Flow::Call(_) | Flow::IndirectCall) {
                evaluator.clobber();
            }
        }
        evaluator.read(register).constant()
    }

    /// Resolves the target of an indirect call.
    fn resolve_call(&mut self, address: u64, draft: &mut Draft) -> CallTarget {
        match self.resolve(address, draft, true) {
            Resolution::Target(target) => target,
            Resolution::Loaded(slot) => {
                draft.loads.insert(address, slot);
                CallTarget::Unknown
            }
            Resolution::Unresolved | Resolution::Table(_) => CallTarget::Unknown,
        }
    }

    /// Returns the input that holds EBX, for 32-bit position-independent ELF
    /// code, where EBX holds the global offset table address by convention.
    fn got_input(&self, inputs: &[crate::value::InputSource]) -> Option<(u32, u64)> {
        if self.image.arch != Arch::X86 || self.image.format != Format::Elf {
            return None;
        }
        let got = self.image.got?;
        let ebx = self.language.registers.by_name("EBX")?.varnode;
        inputs
            .iter()
            .position(|input| {
                matches!(input, crate::value::InputSource::Register(space, offset, _, 0)
                    if *space == ebx.space && *offset == ebx.offset)
            })
            .map(|index| (index as u32, got))
    }

    /// Resolves a target that doesn't depend on any input other than the
    /// global offset table register.
    fn constant_target(
        &self,
        target: &Expr,
        inputs: &[u32],
        got: Option<(u32, u64)>,
    ) -> CallTarget {
        let only_got = inputs
            .iter()
            .all(|&input| got.is_some_and(|(id, _)| id == input));
        if !only_got {
            return CallTarget::Unknown;
        }
        let value_of = |id: u32| {
            got.filter(|(got_id, _)| *got_id == id)
                .map(|(_, value)| value)
        };
        // A load from an import slot calls the import.
        if let Expr::Load(slot, size) = target
            && *size == self.image.arch.pointer_size()
            && let Some(slot) = slot.eval(&value_of, &|_, _| None)
            && self.image.import_at(slot).is_some()
        {
            return CallTarget::Import(slot);
        }
        match target.eval(&value_of, &|address, size| self.read(address, size)) {
            Some(address) if self.image.is_executable(address) => CallTarget::Function(address),
            _ => CallTarget::Unknown,
        }
    }

    /// Returns the fixed address that a target is loaded from, if it is a
    /// load of a pointer from a constant address.
    fn loaded_from(&self, target: &Expr, got: Option<(u32, u64)>) -> Option<u64> {
        let Expr::Load(address, size) = target else {
            return None;
        };
        if *size != self.image.arch.pointer_size() {
            return None;
        }
        let value_of = |id: u32| {
            got.filter(|(got_id, _)| *got_id == id)
                .map(|(_, value)| value)
        };
        address.eval(&value_of, &|_, _| None)
    }

    /// Reads memory for the value analysis.
    fn read(&self, address: u64, size: u8) -> Option<u64> {
        let mut buffer = [0u8; 8];
        let size = usize::from(size.min(8));
        if !self.image.read(address, &mut buffer[..size]) {
            return None;
        }
        Some(u64::from_le_bytes(buffer))
    }

    /// Resolves an indirect jump: a jump through an import slot, a jump to
    /// a constant address, or a jump table.
    /// Resolves an indirect jump. `again` is true when the jump was resolved
    /// before along a shorter path; then a failure keeps the earlier
    /// result, since a longer path can only add information that the
    /// analysis may fail to use.
    fn resolve_jump(&mut self, address: u64, draft: &mut Draft, work: &mut Vec<u64>, again: bool) {
        let resolution = match self.resolve(address, draft, false) {
            Resolution::Table(table) if table.bounded => {
                self.bounded_tables.insert(address, table.clone());
                Resolution::Table(table)
            }
            other => match self.bounded_tables.get(&address) {
                Some(known) => Resolution::Table(known.clone()),
                None => other,
            },
        };
        if !matches!(
            resolution,
            Resolution::Unresolved
                | Resolution::Loaded(_)
                | Resolution::Target(CallTarget::Unknown)
        ) {
            draft.unresolved_jumps.retain(|&jump| jump != address);
            draft.loads.remove(&address);
        }
        match resolution {
            Resolution::Unresolved
            | Resolution::Loaded(_)
            | Resolution::Target(CallTarget::Unknown) => {
                if let Resolution::Loaded(slot) = resolution {
                    draft.loads.insert(address, slot);
                }
                if !again {
                    draft.unresolved_jumps.push(address);
                }
            }
            Resolution::Target(CallTarget::Function(destination))
                if destination == draft.entry || !self.known_starts.contains(&destination) =>
            {
                draft.edge(address, destination, EdgeKind::Jump);
                work.push(destination);
            }
            Resolution::Target(target) => draft.calls.push(CallSite {
                address,
                target,
                tail: true,
                indirect: true,
            }),
            Resolution::Table(table) => {
                for &(_, destination) in &table.cases {
                    draft.edge(address, destination, EdgeKind::Case);
                    work.push(destination);
                }
                draft.jump_tables.retain(|known| known.jump != address);
                draft.jump_tables.push(table);
            }
        }
    }

    /// Looks for the value that indexes a jump table. The index is a
    /// register, or a value loaded from memory such as a stack variable in
    /// unoptimized code. Candidates that a comparison on the path bounds
    /// come first.
    fn find_jump_table(
        &self,
        entry: u64,
        jump: u64,
        target: &Rc<Expr>,
        free: &[u32],
        got: Option<(u32, u64)>,
        guards: &[Guard],
    ) -> Option<JumpTable> {
        // An input number that no evaluator uses.
        const INDEX: u32 = u32::MAX;
        let index = Rc::new(Expr::Input(INDEX, 8));
        let mut candidates: Vec<Rc<Expr>> = Vec::new();
        target.symbolic_loads(&mut candidates);
        candidates.extend(free.iter().map(|&id| Rc::new(Expr::Input(id, 0))));
        let substitute = |candidate: &Rc<Expr>, expr: &Rc<Expr>| match **candidate {
            Expr::Input(id, _) => expr.replace_input(id, &index),
            _ => expr.replace(candidate, &index),
        };
        let mut attempts = Vec::new();
        for candidate in &candidates {
            let rewritten = substitute(candidate, target);
            let mut inputs = Vec::new();
            rewritten.inputs(&mut inputs);
            let usable = inputs
                .iter()
                .all(|&input| input == INDEX || got.is_some_and(|(id, _)| id == input));
            if !usable || !inputs.contains(&INDEX) {
                continue;
            }
            let rewritten_guards: Vec<Guard> = guards
                .iter()
                .map(|guard| Guard {
                    condition: substitute(candidate, &guard.condition),
                    taken: guard.taken,
                })
                .collect();
            attempts.push((rewritten, rewritten_guards));
        }
        for bounded in [true, false] {
            for (rewritten, rewritten_guards) in &attempts {
                if let Some(table) = self.jump_table(
                    entry,
                    jump,
                    rewritten,
                    INDEX,
                    got,
                    rewritten_guards,
                    bounded,
                ) {
                    return Some(table);
                }
            }
        }
        None
    }

    /// Enumerates a jump table whose target depends on one index input.
    #[allow(clippy::too_many_arguments)]
    fn jump_table(
        &self,
        entry: u64,
        jump: u64,
        target: &Expr,
        index: u32,
        got: Option<(u32, u64)>,
        guards: &[Guard],
        bounded: bool,
    ) -> Option<JumpTable> {
        let value_of = |value: u64| {
            move |id: u32| {
                if id == index {
                    Some(value)
                } else {
                    got.filter(|(got_id, _)| *got_id == id).map(|(_, got)| got)
                }
            }
        };
        // Record what the table reads, which tells where it is.
        let reads = std::cell::RefCell::new(Vec::new());
        let load = |address: u64, size: u8| {
            reads.borrow_mut().push((address, size));
            self.read(address, size)
        };
        // The comparisons that depend only on the value of the index bound
        // it. A comparison that loads memory through the index tests
        // something else.
        let bounding: Vec<&Guard> = guards
            .iter()
            .filter(|guard| {
                let mut inputs = Vec::new();
                guard.condition.inputs(&mut inputs);
                !guard.condition.has_unknown()
                    && !guard.condition.loads_through(index)
                    && inputs.contains(&index)
                    && inputs
                        .iter()
                        .all(|&input| input == index || got.is_some_and(|(id, _)| id == input))
            })
            .collect();
        let allowed = |value: u64| {
            bounding.iter().all(|guard| {
                guard
                    .condition
                    .eval(&value_of(value), &load)
                    .is_some_and(|result| (result & 1 == 1) == guard.taken)
            })
        };
        let section = self.image.code_sections.iter().find(|section| {
            jump.checked_sub(section.address)
                .is_some_and(|offset| offset < section.size)
        });
        let valid = |destination: u64| {
            self.image.is_executable(destination)
                && section.is_none_or(|section| {
                    destination
                        .checked_sub(section.address)
                        .is_some_and(|offset| offset < section.size)
                })
        };
        let limit = self.options.max_jump_table_cases as u64;
        let mut cases = Vec::new();
        if bounded != !bounding.is_empty() {
            return None;
        }
        if bounded {
            let first = (0..limit).find(|&value| allowed(value))?;
            let mut value = first;
            while allowed(value) {
                if value - first >= limit {
                    return None;
                }
                let destination = target.eval(&value_of(value), &load)?;
                if !valid(destination) {
                    return None;
                }
                cases.push((value, destination));
                value += 1;
            }
        } else {
            // Without a comparison, as for a match on a value that the
            // compiler trusts, the table ends at the first entry that isn't
            // code of this function: outside the code section, inside an
            // instruction, at the start of another function, or in code that
            // another function owns. It also ends where the index wraps
            // around, as when the code masks it, and the entries read start
            // to repeat.
            let plausible = |destination: u64| {
                let inside_instruction = self
                    .cache
                    .range(..destination)
                    .next_back()
                    .is_some_and(|(_, insn)| destination < insn.instruction.next_address());
                !inside_instruction
                    && !self.known_starts.contains(&destination)
                    && self
                        .owners
                        .get(&destination)
                        .is_none_or(|owners| owners.contains(&entry))
            };
            let mut seen = HashSet::new();
            for value in 0..MAX_UNBOUNDED_CASES {
                reads.borrow_mut().clear();
                let Some(destination) = target.eval(&value_of(value), &load) else {
                    break;
                };
                if !valid(destination) || !plausible(destination) {
                    break;
                }
                let read: Vec<(u64, u8)> = reads.borrow().clone();
                if !read.is_empty() && !seen.insert(read) {
                    break;
                }
                cases.push((value, destination));
            }
            if cases.len() < 2 {
                return None;
            }
        }
        // The reads of the targets, without the reads of the comparisons.
        reads.borrow_mut().clear();
        for &(value, _) in &cases {
            target.eval(&value_of(value), &load);
        }
        Some(JumpTable {
            jump,
            cases,
            bounded: !bounding.is_empty(),
            data: ranges(reads.into_inner()),
        })
    }

    /// Works out which local functions can't return, as the largest set
    /// that is consistent with the drafts.
    fn compute_noreturn(&self) -> BTreeSet<u64> {
        let mut noreturn: BTreeSet<u64> = self.drafts.keys().copied().collect();
        loop {
            let returning: Vec<u64> = noreturn
                .iter()
                .copied()
                .filter(|entry| self.can_return(&self.drafts[entry], &noreturn))
                .collect();
            if returning.is_empty() {
                return noreturn;
            }
            for entry in returning {
                noreturn.remove(&entry);
            }
        }
    }

    /// Returns true if some path through the draft returns, given the
    /// local functions that can't return.
    fn can_return(&self, draft: &Draft, noreturn: &BTreeSet<u64>) -> bool {
        if draft.returns_directly || !draft.unresolved_jumps.is_empty() {
            return true;
        }
        let returns = |target: CallTarget| match target {
            CallTarget::Function(address) => !noreturn.contains(&address),
            CallTarget::Import(_) => self.call_returns(target),
            CallTarget::Unknown => true,
        };
        draft
            .calls
            .iter()
            .any(|call| call.tail && returns(call.target))
    }

    /// Builds the program from the drafts of the last round.
    fn finish(self) -> Program {
        let mut functions = BTreeMap::new();
        let mut used = BTreeSet::new();
        for (&entry, draft) in &self.drafts {
            used.extend(draft.instructions.iter().copied());
            let blocks = build_blocks(draft, &self.cache);
            let name = self.name(entry);
            let thunk = thunk_target(draft, &self.cache, &self.scratch);
            let mut calls = draft.calls.clone();
            calls.sort_by_key(|call| (call.address, call.tail));
            let mut unresolved = draft.unresolved_jumps.clone();
            unresolved.sort();
            unresolved.dedup();
            functions.insert(
                entry,
                Function {
                    entry,
                    name,
                    sources: self.sources.get(&entry).cloned().unwrap_or_default(),
                    blocks,
                    calls,
                    jump_tables: draft.jump_tables.clone(),
                    unresolved_jumps: unresolved,
                    loads: draft
                        .loads
                        .iter()
                        .map(|(&site, &slot)| (site, slot))
                        .collect(),
                    invalid: draft.invalid.iter().copied().collect(),
                    returns: !self.noreturn.contains(&entry),
                    thunk,
                },
            );
        }
        let instructions = self
            .cache
            .into_iter()
            .filter(|(address, _)| used.contains(address))
            .collect();
        let assembly = match self.image.arch {
            Arch::X86 | Arch::X86_64 => BTreeMap::new(),
            Arch::Aarch64 => used
                .iter()
                .filter_map(|&address| {
                    let bytes = self.image.bytes_from(address)?;
                    let text = self.lifter.disassemble(address, bytes).ok()?;
                    Some((address, text))
                })
                .collect(),
        };
        Program {
            instructions,
            assembly,
            functions,
            partial: self.partial,
            rounds: self.rounds,
            decoded: self.decoded,
        }
    }

    /// Returns a name for the function at `entry`, from a symbol or export.
    fn name(&self, entry: u64) -> Option<String> {
        self.image
            .symbols
            .iter()
            .find(|symbol| symbol.address == entry)
            .map(|symbol| symbol.name.clone())
            .or_else(|| {
                self.image
                    .exports
                    .iter()
                    .find(|export| export.address == Some(entry))
                    .and_then(|export| export.name.clone())
            })
    }
}

/// Returns true if `start..end` overlaps one of the sorted ranges.
fn in_ranges(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
    // The ranges that start before `end`; any of them may reach `start`.
    let candidates = ranges.partition_point(|&(range_start, _)| range_start < end);
    ranges[..candidates]
        .iter()
        .rev()
        .take(64)
        .any(|&(_, range_end)| range_end > start)
}

/// Merges memory reads into ranges of adjacent bytes.
fn ranges(mut reads: Vec<(u64, u8)>) -> Vec<(u64, u64)> {
    reads.sort_unstable();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (address, size) in reads {
        let end = address.saturating_add(u64::from(size));
        match ranges.last_mut() {
            Some((_, last_end)) if address <= *last_end => *last_end = (*last_end).max(end),
            _ => ranges.push((address, end)),
        }
    }
    ranges
}

/// Adds a constant to an expression.
fn add(value: Rc<Expr>, amount: u64, size: u8) -> Rc<Expr> {
    match *value {
        Expr::Unknown => value,
        Expr::Const(base, _) => Rc::new(Expr::Const(
            base.wrapping_add(amount) & crate::value::mask(size),
            size,
        )),
        _ => Rc::new(Expr::Op(
            Opcode::IntAdd,
            vec![value, Rc::new(Expr::Const(amount, size))],
            size,
        )),
    }
}

/// The registers that ARM64 code between a call and its target may change,
/// and the flags that Sleigh computes for every addition, which only
/// instructions that set the real flags keep.
const ARM64_SCRATCH: [&str; 6] = ["x16", "x17", "tmpNG", "tmpZR", "tmpCY", "tmpOV"];

/// Returns where a function goes if all it does is jump elsewhere, possibly
/// after an `endbr` instruction, or on ARM64, after loading the target into
/// one of the `scratch` registers.
fn thunk_target(
    draft: &Draft,
    cache: &BTreeMap<u64, Insn>,
    scratch: &[Varnode],
) -> Option<CallTarget> {
    // An entry of an ARM64 procedure linkage table has four instructions,
    // and a fifth in code built for branch target identification.
    if draft.instructions.len() > if scratch.is_empty() { 2 } else { 5 } {
        return None;
    }
    let tail = draft.calls.iter().find(|call| call.tail)?;
    // Every instruction before the jump must do nothing that matters.
    let quiet = draft.instructions.iter().all(|address| {
        *address == tail.address
            || cache.get(address).is_some_and(|insn| {
                insn.flow == Flow::FallThrough
                    && insn.instruction.ops.iter().all(|op| {
                        op.opcode != Opcode::Store
                            && op.opcode != Opcode::CallOther
                            && op.output.is_some_and(|output| {
                                scratch.iter().any(|register| {
                                    // Temporaries are in another space, and
                                    // the last write is to a register.
                                    register == &output || register.space != output.space
                                })
                            })
                    })
            })
    });
    quiet.then_some(tail.target)
}

/// Splits a function's instructions into basic blocks.
fn build_blocks(draft: &Draft, cache: &BTreeMap<u64, Insn>) -> Vec<Block> {
    let mut successors: HashMap<u64, Vec<Edge>> = HashMap::new();
    let mut predecessor_count: HashMap<u64, usize> = HashMap::new();
    for &(from, to, kind) in &draft.edges {
        if !draft.instructions.contains(&to) {
            continue;
        }
        successors
            .entry(from)
            .or_default()
            .push(Edge { target: to, kind });
        *predecessor_count.entry(to).or_default() += 1;
    }
    // An instruction starts a block if it is the entry, if anything other
    // than a single fall-through from the previous instruction reaches it,
    // or if nothing reaches it.
    let mut leaders = BTreeSet::new();
    // An entry that doesn't decode has no block.
    if draft.instructions.contains(&draft.entry) {
        leaders.insert(draft.entry);
    }
    let mut instructions: Vec<u64> = draft.instructions.iter().copied().collect();
    instructions.sort_unstable();
    for &address in &instructions {
        let count = predecessor_count.get(&address).copied().unwrap_or(0);
        if count != 1 {
            leaders.insert(address);
        }
    }
    for edges in successors.values() {
        let only_fall_through = edges.len() == 1 && edges[0].kind == EdgeKind::FallThrough;
        if !only_fall_through {
            leaders.extend(edges.iter().map(|edge| edge.target));
        }
    }

    let mut blocks = Vec::new();
    for &leader in &leaders {
        let mut instructions = vec![leader];
        let mut current = leader;
        loop {
            let edges = successors.get(&current);
            let next = match edges.map(Vec::as_slice) {
                Some([edge]) if edge.kind == EdgeKind::FallThrough => edge.target,
                _ => break,
            };
            if leaders.contains(&next) || !cache.contains_key(&next) {
                break;
            }
            instructions.push(next);
            current = next;
        }
        let mut block_successors = successors.get(&current).cloned().unwrap_or_default();
        block_successors.sort();
        blocks.push(Block {
            start: leader,
            instructions,
            successors: block_successors,
        });
    }
    blocks
}
