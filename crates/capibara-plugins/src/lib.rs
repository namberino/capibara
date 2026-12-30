//! Runs the WebAssembly plugins of rule packs in a sandbox.
//!
//! Some contributions can't be written as rules, such as a decoder for one
//! malware family's configuration format. A pack can ship them as plugins:
//! WebAssembly modules that read the memory image of the file, ask queries
//! in the rule language, run functions of the file in the concrete
//! interpreter, and add facts of predicates that the pack declares. The
//! pack's rules then match those facts like any others.
//!
//! A plugin runs with no access to the file system, the network, the
//! clock, or anything but the functions below, and within limits of fuel,
//! which counts the instructions it runs, memory, facts, queries, and
//! emulated instructions. A plugin that fails or runs out adds no facts,
//! and the failure becomes a message of the report. The same file, packs,
//! and version always give the same facts.
//!
//! # Interface
//!
//! A plugin exports its linear memory as `memory` and a function `run`,
//! which takes nothing and returns 0 when it succeeds. It may import these
//! functions from the module `capibara`, version 1 of the interface.
//! Pointers and lengths are `i32`, addresses of the file are `i64`, and
//! negative results are the error codes below, whose text `error` gives.
//!
//! | Function | Meaning |
//! |---|---|
//! | `read_memory(address: i64, buffer: i32, length: i32) -> i32` | Copies memory of the file at `address`, up to its first unmapped byte. Returns the bytes copied. |
//! | `query(text: i32, length: i32) -> i32` | Runs a query in the rule language, such as `call_api(S, _, "VirtualAlloc")`, over the facts. Returns a handle to its rows. |
//! | `query_rows(handle: i32) -> i32` | Returns the number of rows. |
//! | `query_row(handle: i32, row: i32, buffer: i32, capacity: i32) -> i32` | Writes a row, encoded as below, if it fits. Returns its length, or `END` after the last row. |
//! | `query_free(handle: i32) -> i32` | Frees the rows of a query. |
//! | `add_fact(name: i32, name_length: i32, row: i32, row_length: i32) -> i32` | Adds a fact of a predicate that the plugin declares, with arguments encoded as below. |
//! | `log(text: i32, length: i32) -> i32` | Adds a message to the report. |
//! | `scratch() -> i64` | Returns the address of a megabyte of free memory, where `call` writes its input. |
//! | `call(function: i64, arguments: i32, count: i32, input: i32, input_length: i32) -> i32` | Runs a function of the file in the interpreter with `count` 64-bit arguments, after writing the input to the scratch memory. Returns a handle to the result. |
//! | `call_result(handle: i32, result: i32) -> i32` | Writes the function's 64-bit result. |
//! | `call_read(handle: i32, address: i64, buffer: i32, length: i32) -> i32` | Reads memory as the call left it. |
//! | `error(buffer: i32, capacity: i32) -> i32` | Writes the text of the last error. Returns its length. |
//!
//! A row is its values in order, each a tag byte and the value: 0 and a
//! 64-bit little-endian integer, or 1, a 32-bit little-endian length, and
//! that many bytes of UTF-8 text.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::mpsc;

use capibara_disasm::Program;
use capibara_facts::{Facts, Term, Type};
use capibara_interp::{EmulationLimits, Emulator};
use capibara_ir::Lifter;
use capibara_loader::{Arch, Image};
use capibara_rules::{CompiledQuery, Pack, PackSource, compile_query, run_query};
use capibara_sleigh::{Language, Sleigh};
use thiserror::Error;
use wasmtime::{
    Caller, Config, Engine, Extern, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
};

/// The module that plugins import Capibara's functions from.
pub const MODULE: &str = "capibara";

/// A pointer, a length, a handle, or text is invalid.
pub const ERROR_ARGUMENT: i32 = -1;
/// A query has an error.
pub const ERROR_QUERY: i32 = -2;
/// A limit of the plugin is reached.
pub const ERROR_LIMIT: i32 = -3;
/// A fact doesn't match the declaration of its predicate.
pub const ERROR_FACT: i32 = -4;
/// A function of the file didn't return.
pub const ERROR_CALL: i32 = -5;
/// There are no more rows.
pub const END: i32 = -6;

/// The size of the scratch memory.
pub const SCRATCH_SIZE: u64 = 1 << 20;

/// The longest query text.
const MAX_QUERY: usize = 64 << 10;

/// The longest name of a fact.
const MAX_NAME: usize = 256;

/// The longest message that is kept.
const MAX_MESSAGE: usize = 1000;

/// The most compiled queries that are kept for reuse.
const MAX_COMPILED: usize = 256;

/// Limits on one run of a plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The fuel: about one unit for each WebAssembly instruction.
    pub fuel: u64,
    /// The most bytes of linear memory.
    pub memory: usize,
    /// The most facts that the plugin may add.
    pub facts: usize,
    /// The most messages.
    pub messages: usize,
    /// The most queries.
    pub queries: usize,
    /// The most rows of a query.
    pub rows: usize,
    /// The join steps of a query.
    pub query_budget: u64,
    /// The most calls of functions.
    pub calls: usize,
    /// The most instructions that one call may emulate.
    pub call_steps: usize,
    /// The most bytes of one read.
    pub read: usize,
    /// The most bytes that Capibara keeps for a plugin at once: the facts
    /// it added, the rows of its queries, and the results of its calls.
    pub held: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            fuel: 2_000_000_000,
            memory: 256 << 20,
            facts: 1_000_000,
            messages: 100,
            queries: 10_000,
            rows: 1_000_000,
            query_budget: capibara_rules::DEFAULT_BUDGET,
            calls: 10_000,
            call_steps: 1_000_000,
            read: 16 << 20,
            held: 256 << 20,
        }
    }
}

/// An error from compiling plugins.
#[derive(Debug, Error)]
#[error("plugin {pack}.{plugin}: {message}")]
pub struct PluginError {
    /// The pack.
    pub pack: String,
    /// The plugin.
    pub plugin: String,
    /// What is wrong.
    pub message: String,
}

/// A plugin, compiled.
#[derive(Clone)]
struct Compiled {
    pack: String,
    name: String,
    module: Module,
    /// The facts that it declares, by name, with their types.
    facts: HashMap<String, Vec<Type>>,
}

/// The plugins of a set of packs, compiled, in the order to run them: the
/// order of the packs, and in each pack, the order of its manifest.
#[derive(Clone)]
pub struct Plugins {
    engine: Engine,
    plugins: Vec<Compiled>,
    sources: Vec<PackSource>,
    limits: Limits,
}

impl fmt::Debug for Plugins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plugins")
            .field("plugins", &self.names())
            .field("limits", &self.limits)
            .finish()
    }
}

/// What one plugin did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The plugin, as the pack's name and its own.
    pub plugin: String,
    /// The number of facts it added.
    pub facts: usize,
    /// Its messages.
    pub messages: Vec<String>,
    /// Why it failed, if it did. A plugin that fails adds no facts.
    pub failure: Option<String>,
}

impl Plugins {
    /// Compiles the plugins of packs, within the default limits.
    pub fn new(packs: &[Pack]) -> Result<Plugins, PluginError> {
        Plugins::with_limits(packs, Limits::default())
    }

    /// Compiles the plugins of packs. Fails if a module isn't valid
    /// WebAssembly.
    pub fn with_limits(packs: &[Pack], limits: Limits) -> Result<Plugins, PluginError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).map_err(|error| PluginError {
            pack: String::new(),
            plugin: String::new(),
            message: error.to_string(),
        })?;
        let mut plugins = Vec::new();
        for pack in packs {
            for (plugin, module) in pack.manifest.plugins.iter().zip(&pack.modules) {
                let module = Module::new(&engine, module).map_err(|error| PluginError {
                    pack: pack.manifest.name.clone(),
                    plugin: plugin.name.clone(),
                    message: format!("{} isn't a valid WebAssembly module: {error}", plugin.file),
                })?;
                plugins.push(Compiled {
                    pack: pack.manifest.name.clone(),
                    name: plugin.name.clone(),
                    module,
                    facts: plugin
                        .facts
                        .iter()
                        .map(|fact| {
                            (
                                fact.name.clone(),
                                fact.arguments.iter().map(|(_, kind)| *kind).collect(),
                            )
                        })
                        .collect(),
                });
            }
        }
        Ok(Plugins {
            engine,
            plugins,
            sources: packs.iter().map(Pack::source).collect(),
            limits,
        })
    }

    /// Returns true if there are no plugins.
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// Returns the names of the plugins, as the pack's name and the
    /// plugin's.
    pub fn names(&self) -> Vec<String> {
        self.plugins
            .iter()
            .map(|plugin| format!("{}.{}", plugin.pack, plugin.name))
            .collect()
    }

    /// Runs every plugin on a file, in order, and adds the facts that they
    /// add to `facts`, so that each plugin's queries see the facts of the
    /// plugins before it. The interpreter lifts the code that calls run as
    /// it reaches it, without the recovered program, so that plugins add
    /// the same facts whether the facts came from analysis or the cache.
    pub fn run(&self, image: &Image, facts: &mut Facts) -> Vec<Outcome> {
        let program = Program::default();
        let program = &program;
        let mut outcomes = Vec::new();
        for plugin in &self.plugins {
            let (mut outcome, added) = self.run_one(plugin, image, program, facts);
            if outcome.failure.is_none() {
                for (name, terms) in added {
                    // The facts were checked against their declaration.
                    if facts
                        .insert_extension(&format!("{}.{name}", plugin.pack), terms)
                        .is_ok()
                    {
                        outcome.facts += 1;
                    }
                }
            }
            outcomes.push(outcome);
        }
        outcomes
    }

    fn run_one(
        &self,
        plugin: &Compiled,
        image: &Image,
        program: &Program,
        facts: &Facts,
    ) -> (Outcome, Vec<(String, Vec<Term>)>) {
        let (request_sender, requests) = mpsc::channel::<Request>();
        let (response_sender, responses) = mpsc::channel::<Response>();
        let state = Host {
            limiter: StoreLimitsBuilder::new()
                .memory_size(self.limits.memory)
                .instances(1)
                .memories(1)
                .tables(1)
                .table_elements(1_000_000)
                .build(),
            requests: request_sender,
            responses,
            limits: self.limits,
            declared: plugin.facts.clone(),
            scratch: scratch_address(image),
            added: Vec::new(),
            queries: Vec::new(),
            queries_made: 0,
            held: 0,
            calls: Vec::new(),
            messages: Vec::new(),
            error: String::new(),
        };
        let name = format!("{}.{}", plugin.pack, plugin.name);
        let mut server = Server {
            image,
            program,
            facts,
            sources: &self.sources,
            compiled: HashMap::new(),
            sleigh: None,
            limits: self.limits,
        };
        // The sandbox runs on its own thread, and asks this one for what
        // it needs from the file and the facts, which it can't borrow.
        let result = std::thread::scope(|scope| {
            // The closure owns the sender, so that if serving a request
            // panics, unwinding drops it, and the plugin's thread stops
            // waiting for an answer.
            let response_sender = response_sender;
            let (engine, module) = (&self.engine, &plugin.module);
            let worker = scope.spawn(move || sandbox(engine, module, state));
            while let Ok(request) = requests.recv() {
                if response_sender.send(server.serve(request)).is_err() {
                    break;
                }
            }
            worker.join()
        });
        let finished = result.unwrap_or_else(|_| Finished {
            failure: Some("the plugin's thread panicked".to_string()),
            messages: Vec::new(),
            added: Vec::new(),
        });
        (
            Outcome {
                plugin: name,
                facts: 0,
                messages: finished.messages,
                failure: finished.failure,
            },
            finished.added,
        )
    }
}

/// Returns the address of the scratch memory: a megabyte that the image
/// doesn't map, below the interpreter's stacks.
fn scratch_address(image: &Image) -> u64 {
    let candidates: &[u64] = match image.arch {
        Arch::X86 => &[0x6000_0000, 0x5000_0000, 0x4000_0000, 0x3000_0000],
        Arch::X86_64 | Arch::Aarch64 => &[
            0x6000_0000_0000,
            0x5000_0000_0000,
            0x4000_0000_0000,
            0x3000_0000_0000,
        ],
    };
    candidates
        .iter()
        .copied()
        .find(|&start| {
            !image.regions.iter().any(|region| {
                region.address < start + SCRATCH_SIZE
                    && start < region.address.saturating_add(region.size)
            })
        })
        .unwrap_or(candidates[0])
}

/// What the sandbox asks of the thread that has the file and the facts.
enum Request {
    Read {
        address: u64,
        length: usize,
    },
    Query {
        text: String,
    },
    Call {
        function: u64,
        arguments: Vec<u64>,
        input: (u64, Vec<u8>),
    },
}

/// The answers, with the work that they took where it isn't their size:
/// join steps for queries and emulated instructions for calls, which the
/// plugin pays for in fuel.
enum Response {
    Read(Vec<u8>),
    Query(Result<(Vec<Vec<Term>>, u64), String>),
    Call(Result<(u64, BTreeMap<u64, u8>, u64), String>),
}

/// Answers the sandbox's requests.
struct Server<'a> {
    image: &'a Image,
    program: &'a Program,
    facts: &'a Facts,
    sources: &'a [PackSource],
    compiled: HashMap<String, Result<CompiledQuery, String>>,
    sleigh: Option<Sleigh>,
    limits: Limits,
}

impl Server<'_> {
    fn serve(&mut self, request: Request) -> Response {
        match request {
            Request::Read { address, length } => {
                Response::Read(read_mapped(self.image, address, length))
            }
            Request::Query { text } => Response::Query(self.query(&text)),
            Request::Call {
                function,
                arguments,
                input,
            } => Response::Call(self.call(function, &arguments, input)),
        }
    }

    fn query(&mut self, text: &str) -> Result<(Vec<Vec<Term>>, u64), String> {
        let sources = self.sources;
        if self.compiled.len() >= MAX_COMPILED && !self.compiled.contains_key(text) {
            self.compiled.clear();
        }
        let compiled = self
            .compiled
            .entry(text.to_string())
            .or_insert_with(|| {
                let (query, diagnostics) = compile_query(sources, text);
                query.ok_or_else(|| {
                    diagnostics
                        .iter()
                        .map(|diagnostic| diagnostic.message.clone())
                        .collect::<Vec<_>>()
                        .join("; ")
                })
            })
            .clone()?;
        let results = run_query(&compiled, self.facts, self.limits.query_budget)
            .map_err(|error| error.to_string())?;
        if results.partial {
            return Err("the query ran out of budget".into());
        }
        if results.rows.len() > self.limits.rows {
            return Err(format!(
                "the query has {} rows, more than the {} that a plugin may get",
                results.rows.len(),
                self.limits.rows
            ));
        }
        Ok((results.rows, results.steps))
    }

    fn call(
        &mut self,
        function: u64,
        arguments: &[u64],
        input: (u64, Vec<u8>),
    ) -> Result<(u64, BTreeMap<u64, u8>, u64), String> {
        if self.sleigh.is_none() {
            let language = Language::by_id(self.image.arch.sleigh_language())
                .ok_or_else(|| format!("no language for {}", self.image.arch))?;
            self.sleigh = Some(Sleigh::new(language).map_err(|error| error.to_string())?);
        }
        let sleigh = self.sleigh.as_mut().expect("made above");
        let language = sleigh.language().clone();
        let mut emulator =
            Emulator::new(self.image, self.program, &language, sleigh, HashSet::new());
        let limits = EmulationLimits {
            steps: self.limits.call_steps,
            depth: 12,
            idle: self.limits.call_steps,
        };
        let outcome = emulator.call_function(function, arguments, &[input], &limits);
        match outcome.result {
            Some(result) => Ok((result, outcome.written, outcome.emulation.steps as u64)),
            None => Err(format!(
                "the function at {function:#x} didn't return: {:?}",
                outcome.emulation.end
            )),
        }
    }
}

/// Copies memory of the image from `address`, up to `length` bytes or its
/// first unmapped byte.
fn read_mapped(image: &Image, address: u64, length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    if image.read(address, &mut bytes) {
        return bytes;
    }
    let mut done = 0;
    let mut byte = [0u8; 1];
    while done < length && image.read(address.wrapping_add(done as u64), &mut byte) {
        bytes[done] = byte[0];
        done += 1;
    }
    bytes.truncate(done);
    bytes
}

/// A call that returned: its result, the bytes it wrote, and its input,
/// with the address where it was written.
type CallDone = (u64, BTreeMap<u64, u8>, (u64, Vec<u8>));

/// The state of the sandbox.
struct Host {
    limiter: StoreLimits,
    requests: mpsc::Sender<Request>,
    responses: mpsc::Receiver<Response>,
    limits: Limits,
    declared: HashMap<String, Vec<Type>>,
    scratch: u64,
    added: Vec<(String, Vec<Term>)>,
    /// The rows of each query, with the bytes they take, until freed.
    queries: Vec<Option<(Vec<Vec<Term>>, usize)>>,
    queries_made: usize,
    /// The bytes kept for the plugin.
    held: usize,
    calls: Vec<CallDone>,
    messages: Vec<String>,
    error: String,
}

impl Host {
    fn ask(&self, request: Request) -> Option<Response> {
        self.requests.send(request).ok()?;
        self.responses.recv().ok()
    }

    fn fail(&mut self, code: i32, message: impl Into<String>) -> i32 {
        self.error = message.into();
        code
    }

    /// Keeps `bytes` more for the plugin, if the limit allows.
    fn hold(&mut self, bytes: usize) -> bool {
        match self.held.checked_add(bytes) {
            Some(total) if total <= self.limits.held => {
                self.held = total;
                true
            }
            _ => false,
        }
    }
}

/// The bytes that values take, as the host keeps them.
fn size_of_values(values: &[Term]) -> usize {
    values
        .iter()
        .map(|value| match value {
            Term::Int(_) => 16,
            Term::Str(text) => 16 + text.len(),
        })
        .sum()
}

/// Charges the plugin fuel for work that Capibara did for it. A plugin
/// whose fuel runs out stops at its next instruction.
fn charge(caller: &mut Caller<'_, Host>, work: u64) {
    if let Ok(fuel) = caller.get_fuel() {
        let _ = caller.set_fuel(fuel.saturating_sub(work));
    }
}

/// What a run of a plugin left: why it failed, if it did, its messages,
/// and the facts it added.
struct Finished {
    failure: Option<String>,
    messages: Vec<String>,
    added: Vec<(String, Vec<Term>)>,
}

/// Ends a run. Dropping the store's state drops its end of the channel of
/// requests, which tells the other thread that the run is over.
fn finish(store: Store<Host>, failure: Option<String>) -> Finished {
    let host = store.into_data();
    Finished {
        failure,
        messages: host.messages,
        added: host.added,
    }
}

/// Runs a plugin's `run` function.
fn sandbox(engine: &Engine, module: &Module, host: Host) -> Finished {
    let fuel = host.limits.fuel;
    let mut store = Store::new(engine, host);
    store.limiter(|host| &mut host.limiter);
    if let Err(error) = store.set_fuel(fuel) {
        return finish(store, Some(error.to_string()));
    }
    let mut linker: Linker<Host> = Linker::new(engine);
    if let Err(error) = define(&mut linker) {
        return finish(store, Some(error.to_string()));
    }
    let instance = match linker.instantiate(&mut store, module) {
        Ok(instance) => instance,
        Err(error) => {
            let failure = format!(
                "the plugin can't start, perhaps because it imports something that Capibara doesn't provide: {error}"
            );
            return finish(store, Some(failure));
        }
    };
    let run = match instance.get_typed_func::<(), i32>(&mut store, "run") {
        Ok(run) => run,
        Err(error) => {
            let failure = format!("the plugin doesn't export run() -> i32: {error}");
            return finish(store, Some(failure));
        }
    };
    let failure = match run.call(&mut store, ()) {
        Ok(0) => None,
        Ok(code) => {
            let error = &store.data().error;
            Some(if error.is_empty() {
                format!("run returned {code}")
            } else {
                format!("run returned {code}: {error}")
            })
        }
        Err(error) => Some(match error.downcast_ref::<Trap>() {
            Some(Trap::OutOfFuel) => "the plugin ran out of fuel".to_string(),
            _ => format!("the plugin stopped: {error}"),
        }),
    };
    finish(store, failure)
}

/// Returns the linear memory of the plugin.
fn memory(caller: &mut Caller<'_, Host>) -> Option<wasmtime::Memory> {
    caller.get_export("memory").and_then(Extern::into_memory)
}

/// Reads bytes of the plugin's memory.
fn read_guest(caller: &mut Caller<'_, Host>, pointer: i32, length: i32) -> Option<Vec<u8>> {
    let (pointer, length) = (
        usize::try_from(pointer).ok()?,
        usize::try_from(length).ok()?,
    );
    let memory = memory(caller)?;
    // The range must be in the memory before anything is allocated for it.
    if pointer.checked_add(length)? > memory.data_size(&*caller) {
        return None;
    }
    let mut bytes = vec![0u8; length];
    memory.read(&*caller, pointer, &mut bytes).ok()?;
    Some(bytes)
}

/// Writes bytes to the plugin's memory.
fn write_guest(caller: &mut Caller<'_, Host>, pointer: i32, bytes: &[u8]) -> bool {
    let Ok(pointer) = usize::try_from(pointer) else {
        return false;
    };
    memory(caller).is_some_and(|memory| memory.write(&mut *caller, pointer, bytes).is_ok())
}

/// Encodes a row of values.
pub fn encode_row(values: &[Term]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in values {
        match value {
            Term::Int(number) => {
                bytes.push(0);
                bytes.extend_from_slice(&number.to_le_bytes());
            }
            Term::Str(text) => {
                bytes.push(1);
                bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
                bytes.extend_from_slice(text.as_bytes());
            }
        }
    }
    bytes
}

/// Decodes a row of values.
pub fn decode_row(mut bytes: &[u8]) -> Option<Vec<Term>> {
    let mut values = Vec::new();
    while let Some((&tag, rest)) = bytes.split_first() {
        match tag {
            0 => {
                let (number, rest) = rest.split_first_chunk::<8>()?;
                values.push(Term::Int(u64::from_le_bytes(*number)));
                bytes = rest;
            }
            1 => {
                let (length, rest) = rest.split_first_chunk::<4>()?;
                let length = u32::from_le_bytes(*length) as usize;
                let text = std::str::from_utf8(rest.get(..length)?).ok()?;
                values.push(Term::str(text));
                bytes = &rest[length..];
            }
            _ => return None,
        }
    }
    Some(values)
}

/// Defines Capibara's functions for plugins.
fn define(linker: &mut Linker<Host>) -> wasmtime::Result<()> {
    linker.func_wrap(
        MODULE,
        "read_memory",
        |mut caller: Caller<'_, Host>, address: i64, buffer: i32, length: i32| -> i32 {
            let Ok(count) = usize::try_from(length) else {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the length is negative");
            };
            if count > caller.data().limits.read {
                return caller.data_mut().fail(
                    ERROR_LIMIT,
                    "the read is longer than a plugin may read at once",
                );
            }
            charge(&mut caller, count as u64 / 8);
            let Some(Response::Read(bytes)) = caller.data().ask(Request::Read {
                address: address as u64,
                length: count,
            }) else {
                return caller.data_mut().fail(ERROR_ARGUMENT, "the read failed");
            };
            if !write_guest(&mut caller, buffer, &bytes) {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the buffer is outside the plugin's memory");
            }
            bytes.len() as i32
        },
    )?;
    linker.func_wrap(
        MODULE,
        "query",
        |mut caller: Caller<'_, Host>, text: i32, length: i32| -> i32 {
            if usize::try_from(length).is_ok_and(|length| length > MAX_QUERY) {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the query is longer than 64 KiB");
            }
            let Some(text) = read_guest(&mut caller, text, length)
                .and_then(|bytes| String::from_utf8(bytes).ok())
            else {
                return caller.data_mut().fail(
                    ERROR_ARGUMENT,
                    "the query isn't UTF-8 text in the plugin's memory",
                );
            };
            let host = caller.data_mut();
            if host.queries_made >= host.limits.queries {
                return host.fail(ERROR_LIMIT, "the plugin made too many queries");
            }
            host.queries_made += 1;
            let (code, work) = match host.ask(Request::Query { text }) {
                Some(Response::Query(Ok((rows, steps)))) => {
                    let bytes: usize = rows.iter().map(|row| size_of_values(row)).sum();
                    if host.hold(bytes) {
                        host.queries.push(Some((rows, bytes)));
                        ((host.queries.len() - 1) as i32, steps + bytes as u64 / 8)
                    } else {
                        let code = host.fail(
                            ERROR_LIMIT,
                            "the rows of the plugin's queries take too much memory; free some with query_free",
                        );
                        (code, steps)
                    }
                }
                Some(Response::Query(Err(message))) => (host.fail(ERROR_QUERY, message), 0),
                _ => (host.fail(ERROR_QUERY, "the query failed"), 0),
            };
            charge(&mut caller, work);
            code
        },
    )?;
    linker.func_wrap(
        MODULE,
        "query_rows",
        |mut caller: Caller<'_, Host>, handle: i32| -> i32 {
            let host = caller.data_mut();
            match usize::try_from(handle)
                .ok()
                .and_then(|handle| host.queries.get(handle))
            {
                Some(Some((rows, _))) => rows.len() as i32,
                _ => host.fail(ERROR_ARGUMENT, "no query has that handle"),
            }
        },
    )?;
    linker.func_wrap(
        MODULE,
        "query_row",
        |mut caller: Caller<'_, Host>, handle: i32, row: i32, buffer: i32, capacity: i32| -> i32 {
            let host = caller.data_mut();
            let Some(Some((rows, _))) = usize::try_from(handle)
                .ok()
                .and_then(|handle| host.queries.get(handle))
            else {
                return host.fail(ERROR_ARGUMENT, "no query has that handle");
            };
            let Some(values) = usize::try_from(row).ok().and_then(|row| rows.get(row)) else {
                return END;
            };
            let encoded = encode_row(values);
            charge(&mut caller, encoded.len() as u64 / 8);
            if encoded.len() > usize::try_from(capacity).unwrap_or(0) {
                return encoded.len() as i32;
            }
            if !write_guest(&mut caller, buffer, &encoded) {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the buffer is outside the plugin's memory");
            }
            encoded.len() as i32
        },
    )?;
    linker.func_wrap(
        MODULE,
        "query_free",
        |mut caller: Caller<'_, Host>, handle: i32| -> i32 {
            let host = caller.data_mut();
            match usize::try_from(handle)
                .ok()
                .and_then(|handle| host.queries.get_mut(handle))
            {
                Some(slot) => {
                    if let Some((_, bytes)) = slot.take() {
                        host.held -= bytes;
                    }
                    0
                }
                None => host.fail(ERROR_ARGUMENT, "no query has that handle"),
            }
        },
    )?;
    linker.func_wrap(
        MODULE,
        "add_fact",
        |mut caller: Caller<'_, Host>,
         name: i32,
         name_length: i32,
         row: i32,
         row_length: i32|
         -> i32 {
            if usize::try_from(name_length).is_ok_and(|length| length > MAX_NAME) {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the name of the fact is too long");
            }
            charge(&mut caller, u64::try_from(row_length).unwrap_or(0) / 8);
            let name = read_guest(&mut caller, name, name_length)
                .and_then(|bytes| String::from_utf8(bytes).ok());
            let values =
                read_guest(&mut caller, row, row_length).and_then(|bytes| decode_row(&bytes));
            let host = caller.data_mut();
            let (Some(name), Some(values)) = (name, values) else {
                return host.fail(ERROR_ARGUMENT, "the name or the row isn't valid");
            };
            let Some(types) = host.declared.get(&name) else {
                return host.fail(
                    ERROR_FACT,
                    format!("the plugin doesn't declare a fact named {name}"),
                );
            };
            if types.len() != values.len()
                || types
                    .iter()
                    .zip(&values)
                    .any(|(kind, value)| value.kind() != *kind)
            {
                return host.fail(
                    ERROR_FACT,
                    format!("the values don't match the arguments that {name} declares"),
                );
            }
            if host.added.len() >= host.limits.facts
                || !host.hold(size_of_values(&values) + name.len())
            {
                return host.fail(ERROR_LIMIT, "the plugin added too many facts");
            }
            host.added.push((name, values));
            0
        },
    )?;
    linker.func_wrap(
        MODULE,
        "log",
        |mut caller: Caller<'_, Host>, text: i32, length: i32| -> i32 {
            // Only the start of a long message is kept.
            let length = length.min(4 * MAX_MESSAGE as i32);
            let Some(text) = read_guest(&mut caller, text, length) else {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the message is outside the plugin's memory");
            };
            let host = caller.data_mut();
            if host.messages.len() >= host.limits.messages {
                return host.fail(ERROR_LIMIT, "the plugin wrote too many messages");
            }
            let text = String::from_utf8_lossy(&text);
            host.messages.push(text.chars().take(MAX_MESSAGE).collect());
            0
        },
    )?;
    linker.func_wrap(MODULE, "scratch", |caller: Caller<'_, Host>| -> i64 {
        caller.data().scratch as i64
    })?;
    linker.func_wrap(
        MODULE,
        "call",
        |mut caller: Caller<'_, Host>,
         function: i64,
         arguments: i32,
         count: i32,
         input: i32,
         input_length: i32|
         -> i32 {
            if !(0..=16).contains(&count) {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "a call takes 0 to 16 arguments");
            }
            if u64::try_from(input_length).unwrap_or(u64::MAX) > SCRATCH_SIZE {
                return caller.data_mut().fail(
                    ERROR_ARGUMENT,
                    "the input is larger than the scratch memory",
                );
            }
            let values = read_guest(&mut caller, arguments, count * 8);
            let bytes = read_guest(&mut caller, input, input_length);
            let host = caller.data_mut();
            let (Some(values), Some(bytes)) = (values, bytes) else {
                return host.fail(
                    ERROR_ARGUMENT,
                    "the arguments or the input are outside the plugin's memory",
                );
            };
            if host.calls.len() >= host.limits.calls {
                return host.fail(ERROR_LIMIT, "the plugin made too many calls");
            }
            let arguments: Vec<u64> = values
                .as_chunks::<8>()
                .0
                .iter()
                .map(|chunk| u64::from_le_bytes(*chunk))
                .collect();
            let input = (host.scratch, bytes);
            let (code, work) = match host.ask(Request::Call {
                function: function as u64,
                arguments,
                input: input.clone(),
            }) {
                Some(Response::Call(Ok((result, written, steps)))) => {
                    if host.hold(written.len() * 16 + input.1.len()) {
                        host.calls.push((result, written, input));
                        ((host.calls.len() - 1) as i32, steps)
                    } else {
                        let code = host.fail(
                            ERROR_LIMIT,
                            "the results of the plugin's calls take too much memory",
                        );
                        (code, steps)
                    }
                }
                Some(Response::Call(Err(message))) => (host.fail(ERROR_CALL, message), 0),
                _ => (host.fail(ERROR_CALL, "the call failed"), 0),
            };
            charge(&mut caller, work);
            code
        },
    )?;
    linker.func_wrap(
        MODULE,
        "call_result",
        |mut caller: Caller<'_, Host>, handle: i32, result: i32| -> i32 {
            let value = usize::try_from(handle)
                .ok()
                .and_then(|handle| caller.data().calls.get(handle))
                .map(|call| call.0);
            let Some(value) = value else {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "no call has that handle");
            };
            if !write_guest(&mut caller, result, &value.to_le_bytes()) {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the result is outside the plugin's memory");
            }
            0
        },
    )?;
    linker.func_wrap(
        MODULE,
        "call_read",
        |mut caller: Caller<'_, Host>,
         handle: i32,
         address: i64,
         buffer: i32,
         length: i32|
         -> i32 {
            let Ok(count) = usize::try_from(length) else {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the length is negative");
            };
            if count > caller.data().limits.read {
                return caller.data_mut().fail(
                    ERROR_LIMIT,
                    "the read is longer than a plugin may read at once",
                );
            }
            charge(&mut caller, count as u64 / 8);
            let host = caller.data();
            let Some((_, written, (scratch, input))) = usize::try_from(handle)
                .ok()
                .and_then(|handle| host.calls.get(handle))
            else {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "no call has that handle");
            };
            let address = address as u64;
            let Some(Response::Read(image)) = host.ask(Request::Read {
                address,
                length: count,
            }) else {
                return caller.data_mut().fail(ERROR_ARGUMENT, "the read failed");
            };
            // What the call wrote, then its input, then the image.
            let mut bytes = Vec::with_capacity(count);
            for offset in 0..count {
                let at = address.wrapping_add(offset as u64);
                let byte = written
                    .get(&at)
                    .copied()
                    .or_else(|| {
                        at.checked_sub(*scratch)
                            .and_then(|index| input.get(index as usize).copied())
                    })
                    .or_else(|| image.get(offset).copied());
                match byte {
                    Some(byte) => bytes.push(byte),
                    None => break,
                }
            }
            if !write_guest(&mut caller, buffer, &bytes) {
                return caller
                    .data_mut()
                    .fail(ERROR_ARGUMENT, "the buffer is outside the plugin's memory");
            }
            bytes.len() as i32
        },
    )?;
    linker.func_wrap(
        MODULE,
        "error",
        |mut caller: Caller<'_, Host>, buffer: i32, capacity: i32| -> i32 {
            let text = caller.data().error.clone().into_bytes();
            let fits = text.len().min(usize::try_from(capacity).unwrap_or(0));
            if !write_guest(&mut caller, buffer, &text[..fits]) {
                return ERROR_ARGUMENT;
            }
            text.len() as i32
        },
    )?;
    Ok(())
}
