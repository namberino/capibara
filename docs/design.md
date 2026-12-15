# Capibara design

| | |
|---|---|
| Status | Draft |
| Last updated | 2026-12-14 |
| Scope | First release: PE and ELF files for x86 and x86-64 |

## Summary

Capibara is a command-line tool that reads an executable file and reports two things: what the program can do, and how heavily the program is obfuscated. A capability is a behavior such as "creates a process", "downloads a file", or "encrypts data with AES".

Capibara is a new tool, not a fork of capa. It differs from capa in three ways:

1. It matches rules against data flow and program semantics, not only against names, strings, and instruction patterns.
2. It removes common obfuscation before it matches rules, and it reports what it removed.
3. It measures obfuscation with metrics that are grounded in formal methods. Each metric corresponds to a specific kind of analysis that an attacker might use to undo the obfuscation.

Rules are plain text files written in a Datalog-style language. Anyone can write, test, and share rules in rule packs without changing or rebuilding Capibara. Capibara runs without a language model. Its output is designed so that people, scripts, and language-model agents can all use it.

## Context and scope

### Background

capa, from the Mandiant FLARE team, detects capabilities in executable files. It extracts features such as API names, strings, numeric constants, instruction mnemonics, and byte patterns, and it matches rules written in YAML against those features. Rules apply within a scope: an instruction, a basic block, a function, or the whole file. capa can also read reports from sandboxes and match rules against the API calls that a sample made at run time.

### Problem

capa works well on unobfuscated code, but its design limits it in the following ways:

- **Features are syntactic.** A rule can require that two API calls appear in the same function, but it can't require that the output of one call reaches the input of the other. Function-scope rules can therefore match unrelated code that happens to share a function, which produces false positives.
- **Obfuscation removes the features that rules depend on.** API hashing, encrypted import tables, string encryption, control-flow flattening, and mixed boolean-arithmetic (MBA) expressions all hide the names and constants that rules look for. capa's main answer is to analyze sandbox reports instead, which requires running the sample.
- **Packed files hide their code.** capa warns when a file looks packed and asks the user to unpack it first.
- **Some scopes are missing.** capa's documentation states that it doesn't match through wrapper functions or child functions, and that it has no loop scope.
- **Results are yes or no.** A match carries no information about whether the code is reachable, whether it can run, or how confident the match is.
- **Obfuscation isn't measured.** capa doesn't report how obfuscated a file is.

### Scope of this document

This document covers the first release: static analysis of PE and ELF files for x86 and x86-64, with emulation of small code regions. Later releases add ARM, ARM64, Mach-O, .NET assemblies, and Android APK files (Dalvik bytecode). The design keeps code that is specific to a file format or a processor at the edges of the system so that these additions don't change the core.

## Goals and non-goals

### Goals

- Detect capabilities in PE and ELF files for x86 and x86-64, with higher recall than capa on obfuscated samples and comparable or better precision on unobfuscated samples.
- Match rules against data flow, calls across functions, loops, and reachability from entry points.
- Remove common obfuscation before matching, and report which features each removal step revealed.
- Measure obfuscation per function and per file, with metrics that each model a concrete kind of analysis.
- Attach evidence to every result so that a reader can check it.
- Let the community write, test, version, and share rules without changing or rebuilding Capibara.
- Run as a standalone tool that needs no language model, network connection, Java runtime, or Python runtime.
- Produce stable, machine-readable output for scripts and language-model agents.

### Non-goals

- Deciding whether a file is malicious. Capibara reports capabilities and obfuscation. Classification is left to the people and tools that consume the report.
- Replacing an interactive disassembler or decompiler.
- Running the sample natively, or emulating the whole program. Capibara emulates only small code regions, such as a string decryption routine.
- Requiring, bundling, or calling a language model.
- Unpacking packed files in the first release. Capibara detects likely packing and reports it.
- .NET assemblies in the first release. Capibara detects them and reports that they aren't supported yet.
- Complete devirtualization of commercial virtualizing protectors in the first release.
- Kernel drivers and firmware images in the first release.

## Requirements

### Functional requirements

| ID | Requirement | Milestone |
|---|---|---|
| FR-1 | Load PE32, PE32+, ELF32, and ELF64 files for x86 and x86-64, and tolerate malformed headers where the operating system loader would. | M1 |
| FR-2 | Find entry points: the program entry point, exported functions, PE TLS callbacks, and ELF initialization and termination arrays. | M1 |
| FR-3 | Recover functions and control-flow graphs, including jump tables, and tolerate junk bytes and overlapping instructions. | M1 |
| FR-4 | Translate every recovered instruction to p-code by using Ghidra's Sleigh processor specifications. | M0 |
| FR-5 | Build static single assignment (SSA) form, a call graph, loop information, and data flow across function boundaries. | M1, M2 |
| FR-6 | Resolve imported functions, including imports by ordinal, and resolve functions that the program looks up at run time by name or by hash. | M1, M3 |
| FR-7 | Recover strings, including plain strings, strings built on the stack, and strings that the program decrypts at run time. | M1, M3 |
| FR-8 | Extract facts about the program into a fact database that follows a versioned schema. | M1 |
| FR-9 | Load rules at run time from rule packs, without rebuilding Capibara. | M1 |
| FR-10 | Evaluate rules and report each match with its location, its evidence, and a verdict of confirmed, possible, or unreachable. | M1, M2 |
| FR-11 | Explain any match by showing the facts and rules that produced it. | M2 |
| FR-12 | Answer ad hoc queries written in the rule language. | M5 |
| FR-13 | Compute obfuscation metrics per function and per file. | M1, M4 |
| FR-14 | Report which features were visible only after each normalization step. | M3 |
| FR-15 | Write a JSON report that follows a versioned schema, and a text report for people. | M1 |
| FR-16 | Install, update, lock, lint, and test rule packs. | M1 |
| FR-17 | Export and import fact snapshots so that rule tests don't need the original sample. | M1 |
| FR-18 | Translate a subset of capa rules into Capibara rules. | M1 |
| FR-19 | Map matches to MITRE ATT&CK and Malware Behavior Catalog (MBC) identifiers that rules declare in their metadata. | M1 |
| FR-20 | Optionally serve the analysis functions over the Model Context Protocol (MCP) from a separate command. | M5 |
| FR-21 | Identify library functions from symbols and from signatures that rule packs can provide. | M2 |
| FR-22 | Detect signs of packing and detect .NET assemblies, and report both. | M1 |

### Nonfunctional requirements

| ID | Requirement |
|---|---|
| NFR-1 | Standalone: Capibara ships as a single executable. Analysis needs no network access, language model, Java runtime, or Python runtime. |
| NFR-2 | Deterministic: the same input, rules, settings, and Capibara version always produce the same output. Budgets count units of work, not wall-clock time, wherever possible. |
| NFR-3 | Safe with hostile input: malformed or adversarial files must not crash or hang Capibara. Capibara never executes the sample natively. |
| NFR-4 | Bounded: every analysis step has a configurable budget. When a budget runs out, Capibara returns partial results and marks them as partial. |
| NFR-5 | Performance: under 60 seconds for a 1 MB PE or ELF file with the default profile on a current laptop. After milestone M4, which added the formal metrics, 1 MB files take 16 to 33 seconds with capa's rules, but python3, with about a million instructions, takes 71 seconds, up from 56 after M3. |
| NFR-6 | Platforms: Linux on x86-64 first. Windows and macOS builds were planned for milestone M5 and deferred to a later milestone. |
| NFR-7 | Offline builds: the build doesn't download anything. Third-party sources are vendored at pinned versions. |
| NFR-8 | Stable interfaces: the fact schema and the report schema follow semantic versioning. |
| NFR-9 | Extensible without source changes: new rules, rule packs, and library signatures never require a Capibara release. |
| NFR-10 | Explainable: every reported result can be traced to the facts and rules that produced it. |

## Design

### Overview

Capibara is written in Rust. It links Ghidra's C++ Sleigh library through a bridge, which is described in [Lifting with Sleigh](#lifting-with-sleigh).

The following diagram shows how Capibara fits with its users and its inputs and outputs.

```mermaid
flowchart LR
    subgraph capibara["Capibara"]
        cli["capibara command"]
        mcp["capibara mcp command"]
        core["Analysis library"]
    end
    analyst["Analyst"] --> cli
    scripts["Scripts and pipelines"] --> cli
    agent["Language-model agent"] --> mcp
    cli --> core
    mcp --> core
    sample[("Sample file")] --> core
    packs[("Rule packs from Git repositories")] --> core
    core --> report[("JSON or text report")]
    core -->|"reads and writes"| cache[("Fact cache")]
```

Capibara processes a file in the following stages:

1. **Load.** Parse the PE or ELF file, map its sections into a virtual address space, and read imports, exports, relocations, and entry points. Record signs of packing and detect .NET assemblies.
2. **Recover code.** Find functions and build control-flow graphs, starting from the entry points, and identify library functions.
3. **Lift.** Translate each instruction to p-code with Sleigh, then build SSA form for each function.
4. **Analyze.** Compute the call graph, loops, data flow, value ranges, and reachability. Compute the metrics that apply to single branches and expressions, such as branch bias, and store them as facts.
5. **Normalize.** Run passes that remove common obfuscation, such as API hash resolution and string decryption. Each pass records what it revealed. If a pass changes the program, for example by resolving the targets of indirect calls, Capibara returns to stage 2 for the affected code. This loop ends when no pass changes the program or the budget runs out.
6. **Extract facts.** Write facts about the program, from both before and after normalization, into the fact database.
7. **Evaluate rules.** Run the rules from all installed rule packs against the fact database.
8. **Assign verdicts.** For each match, check reachability and search for an execution witness.
9. **Summarize metrics.** Compute the file-level and function-level metrics, including the hidden feature ratio, which needs the rule matches.
10. **Report.** Write the JSON report or the text report.

```mermaid
flowchart TD
    load["Load"] --> recover["Recover code"]
    recover --> lift["Lift"]
    lift --> analyze["Analyze"]
    analyze --> normalize["Normalize"]
    normalize -->|"program changed"| recover
    normalize -->|"no change or budget spent"| extract["Extract facts"]
    extract --> rules["Evaluate rules"]
    rules --> verdicts["Assign verdicts"]
    verdicts --> summarize["Summarize metrics"]
    summarize --> report["Report"]
```

Metrics that apply to single branches and expressions are computed during analysis, not at the end, so that rules can use them. For example, a rule can identify a specific obfuscator from the pattern of its opaque predicates.

### Components

Capibara is a Rust workspace. Each component is a crate.

| Crate | Responsibility |
|---|---|
| `capibara-sleigh` | Builds Ghidra's C++ Sleigh library and exposes it to Rust through a bridge. |
| `capibara-sat` | Builds the CaDiCaL SAT solver and exposes it to Rust, with the statistics of its proofs. |
| `capibara-loader` | Parses PE and ELF files, builds the memory image, and detects signs of packing. |
| `capibara-ir` | Defines p-code operations, SSA form, and control-flow graphs. |
| `capibara-disasm` | Recovers functions and control-flow graphs, and identifies library functions. |
| `capibara-platform` | Loads platform data: function prototypes, calling conventions, and export lists. |
| `capibara-interp` | Interprets p-code with concrete, symbolic, and abstract values. |
| `capibara-normalize` | Runs the normalization passes. |
| `capibara-facts` | Defines the fact schema, extracts facts, and reads and writes fact snapshots. |
| `capibara-rules` | Parses, checks, and compiles rules. |
| `capibara-engine` | Evaluates compiled rules and records derivations. |
| `capibara-metrics` | Computes the obfuscation metrics. |
| `capibara-report` | Defines the report schema and writes JSON and text reports. |
| `capibara` | Runs the whole analysis as a library: reports, queries, explanations, and the fact cache. Every interface calls it. |
| `capibara-mcp` | Serves the analysis as MCP tools over standard input and output. |
| `capibara-cli` | Provides the `capibara` command. |
| `capibara-difftest` | Compares Sleigh's decoding with the `iced-x86` decoder. A development tool, not part of the `capibara` command. |

Milestones M0 to M5 built every crate. M4 added `capibara-sat` and the abstract mode of `capibara-interp`, and M5 added `capibara` and `capibara-mcp`.

The repository has the following layout:

```
capibara/
  Cargo.toml
  crates/            the crates listed above
  data/              platform data files
  third_party/
    sleigh/          lifting-bits/sleigh at a pinned commit
    ghidra/          Ghidra decompiler sources at a pinned release
    cadical/         the CaDiCaL SAT solver at a pinned release
  schema/            fact schema, report schema, and the schemas of query
                     results and explanations
  examples/          example rule packs and scripts
  testdata/          sources of the test programs, which aren't in the
                     repository once built
  fuzz/              fuzz targets
  scripts/           scripts to vendor sources, build the corpus, fuzz, generate
                     platform data, export Ghidra's analysis, and compare with capa
  docs/              design and user documentation
```

The core rule pack lives in a separate repository so that it can be versioned and released independently of the tool.

### Lifting with Sleigh

Capibara uses Sleigh, the processor description language from Ghidra, to translate machine instructions into p-code. P-code is a small, register-transfer language with a few dozen operations. Sleigh specifications exist for many processors, which makes later architectures much cheaper to add.

Capibara builds Ghidra's own C++ Sleigh implementation, not a reimplementation. The Trail of Bits project `lifting-bits/sleigh` provides a CMake build for the Sleigh sources. Capibara vendors that project and the matching Ghidra sources at pinned versions under `third_party/`. By default, `lifting-bits/sleigh` fetches the Ghidra sources while it configures the build. Capibara instead points it at the vendored copy with `FETCHCONTENT_SOURCE_DIR_GHIDRASOURCE`, and sets `FETCHCONTENT_FULLY_DISCONNECTED` so that CMake fails rather than download anything (NFR-7). CMake doesn't patch a source directory given this way, so the script that vendors the sources applies the `lifting-bits/sleigh` patches. [sleigh-bridge.md](sleigh-bridge.md) describes the build in detail.

#### Bridge

The `capibara-sleigh` crate contains a small C++ shim and a Rust bridge built with the `cxx` crate. The build script builds the Sleigh library with CMake and compiles the shim. The shim exposes only what Capibara needs:

```rust
pub struct Sleigh { /* one Sleigh translator */ }

impl Sleigh {
    /// Creates a translator for one embedded language, such as x86-64.
    pub fn new(language: Language) -> Result<Sleigh, SleighError>;

    /// Sets a context variable, such as the address size.
    pub fn set_context(&mut self, name: &str, value: u32) -> Result<(), SleighError>;
}

impl Lifter for Sleigh {
    /// Translates the instructions in `bytes`, which start at `address`,
    /// into p-code. Stops after `max` instructions, at the end of `bytes`,
    /// after an instruction that transfers control, or at the first
    /// instruction that can't be lifted, and says which.
    fn lift(&mut self, address: u64, bytes: &[u8], max: usize) -> Lifted;

    /// Returns the assembly text of the instruction at the start of `bytes`.
    fn disassemble(&mut self, address: u64, bytes: &[u8]) -> Result<Disassembly, LiftError>;
}

pub struct Lifted {
    pub instructions: Vec<Instruction>,
    pub stop: Stop,
}
```

The bridge follows these rules:

- **Bytes go in, results come out.** Capibara passes instruction bytes to the shim as a slice. The C++ code never calls back into Rust, which keeps the bridge simple. Lifting a run of instructions in one call keeps the cost of crossing the bridge low.
- **Specifications are compiled at build time.** The build script compiles the x86 and x86-64 `.slaspec` files with the Sleigh compiler from the same build and embeds the results in the executable. The shim loads them from memory through a small subclass of Ghidra's `Sleigh` class, so nothing is written to disk at run time.
- **Errors never cross the bridge as C++ exceptions.** The shim catches every exception and returns an error value.
- **One context per thread.** Sleigh contexts keep internal caches and aren't safe to share between threads, so each worker thread creates its own. The methods take `&mut self` for the same reason.
- **The bridge is fuzzed.** Sleigh is C++ code that reads untrusted bytes, so the bridge has a fuzzing target from the start.
- **Results never depend on earlier calls.** Sleigh caches decoded instructions by address. The shim discards the caches when new bytes could reach a stale entry, and reuses them otherwise.
- **Instructions are no longer than the processor allows.** Sleigh's x86 specification accepts any number of prefixes, and Sleigh reads past its 16-byte instruction buffer for longer instructions. The shim rejects instructions longer than 15 bytes, the x86 limit.

The Rust code depends on a `Lifter` trait, not on the bridge directly. This keeps the option of replacing the lifter later without changing the rest of the system.

#### Instructions without semantics

Ghidra's x86 specification describes some instructions as named operations with no semantics, which appear in p-code as `CALLOTHER`. M0 confirmed that these include `cpuid`, `rdtsc`, `syscall`, the AES-NI and SHA instructions, `crc32`, and many SIMD shuffles, among the 1711 user-defined operations of the x86-64 specification. [sleigh-bridge.md](sleigh-bridge.md) lists what M0 observed. Capibara keeps these operations as facts, because several of them are useful capability features, such as virtual machine detection through `cpuid` or timing checks through `rdtsc`. The interpreter includes hand-written models for the operations that matter to analysis.

#### Differential testing

The `capibara-difftest` crate decodes code with both Sleigh and the `iced-x86` decoder and compares validity, lengths, mnemonics, register operands, and branch targets. It runs on real code and on generated instructions. For each disagreement, it looks for the cause by changing the instruction in specific ways, such as removing a redundant prefix, until the decoders agree. Every class of disagreement must have a written explanation in `known-differences.toml`, and the tests fail otherwise.

Each disagreement is either a bug in a specification, which is reported upstream, or an encoding that compilers don't emit, which a sample can use as an anti-disassembly trick. Those encodings feed the obfuscation metrics. M0 found several specification bugs that change p-code semantics; [sleigh-bridge.md](sleigh-bridge.md) lists them.

### Packed files and unsupported formats

The loader records the following signs of packing as facts:

- Executable sections with high entropy.
- Sections that are both writable and executable.
- An entry point outside the section that holds most of the code.
- Very few imports compared with the size of the code, especially when the imports are only functions for loading libraries and looking up functions.
- Section names that known packers use.

Because these signs are facts, rule packs can contain rules that identify specific packers. When a file shows signs of packing, the report says so and warns that the results cover only the code that is visible without unpacking.

The first release doesn't unpack files. A later release adds unpacking with the concrete interpreter: it runs the unpacking code until execution reaches memory that the unpacking code wrote, and then analyzes the memory image at that point.

The loader also detects .NET assemblies from their CLR header. In the first release, Capibara reports them as unsupported.

### Code recovery

Sleigh describes single instructions. It doesn't find functions, recover jump tables, or build control-flow graphs. In Ghidra, that work happens in Java analyzers that aren't part of the C++ library, so Capibara implements it.

The first release uses recursive descent:

1. Start from every entry point found by the loader, from symbols when the file has them, and from function start addresses in exception-handling data: the `.pdata` section in 64-bit PE files and the `.eh_frame` section in ELF files.
2. Follow direct jumps, calls, and fall-through edges. Don't fall through after calls to functions that never return, such as `ExitProcess` or `abort`.
3. Recover jump tables by running value analysis on the target of each indirect jump.
4. Treat function addresses that appear as constants in code or data as possible function starts. This finds callbacks, such as thread start routines and window procedures.
5. Scan the remaining code for call targets and common function prologues.

The instruction graph is keyed by address, so overlapping instructions at different offsets can coexist. A later release can move this work into Datalog, following the approach of the `ddisasm` disassembler. That would let the same engine run both code recovery and rules.

[core-pipeline.md](core-pipeline.md) describes the code recovery that M1 built and compares it with Ghidra and with symbols.

### Library functions

Statically linked library code, such as the C runtime, can make up most of a file. Rules that match inside library code produce noise, and analyzing that code uses budget. Capibara identifies library functions in two ways:

- From symbols, when the file has them.
- From signatures. A signature is a hash of a function's bytes, with bytes that depend on addresses masked out, together with the function's size. Signatures are data files that rule packs can ship. The community can share signatures for common libraries without changing Capibara. [data-flow-and-verdicts.md](data-flow-and-verdicts.md#library-functions) describes the format that M2 chose.

Capibara records identified functions with the `library_function` fact. It still analyzes them, with smaller budgets, because capabilities often run through library code, such as a statically linked HTTP client. Rules can exclude library functions, and the report marks matches inside them.

### Platform data

Several analyses need data about the operating system and its libraries:

- **Function prototypes.** The number and types of arguments and the calling convention of each API function. Capibara needs prototypes to produce argument facts at API calls. It also needs them to track the stack pointer after calls to functions that remove their own arguments from the stack, such as `stdcall` functions on 32-bit Windows.
- **Calling conventions.** The rules for passing arguments in 64-bit Windows, the System V ABI on Linux, and the 32-bit conventions `cdecl`, `stdcall`, `fastcall`, and `thiscall`.
- **Functions that never return,** for code recovery.
- **Export name lists** for common Windows and Linux system libraries, for API hash resolution.

Capibara ships this data as versioned data files, not as code. M1 ships the calling conventions, read from Ghidra's compiler specifications, Ghidra's lists of functions that never return, and prototypes: for Windows from Microsoft's Win32 metadata, and for Linux from the headers of the musl C library, both under the MIT license.

### Intermediate representation

Each function is stored as a control-flow graph of basic blocks. Each block holds the p-code of its instructions. Capibara then converts each function to SSA form over registers, temporary values, and recovered stack slots. Stack slots matter because programs often pass buffers through the stack, and data flow through those buffers must be visible to rules.

### Interpreter

Capibara has one p-code interpreter. It is generic over the kind of value it computes. The same code runs in three modes:

| Mode | Values | Used for |
|---|---|---|
| Concrete | Bit vectors and byte-addressed memory | Emulating API hash routines and string decryption, and replaying witnesses |
| Symbolic | SMT terms | Finding execution witnesses, proving branches constant, and checking equivalence |
| Abstract | Constants, known bits, intervals, and congruences | The abstraction depth metric, and later value analysis and jump table recovery |

The concrete and symbolic modes share one definition of each p-code operation, so a witness that the solver finds replays the same way with numbers. The abstract mode, which M4 built, runs over a whole function in SSA form to a fixed point rather than along paths, so each abstract domain defines the operations again; randomized tests check every operation of every domain against the concrete definition, and a test runs every function of the test programs in the emulator and checks that no run contradicts an analysis. A bit-blaster, also checked against the concrete definition, gives the same operations to the SAT solver. [formal-metrics.md](formal-metrics.md#the-abstract-interpreter) describes the abstract mode.

The concrete and symbolic modes need a model of the operating system. The first release includes:

- The memory image from the loader.
- Process and thread structures, such as the Windows PEB and TEB, with a module list and export tables. This lets code that walks the module list to resolve API hashes run unchanged.
- The export name lists from the platform data.
- Stubs for a small set of API functions, such as memory allocation, string functions, `LoadLibrary`, `GetProcAddress`, and `dlsym`.

The symbolic mode uses Z3 through the `z3` crate, which builds Z3 from source and links it statically. M4 evaluated Bitwuzla for faster bit-vector solving on the checks that Capibara gives Z3. From scratch, Bitwuzla is faster on every kind of check, but the witness search checks incrementally, which these measurements don't cover, and Bitwuzla needs GMP and MPFR, which are licensed under the LGPL, so Capibara keeps Z3 for now; [formal-metrics.md](formal-metrics.md#bitwuzla) gives the results. M2 built the concrete and symbolic modes, and the stubs for calls that witnesses don't follow; [data-flow-and-verdicts.md](data-flow-and-verdicts.md#the-interpreter) describes them. M3 built the emulator and the operating system model for Windows and Linux; [normalization.md](normalization.md#the-emulator) describes them and lists the functions that have stubs.

### Normalization

Normalization passes remove common obfuscation. Each pass adds new facts and marks them with the name of the pass. Facts from before normalization stay in the database, so rules can match either view and the metrics can compare them.

The first release includes the following passes:

| Pass | What it does | Milestone |
|---|---|---|
| Runtime imports | Resolves functions looked up by name, for example through `GetProcAddress` or `dlsym`. | M3 |
| API hashing | Resolves functions that the program finds by walking export tables, usually by comparing hashes of names. | M3 |
| Stack strings | Recovers strings that the program builds on the stack. | M3 |
| String decryption | Recovers strings that the program decodes at run time, similar to the approach of FLARE's FLOSS tool. | M3 |
| Constant branches | Marks the edges that branches proved to always go the same way never take, so that the code behind them is unreachable. | M4 |
| Expression simplification | Simplifies arithmetic and MBA expressions with the signatures of linear MBA and with e-graphs, using the `egg` crate, and adds the constants that they compute. | M4 |
| Control-flow unflattening | Detects dispatcher blocks and recovers the original edges by tracking the state variable with the symbolic interpreter. | Later |

The four passes of M3 share one mechanism instead of four analyses. Normalization emulates the functions where hidden calls and strings are likely, in the operating system model, and reads what the program computed: the library functions that calls reach, how the program found them, and the strings that it wrote. API hashing doesn't need to recognize the hash routine, because the emulator runs the program's own code over export directories that the model provides. [normalization.md](normalization.md) describes the passes and how they choose functions.

Every pass that changes control flow checks its result. It uses the symbolic interpreter to confirm, within a budget, that the rewritten region behaves the same as the original region. If the check fails or runs out of budget, the pass discards its change and records a warning. The passes of M3 don't rewrite code: they add imports and strings, and code recovery runs again when a function they find never returns. The passes of M4 don't rewrite code either: constant branches adds the edges that no run takes, which reachability ignores, and expression simplification adds constants. [formal-metrics.md](formal-metrics.md#the-passes) describes them.

### Fact schema

The fact schema is the contract between Capibara and the rules. Rules depend only on the schema, so Capibara can improve how it extracts facts without breaking rules.

The schema follows semantic versioning. Adding a predicate, a source, or a value of an argument that names a kind is a minor version change. Changing the meaning or the arguments of a predicate, or removing one, is a major version change. Each rule pack declares the schema versions it supports. The schema stayed at version 0 while the design settled, and milestone M5 published version 1.0. `capibara schema facts` prints it.

From milestone M3, every fact carries a source tag that names the stage or pass that produced it: `original` for extraction from the file, the name of a normalization pass, or `recovery` for other facts of the code recovered after normalization. Rules can restrict an atom of a schema predicate to some sources, as in `call_api(S, _, "VirtualAlloc") from api_hashing`, and the metrics use the tags to compare the program before and after normalization. Strings and import slots that normalization recovers without an address in the image have synthetic addresses, from `0xfff0000000000000`.

The following table shows a first draft of the extracted predicates. Argument positions start at zero. Library names are stored in lowercase. Schema 1.0, in `schema/facts.toml`, has these predicates, with more detail than this draft. M1 defined schema 0.1 without data flow, M2 added data flow, reachability, and library functions, M3 added the sources of facts, M4 added the branch metrics, infeasible edges, and mixed expressions, and M5 published schema 0.4 as 1.0. In schema 1.0, a value points to a string when `const(Value, Address)` and `string(Address, Text, Encoding)` hold.

| Predicate | Meaning |
|---|---|
| `file(Sha256, Format, Arch)` | The file being analyzed. |
| `section(Name, Start, End, Flags)` | A section or segment. |
| `packing_sign(Kind)` | A sign that the file is packed, such as a high-entropy executable section. |
| `import(Library, Name, Addr)` | An imported function. |
| `export(Name, Addr)` | An exported function. |
| `entry(Addr, Kind)` | An entry point, such as the program entry or a TLS callback. |
| `function(F, Addr)` | A recovered function. |
| `library_function(F, Library, Name)` | A function identified as library code. |
| `block(B, F)` | A basic block in a function. |
| `in_function(Site, F)` | An instruction or call site belongs to function `F`. |
| `call(Site, Target)` | A call from a site to a known function. |
| `call_api(Site, Library, Name)` | A call to a library function, resolved by any means. |
| `calls(F, G)` | Function `F` calls function `G` directly. |
| `arg(Site, Index, Value)` | The value passed as an argument at a call site, according to the callee's calling convention. |
| `ret(Site, Value)` | The value a call returns. |
| `flows(From, To)` | Data flows from one value to another, directly or through any number of steps, including through memory and across functions. |
| `const(Value, Number)` | A value is a known constant. |
| `string(Value, Text, Encoding)` | A value points to a known string. |
| `in_loop(Site, Loop)` | A site is inside a loop. |
| `reachable(Site)` | A site is reachable from an entry point. |
| `reaches(SiteA, SiteB)` | Execution can go from one site to another, possibly across functions. |
| `callother(Site, Name)` | An instruction without modeled semantics, such as `cpuid`. |
| `branch_bias(Branch, Bias)` | The share of inputs that take a branch, in millionths. |
| `abstraction_depth(Branch, Analysis)` | The first analysis in the series that decides a branch. |
| `decided_by(Branch, Analysis)` | An analysis that decides a branch. |
| `proof_size(Branch, Clauses, Conflicts)` | The size of the SAT solver's proof for a branch that the solver decides. |
| `infeasible_edge(From, To)` | An edge that a decided branch never takes. |
| `mixed_expression(Site, Before, After)` | An expression that mixes arithmetic and bitwise operations, with its size before and after simplification. |

The schema also defines derived predicates. Capibara ships their definitions, written in the rule language, as part of the schema, so anyone can read them:

| Predicate | Meaning |
|---|---|
| `calls_transitively(F, G)` | Function `F` calls function `G` directly or through other functions. |
| `within(Site, F)` | A site is in function `F` or in a function that `F` calls transitively. |
| `flows(A, B)` | Data flows from value `A` to value `B`, through calls and returns, where a flow that enters a function returns only to the call it entered from. |
| `reachable(Site)` | Execution can reach a site from an entry point. |
| `reaches(SiteA, SiteB)` | Execution can go from one site to another, possibly across functions. |

The engine computes derived predicates goal-directed, for the arguments that rules ask about, with the magic sets transformation.

Finally, the engine provides `capability(Rule, Scope)` for every rule. It holds when the rule matched at that scope. The scope is a site, a block, a function, or the file, depending on the scope that the rule declares.

### Rule language

Rules use a Datalog-style syntax. Datalog is a declarative logic language in which rules derive new facts from existing facts. It fits this problem well, for these reasons:

- It expresses joins over data flow directly.
- It supports recursion, which is needed for calls across functions and for transitive data flow.
- Evaluation always terminates, because rules can't create values that aren't already in the fact database.
- Each derived fact has a derivation, which serves as its explanation.

The following example shows a rule. A rule file contains one or more rules and uses the `.rule` file extension.

```
rule host.process.download_and_execute {
  meta {
    name    = "download a file and run it"
    attack  = ["T1105"]
    authors = ["example"]
    scope   = function
  }

  match(F) :-
    within(Read, F),
    call_api(Read, "wininet.dll", "InternetReadFile"),
    arg(Read, 1, Buffer),
    flows(Buffer, Data),
    within(Write, F),
    call_api(Write, _, "WriteFile"),
    arg(Write, 1, Data),
    within(Create, F),
    capability(core.host.process.create, Create),
    reaches(Write, Create).
}
```

This rule matches a function that reads data from the network, writes that data to a file, and then creates a process. Each step can happen in the function itself or in a function that it calls, which the `within` predicate expresses. Argument 1 is the buffer argument of both `InternetReadFile` and `WriteFile`. The `capability` condition refers to `core.host.process.create`, a rule in the core pack that matches single call sites that create a process.

Inside a pack, rule names are written without the pack name. References to rules in other packs use the full name, which starts with the pack name.

The language supports the following elements:

- Predicates from the fact schema and from other rules.
- Variables, constants, and the anonymous variable `_`.
- Negation, restricted so that the rule set can be evaluated in layers (stratified negation).
- Comparisons on numbers and strings.
- String matching by exact value, prefix, suffix, and regular expression. Regular expressions use the Rust `regex` crate, which matches in linear time, so a pattern can't make matching slow.
- Scopes: site, basic block, function, and file.
- Source restrictions, which limit a match to facts from before or after normalization.

#### Rule checks

The `capibara pack lint` command checks each rule before it is used:

- **Syntax and types.** Predicates must exist in the declared schema version and be used with the right number and kinds of arguments.
- **Safety.** Every variable in the rule head must appear in a positive condition in the rule body.
- **Stratification.** Negation must not form a cycle.
- **Cost.** The checker warns about conditions that share no variables, because they produce a cross product.
- **Redundancy.** For rules without recursion, the checker tests whether one rule always matches when another does. This test is called conjunctive query containment, and it is decidable for this class of rules. It finds duplicate rules across packs from different authors, clauses that other clauses cover, and conditions that other conditions imply. The checker is sound for the whole language: it treats negation, comparisons, and counts conservatively and recursive predicates by name, so what it reports is redundant, though it can miss some. [community.md](community.md) describes it.

#### Evaluation engine

The engine must meet the following requirements:

- It loads rules at run time.
- It uses semi-naive evaluation, which avoids recomputing facts it has already derived.
- It supports stratified negation.
- It records derivations so that it can explain matches.
- It respects work budgets.

M1 considered two existing Rust engines: Nemo, from TU Dresden, and Scallop. Both need the nightly Rust toolchain, and neither is published on crates.io as a library, so neither can be a dependency of a stable release. Capibara therefore has its own engine, which meets these requirements. Its budget counts join steps and charges extra for each derived fact, so that it bounds memory as well as time, and it evaluates only the clauses that some rule needs. [core-pipeline.md](core-pipeline.md) reports its performance.

Engines that compile rules into Rust or C++ at build time, such as `ascent`, `crepe`, or Souffle in compiled mode, don't meet the requirement to load rules at run time.

#### Importing capa rules

The `capibara pack import-capa` command translates capa rules into Capibara rules. It translates features such as API names, strings, numbers, characteristics, and COM classes and interfaces, and maps capa scopes to Capibara scopes. capa's `call` blocks, which capa matches only in dynamic analysis, become conditions on the arguments that the data flow finds at a call. It lists every rule it can't translate, with the reason. The translated pack keeps the capa license notice and attribution. Library rules, which capa marks with `lib: true`, stay out of reports, as in capa.

### Rule packs

A rule pack is a directory, usually a Git repository, with the following layout:

```
example_net/
  pack.toml
  pack.sig
  rules/
    download_and_execute.rule
  signatures/
    libcurl.sig
  plugins/
    config.wasm
  tests/
    tests.toml
    snapshots/
      sample-a.cfacts
```

The `pack.toml` file describes the pack:

```toml
[pack]
name = "example_net"
version = "1.2.0"
schema = "^1.0"
authors = ["example"]
license = "Apache-2.0"

[dependencies]
core = { git = "https://github.com/example/capibara-core-rules", version = "^1.0" }
```

Pack names use lowercase letters, digits, and underscores, so that they can appear in rule names. A dependency without `git` or `path` comes from the shared index, by its name.

Packs are managed with the following commands:

- `capibara pack new` makes a pack with a manifest, an example rule, and a file for tests.
- `capibara pack add <source>@<version>` installs a pack and its dependencies, from a Git URL, a local directory, or the shared index by name.
- `capibara pack update` updates packs within their version constraints.
- `capibara pack lint` runs the rule checks.
- `capibara pack test` runs the pack's tests.
- `capibara pack sign`, `capibara pack verify`, and `capibara pack trust` sign packs, check their signatures, and choose the keys to trust.
- `capibara index update` and `capibara index search` get a copy of the shared index and search it.

Capibara records the exact installed versions in a lock file so that results can be reproduced, with the digest of each pack's files and the key that signed it. Packs can also be installed from a local directory, for machines without network access.

#### Signatures

Signatures are optional, and use SSH signatures with Ed25519 keys, the format of `ssh-keygen -Y sign`, which Git uses to sign commits. Authors sign with the keys they already have, and GitHub publishes them, so users can see whose key signed a pack. A pack's digest lists the SHA-256 hash of each of its files, and `capibara pack sign` signs it in the namespace `capibara-pack`, so that a signature made for another purpose can't pass for a pack's. Capibara verifies signatures offline, in Rust.

Users decide which keys to trust, for one pack or for every pack, and the shared index lists the keys of the packs it lists, which count for a pack's first installation. Installation always refuses a signature that doesn't match the pack's files. Once a signed version of a pack is installed, a later version must be signed by the same key or by one that the user trusts, so that someone who takes over a pack's repository can't replace its rules unnoticed. Users can require trusted signatures for every pack.

#### The shared index

The shared index is a Git repository with a file for each pack, which names the pack's repository, its description, and the keys that sign it. Authors add packs with pull requests, whose checks install each new pack, lint it, and run its tests. The packs stay in their authors' repositories. The default index is [github.com/namberino/capibara-index](https://github.com/namberino/capibara-index), and a user's configuration can name another, such as an index of an organization's own packs.

#### Tests and fact snapshots

The `capibara extract` command writes the fact database for a sample to a snapshot file. Pack tests run rules against snapshots, not against the samples themselves:

```toml
[[test]]
snapshot = "snapshots/sample-a.cfacts"
sha256 = "<sha256 of the original sample>"
expect = ["example_net.host.process.download_and_execute"]
expect_not = ["example_net.host.process.inject"]
```

A snapshot is text: one fact per line in the syntax of the rule language, with metadata such as the schema version and the sample's hash in comments. Snapshots have two benefits. Rule authors can share tests without sharing live malware, and pack tests run in seconds. The `sha256` field lets people who have the original sample regenerate the snapshot after a schema change.

### Plugins

Some contributions can't be written as rules, such as a decoder for one malware family's configuration format. Capibara supports these as plugins compiled to WebAssembly and run with the `wasmtime` runtime. Plugins can read the memory image, ask queries in the rule language, run functions of the file in the concrete interpreter, and add facts of predicates that their pack declares, which the pack's rules then match. They have no access to the file system, the network, or the clock, and they run with limits of fuel, memory, facts, queries, and emulated instructions. A plugin that fails adds no facts, and the report lists the failure. Snapshots include the facts of plugins, so that pack tests run without them. Capibara doesn't load native plugins, because users would then run untrusted native code on the machines they use for malware analysis. [community.md](community.md) describes the interface.

### Verdicts

Each match receives one of three verdicts:

- **Confirmed.** Capibara found an execution witness: a path from an entry point to the matched code, together with input values that drive execution along it. Capibara found the witness with the symbolic interpreter and replayed it with the concrete interpreter. The search follows the call graph from an entry point toward the matched code, instead of exploring every path. When the path depends on the results of API calls that Capibara doesn't model, those results are treated as free inputs and listed in the witness.
- **Possible.** The rule matched, but Capibara found no witness from an entry point within the budget. If Capibara found a local witness, which starts at the function that contains the match and treats its arguments as free inputs, it attaches that witness as supporting evidence.
- **Unreachable.** The matched code isn't reachable from any entry point under the analysis assumptions. Functions whose addresses appear in code or data count as possible entry points, so callbacks aren't marked unreachable. The report lists the assumptions, such as how indirect calls were resolved.

```mermaid
flowchart TD
    match["Rule match"] --> reach{"Proven unreachable from every entry point?"}
    reach -->|"yes"| unreachable["Unreachable"]
    reach -->|"no"| witness{"Witness from an entry point found and replayed within budget?"}
    witness -->|"yes"| confirmed["Confirmed"]
    witness -->|"no"| possible["Possible"]
```

### Obfuscation metrics

How obfuscated a program is depends on who tries to understand it. A pattern matcher, a static analyzer, an SMT solver, and a person each find different code hard. This idea comes from the work of Giacobazzi, Mastroeni, and Dalla Preda, who model an attacker as an abstract interpreter and define obfuscation as making that interpreter imprecise.

Capibara therefore reports a profile, not a single number. Each metric corresponds to an analysis that Capibara itself runs, so each value describes work that Capibara actually did.

| Metric | Analysis it models | Milestone |
|---|---|---|
| Classical metrics | Simple inspection | M1 |
| Hidden feature ratio | Pattern matching, as in capa | M3 |
| Branch bias | Symbolic execution | M4 |
| Abstraction depth | Static analysis | M4 |
| Proof size | SMT and SAT solving | M4 |
| Expression simplification ratio | Rewriting and simplification | M4 |
| Path redundancy | Symbolic execution | Later |
| State expansion factor | Equivalence checking | Later |

#### Classical metrics

These metrics are well known and inexpensive. Capibara reports them as a baseline:

- Entropy per section.
- Cyclomatic complexity per function.
- Share of indirect jumps and calls.
- Number of imports relative to code size.
- Flattening score: for each loop, the share of its blocks that jump back to the loop header, directly or through a block that only jumps to the header. A dispatcher loop from control-flow flattening scores close to 1.
- Number of overlapping instructions and decoder disagreements.

#### Hidden feature ratio

The share of API references, strings, constants, and rule matches that are visible only after normalization. Capibara breaks this ratio down by pass, for example: "62 percent of API references were hidden by API hashing." This metric measures how much the obfuscation hides from a pattern matcher. M3 computed it for API references, strings, and rule matches, and M4 added constants, which the expression simplification pass recovers. A rule match is hidden if the rules don't match at the same location on the facts from before normalization, and it belongs to the first pass whose facts, with those of recovery, show it, or to several passes when no single pass does.

#### Branch bias

For each conditional branch, Capibara first asks whether each side can be taken at all, with the analyses of the abstraction depth metric. If one side can't, the branch is an opaque predicate: a branch that always goes the same way but is written to look as if it doesn't. Its bias is exactly 0 or 1.

Otherwise, Capibara counts how many input values take each side, treating all values as equally likely. The inputs are the function arguments, memory reads, and call results that the branch condition depends on within its function, so the metric describes the branch locally, not the whole program. For conditions with few input bits, Capibara counts exactly. For larger conditions, it samples the inputs with a fixed seed. When the samples see only one side, a solver checks whether the other side is possible, and CaDiCaL counts its solutions on the bit-blasted condition: one by one when there are few, with the hashing method of ApproxMC in the deep profile when there are many, and otherwise Capibara reports a bound from more samples. ApproxMC itself needs GMP, which isn't permissively licensed, so Capibara implements the method on CaDiCaL, without ApproxMC's statistical guarantees.

A bias very close to 0 or 1 indicates a predicate that is false only on rare inputs. Checks that only ask whether a branch is always true miss these predicates. The metric reports the distribution of bias values for each function.

#### Abstraction depth

For each conditional branch, Capibara runs a fixed series of analyses, ordered from least to most expensive, and records the first one that proves the branch always goes the same way. The series is constant propagation, known-bits analysis, interval analysis, congruence analysis, and finally an SMT solver. A branch that only the SMT solver can decide is harder to remove than a branch that constant propagation decides. Branches that no analysis decides within the budget are recorded as undecided.

Known-bits and interval analysis aren't ordered by precision, because each can decide branches that the other can't. Congruences survive machine arithmetic only when bounds show that it doesn't wrap, so Capibara's congruence analysis carries intervals and decides every branch that interval analysis decides. Capibara records the full set of analyses that decide each branch. The SMT solver works on the expression that computes the condition from the function's inputs, without loop invariants, so the abstract analyses decide some branches that it doesn't.

This metric applies the definition by Dalla Preda and Giacobazzi of the strength of an opaque predicate as the precision of analysis needed to break it.

#### Proof size

For each branch that is proven to always go the same way, Capibara records how much work the SAT solver needed: the number of conflicts and the size of the proof that the CaDiCaL solver produces. This metric measures how hard each predicate is for solver-based tools, independent of how many branches there are. The values depend on the solver and its version, so Capibara pins the CaDiCaL version, 3.0.1 in M4, and reports it with the metric. Capibara bit-blasts the condition itself, so the values don't depend on another solver's preprocessing.

#### Expression simplification ratio

For each expression that mixes arithmetic and bitwise operations, the ratio of its size before and after simplification: first by the signatures of linear MBA expressions, following SiMBA, then with e-graphs. High ratios indicate MBA obfuscation or instruction substitution, and so does a large size after simplification, when the methods can't undo an encoding. A later release adds program synthesis, following tools such as Xyntia, for expressions that rewriting can't simplify. When synthesis fails within its budget, that failure is itself a lower bound on how complex the expression is.

#### Path redundancy

For each function, the base-2 logarithm of the number of acyclic paths through the control-flow graph, minus the entropy of the distribution of inputs over the feasible paths. Capibara computes the entropy with bounded symbolic execution and model counting. Bogus control flow increases the first term but not the second, so the difference measures how much of the control flow carries no information. This metric is expensive, so Capibara computes it only for functions below a size limit.

#### State expansion factor

When normalization rewrites a function, for example by undoing control-flow flattening, it records which original program points correspond to each rewritten program point. The factor is the average number of original program points per rewritten program point. Flattening and virtualization produce high factors. Only regions that pass the equivalence check described in [Normalization](#normalization) count toward the factor.

#### Reporting the metrics

Capibara reports each metric per function and per file, and it lists the most obfuscated functions. It groups the metrics by the analysis they model. For each group, it reports a summary level of none, low, medium, or high. The thresholds for these levels are calibrated on the benchmark corpus and documented together with the report schema. M4 reports the metrics without levels: the corpus of M4 is too small to calibrate them.

### Output and interfaces

#### Command line

| Command | Purpose |
|---|---|
| `capibara analyze <file>` | Runs the full analysis and writes a report. |
| `capibara explain <file> <rule>` | Shows the derivation of a match. |
| `capibara query <file> <query>` | Answers an ad hoc query in the rule language, from the fact cache when it has the file's facts. |
| `capibara extract <file> -o <snapshot>` | Writes the fact database to a snapshot. |
| `capibara signatures <file> --library <name>` | Makes signatures of library functions from a file with symbols. |
| `capibara pack <subcommand>` | Manages rule packs. |
| `capibara cache list` and `capibara cache clear` | List and delete cached fact databases. |
| `capibara schema facts` and `capibara schema report` | Print the fact schema and the JSON Schema of the report. |
| `capibara lift <file>` | Prints p-code, for development and debugging. |
| `capibara mcp` | Serves the analysis over MCP. This command is a default build feature that a build can leave out. |

The `analyze` command accepts a profile:

- `fast` skips normalization, witnesses, and model counting.
- `default` runs everything within moderate budgets.
- `deep` raises all budgets.

The `extract` and `explain` commands normalize the file unless `--no-normalize` says otherwise, so that snapshots and explanations include the facts that only normalization shows, with their sources. For raw code, such as shellcode, `--raw` gives the architecture and `--os` the system it runs on.

#### Report

The JSON report contains the following top-level fields:

- `schema_version` and `tool_version`.
- `sample`: hash, format, architecture, size, and signs of packing.
- `analysis`: profile, budgets, the normalization passes that ran with their work counts and the functions and strings they found, and the rule packs with their versions.
- `capabilities`: one entry per rule that matched, with the rule name, pack, verdict, ATT&CK and MBC identifiers, and evidence: the derivation of its first match, fact by fact. Each location has its verdict, whether it is inside library code, the normalization pass that it needs if only normalization shows it, and, if it is confirmed, its execution witness.
- `metrics`: file-level and function-level metrics, the hidden feature ratio by normalization pass, and the branch and expression metrics.
- `warnings`: partial results, exhausted budgets, and failed checks.

The report schema follows semantic versioning, as the fact schema does, and milestone M5 published version 1.0 as a JSON Schema in `schema/report.schema.json`. A minor version may add fields, so readers ignore fields that they don't know. [interfaces.md](interfaces.md#report-schema-10) describes the schema and how a test keeps it complete.

#### Fact cache

Capibara stores fact databases in a cache directory. Each entry is keyed by the file's SHA-256 hash, the Capibara version and build, the fact schema version, the analysis profile, the options for raw code, and a digest of the library signatures, so a change to any of them creates a new entry and stale facts are never reused. The cache has a size limit and removes the entries used least recently first. [interfaces.md](interfaces.md#the-fact-cache) describes it.

#### Use by language-model agents

Capibara doesn't depend on a language model, but its interfaces suit agents that analyze binaries:

- The output is deterministic and follows a published schema.
- Every claim in the report points to evidence that an agent can check.
- An agent can ask precise questions with `capibara query` and receive answers that Capibara computed, not guessed.
- The fact cache makes repeated queries fast.
- The `capibara mcp` command exposes analysis, explanation, queries, and listings of functions, rules, and the fact schema as MCP tools. It's a thin layer over the same library and adds no language-model code. Its tools read only files under directories that the user names, so that a prompt injection can't make it read other files.

## Alternatives considered

### Extending capa

Extending capa would give access to its rules and users. However, capa's feature model is syntactic, its scope model is fixed, and it is written in Python, which is too slow for data flow analysis and symbolic execution across whole programs. Capibara instead imports capa rules so that it doesn't start without coverage.

### YAML rules

YAML is familiar to capa users, but joins over data flow and recursion are awkward to express in YAML. Datalog expresses them directly.

### Lifters

| Option | Reason not chosen |
|---|---|
| `libsla` Rust crate | Wraps the same Ghidra library, but the wrapper is young and has a single maintainer. Capibara owns its bridge instead. |
| icicle's Sleigh runtime | A Rust reimplementation that describes itself as experimental. It has its own Sleigh compiler, so its p-code can differ from Ghidra's. |
| `sleigh-rs`, `rsleigh`, `pcode` | Pure Rust Sleigh projects that are unfinished or at an early version. |
| VEX | GPL license, which would constrain Capibara's license. |
| Remill | Depends on LLVM, which makes a standalone build large and complex. |
| Ghidra in headless mode, or BinExport | Requires a Java runtime and a Ghidra installation, which conflicts with NFR-1. |
| `iced-x86` alone | A mature x86 decoder, but it doesn't describe what instructions do. Capibara uses it as a test reference. |

### Emulators

Unicorn has a GPL license. icicle is fast, but it uses a different Sleigh implementation. Capibara's own interpreter shares its semantics with static analysis and also serves as the symbolic and abstract interpreter. icicle can be added later as an optional accelerator if unpacking needs more speed.

### Rule engines compiled at build time

Engines such as `ascent`, `crepe`, and Souffle in compiled mode turn rules into code. Each new rule would then require rebuilding Capibara, which conflicts with NFR-9.

### Native plugins

Native plugins would be faster than WebAssembly plugins, but they would run untrusted code with the user's full permissions.

### WebAssembly interpreters

`wasmi`, an interpreter with built-in fuel metering and two published security audits, builds much faster than `wasmtime` and needs fewer dependencies, but runs plugins more slowly. M6 chose `wasmtime`, the runtime of the Bytecode Alliance, with only its runtime and its compiler enabled, so that plugins that emulate code or decode large configurations run fast.

### Pack signatures

minisign is a tool made for signing files, with small keys and a small Rust crate for verification, but authors would need a second kind of key. OpenPGP signatures need keyrings and a large implementation, and Sigstore needs a network service to verify signatures, which analysis machines often can't reach. SSH signatures use the keys that authors already have for Git, and verify offline.

### Language model in the core

A language model could label functions directly. That would make Capibara depend on a model, make its results nondeterministic, and make them harder to check. Language models can instead use Capibara as a tool.

### Implementation language

| Language | Reason not chosen |
|---|---|
| C++ | Direct access to Sleigh, Souffle, and Z3, but parsing hostile files in a memory-unsafe language is a risk, and builds and distribution are harder. |
| OCaml | Strong for formal methods, but has a small contributor community. |
| Python | Fast to prototype, but too slow for this analysis and harder to ship as a single executable. |
| Go | Easy to distribute, but has weak libraries for SMT solving and formal methods. |

## Cross-cutting concerns

### Security

- Capibara treats every input file as hostile.
- Rust code handles all parsing of file formats.
- The C++ Sleigh bridge is fuzzed and catches all exceptions.
- Every analysis step has a budget, so adversarial input can't cause unbounded work.
- Capibara never runs the sample natively. It only interprets small code regions.
- Rules can't run code. Plugins run in a WebAssembly sandbox without file system or network access, with limits on everything they use.
- Pack signatures let users check that a pack's rules are the ones its author released, and installation refuses packs with symbolic links or special files.

### Privacy

Capibara sends no telemetry and makes no network requests during analysis. The only network access is pack installation, which the user starts explicitly. Samples never leave the machine.

### Determinism

- Budgets count units of work, such as interpreter steps, Z3 resource units, and SAT solver conflicts, instead of seconds.
- Work that runs in parallel merges its results in a fixed order.
- Randomized algorithms, such as sampling and the hashing method of ApproxMC, use a fixed seed.
- Wall-clock limits exist only as a safety net. When one stops an analysis, the report says so, because the result can then differ between machines.

### Performance

- Capibara analyzes functions in parallel where their analyses are independent.
- Expensive analyses, such as witness search, model counting, and synthesis, run only within their budgets and only where they are needed.
- Library functions get smaller budgets.
- Fact databases are cached.

### Diagnostics

Capibara logs each stage and pass with its work count. The `--verbose` flag prints the log to standard error, and the report records the work counts.

### Testing

- Unit tests for each crate.
- Differential tests of Sleigh against `iced-x86`, which fail on any disagreement without a written explanation.
- Fuzzing of the loader, the Sleigh bridge, and the rule parser. Every input that once failed becomes a regression test.
- Golden report tests on a fixed corpus, to catch unintended changes in output.
- Test programs built from Capibara's own sources, which the repository doesn't contain. Tests that need them skip when they are missing, so continuous integration runs only the tests that don't need them, and the pack tests run on fact snapshots instead.
- Tests that run every pack's tests against the current schema.
- A test that fails if a dependency's license isn't on the allowlist.

### Licensing

Capibara is licensed under the Apache License 2.0, the license of capa, its rules, Ghidra, and `lifting-bits/sleigh`. The binary includes Ghidra's Sleigh library, so it carries Apache 2.0's terms whatever the license of Capibara's own code, and one license for both is the simplest. Apache 2.0 also grants rights to any patents of contributors, and it is familiar to the companies and platforms that might embed Capibara. Capibara depends only on code under permissive licenses that are compatible with Apache 2.0, and a test enforces this for every Rust crate. Ghidra and `lifting-bits/sleigh` are licensed under Apache 2.0. Milestone M0 reviewed the licenses of the vendored projects, every Rust dependency, and the libraries planned for later milestones. Bitwuzla and ApproxMC need GMP, which is licensed under the LGPL or the GPL. M4 decided to use neither: Z3 and CaDiCaL, which is licensed under MIT, do the solving and the counting.

## Evaluation plan

Capibara is evaluated against capa on three questions.

1. **Capability detection on unobfuscated code.** Measure precision and recall on the capa test files, using the imported capa rules plus Capibara's own rules.
2. **Capability detection on obfuscated code.** Build programs with known capabilities, obfuscate them at increasing strength, and measure how much recall each tool keeps. The obfuscations include opaque predicates, MBA encoding of arithmetic, control-flow flattening, and virtualization.
3. **Metric validity.** Check that each metric increases as obfuscation strength increases. Check that the metrics predict how long a symbolic execution attack takes to undo the obfuscation, following the method of Banescu, Collberg, and Pretschner.

The obfuscated corpus and its ground truth are published so that others can compare their tools against it.

## Plan and milestones

Dates are set after M0, when the real cost of the Sleigh bridge is known. Each milestone ends with the exit criteria listed. The numeric targets in the exit criteria are initial targets and are revisited at each milestone.

The following diagram shows the dependencies between milestones. M5 can proceed in parallel with M3 and M4.

```mermaid
flowchart LR
    m0["M0: Sleigh bridge"] --> m1["M1: Core pipeline and rules"]
    m1 --> m2["M2: Data flow and verdicts"]
    m2 --> m3["M3: Normalization"]
    m3 --> m4["M4: Formal metrics"]
    m2 --> m5["M5: Interfaces"]
    m1 --> m6["M6: Community"]
    m5 --> m6
```

### M0: Sleigh bridge

Status: complete. [sleigh-bridge.md](sleigh-bridge.md) reports the results.

Deliverables:

- Cargo workspace and continuous integration.
- `lifting-bits/sleigh` and Ghidra sources vendored at pinned versions, built offline from the build script.
- C++ shim and `cxx` bridge with `lift` and `disassemble`.
- x86 and x86-64 specifications compiled at build time and embedded.
- Minimal loader for PE and ELF, enough to map code sections.
- `capibara lift` command.
- Differential test harness against `iced-x86`.
- Fuzzing target for the bridge.
- License review of all dependencies.

Exit criteria:

- Lifts every instruction in the test corpus without crashes.
- The disagreement rate with `iced-x86` is measured, and every class of disagreement is explained.
- Builds offline on Linux.

### M1: Core pipeline and rules

Status: complete. capa's test files are malware and aren't downloaded, so the comparison with capa ran on 79 benign files instead, where Capibara finds 96.3 percent of the rules that capa matches. [core-pipeline.md](core-pipeline.md) reports the results.

Deliverables:

- Full PE and ELF loader with entry points, imports, exports, signs of packing, and .NET detection.
- Platform data for x86 and x86-64 on Windows and Linux: prototypes, calling conventions, and functions that never return.
- Code recovery with jump tables and exception-handling data.
- SSA form, call graph, and loop information.
- Fact schema version 0.1 and fact extraction.
- Rule language parser, checker, and compiler.
- Evaluation engine chosen by benchmark.
- Rule pack format, lock file, and `pack add`, `lint`, and `test` commands.
- Fact snapshots.
- capa rule import for API, string, number, and characteristic features.
- JSON and text reports.
- Classical metrics.

Exit criteria:

- On the capa test files, with the imported capa rules, Capibara finds at least 90 percent of the matches that capa finds.
- A rule pack can be added and tested without rebuilding Capibara.

### M2: Data flow and verdicts

Status: complete. [data-flow-and-verdicts.md](data-flow-and-verdicts.md) reports the results.

Deliverables:

- Data flow within and across functions, including stack slots.
- Reachability and the `reaches` predicate.
- Library function identification from symbols and signatures.
- Symbolic interpreter, witness search, and replay.
- Confirmed, possible, and unreachable verdicts.
- `explain` command with derivations.

Exit criteria:

- Rules that use data flow produce fewer false positives than equivalent rules that use only scopes, measured on the test corpus.
- Every confirmed verdict replays successfully.

### M3: Normalization

Status: complete. capa's test files are malware, so M3 measured on five test programs that hide their calls and strings the way malware does, for Windows, Linux, and shellcode: capa matches 18 rules on them, and Capibara matches those and 27 more that only normalization shows. [normalization.md](normalization.md) reports the results.

Deliverables:

- Concrete interpreter with the operating system model.
- Runtime imports, API hashing, stack strings, and string decryption passes.
- The loop between normalization and code recovery.
- Facts tagged by source, and rules that can restrict sources.
- Hidden feature ratio.

Exit criteria:

- On samples that use API hashing or string encryption, Capibara recovers capabilities that capa misses.

### M4: Formal metrics

Status: complete, with the exit criterion partly met. Branch bias and what expression simplification leaves of encoded arithmetic grow with the strength of the obfuscation. Abstraction depth and proof size grow on a calibration program, but not on the obfuscated corpus, whose opaque predicates all rest on global state that no analysis of one function sees. Bitwuzla, evaluated on the checks that Capibara gives Z3, is faster from scratch but wasn't adopted, pending a measurement of incremental checks. [formal-metrics.md](formal-metrics.md) reports the results.

Deliverables:

- Abstract interpreter with known-bits, interval, and congruence analyses.
- Abstraction depth, branch bias, and proof size metrics.
- Constant branch removal and expression simplification passes.
- Expression simplification ratio.
- Evaluation of Bitwuzla.

Exit criteria:

- Each metric increases with obfuscation strength on the benchmark corpus.

### M5: Interfaces

Status: complete for the interfaces, with the Python bindings and the Windows and macOS builds deferred to a later milestone. The exit criterion is met: a Python script that uses only the standard library reads the report by the published schema, and a test runs it. [interfaces.md](interfaces.md) reports what M5 built.

Deliverables:

- `query` command and fact cache.
- `capibara mcp` command.
- Python bindings.
- Windows and macOS builds.
- Fact schema 1.0 and report schema 1.0, published.

Exit criteria:

- An external script can run Capibara and parse its report by using only the published schema.

### M6: Community

Status: complete. [community.md](community.md) reports what M6 built, and [rule-authors.md](rule-authors.md) is the guide for rule authors. The exit criterion is met: the guide covers making, testing, signing, and publishing a pack, and a test publishes signed packs in Git repositories, lists them in an index, and installs one by name with signatures required. The default index, github.com/namberino/capibara-index, still has to be created from [examples/index](../examples/index).

Deliverables:

- Pack signing.
- Shared pack index.
- WebAssembly plugins.
- Wider capa rule import.
- Redundancy check in `pack lint`.
- Contributor guide for rule authors.

Exit criteria:

- A rule author outside the project can publish a pack that others install and test without help.

### Later milestones

- Python bindings, and Windows and macOS builds, which M5 deferred.
- Unpacking with the concrete interpreter.
- Control-flow unflattening, path redundancy, and state expansion factor.
- Program synthesis for expressions.
- ARM and ARM64.
- Mach-O.
- .NET assemblies.
- Android APK, with facts for the manifest, permissions, and intents.
- Code recovery in Datalog.

## Open questions

- Should Capibara patch the vendored x86 specification for the bugs that M0 found, or only report them upstream and work around them?
- How can Capibara build an obfuscated corpus that may be published, as the evaluation plan says? M4's corpus isn't in the repository.

## Glossary

| Term | Meaning |
|---|---|
| Abstract interpretation | A method of analyzing programs by computing with approximate values, such as ranges, instead of exact values. |
| Capability | A behavior that a program can perform, such as creating a process. |
| Control-flow flattening | An obfuscation that routes all of a function's blocks through one dispatcher block. |
| Datalog | A declarative logic language in which rules derive facts from other facts. |
| E-graph | A data structure that stores many equivalent forms of an expression at once, used to find the simplest form. |
| Execution witness | A path and a set of input values that show that some code can run. |
| Fact | A single statement about the program, such as "this call site calls `WriteFile`". |
| MBA | Mixed boolean-arithmetic: expressions that mix arithmetic and bitwise operations to hide simple computations. |
| Model counting | Counting the number of solutions to a logical formula. |
| Normalization | Rewriting a program to remove obfuscation while keeping its behavior. |
| Opaque predicate | A branch condition that always has the same value but is written to hide that fact. |
| P-code | The intermediate language that Sleigh produces. |
| Packing | Compressing or encrypting a program's code so that it is restored only at run time. |
| Rule pack | A versioned collection of rules, signatures, and tests that Capibara loads at run time. |
| SAT solver | A program that decides whether a Boolean formula has a solution. |
| Sleigh | Ghidra's language for describing processor instructions and their meaning. |
| SMT solver | A SAT solver extended with theories such as bit vectors and arrays. |
| SSA | Static single assignment form, in which each variable is assigned exactly once. |

## References

- capa: <https://github.com/mandiant/capa>
- capa test files: <https://github.com/mandiant/capa-testfiles>
- FLOSS: <https://github.com/mandiant/flare-floss>
- Dynamic capa: <https://cloud.google.com/blog/topics/threat-intelligence/dynamic-capa-executable-behavior-cape-sandbox>
- ScatterBrain, an obfuscator analyzed by Mandiant: <https://cloud.google.com/blog/topics/threat-intelligence/scatterbrain-unmasking-poisonplug-obfuscator/>
- lifting-bits/sleigh: <https://github.com/lifting-bits/sleigh>
- pypcode: <https://github.com/angr/pypcode>
- icicle: <https://github.com/icicle-emu/icicle-emu>
- ddisasm: <https://github.com/GrammaTech/ddisasm>
- Nemo: <https://github.com/knowsys/nemo>
- Scallop: <https://github.com/scallop-lang/scallop>
- Giacobazzi and Mastroeni, "Making Abstract Interpretation Incomplete: Modeling the Potency of Obfuscation", SAS 2012: <https://www.springerprofessional.de/making-abstract-interpretation-incomplete-modeling-the-potency-o/3967170>
- Dalla Preda and Giacobazzi, "Semantics-based code obfuscation by abstract interpretation", Journal of Computer Security, 2009: <https://www.doi.org/10.3233/JCS-2009-0345>
- Christodorescu et al., "Semantics-Aware Malware Detection", IEEE Symposium on Security and Privacy 2005: <https://research.cs.wisc.edu/wisa/papers/oakland05/malware/index.html>
- Song and Touili, "Pushdown Model Checking for Malware Detection", TACAS 2012: <https://songfu1983.github.io/publications/TACAS12.pdf>
- Banescu, Collberg, and Pretschner, "Predicting the Resilience of Obfuscated Code Against Symbolic Execution Attacks via Machine Learning", USENIX Security 2017: <https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/banescu>
- Schloegel et al., "Loki: Hardening Code Obfuscation Against Automated Attacks", USENIX Security 2022: <https://www.usenix.org/conference/usenixsecurity22/presentation/schloegel>
- Menguy et al., "AI-based Blackbox Code Deobfuscation" (Xyntia), CCS 2021: <https://arxiv.org/abs/2102.04805>
- Simplifying MBA expressions with e-graphs: <https://arxiv.org/abs/2404.05431>
- Girol, Lacombe, and Bardin, "Quantitative Robustness for Vulnerability Assessment", PLDI 2024: <https://binsec.github.io/nutshells/pldi-24-qrse.html>
- David, Partush, and Yahav, "Statistical Similarity of Binaries", PLDI 2016: <https://csaws.cs.technion.ac.il/~yahave/papers/pldi16.pdf>
