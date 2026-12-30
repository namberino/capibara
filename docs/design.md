# Capibara design

| | |
|---|---|
| Last updated | 2026-12-30 |
| Scope | PE and ELF files for x86 and x86-64, and ELF files for ARM64 |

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

This document covers what Capibara does: static analysis of PE and ELF files for x86 and x86-64, and of ELF files for ARM64, with emulation of small code regions. [plan.md](plan.md) lists the processors and formats that it will support later. The design keeps code that is specific to a file format or a processor at the edges of the system, so that adding one doesn't change the core.

## Goals and non-goals

### Goals

- Detect capabilities in PE and ELF files for x86 and x86-64, and in ELF files for ARM64, with higher recall than capa on obfuscated samples and comparable or better precision on unobfuscated samples.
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
- Complete devirtualization of commercial virtualizing protectors.
- Kernel drivers and firmware images.

## Requirements

### Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | Load PE32, PE32+, ELF32, and ELF64 files for x86 and x86-64, and tolerate malformed headers where the operating system loader would. |
| FR-2 | Find entry points: the program entry point, exported functions, PE TLS callbacks, and ELF initialization and termination arrays. |
| FR-3 | Recover functions and control-flow graphs, including jump tables, and tolerate junk bytes and overlapping instructions. |
| FR-4 | Translate every recovered instruction to p-code by using Ghidra's Sleigh processor specifications. |
| FR-5 | Build static single assignment (SSA) form, a call graph, loop information, and data flow across function boundaries. |
| FR-6 | Resolve imported functions, including imports by ordinal, and resolve functions that the program looks up at run time by name or by hash. |
| FR-7 | Recover strings, including plain strings, strings built on the stack, and strings that the program decrypts at run time. |
| FR-8 | Extract facts about the program into a fact database that follows a versioned schema. |
| FR-9 | Load rules at run time from rule packs, without rebuilding Capibara. |
| FR-10 | Evaluate rules and report each match with its location, its evidence, and a verdict of confirmed, possible, or unreachable. |
| FR-11 | Explain any match by showing the facts and rules that produced it. |
| FR-12 | Answer ad hoc queries written in the rule language. |
| FR-13 | Compute obfuscation metrics per function and per file. |
| FR-14 | Report which features were visible only after each normalization step. |
| FR-15 | Write a JSON report that follows a versioned schema, and a text report for people. |
| FR-16 | Install, update, lock, lint, and test rule packs. |
| FR-17 | Export and import fact snapshots so that rule tests don't need the original sample. |
| FR-18 | Translate a subset of capa rules into Capibara rules. |
| FR-19 | Map matches to MITRE ATT&CK and Malware Behavior Catalog (MBC) identifiers that rules declare in their metadata. |
| FR-20 | Optionally serve the analysis functions over the Model Context Protocol (MCP) from a separate command. |
| FR-21 | Identify library functions from symbols and from signatures that rule packs can provide. |
| FR-22 | Detect signs of packing and detect .NET assemblies, and report both. |

### Nonfunctional requirements

| ID | Requirement |
|---|---|
| NFR-1 | Standalone: Capibara ships as a single executable. Analysis needs no network access, language model, Java runtime, or Python runtime. |
| NFR-2 | Deterministic: the same input, rules, settings, and Capibara version always produce the same output. Budgets count units of work, not wall-clock time, wherever possible. |
| NFR-3 | Safe with hostile input: malformed or adversarial files must not crash or hang Capibara. Capibara never executes the sample natively. |
| NFR-4 | Bounded: every analysis step has a budget. Profiles set the budgets of the analyses, and `--budget` sets the budget of the rules. When a budget runs out, Capibara returns partial results and marks them as partial. |
| NFR-5 | Performance: under 60 seconds for a 1 MB PE or ELF file with the default profile on a current laptop. With capa's rules, the two 1.1 MB libraries measured take 18 and 36 seconds, but python3, with 912,327 instructions, takes about 83 seconds. |
| NFR-6 | Platforms: Linux and Windows on x86-64. Both give the same report for the same file. [plan.md](plan.md) lists the other platforms to support. |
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
| `capibara-plugins` | Runs the WebAssembly plugins of rule packs in a sandbox. |
| `capibara-report` | Defines the report schema and writes JSON reports. |
| `capibara` | Runs the whole analysis as a library: reports, queries, explanations, and the fact cache. Every interface calls it. |
| `capibara-mcp` | Serves the analysis as MCP tools over standard input and output. |
| `capibara-cli` | Provides the `capibara` command, its help, and the text that people read. |
| `capibara-difftest` | Compares Sleigh's decoding with the `iced-x86` decoder. A development tool, not part of the `capibara` command. |
| `capibara-testdata` | Finds the test programs for the tests of the other crates. |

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

Rule packs live in repositories of their own, so that they are versioned and released independently of the tool. The repository holds only the starter pack, as an example.

### Lifting with Sleigh

Capibara uses Sleigh, the processor description language from Ghidra, to translate machine instructions into p-code. P-code is a small, register-transfer language with a few dozen operations. Sleigh specifications exist for many processors, which makes other architectures much cheaper to add.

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

Ghidra's x86 specification describes some instructions as named operations with no semantics, which appear in p-code as `CALLOTHER`. These include `cpuid`, `rdtsc`, `syscall`, the AES-NI and SHA instructions, `crc32`, and many SIMD shuffles, among the 1711 user-defined operations of the x86-64 specification. [sleigh-bridge.md](sleigh-bridge.md) lists them. Capibara keeps these operations as facts, because several of them are useful capability features, such as virtual machine detection through `cpuid` or timing checks through `rdtsc`. The interpreter includes hand-written models for the operations that matter to analysis.

#### Differential testing

The `capibara-difftest` crate decodes code with both Sleigh and the `iced-x86` decoder and compares validity, lengths, mnemonics, register operands, and branch targets. It runs on real code and on generated instructions. For each disagreement, it looks for the cause by changing the instruction in specific ways, such as removing a redundant prefix, until the decoders agree. Every class of disagreement must have a written explanation in `known-differences.toml`, and the tests fail otherwise.

Each disagreement is either a bug in a specification, which is reported upstream, or an encoding that compilers don't emit, which a sample can use as an anti-disassembly trick. Those encodings feed the obfuscation metrics. The comparison found several specification bugs that change p-code semantics; [sleigh-bridge.md](sleigh-bridge.md) lists them.

### Packed files and unsupported formats

The loader records the following signs of packing as facts:

- Executable sections with high entropy.
- Sections or segments that are both writable and executable.
- Executable sections in PE files that have no bytes in the file, only space in memory for code to appear in.
- An entry point outside the section that holds most of the code.
- Very few imports compared with the size of the code.
- Imports that are only functions for loading libraries, looking up functions, and allocating memory.
- Section names that known packers use, and the mark that UPX leaves in the files it packs.

Because these signs are facts, rule packs can contain rules that identify specific packers. When a file shows signs of packing, the report says so and warns that the results cover only the code that is visible without unpacking.

Capibara doesn't unpack files. [plan.md](plan.md) describes the unpacking it will do.

The loader also detects .NET assemblies from their CLR header. Capibara reports that it doesn't analyze their code.

### Code recovery

Sleigh describes single instructions. It doesn't find functions, recover jump tables, or build control-flow graphs. In Ghidra, that work happens in Java analyzers that aren't part of the C++ library, so Capibara implements it.

Code recovery uses recursive descent:

1. Start from every entry point found by the loader, from symbols when the file has them, and from function start addresses in exception-handling data: the `.pdata` section in 64-bit PE files and the `.eh_frame` section in ELF files.
2. Follow direct jumps, calls, and fall-through edges. Don't fall through after calls to functions that never return, such as `ExitProcess` or `abort`.
3. Recover jump tables by running value analysis on the target of each indirect jump.
4. Treat function addresses that appear as constants in code or data as possible function starts. This finds callbacks, such as thread start routines and window procedures.
5. Scan the remaining code for call targets and common function prologues.

The instruction graph is keyed by address, so overlapping instructions at different offsets can coexist.

[core-pipeline.md](core-pipeline.md) describes code recovery and compares it with Ghidra and with symbols.

### Library functions

Statically linked library code, such as the C runtime, can make up most of a file. Rules that match inside library code produce noise, and analyzing that code uses budget. Capibara identifies library functions in two ways:

- From symbols, when the file has them.
- From signatures. A signature is a hash of a function's bytes, with bytes that depend on addresses masked out, together with the function's size. Signatures are data files that rule packs can ship. The community can share signatures for common libraries without changing Capibara. [data-flow-and-verdicts.md](data-flow-and-verdicts.md#library-functions) describes the format.

Capibara records identified functions with the `library_function` fact. It analyzes them as it does other functions, because capabilities often run through library code, such as a statically linked HTTP client. Rules can exclude library functions, and the report marks matches inside them.

### Platform data

Several analyses need data about the operating system and its libraries:

- **Function prototypes.** The number and types of arguments and the calling convention of each API function. Capibara needs prototypes to produce argument facts at API calls. It also needs them to track the stack pointer after calls to functions that remove their own arguments from the stack, such as `stdcall` functions on 32-bit Windows.
- **Calling conventions.** The rules for passing arguments in 64-bit Windows, the System V ABI on Linux, and the 32-bit conventions `cdecl`, `stdcall`, `fastcall`, and `thiscall`.
- **Functions that never return,** for code recovery.
- **Export name lists** for common Windows and Linux system libraries, for API hash resolution.

Capibara ships this data as versioned data files, not as code: the calling conventions, read from Ghidra's compiler specifications, Ghidra's lists of functions that never return, and prototypes: for Windows from Microsoft's Win32 metadata, and for Linux from the headers of the musl C library, both under the MIT license.

### Intermediate representation

Each function is stored as a control-flow graph of basic blocks. Each block holds the p-code of its instructions. Capibara then converts each function to SSA form over registers, temporary values, and recovered stack slots. Stack slots matter because programs often pass buffers through the stack, and data flow through those buffers must be visible to rules.

### Interpreter

Capibara has one p-code interpreter. It is generic over the kind of value it computes. The same code runs in three modes:

| Mode | Values | Used for |
|---|---|---|
| Concrete | Bit vectors and byte-addressed memory | Emulating API hash routines and string decryption, and replaying witnesses |
| Symbolic | SMT terms | Finding execution witnesses and proving branches constant |
| Abstract | Constants, known bits, intervals, and congruences | The abstraction depth metric |

The concrete and symbolic modes share one definition of each p-code operation, so a witness that the solver finds replays the same way with numbers. The abstract mode runs over a whole function in SSA form to a fixed point rather than along paths, so each abstract domain defines the operations again; randomized tests check every operation of every domain against the concrete definition, and a test runs every function of the test programs in the emulator and checks that no run contradicts an analysis. A bit-blaster, also checked against the concrete definition, gives the same operations to the SAT solver. [formal-metrics.md](formal-metrics.md#the-abstract-interpreter) describes the abstract mode.

The concrete and symbolic modes need a model of the operating system. The model includes:

- The memory image from the loader.
- Process and thread structures, such as the Windows PEB and TEB, with a module list and export tables. This lets code that walks the module list to resolve API hashes run unchanged.
- The export name lists from the platform data.
- Stubs for a small set of API functions, such as memory allocation, string functions, `LoadLibrary`, `GetProcAddress`, and `dlsym`.

The symbolic mode uses Z3 through the `z3` crate, which builds Z3 from source and links it statically. Bitwuzla was measured for faster bit-vector solving on the checks that Capibara gives Z3. From scratch, Bitwuzla is faster on every kind of check, but the witness search checks incrementally, which these measurements don't cover, and Bitwuzla needs GMP and MPFR, which are licensed under the LGPL, so Capibara uses Z3; [formal-metrics.md](formal-metrics.md#bitwuzla) gives the results. [data-flow-and-verdicts.md](data-flow-and-verdicts.md#the-interpreter) describes the concrete and symbolic modes and the stubs for calls that witnesses don't follow, and [normalization.md](normalization.md#the-emulator) describes the emulator and the operating system model for Windows and Linux, with the functions that have stubs.

### Normalization

Normalization passes remove common obfuscation. Each pass adds new facts and marks them with the name of the pass. Facts from before normalization stay in the database, so rules can match either view and the metrics can compare them.

Capibara has the following passes:

| Pass | What it does |
|---|---|
| Runtime imports | Resolves functions looked up by name, for example through `GetProcAddress` or `dlsym`. |
| API hashing | Resolves functions that the program finds by walking export tables, usually by comparing hashes of names. |
| Stack strings | Recovers strings that the program builds on the stack. |
| String decryption | Recovers strings that the program decodes at run time, similar to the approach of FLARE's FLOSS tool. |
| Constant branches | Marks the edges that branches proved to always go the same way never take, so that the code behind them is unreachable. |
| Expression simplification | Simplifies arithmetic and MBA expressions with the signatures of linear MBA and with e-graphs, using the `egg` crate, and adds the constants that they compute. |

The first four passes share one mechanism instead of four analyses. Normalization emulates the functions where hidden calls and strings are likely, in the operating system model, and reads what the program computed: the library functions that calls reach, how the program found them, and the strings that it wrote. API hashing doesn't need to recognize the hash routine, because the emulator runs the program's own code over export directories that the model provides. [normalization.md](normalization.md) describes the passes and how they choose functions.

No pass rewrites code. The first four add imports and strings, and code recovery runs again when a function they find never returns. Constant branches adds the edges that no run takes, which reachability ignores, and expression simplification adds constants. [formal-metrics.md](formal-metrics.md#the-passes) describes them.

### Fact schema

The fact schema is the contract between Capibara and the rules. Rules depend only on the schema, so Capibara can improve how it extracts facts without breaking rules.

The schema follows semantic versioning. Adding a predicate, a source, or a value of an argument that names a kind is a minor version change. Changing the meaning or the arguments of a predicate, or removing one, is a major version change. Each rule pack declares the schema versions it supports. The current version is 1.0. `capibara schema facts` prints it.

Every fact carries a source tag that names the stage or pass that produced it: `original` for extraction from the file, the name of a normalization pass, or `recovery` for other facts of the code recovered after normalization. Rules can restrict an atom of a schema predicate to some sources, as in `call_api(S, _, "VirtualAlloc") from api_hashing`, and the metrics use the tags to compare the program before and after normalization. Strings and import slots that normalization recovers without an address in the image have synthetic addresses, from `0xfff0000000000000`.

The following table lists the predicates of schema 1.1, which `schema/facts.toml` defines. `capibara schema facts` prints them with the meaning of each argument. Argument positions start at zero. Library names are stored in lowercase. A value points to a string when `const(Value, Address)` and `string(Address, Text, Encoding)` hold.

| Predicate | Meaning |
|---|---|
| `file(Sha256, Format, Arch)` | The file being analyzed. |
| `os(Name)` | The operating system that the file targets: windows, linux, android, freebsd, hurd, or unknown. |
| `section(Name, Start, End, Permissions, Entropy)` | A section, or an ELF segment when the file has no section headers. |
| `library(Name)` | A library that the file needs, in lowercase. |
| `import(Library, Name, Slot)` | An imported function or variable. |
| `export(Name, Address)` | An exported function or variable. |
| `forwarded_export(Name, Target)` | A PE export that forwards to another library, such as NTDLL.RtlAllocateHeap. |
| `entry(Address, Kind)` | An address where execution can start. |
| `packing_sign(Kind, Detail)` | A sign that the file is packed. |
| `dotnet(Kind)` | The file is a .NET assembly. |
| `file_characteristic(Name)` | A property of the whole file. |
| `string(Address, Text, Encoding)` | A string of at least four characters that ends with a zero, at an address that code or a relocated pointer refers to. |
| `file_string(Text, Encoding)` | A run of at least six printable characters anywhere in the file's bytes, as the strings tool finds them, or a string of at least six characters that normalization recovered. |
| `pointer(Address, Target)` | Memory at an address holds the address of something else in the image, because a relocation says so or because code refers to it. |
| `bytes(Address, Hex)` | Up to the first 128 bytes of data that code refers to, when the data isn't a string, in lowercase hexadecimal. |
| `function(Function)` | A recovered function. |
| `function_name(Function, Name)` | A name of a function, from a symbol or an export. |
| `function_source(Function, Source)` | A reason that code recovery believes a function starts here: entry, symbol, exception_data, call, jump, pointer, reference, or pattern. |
| `address_taken(Function)` | The program takes the address of a function: an instruction refers to it, a relocation stores it, or a pointer-sized word of data holds it. |
| `library_function(Function, Library, Name)` | A function is code of a library, such as the C library or zlib, linked into the file. |
| `thunk(Function)` | A function that only jumps elsewhere, such as a PLT stub. |
| `no_return(Function)` | A function that no path returns from. |
| `block(Block, Function)` | A basic block of a function. |
| `edge(From, To, Kind)` | A control-flow edge between two blocks of a function. |
| `infeasible_edge(From, To)` | A control-flow edge that no run can take, because the branch at the end of its block always goes the other way. |
| `loop(Header, Function)` | A loop in a function, identified by its header block. |
| `in_loop(Block, Header)` | A block belongs to the loop with the given header. |
| `in_block(Site, Block)` | An instruction belongs to a block. |
| `in_function(Site, Function)` | An instruction belongs to a function. |
| `insn(Site, Mnemonic)` | An instruction and its mnemonic, in lowercase and without prefixes, as Intel syntax writes it. |
| `insn_prefix(Site, Prefix)` | A prefix of an instruction: rep, repe, repne, or lock. |
| `operand_number(Site, Index, Number)` | An immediate operand, at operand index from 0, with the value that the instruction uses, as an unsigned number of the operand's size. A negative immediate that the instruction sign-extends to 64 bits is also a number at 32 bits. |
| `operand_offset(Site, Index, Offset)` | The displacement of a memory operand with a base or index register other than the stack and frame pointers, as an unsigned 64-bit number. |
| `reference(Site, Address)` | An instruction refers to an address in the image: a memory operand at a fixed or RIP-relative address, or an immediate operand that is an address in the image. |
| `call(Site, Target)` | A call or tail call to a function in the file. |
| `tail_call(Site)` | A jump that leaves the function to another function or an import. |
| `call_api(Site, Library, Name)` | A call or tail call to an imported function, directly, through an import slot, or through thunks. |
| `call_indirect(Site)` | A call to a computed address that code recovery couldn't resolve. |
| `calls(Caller, Callee)` | A function calls another function directly. |
| `callother(Site, Name)` | An instruction without modeled semantics, by the name of its Sleigh user operation, such as cpuid or rdtsc. |
| `syscall(Site, Name)` | A Linux system call whose number is a constant, by name, such as execve. |
| `insn_characteristic(Site, Name)` | A property of an instruction: nzxor for an exclusive or of different operands that isn't a stack cookie check, peb_access, fs_access, gs_access, cross_section_flow for a call or jump into another section, call_next for a call to the next instruction, and indirect_call. |
| `block_characteristic(Block, Name)` | A property of a block: tight_loop for a block that jumps to itself, and stack_string for a block that writes at least eight printable characters to the stack with immediate operands. |
| `value(Value, Function)` | A value of the data flow graph and the function it belongs to, or 0 for memory at a fixed address, which all functions share. |
| `arg(Site, Index, Value)` | The value of an argument, by index from 0, at a call or tail call to a function whose parameters Capibara knows: a function of the file, whose parameters are the ones it reads, or an import with a known prototype. |
| `ret(Site, Value)` | The value that a call returns, when the caller uses it or the callee is a function of the file that returns a value. |
| `param(Function, Index, Value)` | A parameter that a function reads, by index from 0 in the order of the calling convention, and its value on entry. |
| `return_value(Function, Value)` | The value that a function returns. |
| `flow(From, To)` | Data flows from one value to another in one step: within a function, through registers, stack slots, and operations on them, or through memory at a fixed address. |
| `call_flow(Site, Argument, Parameter)` | At a call to a function of the file, an argument flows to the callee's parameter with the same index. |
| `return_flow(Site, Returned, Result)` | At a call to a function of the file, the callee's return value flows to the call's result. |
| `const(Value, Number)` | A value is a constant, as an unsigned number of the value's size. |
| `stack_address(Value, Function, Offset)` | A value is the address of a stack slot of a function: the stack pointer on entry plus offset, as a 64-bit two's complement number, so that -8 is 0xfffffffffffffff8. |
| `memory(Value, Address)` | A value is the contents of memory at a fixed address in the image, such as a global variable. |
| `decided_by(Branch, Analysis)` | An analysis proves that the branch always goes the same way, or never runs. |
| `abstraction_depth(Branch, Analysis)` | The first analysis in the series that decides the branch. |
| `constant_branch(Branch, Outcome)` | What the first deciding analysis proves: taken when the branch is always taken, not_taken when it never is, and unreachable when no run reaches it. |
| `branch_bias(Branch, Taken)` | The share of the inputs of the branch condition, all equally likely, for which the branch is taken, in millionths, from 0 to 1000000. |
| `proof_size(Branch, Clauses, Conflicts)` | For a branch that the smt analysis decides, the clauses that CaDiCaL derives to prove the same fact on the bit-blasted condition, and the conflicts of its search. |
| `mixed_expression(Site, Before, After)` | An expression that mixes arithmetic and bitwise operations computes a value that the instruction at the site uses: a branch condition, call argument, stored value, or returned value. |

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

This rule matches a function that reads data from the network, writes that data to a file, and then creates a process. Each step can happen in the function itself or in a function that it calls, which the `within` predicate expresses. Argument 1 is the buffer argument of both `InternetReadFile` and `WriteFile`. The `capability` condition refers to `core.host.process.create`, a rule of another pack, named `core` in this example, that matches single call sites that create a process.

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
- **Redundancy.** For rules without recursion, the checker tests whether one rule always matches when another does. This test is called conjunctive query containment, and it is decidable for this class of rules. It finds duplicate rules across packs from different authors, clauses that other clauses cover, and conditions that other conditions imply. The checker is sound for the whole language: it treats negation, comparisons, and counts conservatively and recursive predicates by name, so what it reports is redundant, though it can miss some. [packs.md](packs.md) describes it.

#### Evaluation engine

The engine must meet the following requirements:

- It loads rules at run time.
- It uses semi-naive evaluation, which avoids recomputing facts it has already derived.
- It supports stratified negation.
- It records derivations so that it can explain matches.
- It respects work budgets.

Two existing Rust engines were considered: Nemo, from TU Dresden, and Scallop. Both need the nightly Rust toolchain, and neither is published on crates.io as a library, so neither can be a dependency of a stable release. Capibara therefore has its own engine, which meets these requirements. Its budget counts join steps and charges extra for each derived fact, so that it bounds memory as well as time, and it evaluates only the clauses that some rule needs. [core-pipeline.md](core-pipeline.md) reports its performance.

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
- `capibara pack update` updates packs within their version constraints, and `capibara pack list` lists the installed packs.
- `capibara pack lint` runs the rule checks.
- `capibara pack test` runs the pack's tests.
- `capibara pack import-capa` translates capa's rules into a pack.
- `capibara pack sign` and `capibara pack verify` sign packs and check their signatures, and `capibara pack trust` and `capibara pack distrust` choose the keys to trust.
- `capibara index update` and `capibara index search` get a copy of the shared index and search it, and `capibara index check` checks an index for its maintainers.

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

Some contributions can't be written as rules, such as a decoder for one malware family's configuration format. Capibara supports these as plugins compiled to WebAssembly and run with the `wasmtime` runtime. Plugins can read the memory image, ask queries in the rule language, run functions of the file in the concrete interpreter, and add facts of predicates that their pack declares, which the pack's rules then match. They have no access to the file system, the network, or the clock, and they run with limits of fuel, memory, facts, queries, and emulated instructions. A plugin that fails adds no facts, and the report lists the failure. Snapshots include the facts of plugins, so that pack tests run without them. Capibara doesn't load native plugins, because users would then run untrusted native code on the machines they use for malware analysis. [packs.md](packs.md) describes the interface.

### Verdicts

Each match receives one of three verdicts:

- **Confirmed.** Capibara found an execution witness: a path from an entry point to the matched code, together with input values that drive execution along it. Capibara found the witness with the symbolic interpreter and replayed it with the concrete interpreter. The search follows the call graph from an entry point toward the matched code, instead of exploring every path. When the path depends on the results of API calls that Capibara doesn't model, those results are treated as free inputs and listed in the witness.
- **Possible.** The rule matched, but Capibara found no witness from an entry point within the budget. The report gives the reason, such as that no path the search tried was feasible.
- **Unreachable.** The matched code isn't reachable from any entry point under the analysis assumptions. Functions whose addresses appear in code or data count as possible entry points, so callbacks aren't marked unreachable.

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

| Metric | Analysis it models |
|---|---|
| Classical metrics | Simple inspection |
| Hidden feature ratio | Pattern matching, as in capa |
| Branch bias | Symbolic execution |
| Abstraction depth | Static analysis |
| Proof size | SMT and SAT solving |
| Expression simplification ratio | Rewriting and simplification |

#### Classical metrics

These metrics are well known and inexpensive. Capibara reports them as a baseline:

- Entropy per section.
- Cyclomatic complexity per function.
- Share of indirect jumps and calls.
- Number of imports relative to code size.
- Flattening score: for each loop, the share of its blocks that jump back to the loop header, directly or through a block that only jumps to the header. A dispatcher loop from control-flow flattening scores close to 1.
- Number of overlapping instructions and decoder disagreements.

#### Hidden feature ratio

The share of API references, strings, constants, and rule matches that are visible only after normalization. Capibara breaks this ratio down by pass, for example: "62 percent of API references were hidden by API hashing." This metric measures how much the obfuscation hides from a pattern matcher. Capibara computes it for API references, strings, constants, which come from expression simplification and from the arguments of recovered calls, and rule matches. A rule match is hidden if the rules don't match at the same location on the facts from before normalization, and it belongs to the first pass whose facts, with those of recovery, show it, or to several passes when no single pass does.

#### Branch bias

For each conditional branch, Capibara first asks whether each side can be taken at all, with the analyses of the abstraction depth metric. If one side can't, the branch is an opaque predicate: a branch that always goes the same way but is written to look as if it doesn't. Its bias is exactly 0 or 1.

Otherwise, Capibara counts how many input values take each side, treating all values as equally likely. The inputs are the function arguments, memory reads, and call results that the branch condition depends on within its function, so the metric describes the branch locally, not the whole program. For conditions with few input bits, Capibara counts exactly. For larger conditions, it samples the inputs with a fixed seed. When the samples see only one side, a solver checks whether the other side is possible, and CaDiCaL counts its solutions on the bit-blasted condition: one by one when there are few, with the hashing method of ApproxMC in the deep profile when there are many, and otherwise Capibara reports a bound from more samples. ApproxMC itself needs GMP, which isn't permissively licensed, so Capibara implements the method on CaDiCaL, without ApproxMC's statistical guarantees.

A bias very close to 0 or 1 indicates a predicate that is false only on rare inputs. Checks that only ask whether a branch is always true miss these predicates. The metric reports the distribution of bias values for each function.

#### Abstraction depth

For each conditional branch, Capibara runs a fixed series of analyses, ordered from least to most expensive, and records the first one that proves the branch always goes the same way. The series is constant propagation, known-bits analysis, interval analysis, congruence analysis, and finally an SMT solver. A branch that only the SMT solver can decide is harder to remove than a branch that constant propagation decides. Branches that no analysis decides within the budget are recorded as undecided.

Known-bits and interval analysis aren't ordered by precision, because each can decide branches that the other can't. Congruences survive machine arithmetic only when bounds show that it doesn't wrap, so Capibara's congruence analysis carries intervals and decides every branch that interval analysis decides. Capibara records the full set of analyses that decide each branch. The SMT solver works on the expression that computes the condition from the function's inputs, without loop invariants, so the abstract analyses decide some branches that it doesn't.

This metric applies the definition by Dalla Preda and Giacobazzi of the strength of an opaque predicate as the precision of analysis needed to break it.

#### Proof size

For each branch that is proven to always go the same way, Capibara records how much work the SAT solver needed: the number of conflicts and the size of the proof that the CaDiCaL solver produces. This metric measures how hard each predicate is for solver-based tools, independent of how many branches there are. The values depend on the solver and its version, so Capibara pins the CaDiCaL version, currently 3.0.1, and reports it with the metric. Capibara bit-blasts the condition itself, so the values don't depend on another solver's preprocessing.

#### Expression simplification ratio

For each expression that mixes arithmetic and bitwise operations, the ratio of its size before and after simplification: first by the signatures of linear MBA expressions, following SiMBA, then with e-graphs. High ratios indicate MBA obfuscation or instruction substitution, and so does a large size after simplification, when the methods can't undo an encoding.

#### Reporting the metrics

Capibara reports each metric per function and per file, and it lists the most obfuscated functions. It groups the metrics by the analysis they model. It reports the values without summary levels, such as low or high, because thresholds for them need a larger corpus of obfuscated programs to calibrate. For the same reason, colors in the text report don't rate a value: values that count what the file hides have a color of their own whenever they aren't zero.

Each name that the text report gives a metric is a topic of the help, so `capibara help abstraction depth` says what the metric measures, how to read its values, how Capibara computes it, and which fields and facts hold the data.

### Output and interfaces

#### Command line

| Command | Purpose |
|---|---|
| `capibara analyze <file>` | Runs the full analysis and writes a report. `capibara <file>` is short for it when the file comes first. |
| `capibara explain <file> <rule>` | Shows the derivation of a match. |
| `capibara query <file> <query>` | Answers an ad hoc query in the rule language, from the fact cache when it has the file's facts. |
| `capibara extract <file> -o <snapshot>` | Writes the fact database to a snapshot. |
| `capibara signatures <file> --library <name>` | Makes signatures of library functions from a file with symbols. |
| `capibara pack <subcommand>` | Makes, checks, signs, installs, and updates rule packs. |
| `capibara index <subcommand>` | Gets, searches, and checks the shared index of packs. |
| `capibara cache list` and `capibara cache clear` | List and delete cached fact databases. |
| `capibara schema facts` and `capibara schema report` | Print the fact schema and the JSON Schema of the report. |
| `capibara lift <file>` | Prints p-code, for development and debugging. |
| `capibara help <topic>` | Without a topic, lists every command. With one, explains a command, the report, the verdicts, the normalization techniques, the query language, or a metric. |
| `capibara mcp` | Serves the analysis over MCP. This command is a default build feature that a build can leave out. |

The `analyze` command accepts a profile:

- `fast` skips normalization, the formal metrics, and the search for witnesses.
- `default` runs everything within moderate budgets.
- `deep` raises all budgets.

The `extract` and `explain` commands normalize the file unless `--no-normalize` says otherwise, so that snapshots and explanations include the facts that only normalization shows, with their sources. For raw code, such as shellcode, `--raw` gives the architecture and `--os` the system it runs on.

#### Report

The JSON report contains the following top-level fields:

- `schema_version` and `tool_version`.
- `sample`: hash, size, format, architecture, base address, operating system, signs of packing, and the kind of .NET assembly, if it is one.
- `analysis`: the profile, the numbers of functions, instructions, facts, and rules, the budget of the rules and the steps they took, the number of locations with each verdict, the work of normalization and the functions and strings that it found, and the rule packs with their versions.
- `capabilities`: one entry per rule that matched, with the rule name, pack, verdict, ATT&CK and MBC identifiers, and evidence: the derivation of its first match, fact by fact. Each location has its verdict, whether it is inside library code, the normalization pass that it needs if only normalization shows it, and, if it is confirmed, its execution witness.
- `metrics`: file-level and function-level metrics, the hidden feature ratio by normalization pass, and the branch and expression metrics.
- `warnings`: partial results, exhausted budgets, and failed checks.

The report schema follows semantic versioning, as the fact schema does, and version 1.1 is published as a JSON Schema in `schema/report.schema.json`. A minor version may add fields, so readers ignore fields that they don't know. [interfaces.md](interfaces.md#report-schema-11) describes the schema and how a test keeps it complete.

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

Unicorn has a GPL license. icicle is fast, but it uses a different Sleigh implementation. Capibara's own interpreter shares its semantics with static analysis and also serves as the symbolic and abstract interpreter. icicle could serve as an optional accelerator if unpacking needs more speed.

### Rule engines compiled at build time

Engines such as `ascent`, `crepe`, and Souffle in compiled mode turn rules into code. Each new rule would then require rebuilding Capibara, which conflicts with NFR-9.

### Native plugins

Native plugins would be faster than WebAssembly plugins, but they would run untrusted code with the user's full permissions.

### WebAssembly interpreters

`wasmi`, an interpreter with built-in fuel metering and two published security audits, builds much faster than `wasmtime` and needs fewer dependencies, but runs plugins more slowly. Capibara uses `wasmtime`, the runtime of the Bytecode Alliance, with only its runtime and its compiler enabled, so that plugins that emulate code or decode large configurations run fast.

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

Capibara sends no telemetry and makes no network requests during analysis. The only network access is installing and updating packs and updating the copy of the shared index, which the user starts explicitly. Samples never leave the machine.

### Determinism

- Budgets count units of work, such as interpreter steps, Z3 resource units, and SAT solver conflicts, instead of seconds.
- Work that runs in parallel merges its results in a fixed order.
- A solver check doesn't depend on the checks that ran before it in the same thread, which vary with the number of threads. Witness searches and the Z3 checks of the branch metrics each get a new Z3 context, and the interpreter frees solver terms in a fixed order, because Z3's answers within a resource limit depend on how it numbers terms.
- Randomized algorithms, such as sampling and the hashing method of ApproxMC, use a fixed seed.
- No analysis stops because of the time it takes. Expression simplification counts the nodes and rounds of its e-graphs, and sets the time limit of the `egg` crate to an hour, which it isn't expected to reach.
- Continuous integration compares the reports that Linux and Windows builds write for the same programs, and fails if they differ.

### Performance

- Capibara analyzes functions in parallel where their analyses are independent.
- Expensive analyses, such as witness search and model counting, run only within their budgets and only where they are needed.
- Fact databases are cached.

### Diagnostics

The report records how much work an analysis did, such as the instructions it decoded, the rounds and instructions of emulation, and the steps of the rules, and its warnings say which results are partial. `capibara analyze -v` shows more of the report as text: every match with the reason for its verdict, the recovered strings and functions, and the metrics of each function. On a terminal, a line says that an analysis is running until it ends.

### Testing

- Unit tests for each crate.
- Differential tests of Sleigh against `iced-x86`, which fail on any disagreement without a written explanation.
- Fuzzing of the loader, the Sleigh bridge, and code recovery. Every input that once failed becomes a regression test.
- Test programs built from Capibara's own sources in `testdata/src`, with known contents, whose reports the tests check for exact capabilities, verdicts, and metrics. The repository doesn't contain the programs, and tests that need them skip when they are missing, as they do in continuous integration. The pack tests run on fact snapshots instead.
- Tests that run the tests of the packs in the repository against the current schema.
- Continuous integration on Linux and Windows, which also builds a few of the test programs and compares the reports of the two systems.
- A test that fails if a dependency's license isn't on the allowlist.

### Licensing

Capibara is licensed under the Apache License 2.0, the license of capa, its rules, Ghidra, and `lifting-bits/sleigh`. The binary includes Ghidra's Sleigh library, so it carries Apache 2.0's terms whatever the license of Capibara's own code, and one license for both is the simplest. Apache 2.0 also grants rights to any patents of contributors, and it is familiar to the companies and platforms that might embed Capibara. Capibara depends only on code under permissive licenses that are compatible with Apache 2.0, and a test enforces this for every Rust crate. Ghidra and `lifting-bits/sleigh` are licensed under Apache 2.0. Bitwuzla and ApproxMC need GMP, which is licensed under the LGPL or the GPL, so Capibara uses neither: Z3 and CaDiCaL, which is licensed under MIT, do the solving and the counting.

## Evaluation

Capibara is evaluated against capa on three questions.

1. **Capability detection on unobfuscated code.** Compare the rules that each tool matches, with capa's rules translated for Capibara. capa's test files are malware, so the comparison runs on benign files instead; [core-pipeline.md](core-pipeline.md#comparison-with-capa) gives the results.
2. **Capability detection on obfuscated code.** Compare the tools on programs with known capabilities that hide their calls and strings; [normalization.md](normalization.md) gives the results. Then obfuscate a program at increasing strength, with opaque predicates, MBA encoding of arithmetic, control-flow flattening, and virtualization, and measure which rules still match; [formal-metrics.md](formal-metrics.md) gives the results.
3. **Metric validity.** Check that each metric increases as obfuscation strength increases, on the same obfuscated programs; [formal-metrics.md](formal-metrics.md) gives the results.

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
