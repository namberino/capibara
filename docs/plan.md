# Capibara plan

| | |
|---|---|
| Last updated | 2026-12-16 |

## Overview

This document lists the features that Capibara will support in the future. The other documents describe what Capibara does today; [design.md](design.md) describes its architecture, which keeps code that is specific to a platform, a file format, or a processor at the edges of the system, so that most of these features don't change the core.

## Platforms and distribution

- **macOS builds.** Build and test Capibara on macOS, as well as on Linux and Windows.
- **Binary releases.** Publish prebuilt executables for each platform, with a file of the notices that the licenses of the bundled libraries require. The checks of the shared index could then install Capibara without building it from source.
- **Python bindings.** A Python module that analyzes files, runs queries, and reads reports through the library crate, for analysts who work in notebooks and scripts.

## File formats and processors

- **.NET assemblies.** Analyze the IL code of .NET assemblies, with facts for their types, methods, and member references. capa's rules for .NET, 94 of the rules in its repository, would then translate.
- **More of ARM.** Lift 32-bit ARM code with Sleigh's specification for it, with its calling conventions and platform data, and load ARM64 files for Windows.
- **Mach-O.** Load Mach-O files and their fat variants.
- **Android APK.** Analyze Dalvik bytecode, with facts for the manifest, permissions, and intents.

## Analysis

- **Unpacking.** Run a packed file's unpacking code in the concrete interpreter until execution reaches memory that the unpacking code wrote, and then analyze the memory image at that point.
- **Control-flow unflattening.** A normalization pass that detects dispatcher blocks and recovers the original edges by tracking the state variable with the symbolic interpreter. Unlike the other passes, it rewrites code, so it checks with the symbolic interpreter, within a budget, that each rewritten region behaves as the original does, and discards its change otherwise.
- **Code recovery in Datalog.** Move function and jump table recovery into the rule engine, following the approach of the `ddisasm` disassembler, so that one engine runs code recovery and rules.
- **Value analysis with the abstract interpreter.** Use the abstract interpreter to recover jump tables and the changes that calls make to the stack pointer, instead of the heuristics that infer them.
- **Data in heap objects.** Track data through the fields of heap objects, such as a handle stored in a structure and read back.
- **Arguments of calls through pointers.** Give calls through pointers the facts of their arguments, from the calling convention of the caller.
- **Raw code with a known system.** Let `--os` choose the calling conventions and prototypes of raw code, so that calls in shellcode get the facts of their arguments.
- **Emulation with real arguments.** Emulate a function with the arguments that its callers pass, from the constants that data flow finds, for wrappers whose callers are far from the code that uses them.
- **More of the operating system model.** The functions of the native Windows API, such as `NtAllocateVirtualMemory`, in the platform data, and ELF headers and symbol tables for Linux libraries, for code that finds functions by walking the dynamic linker's lists.
- **More recovered strings.** Recognize more strings that programs format from their own, such as numbers with separators.
- **Correct p-code for known specification bugs.** Fix the bugs of Ghidra's x86 specification that [sleigh-bridge.md](sleigh-bridge.md#specification-bugs) lists, and decode the FMA3 and other instructions that Ghidra includes only in the 64-bit specification in 32-bit code too.

## Witnesses and verdicts

- **A budget for each file.** Limit the time of the witness searches of a whole file, so that flattened code can't take minutes.
- **Local witnesses.** For possible matches, search from the function that holds the match, with its arguments as free inputs, and report what the local witness shows.
- **Parallel searches.** Run witness searches in parallel, and search for more locations within the default profile.

## Obfuscation metrics

- **Path redundancy.** For each function, the base-2 logarithm of the number of acyclic paths through its control-flow graph, minus the entropy of the distribution of inputs over the feasible paths, from bounded symbolic execution and model counting. Bogus control flow raises the first term but not the second.
- **State expansion factor.** When normalization rewrites a function, such as by unflattening it, the average number of original program points for each rewritten one. Flattening and virtualization give high factors.
- **Simplification of harder expressions.** Simplify nonlinear MBA expressions, and synthesize expressions that rewriting can't simplify, following tools such as Xyntia. A synthesis that fails within its budget gives a lower bound on how complex an expression is.
- **Branches that rest on global state.** Decide branches whose conditions rest on global state with an analysis of the whole program, such as the invariants of data structures that a program builds at startup.
- **Simple inputs first.** Try simple inputs, such as zeros, before random samples when measuring branch bias, so that the sides that only simple inputs take need no solver.
- **Summary levels.** Report a level of none, low, medium, or high for each group of metrics, with thresholds calibrated on a larger corpus of obfuscated programs.
- **Faster solving.** Measure Bitwuzla on the incremental checks of the witness search, and offer it as an optional solver if it is faster there.

## Rules and packs

- **A core rule pack.** A pack in its own repository, written for what Capibara does well, such as data flow, normalization, and verdicts, rather than translated from capa's rules.
- **Data flow in translated rules.** Translate capa's function-scope rules that combine API calls into rules that require data to flow between the calls, where the calls exchange data.
- **Function boundaries.** Agree with capa on the function boundaries where the two tools differ, which account for most of the locations that only capa reports.

## Plugins

- **Calls after initialization.** Run a call after the program's own initialization code, so that plugins can decode data that a program sets at startup.
- **More kinds of arguments.** Calls with arguments of other types, such as floating-point values, and with the recovered program, for the call models of functions that the interpreter skips.
- **A plugin's own facts.** Queries of a plugin that see the facts that the same plugin added.

## Interfaces

- **Progress and cancellation.** Report the stage of an analysis while it runs, and stop it when the caller cancels, in the command and in the MCP server.
- **Helper predicates in queries.** Queries that define helper predicates of their own, with more than one clause.
- **A binary cache.** A binary format for the fact cache, if text snapshots take too much disk space for large collections of files.

## Performance

- **Large files within a minute.** Analyze a file of a million instructions, such as python3, within 60 seconds with the default profile, for example by giving library functions smaller budgets.
- **Faster rule evaluation.** Profile the engine with capa's rules, so that large files stay well within the budget.

## Testing and evaluation

- **A published obfuscated corpus.** A corpus of obfuscated programs with known capabilities that may be published, with opaque predicates that rest on local identities, modular arithmetic, and MBA as well as on global state, so that others can compare their tools against it.
- **Benign PE files from Microsoft's compiler.** A corpus of benign PE files built with the Microsoft compiler, for differential testing and recovery tests.
- **Fuzzing deeper stages.** Fuzz targets for SSA form, data flow, and witness search.
