# Capibara

[![CI](https://github.com/namberino/capibara/actions/workflows/ci.yml/badge.svg)](https://github.com/namberino/capibara/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Capibara finds what an executable file can do, such as downloading a file and running it, and measures how heavily its code is obfuscated. It reads PE and ELF files for x86 and x86-64, and ELF files for ARM64, such as Android's native libraries, lifts their machine code with Ghidra's Sleigh, removes common obfuscation, and matches what remains against rules written in a Datalog language that anyone can write and share. It is inspired by Mandiant's capa.

Capibara runs on its own, without a language model, and its output is designed for people, scripts, and language-model agents alike.

## Features

- **Rules over data flow.** Rules match how values flow between calls, not only names, strings, and instruction patterns. A rule for memory that can be written and executed matches a call to `VirtualAlloc` only when `0x40` is its protection argument, not when the number appears anywhere in the function.
- **Normalization before matching.** An emulator runs the program's own code to find the functions that it looks up by name or by hashes of export names, and the strings that it builds on the stack or decrypts. Encoded arithmetic is simplified, and code behind branches that always go the same way is marked unreachable. Rules then match what the obfuscation hid, and the report says which technique hid it.
- **Verdicts with evidence.** Each match comes with the derivation that proves it and a verdict: confirmed by an execution witness that Capibara replayed, possible, or unreachable from any entry point.
- **Obfuscation metrics grounded in formal methods.** For each conditional branch, Capibara records the cheapest analysis that proves it always goes the same way, the share of inputs that take it, and the work that a SAT solver needs to prove it. It also measures how much encoded arithmetic simplification removes, how much of what rules match only normalization shows, and classical signs such as control-flow flattening.
- **Shareable rule packs.** Rules live in versioned Git repositories with their own tests, which run against fact snapshots instead of samples, so authors can share tests without sharing malware. Packs are signed with the SSH keys that authors use for Git, found in a shared index, and checked for rules that duplicate others. capa's rules can be imported.
- **Plugins in a sandbox.** Packs can ship WebAssembly plugins for what rules can't express, such as running a program's own routine that decrypts its strings. Plugins run with no access to the file system or the network, within limits.
- **Questions in the rule language.** `capibara query` answers any question about a file in the rule language, from cached facts.
- **Built for scripts and agents.** The JSON report is deterministic and follows a published JSON Schema, and `capibara mcp` serves the analysis as tools over the Model Context Protocol.

## Example

On a test program that resolves its imports by hashing export names and decrypts its strings, the rules match calls that the file doesn't show until Capibara normalizes it. On a terminal, colors mark the verdicts, the addresses, and what the obfuscation hid:

```
$ capibara analyze --pack examples/packs/starter sample.exe
File  sample.exe
  SHA-256       377f3aefda18449b6310bdf2bcc02b75dfbf961c39b30cfff69cfe4b399a55b7
  Type          PE, x86-64, Windows, 6,144 bytes
  ...
  Hidden        7 API functions, 10 strings found by emulating 14 functions

Capabilities  4 found: 4 confirmed, 0 possible, 0 unreachable

  data
    confirmed     encode data with exclusive or in a loop  E1027.m02
                  starter.data.encode.xor_loop
                  0x1400010c0 in export_hash, 0x1400011f0 in decrypt

  host
    ...
    confirmed     allocate memory that can be written and executed  C0007
                  starter.host.memory.allocate_rwx
                  0x14000141d in allocate_executable (hidden by api_hashing)

Metrics

  Hidden features
    API references          53.8%   7 of 13: 4 api_hashing, 3 runtime_imports
    Strings                 75.0%   9 of 12: 3 stack_strings, 6 string_decryption
    Constants               43.6%   17 of 39: 17 recovery
    Rule matches            66.7%   4 of 6: 4 api_hashing
  ...
```

`capibara explain` shows why a rule matched, including the facts that only normalization found:

```
$ capibara explain --pack examples/packs/starter sample.exe starter.host.memory.allocate_rwx
Rule  starter.host.memory.allocate_rwx
  Finds     allocate memory that can be written and executed
  Matches   1 instruction

Match at  0x14000141d in 0x1400013f0
  rule:starter.host.memory.allocate_rwx(0x14000141d)
    by starter.host.memory.allocate_rwx clause 1
      call_api(0x14000141d, "kernel32.dll", "VirtualAlloc") from api_hashing
      arg(0x14000141d, 3, 0x7f95153e357a36b0) from api_hashing
      const(0x7f95153e357a36b0, 64) from recovery

  Values
    0x7f95153e357a36b0  argument 3 of the call at 0x14000141d; the constant 0x40
```

## Installation

Capibara is built from source. You need:

- Rust 1.97 or later.
- CMake 3.26 or later and a C++17 compiler, such as GCC or Clang.
- Git.
- Ninja, optionally, for a faster C++ build.

Then build and install the `capibara` command:

```sh
git clone https://github.com/namberino/capibara
cd capibara
cargo install --path crates/capibara-cli --locked
```

The first build compiles the vendored Sleigh library and the CaDiCaL SAT solver, and the Z3 solver from source, which takes about 7 minutes. The build downloads nothing after Cargo fetches the Rust crates.

On Windows, Capibara builds with MinGW-w64, for example from WinLibs or from the MINGW64 environment of MSYS2, and the Rust toolchain for `x86_64-pc-windows-gnu`. In PowerShell:

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup override set stable-x86_64-pc-windows-gnu
$env:CMAKE_GENERATOR = "Ninja"
$env:CXXSTDLIB = "static:-bundle=stdc++"
cargo install --path crates/capibara-cli --locked
```

`CXXSTDLIB` links the C++ standard library statically, so that `capibara.exe` runs without MinGW's DLLs. On Windows, packs install into `%LOCALAPPDATA%\capibara`, and the fact cache is in `%LOCALAPPDATA%\capibara\cache`.

## Usage

### Getting help

Capibara explains itself. `capibara help` lists every command and the topics, and `capibara help` with the name of a command, a topic, or a metric explains it:

```sh
capibara help                # every command and the topics
capibara help usage          # how to use Capibara, step by step
capibara help report         # how to read a report, and what its colors mean
capibara help metrics        # what each metric measures
capibara help branch bias    # how to read one metric, and how it is computed
capibara help analyze        # the options of a command, with examples
```

### Analyzing a file

```sh
capibara analyze sample.exe                  # a report to read
capibara analyze -v sample.exe               # with every match, recovered string, and function
capibara analyze --json sample.exe           # a report for scripts
capibara analyze --profile fast sample.exe   # skip normalization and the slower analyses
capibara analyze --raw x86_64 --os windows shellcode.bin
```

`capibara sample.exe` is short for `capibara analyze sample.exe`. The file comes first and options follow it, as in `capibara sample.exe -v`.

`capibara analyze` uses the rules of the installed rule packs, and `--pack` adds the pack in a directory. Profiles trade time for depth: `fast` skips normalization, the formal metrics, and the search for execution witnesses, `default` runs everything within moderate limits, and `deep` raises the limits. The same file, rules, and version always give the same report.

Text has colors on a terminal, unless the environment variable `NO_COLOR` is set. `--color always` keeps the colors for a pager, as in `capibara analyze --color always sample.exe | less -R`, and `--color never` turns them off.

### Asking questions

`capibara query` answers a question in the rule language. The query is the body of a rule's clause, and Capibara prints a row for each distinct set of values of its variables:

```
$ capibara query sample.exe 'call_api(S, Library, Name) from api_hashing, in_function(S, F), function_name(F, Function)'
S            Library         Name                 F            Function
0x14000141d  "kernel32.dll"  "VirtualAlloc"       0x1400013f0  "allocate_executable"
0x140001437  "kernel32.dll"  "IsDebuggerPresent"  0x140001420  "debugger_present"
0x1400014e9  "kernel32.dll"  "CreateProcessA"     0x140001440  "run_payload"
0x140001538  "kernel32.dll"  "LoadLibraryA"       0x140001500  "persist"
4 rows
```

In a pipe or a file, tabs separate the values instead, for tools such as `cut`. `capibara help queries` introduces the language, and `capibara schema facts` lists the predicates that queries and rules can use. Capibara caches the facts of each file that it analyzes, so later queries and explanations of the file are fast. `capibara cache list` and `capibara cache clear` manage the cache, and `CAPIBARA_CACHE` and `CAPIBARA_CACHE_MB` set its directory and size.

### Rule packs

A rule pack is a directory, usually a Git repository, with rules, tests, and optionally signatures of library functions and plugins. [examples/packs/starter](examples/packs/starter) is a small example, and [the rule authors' guide](docs/rule-authors.md) explains how to write, test, and publish a pack. A rule looks like this:

```
rule host.memory.allocate_rwx {
  meta {
    name = "allocate memory that can be written and executed"
    scope = instruction
    mbc = ["C0007"]
  }

  match(S) :-
    call_api(S, Library, "VirtualAlloc"),
    iequal(Library, "kernel32.dll"),
    arg(S, 3, Protection),
    const(Protection, 0x40).
}
```

Manage packs with `capibara pack`:

```sh
capibara pack add https://example.com/rules.git@^1.0   # install a pack and its dependencies
capibara pack list                                      # list the installed packs
capibara pack update                                    # update within version requirements
capibara pack verify                                    # check the installed packs' files and signatures
capibara pack new my_pack                               # start a pack
capibara pack lint my_pack                              # check its rules, and find redundant ones
capibara pack test my_pack                              # run its tests
capibara pack sign my_pack --key ~/.ssh/id_ed25519     # sign a release
```

The shared index lists packs by name, with the keys that sign them:

```sh
capibara index update               # get the newest copy of the index
capibara index search network       # find packs
capibara pack add example_net@^1.0  # install one by name
```

`capibara pack trust` chooses the keys to trust, and `--require-signature` refuses packs that a trusted key didn't sign. [examples/plugins](examples/plugins) holds the SDK for plugins in Rust and an example plugin.

To use capa's rules, translate them into a pack and install it:

```sh
git clone https://github.com/mandiant/capa-rules
capibara pack import-capa capa-rules capa-pack
capibara pack add capa-pack
```

The import lists the rules that it can't translate, such as rules for .NET or for dynamic analysis, with the reason.

### Using Capibara from language-model agents

`capibara mcp` serves the analysis over the Model Context Protocol, with tools to analyze files, answer queries, explain matches, and list functions, rules, and the fact schema. Its tools read only files under the directories that `--root` names. A typical client configuration is:

```json
{
  "mcpServers": {
    "capibara": {
      "command": "capibara",
      "args": ["mcp", "--root", "/path/to/samples"]
    }
  }
}
```

### Reading reports from scripts

The JSON report follows the JSON Schema in [schema/report.schema.json](schema/report.schema.json), which `capibara schema report` also prints. [examples/scripts/summarize_report.py](examples/scripts/summarize_report.py) is a script that reads reports by the schema alone.

## Documentation

- [Design](docs/design.md): the goals, the architecture, the rule language, the fact schema, and the obfuscation metrics.
- [The Sleigh bridge](docs/sleigh-bridge.md): how Capibara builds and calls Ghidra's Sleigh library, and how it tests the decoding against another decoder.
- [The core pipeline](docs/core-pipeline.md): loading, code recovery, fact extraction, the rule engine, and the comparison with capa.
- [Data flow and verdicts](docs/data-flow-and-verdicts.md): the data flow graph, reachability, and execution witnesses.
- [Normalization](docs/normalization.md): the emulator and the passes that recover hidden calls and strings.
- [Formal metrics](docs/formal-metrics.md): the abstract interpreter, the branch and expression metrics, and their evaluation on obfuscated programs.
- [Interfaces](docs/interfaces.md): the command line, the library, the fact cache, queries, the published schemas, and the MCP server.
- [Writing rules](docs/rule-authors.md): a guide for rule authors, from a first rule to a signed pack in the shared index, with plugins.
- [Rule packs](docs/packs.md): the redundancy check, the import of capa's rules, pack signatures, the shared index, and plugins.
- [Plan](docs/plan.md): the features that Capibara will support next.

## Development

```sh
cargo build --release
cargo test --workspace
```

To compare Sleigh's decoding with the iced-x86 decoder on more code:

```sh
cargo run --release -p capibara-difftest -- --check --random 100000 /usr/bin/ls
```

To fuzz the loader, the Sleigh bridge, and code recovery, with the nightly toolchain and Clang:

```sh
scripts/fuzz.sh load 300
scripts/fuzz.sh lift 600
scripts/fuzz.sh recover 600 -timeout=10
```

## License

Capibara is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE).
