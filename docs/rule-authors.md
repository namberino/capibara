# Writing rules for Capibara

This guide is for people who want to write rules for Capibara, test them, and publish them for others to install. It assumes that you know what the programs you write rules for do, but not how Capibara works inside.

## Overview

Capibara turns a program into facts, such as "the instruction at 0x401020 calls `VirtualAlloc`" or "the third argument of that call is the constant 0x40". Rules are written in a Datalog language: each rule says which combination of facts shows a capability, such as allocating memory that can be written and executed. Rules live in packs, which are Git repositories with a manifest, the rules, and tests that run against snapshots of facts instead of samples.

Writing and publishing a pack takes these steps:

```mermaid
flowchart LR
    new["Make a pack"] --> explore["Explore a sample"]
    explore --> write["Write rules"]
    write --> lint["Check the rules"]
    lint --> snapshot["Make snapshots"]
    snapshot --> test["Test the rules"]
    test --> sign["Sign the release"]
    sign --> tag["Tag the version"]
    tag --> index["Add the pack to the index"]
```

## Making a pack

`capibara pack new` makes a pack in a new directory, with a manifest, an example rule, and a file for tests:

```sh
capibara pack new my_pack
capibara pack lint my_pack
```

A pack has this layout. Only `pack.toml` is required.

```
my_pack/
  pack.toml              the manifest
  rules/                 the rules, in .rule files, in any subdirectories
  tests/
    tests.toml           the tests
    snapshots/           the snapshots that the tests use
  signatures/            signatures of library functions, optional
  plugins/               WebAssembly plugins, optional
  pack.sig               the signature of a release, optional
```

`pack.toml` describes the pack:

```toml
[pack]
name = "my_pack"
version = "0.1.0"
schema = "^1.0"
authors = ["Your Name"]
license = "Apache-2.0"
description = "Capabilities of programs that steal credentials."

[dependencies]
core = { version = "^1.0" }
```

| Field | Meaning |
|---|---|
| `name` | Lowercase letters, digits, and underscores. Rules of other packs refer to this pack's rules by this name. |
| `version` | The version, in semantic versioning. Git tags of releases name it. |
| `schema` | The versions of the fact schema that the rules work with. `capibara schema facts` prints the schema of the installed version. |
| `authors`, `license`, `description` | Who wrote the pack, its license as an SPDX expression, and what it finds. The shared index lists only packs with a license. |
| `dependencies` | The packs whose rules this pack's rules use. A dependency comes from a Git repository with `git`, from a directory next to the pack with `path`, or with neither, from the shared index by its name. `version` limits the versions it may have. |

## How Capibara sees a program

Capibara loads the program, recovers its functions, lifts their code to Ghidra's P-code, and extracts facts. The fact schema lists every predicate, the kind of fact, with the meaning of each argument:

```sh
capibara schema facts
```

Arguments are integers, such as addresses, or strings. These predicates are the ones that rules use most:

| Predicate | Meaning |
|---|---|
| `call_api(Site, Library, Name)` | The instruction at `Site` calls an imported or hidden function. `Library` is in lowercase. |
| `call(Site, Function)` | The instruction at `Site` calls a function of the program. |
| `function(F)`, `function_name(F, Name)` | A function, and its name from a symbol or an export. |
| `in_function(Site, F)`, `in_block(Site, B)`, `block(B, F)` | Where instructions and blocks are. |
| `insn(Site, Mnemonic)`, `operand_number(Site, Index, Number)` | An instruction's mnemonic and its numeric operands. |
| `string(Address, Text, Encoding)` | A string that code refers to. |
| `arg(Site, Index, Value)`, `const(Value, Number)` | The value of an argument of a call, from index 0, and the number that a value always has. A pointer to a string is a constant, so `const(V, A), string(A, Text, _)` finds the string that an argument points to. |
| `flows(A, B)` | Data flows from value `A` to value `B`, possibly through calls. |
| `within(Site, F)` | `Site` is in function `F` or in a function that `F` calls, directly or not. |
| `reaches(A, B)` | Execution can go from instruction `A` to instruction `B`. |

`within`, `flows`, `reaches`, and the other derived predicates of `schema/derived.rules` are computed from the facts, so every rule can use them.

Normalization undoes common obfuscation before rules run: it finds functions that the program looks up by hash or by name at run time, strings that it builds on the stack or decrypts, and branches that always go the same way. The facts that it adds have a source, such as `api_hashing` or `string_decryption`, so a rule can still match them, and the report says which technique hid what the rule found.

## Exploring a sample with queries

Before writing a rule, ask questions about a sample with `capibara query`. A query is the body of a rule's clause, and the answer is a row for each set of values of its variables:

```sh
capibara query sample.exe 'call_api(S, _, Name), prefix(Name, "Reg")'
capibara query sample.exe 'call_api(S, _, "GetProcAddress"), arg(S, 1, V), const(V, A), string(A, Name, _)'
```

Capibara keeps the facts of the files that it analyzed in a cache, so only the first question about a file takes time. A query can also use the rules of the installed packs, through `capability`, and their helper predicates.

## Writing rules

A rule file holds rules and helper predicates. This rule matches functions that look up a function by name at run time:

```
rule host.linking.find_function {
  meta {
    name = "find a function by name at run time"
    scope = function
    attack = ["T1129"]
  }

  match(F) :- call_api(S, _, "GetProcAddress"), in_function(S, F).
}
```

### Names and metadata

The name after `rule` identifies the rule inside its pack. Outside the pack, its full name starts with the pack's name, as in `my_pack.host.linking.find_function`. Group rules with dotted namespaces, such as `host.process` or `anti_analysis.debugger`.

| Key | Meaning |
|---|---|
| `name` | Required. The capability, in a short phrase in lowercase that reports show, such as "create a process on Windows". |
| `scope` | Required. What a match is: `file`, `function`, `block`, or `instruction`. |
| `description` | More about the capability or the rule. |
| `attack`, `mbc` | Identifiers of MITRE ATT&CK techniques and of the Malware Behavior Catalog, such as `["T1055"]`. |
| `authors`, `references`, `examples` | Who wrote the rule, where to read more, and samples it matches, by hash. |
| `namespace`, `status`, `source` | Free text, kept in reports. |
| `lib` | `true` for rules that other rules build on and that reports don't list. |

### Scopes and clauses

A rule's clauses define `match`, whose argument is the location of a match: the instruction, the block, or the function. A rule of the file scope has `match()` without arguments.

A clause is a head, `:-`, and conditions separated by commas, and holds when all of its conditions do. A rule with several clauses matches where any of them does, so alternatives are separate clauses.

Variables start with an uppercase letter, and `_` matches anything. Numbers are decimal or hexadecimal, as in `0x40`, and strings are in double quotes, with backslash escapes. Comments start with `#`.

### Conditions

| Condition | Meaning |
|---|---|
| `predicate(X, ...)` | A fact of the schema, a derived predicate, or a helper predicate holds. |
| `not predicate(X, ...)` | It doesn't hold. Its variables must appear in other conditions. |
| `X = Y`, `X != Y`, `X < Y`, and so on | A comparison. Integers compare by value, and strings by text. |
| `prefix(Text, "Reg")`, `suffix`, `contains`, `iequal` | A test on a string: that it starts with, ends with, or contains another, or equals it, ignoring case. |
| `regex(Text, "^CreateProcess[AW]$")` | The string matches a regular expression of the Rust `regex` crate, which runs in linear time. |
| `count(S; conditions) >= 3` | The number of distinct values of `S` for which the conditions hold, compared with a number. |
| `capability(rule.name, X)` | Another rule matches at `X`. |
| `predicate(X, ...) from original` | The fact comes from one of the named sources, such as `original` for facts from before normalization. |

### Data flow

Rules that follow values match the behavior itself, not names that happen to be in the same function. This rule matches the call that looks up a timing function, which code that checks for a debugger by timing itself does, by following the name that `GetProcAddress` receives:

```
# Functions that programs use to measure time.
timer("GetTickCount").
timer("GetTickCount64").
timer("QueryPerformanceCounter").

rule anti_analysis.find_timer {
  meta {
    name = "find a timing function at run time"
    scope = instruction
    attack = ["T1622"]
  }

  match(S) :-
    call_api(S, _, "GetProcAddress"),
    arg(S, 1, Name),
    const(Name, Address),
    string(Address, Function, _),
    timer(Function).
}
```

`timer` is a helper predicate: clauses outside rules define predicates that the pack's rules can use. Here its clauses are facts, which work as a table. Helper predicates belong to their pack, so other packs can't see them, and two packs can use the same names.

### Building on other rules

`capability` uses the matches of another rule, so that a rule can combine smaller ones. This rule matches functions that look up a timing function and then call one:

```
rule anti_analysis.time_itself {
  meta {
    name = "find a timing function at run time and call it"
    scope = function
    attack = ["T1622"]
  }

  match(F) :-
    capability(anti_analysis.find_timer, Find),
    in_function(Find, F),
    call_api(Call, _, Name),
    timer(Name),
    in_function(Call, F).
}
```

A name without a pack's name refers to a rule of the same pack. To use a rule of another pack, give its full name, such as `core.host.process.create`, and add the pack to the dependencies. The call through the pointer that `GetProcAddress` returns has no import; normalization finds the function it calls, and the fact that it adds has the source `runtime_imports`, so `call_api(Call, _, Name) from original` would leave it out.

### Counts and negation

```
rule data.many_xors {
  meta {
    name = "use exclusive or many times"
    scope = function
  }

  match(F) :-
    function(F),
    count(S; in_function(S, F), insn(S, "xor")) >= 3,
    not thunk(F).
}
```

### Good rules

- Describe a behavior, not a sample. A rule that matches one sample's strings finds that sample and nothing else.
- Prefer data flow to presence. `arg(S, 3, P), const(P, 0x40)` is the protection argument of the call; `operand_number(_, _, 0x40)` is any 0x40 in the function.
- Use the smallest scope that holds the behavior. An instruction or block rule says where the behavior is, and a function rule only that it is somewhere in the function.
- Give each rule ATT&CK or MBC identifiers where they apply, so that reports can be read in their terms.
- Keep conditions connected. Conditions that share no variable match every combination of their facts, which is slow, and `pack lint` warns about them.

## Checking rules

```sh
capibara pack lint my_pack
```

`pack lint` compiles the pack with the packs it depends on, and reports errors, such as unknown predicates, arguments of the wrong type, and variables that no condition binds, and warnings for rules that may not do what you meant. It also proves redundancy:

- A rule that matches exactly where another rule matches.
- A clause that another clause of the same rule covers.
- A condition that the other conditions of its clause imply, such as `N > 3` next to `N > 5`.
- A clause that can never match, such as one where `N = 1` and `N = 2`.

`--subsumed` also notes rules that match only where another rule matches, unless they build on it, and `--installed` compares the pack with the installed packs, to find rules that they already have. The check proves what it reports, so every finding is real, but it compares recursive predicates only by name, so it can miss some.

## Testing rules

Tests run the rules against snapshots: text files of the facts of a sample. Tests of malware detection then need no malware, so the snapshots can be shared where the samples can't. Make a snapshot with `capibara extract`:

```sh
capibara extract --pack my_pack sample.exe -o my_pack/tests/snapshots/sample.cfacts
```

Then add a test to `tests/tests.toml`:

```toml
[[test]]
snapshot = "snapshots/sample.cfacts"
sha256 = "the SHA-256 hash of sample.exe, from the header of the snapshot"
expect = ["my_pack.host.linking.find_function"]
expect_not = ["my_pack.anti_analysis.time_itself"]
```

```sh
capibara pack test my_pack
```

A test fails when a rule of `expect` doesn't match, a rule of `expect_not` does, or a name has no rule. The `sha256` field lets anyone who has the sample make the snapshot again when a new version of the schema changes the facts.

To see why a rule matched, or why it didn't, use `capibara explain`, which prints the clause and the facts behind each match:

```sh
capibara explain --pack my_pack sample.exe my_pack.anti_analysis.find_timer
```

## Publishing a pack

A pack is published as a Git repository whose tags name its versions, such as `v0.1.0` or `0.1.0`. The version in `pack.toml` must match the tag. Others install it by URL, with an optional version requirement:

```sh
capibara pack add https://github.com/you/my_pack@^0.1
```

### Signing a release

A signature lets users check that a pack's files are the ones that its author released. Capibara uses SSH signatures, made with the Ed25519 key that you already use for Git, or a new one from `ssh-keygen -t ed25519`. After the last change before a release, sign the pack and commit the signature with the release:

```sh
capibara pack sign my_pack --key ~/.ssh/id_ed25519
git add my_pack/pack.sig && git commit -m "Sign 0.1.0." && git tag v0.1.0
```

The signature covers the hash of every file of the pack, so a change after signing breaks it; sign again after any change. Users trust your key for your pack with `capibara pack trust my_pack KEY`, where KEY is your public key or a file of keys, such as the one that `https://github.com/NAME.keys` serves. Once a signed version is installed, Capibara refuses a later version that a key they don't trust signed, or that isn't signed.

### Adding the pack to the index

The shared index, [github.com/namberino/capibara-index](https://github.com/namberino/capibara-index), lists packs so that people can find them with `capibara index search` and install them by name. To add a pack, open a pull request that adds a file for it, with the pack's repository and the keys that sign it. The index's README lists the requirements, and its checks install the pack, lint it, and run its tests. [examples/index](../examples/index) holds the contents of the index, for anyone who wants an index of their own; `index` in `config.toml` of Capibara's directory names the index to use.

## Writing plugins

Some knowledge can't be written as rules, such as how one malware family encodes its configuration. A pack can ship plugins for it: WebAssembly modules that Capibara runs on each file before the rules. A plugin reads the file's memory image, asks queries in the rule language, runs functions of the file in Capibara's interpreter, and adds facts of predicates that the pack declares:

```toml
[[plugin]]
name = "decode_calls"
file = "plugins/decoder.wasm"

[[plugin.fact]]
name = "decoded_string"
arguments = ["site: int", "text: string"]
description = "The call at site turns data of the file into the readable text."
```

The pack's rules use `decoded_string` like any other predicate. Outside the pack, in the fact database and in snapshots, its name has the pack's name in front, as in `decoder.decoded_string`, and snapshots that `capibara extract --pack` makes include the plugin's facts, so that the pack's tests run without the plugin's samples.

Plugins run in a sandbox, with no access to the file system, the network, or the clock, and within limits of instructions, memory, facts, queries, and emulated instructions. A plugin that fails or runs out adds no facts, and the report lists the failure. Write plugins in Rust with the crate in [examples/plugins/sdk](../examples/plugins/sdk), or in any language that compiles to WebAssembly, with the interface that the crate `capibara-plugins` documents. [examples/plugins/decoder](../examples/plugins/decoder) is a plugin that decrypts strings by running the program's own decryption routine on them, with a pack whose rules match the strings it finds.

## Importing capa rules

`capibara pack import-capa` translates a checkout of capa's rules into a pack, and lists the rules that it can't translate, with the reason:

```sh
git clone https://github.com/mandiant/capa-rules
capibara pack import-capa capa-rules capa-pack
```

Of the 1,056 rules in capa's repository, 961 translate. Most of the others need .NET features, which Capibara doesn't extract yet. COM classes and interfaces become the text and bytes of their GUIDs, as in capa, from a table of the names that capa's rules use; `--com` reads the whole COM database from a checkout of capa's source. capa's `call` blocks, which capa matches only in dynamic analysis, become the arguments that Capibara's data flow finds at a call. Translated rules are a good starting point for rules of your own, which `pack lint --installed` can compare with them.
