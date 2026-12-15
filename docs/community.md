# Community

This document describes what milestone M6 added for the people who write and share rules: a guide for rule authors, a check that proves rules redundant, a wider import of capa's rules, signatures for packs, a shared index of packs, and plugins that run in a WebAssembly sandbox. The design document, [design.md](design.md), gives the reasons for the overall approach, and [interfaces.md](interfaces.md) describes what M5 added before.

## Summary

- [rule-authors.md](rule-authors.md) guides rule authors from a first rule to a signed pack in the shared index, and `capibara pack new` starts a pack that already passes its checks.
- `capibara pack lint` proves redundancy with conjunctive query containment: rules that match exactly where other rules match, clauses that other clauses cover, conditions that other conditions imply, and clauses that can never match. On the 961 rules translated from capa's repository, it takes 3.3 seconds and finds 118 redundancies, among them two of capa's rules with identical features.
- The import of capa's rules translates COM classes and interfaces, counts of file characteristics, and capa's `call` blocks, which capa matches only in dynamic analysis, into the arguments that Capibara's data flow finds. 961 of capa's 1,056 rules translate, and of the 95 others, 94 need .NET features.
- Packs are signed with SSH signatures, with the Ed25519 keys that authors use for Git. Installation refuses signatures that don't match a pack's files, and keys that change to ones the user doesn't trust, and can require trusted signatures.
- The shared index is a Git repository with a file for each pack. `capibara index search` finds packs, `capibara pack add NAME` installs them, and the index's checks install, lint, and test each pack that a pull request adds.
- Plugins are WebAssembly modules that read the memory image, ask queries, run functions of the file in the interpreter, and add facts that rules match, in a sandbox of `wasmtime` with limits. An example plugin decrypts all seven encrypted strings of the obfuscated test program by running its own decryption routine.
- The exit criterion is met: an author outside the project can make a pack, test it, sign it, and add it to the index with the guide alone, and others install it by name and run its tests. A test goes through these steps with local repositories. The default index, [github.com/namberino/capibara-index](https://github.com/namberino/capibara-index), still has to be created from [examples/index](../examples/index).

## Architecture

The new parts sit around the rule compiler and the store of installed packs. The plugin runtime is a crate of its own, so that only the library and the command depend on `wasmtime`.

```mermaid
flowchart TD
    lint["pack lint"] --> compiler["Rule compiler"]
    lint --> redundancy["Redundancy check"]
    redundancy --> compiler
    add["pack add, update, verify"] --> store["Store of installed packs"]
    store --> signing["Signatures"]
    store --> index["Copy of the shared index"]
    store -->|"git"| remote[("Pack and index repositories")]
    library["Library (capibara)"] --> plugins["Plugin runtime (capibara-plugins)"]
    plugins --> sandbox["wasmtime sandbox"]
    plugins --> interpreter["Concrete interpreter"]
    plugins --> queries["Queries over the facts"]
```

## The redundancy check

A clause is contained in another when every match of the first is a match of the second. For clauses without recursion, this is decidable: a clause A is contained in a clause B exactly when a homomorphism maps B onto A, that is, when the variables of B can be renamed to terms of A so that the head of B becomes the head of A and every condition of B becomes a condition of A. A rule with several clauses is contained in another when each of its clauses is contained in some clause of the other.

Rules use more than conjunctions of facts, so the check extends the test soundly:

- Helper predicates and rules that a clause uses are unfolded into their clauses, with the heads unified with the atoms that use them, up to 64 clauses for a relation. A relation with more is compared by its clauses instead.
- Equalities are applied before the search, and a clause whose equalities or constant comparisons conflict can never match.
- A negation of B must map to a negation of A with the same or a larger relation, a comparison of B must follow from those of A, such as `N > 5` from `N >= 0x10`, or hold on the constants it maps to, and a string test of B must follow from one of A, such as `prefix(T, "Cre")` from `prefix(T, "Create")`, or hold on a constant.
- A count of B must match a count of A, literal by literal, up to a renaming of its own variables.
- Recursive predicates and the derived predicates of the schema compare by name.

So every redundancy that the check reports is real, but it can miss some. Each test has a budget of 200,000 steps of the search, and a test that runs out finds no containment.

The check compares each rule only with the rules that need the same facts. The signature of a relation is the set of facts, with their constants, that every match needs, and a rule can only be contained in rules whose signatures are subsets of its own. Without `--subsumed`, which asks for rules that match only where another matches, the check compares only rules with equal signatures. With the unfolding of each clause kept for reuse, this cut the time of the check on capa's rules from 216 seconds to 26 in a debug build.

### Results on capa's rules

On the 961 rules translated from capa's repository at commit `ffd03fc`, `pack lint` took 3.3 seconds in a release build, and 5.7 seconds with `--subsumed`, compilation included. It found:

| Finding | Count |
|---|---|
| Rules that match exactly where another rule matches | 6 |
| Clauses of rules that another clause covers | 68 |
| Clauses of helper predicates that another clause covers | 38 |
| Conditions that the other conditions imply | 6 |

Among the duplicate rules, "receive and write data from server to client" in capa's nursery has the same features as "download and write a file". "act as TCP client" differs from "connect TCP socket" only by a .NET alternative, which can't hold in a native program. The rules that name the compilers whose files capa can't analyze, such as AutoIt, duplicate the rules that find those compilers, by design. Most redundant clauses are alternatives that a broader alternative covers, such as an `add` instruction with an offset next to the same offset anywhere in the block. 18 come from call blocks that name only APIs, which translate to the same clauses as the instruction blocks next to them, as in "run as service". With `--subsumed`, the check also noted 102 rules that match only where another matches, such as each packer rule and the rule that lists every packer, and hashing algorithms and the rule for loops.

The check also found three conditions that the importer added needlessly, next to conditions that bind the same variable; the importer no longer adds them.

## The wider capa import

The import now translates:

- **COM classes and interfaces.** capa matches a COM name as the text of its GUID or as the GUID's 16 bytes, with the first three groups little-endian. The importer does the same, from a table of the six names that capa's rules use. `--com` reads capa's whole COM database, 3,682 classes and 25,620 interfaces, from a checkout of capa's source, as text.
- **Counts of file characteristics.** A characteristic of the whole file, such as an embedded PE file, holds at most once, so a count of it at the file scope is a test of whether it holds.
- **Call blocks.** capa matches `call` blocks only in dynamic analysis, against one call to an API and the values it passes. 41 of capa's rules have them, mostly next to a static alternative. A call block now holds at a call site whose arguments, as the data flow finds them, have the numbers of the block or point to strings that match its strings, substrings, and regular expressions.

Of the 1,056 rules, 961 translate, up from 957. The rules that the COM names and the file count made possible are "connect to WMI namespace via WbemLocator", the rule that builds on it, "enumerate devices by category", and "contain an embedded PE file". Of the 95 rules that don't translate, 94 need .NET features, and one matches a function rule inside a basic block, which capa never matches either. The translations of 32 rule files gained call blocks; on the test programs, the translated rules match what they matched before, and a test shows call blocks that match `VirtualAlloc` with `PAGE_EXECUTE_READWRITE`, a string argument, and a regular expression.

## Pack signatures

A pack's digest is a line of text that names its format, followed by a line for each file with its SHA-256 hash and its path, sorted by path. It covers every file except `pack.sig` and `.git` directories, and a pack with a symbolic link or a special file has no digest. `capibara pack sign` signs the digest with `ssh-keygen -Y sign` in the namespace `capibara-pack`, so private keys, passphrases, hardware keys, and `ssh-agent` stay with OpenSSH, and writes the signature to `pack.sig`. Verification uses RustCrypto's `ssh-key` crate, offline, and accepts Ed25519 keys only.

```mermaid
flowchart TD
    fetch["Fetch the pack"] --> digest["Compute the digest"]
    digest --> signed{"pack.sig?"}
    signed -->|"no"| unsigned["Unsigned"]
    signed -->|"yes"| valid{"Matches the files?"}
    valid -->|"no"| refuse["Refuse"]
    valid -->|"yes"| trusted{"Key trusted, the installed version's, or for a first install, listed in the index?"}
    trusted -->|"yes"| accept["Trusted"]
    trusted -->|"no"| untrusted["Untrusted"]
    unsigned --> previous{"Installed version signed, or signatures required?"}
    untrusted --> previous
    previous -->|"yes"| refuse
    previous -->|"no"| install["Install"]
    accept --> install
```

The store's file `trusted-keys` lists the keys that the user trusts, each for a pack name or for every pack, and `capibara pack trust` and `capibara pack distrust` change it. The lock file records the digest and the signer of each installed pack. `capibara pack verify` checks that the files of the installed packs are the ones that were installed and that their signatures match, and with a directory, says who signed a pack and whether the user trusts the key. `config.toml` can ask for trusted signatures for every pack.

## The shared index

The index is a Git repository with `index.toml`, which names the format of the index, and a file in `packs/` for each pack, with its name, description, repository, authors, license, tags, and keys. `capibara index update` replaces the store's copy of the index with a new clone, `capibara index search` lists the packs whose name, description, or tags contain every word, and `capibara pack add NAME@REQUIREMENT` installs a pack from it, and for a pack that isn't installed yet, trusts the keys that its entry lists. Once a signed version is installed, a change to the entry can't change the key that the pack must be signed with, so that whoever controls the index can't replace a signed pack either. Dependencies without `git` or `path` come from the index too.

`capibara index check` validates a checkout of an index: the format, that each file parses without unknown fields, that each name is a pack name and matches its file, that each repository is an `https://` URL, or a `file://` URL for an index of local repositories, and that each key is an Ed25519 key. [examples/index](../examples/index) holds the contents of the default index, with a README for authors and a workflow that checks the index and, for a pull request, installs each pack that it adds or changes from the index, lints it, and runs its tests.

## Plugins

A pack declares its plugins and the facts they add in `pack.toml`, and ships their modules:

```toml
[[plugin]]
name = "decode_calls"
file = "plugins/decoder.wasm"

[[plugin.fact]]
name = "decoded_string"
arguments = ["site: int", "text: string"]
```

The pack's rules use the facts by their names, and the compiler checks the types of their arguments against the declaration. In the fact database, a plugin's facts have the pack's name in front, as in `decoder.decoded_string`, a form that the schema leaves to packs; snapshots accept these names, so that `capibara extract --pack` can include the facts of plugins and pack tests run without them.

### The sandbox

Plugins run with `wasmtime` 51, with only its runtime and its Cranelift compiler, on a thread of their own. A plugin's state in `wasmtime` must outlive the plugin, so it can't borrow the facts and the memory image of the analysis; it sends its requests to the thread that holds them instead, which answers each one. A plugin can import only Capibara's functions, so it has no file system, network, clock, or source of randomness, and the same file and packs always give the same facts. It runs within these limits, which a plugin that reaches them can't exceed:

| Limit | Default |
|---|---|
| Fuel, about one unit for each WebAssembly instruction | 2,000,000,000 |
| Linear memory | 256 MiB |
| Facts | 1,000,000 |
| Messages | 100 |
| Queries, and rows of each | 10,000 and 1,000,000 |
| Calls of the file's functions, and instructions of each | 10,000 and 1,000,000 |
| Memory that Capibara keeps for the plugin: its facts, the rows of its queries, and the results of its calls | 256 MiB |

Work that Capibara does for a plugin costs fuel too: a read or a row by its size, a query by its join steps, and a call by the instructions it emulates. So the fuel bounds the time that a plugin takes, not only the instructions of its own code.

A plugin that traps, runs out of fuel, or returns an error adds no facts, and the report lists the failure. Plugins run after the fact cache stores the facts of analysis, so the cache never holds facts of plugins, and they run without the recovered program, so they add the same facts whether the facts came from analysis or from the cache.

### The interface

A plugin exports its memory and a function `run`, and imports functions from the module `capibara`: `read_memory`, `query`, `query_rows`, `query_row`, `query_free`, `add_fact`, `log`, `scratch`, `call`, `call_result`, `call_read`, and `error`. The documentation of the crate `capibara-plugins` describes each one. Rows of queries and facts are encoded as a tag byte and a value for each column.

`call` runs a function of the file in the concrete interpreter of M3. M6 added calls with arguments to the interpreter: it places integer arguments where the file's default calling convention, from Ghidra's compiler specifications, puts them, writes the plugin's input to a megabyte of scratch memory that the image doesn't map, and returns the function's result and the bytes it wrote. Tests call functions of the test programs with Windows x64, System V x86-64, and 32-bit conventions.

### The SDK and the example

[examples/plugins](../examples/plugins) holds the crate `capibara-plugin`, which wraps the interface for plugins in Rust, and an example plugin, `decoder`, with a pack that ships it. The plugin finds the calls whose arguments the data flow knows, as constants or as addresses on the stack, runs each one with a buffer of scratch memory for each address on the stack, and adds `decoded_string(Site, Text)` for readable text that a call leaves and that the file didn't contain before normalization. Its pack has two rules: one for any decoded string, and one for the decoded name of the Run registry key.

On the obfuscated test programs, the plugin runs the program's own decryption routine and finds all seven strings that it encrypts, such as `Software\Microsoft\Windows\CurrentVersion\Run`, in both the x86-64 and the x86 build. On the `features` program, it finds nothing: its one decoding call passes a size that the data flow doesn't know, and the plugin skips calls with unknown arguments. On the Linux build of the obfuscated program, it finds `/tmp/.capibara` and `/bin/sh`. It doesn't report `libc.so.6`, which the program also decrypts, because the file names the library for the dynamic loader too, and it doesn't see the names of the functions that the program hides, which reach `decrypt` through a parameter of the function that resolves them, so their calls have no constant arguments. The module is 30 KB. CI builds it and runs the pack's lint and tests.

A local test obfuscated the decryption routine of the Linux program in four ways: with control-flow flattening, with virtualization, with encoded arithmetic, and with flattening and encoded arithmetic together. In each variant, every call that the plugin made ran the obfuscated routine to its end in the interpreter. But the plugin decoded nothing, because the obfuscator also moved the initial values of the program's data into code that runs at startup, so the encrypted strings and the key are zero in the file. Running a call after the program's own initialization would decode them, and is follow-up work.

## Exit criterion

The exit criterion is that a rule author outside the project can publish a pack that others install and test without help. The guide covers every step: `capibara pack new`, queries to explore a sample, the rule language, `pack lint`, snapshots and `pack test`, Git tags, `pack sign`, and the pull request to the index. A test of the store publishes signed packs in local Git repositories, lists them in a local index, installs one by name with signatures required, and installs a pack that depends on it by name. The index's workflow installs, lints, and tests each pack that a pull request adds, so that maintainers review packs that work.

## Fixes

- The redundancy check found that the importer added a literal that binds the location of a subscope next to the literal that links the subscope to its scope, which binds it already.
- Installation from a directory followed symbolic links and copied what they pointed to; packs with symbolic links or special files are now refused.
- An independent review of the milestone's code before it was merged found problems that are now fixed:
  - The redundancy check treated a bare name, which the compiler makes a string constant, as matching anything; lost the location 0 of file rules when it unfolded them; and took bounds on a variable to hold when the variable could be a string.
  - The store read a pack's files, and the index's, before it checked them for symbolic links, so a pack could make it read files outside the pack. It now checks first.
  - Keys that the index lists overrode the key that signed the installed version of a pack. They now count only for a pack that isn't installed yet.
  - A Git URL of a dependency could start with `-`, which git reads as an option. URLs that do are refused, and URLs follow `--`.
  - A plugin could make Capibara keep unlimited memory for it, and do unlimited work for little fuel. Memory that Capibara keeps for a plugin is limited, and work that it does costs fuel.
  - A fact of a plugin with the wrong number of arguments in a snapshot could crash the engine; such facts are left out.
  - The loader read rules in `.git` directories, which signatures don't cover; it no longer does.

## Follow-up work

- Create the default index repository from [examples/index](../examples/index).
- A binary release of Capibara, so that the index's workflow doesn't build it from source.
- .NET features, which the remaining 94 untranslated capa rules need.
- Calls of plugins with arguments of other types, such as floating-point values, and with the recovered program, for call models of functions that the interpreter skips.
- Queries of plugins that see the facts that the same plugin added.
- Calls of plugins that run after the program's initialization, for programs that set their data at startup.
