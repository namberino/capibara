# Interfaces

This document describes Capibara's interfaces: the library crate that every interface shares, the command line, the fact cache, ad hoc queries, the fact and report schemas, and the server for the Model Context Protocol (MCP). The design document, [design.md](design.md), gives the reasons for the overall approach.

## Summary

- The analysis pipeline is a library crate named `capibara`. The command and the MCP server call the same functions, so they analyze files the same way.
- The command writes text for people and JSON for scripts. Text has colors that always mean the same thing, and names from an analyzed file can't control the terminal. `capibara help` explains the commands, the report, and each metric.
- The fact cache keeps the facts of analyzed files on disk, keyed by everything that can change them. For python3, a query that extracts its 4.7 million facts takes 40 seconds, and the next query, which reads them from the cache, takes about 2.
- `capibara query` answers a query in the rule language about a file: `capibara query sample.exe 'call_api(S, _, "VirtualAlloc"), arg(S, 3, P), const(P, 0x40)'` prints each site where the program asks for memory that can be written and executed.
- The fact schema and the report schema are at version 1.1. The report has a published JSON Schema, and the schemas of query results and explanations are published next to it. `capibara schema` prints them.
- `capibara mcp` serves six tools over MCP to language-model agents: analyze, query, explain, and listings of functions, rules, and the fact schema. It serves clients of protocol revision 2026-07-28 and of the older revisions, back to 2024-11-05, and adds no dependencies and no language-model code.
- A Python script that uses only the standard library runs Capibara and reads its report by the published schema, and a test runs it.

## Architecture

The command and the MCP server are thin layers over the library, which runs the analysis pipeline and reads and writes the fact cache.

```mermaid
flowchart TD
    cli["capibara command (capibara-cli)"] --> library["Library (capibara)"]
    mcp["MCP server (capibara-mcp)"] --> library
    scripts["Scripts"] -->|"JSON by the published schemas"| cli
    agent["Language-model agent"] -->|"JSON-RPC on standard input and output"| mcp
    library --> pipeline["Loading, recovery, extraction, normalization, and metrics"]
    library --> rules["Rules, queries, and explanations"]
    library -->|"reads and writes"| cache[("Fact cache")]
```

## The library crate

The `capibara` crate offers the steps of an analysis as functions:

| Function | What it does |
|---|---|
| `analyze` | Loads a file or raw code, recovers its code, extracts facts, and runs what the profile runs after that: normalization and the formal metrics. |
| `build_report` | Runs the rules, decides the verdict of each match, and gathers the metrics into a report. |
| `load_facts` | Returns the facts of a file from the cache, or analyzes the file and stores its facts. |
| `compile_query` and `run_query` | Compile a query with the rules of the packs and answer it from facts. |
| `explain_rule` | Explains the matches of a rule as data, which the command writes as text or JSON. |
| `RuleSet::load` | Loads the installed packs and the packs in given directories, and compiles their rules. |
| `fact_schema_json` and `report_json_schema` | Return the published schemas. |

The library never writes to standard output, which the MCP server uses for its messages. Warnings go to the caller as values.

## The command line

The command writes two kinds of output. Text is for people, and its layout can change between versions. JSON, which `analyze`, `explain`, and `query` write with `--json`, is for scripts and follows the published schemas.

### Text

Every command writes its text through one module, `style.rs` in `capibara-cli`, which gives each piece of text a role instead of a color. A role has the same color in every command:

| Color | Meaning |
|---|---|
| Green | A confirmed match, or a check that passed. |
| Yellow | A possible match, or a warning. |
| Red | An error, or a check that failed. |
| Magenta | What obfuscation hid, and signs of obfuscation or packing. |
| Blue | An address in the program. |
| Cyan | The name of a rule, a command, or other text to type. |
| Dim | Zeros, unreachable matches, and details. |

The words always say the same as the colors, so text without colors loses nothing, and a test checks that removing the colors from a report gives the report without colors. The module uses only the basic colors, which follow the theme of the terminal.

Where the output goes decides its form:

- On a terminal, text has colors, and the rows of a query line up in columns.
- In a pipe or a file, text has no colors, and tabs separate the values of a query, so that tools such as `cut` can split them.

Each paragraph and each item is one line, however long, in both. The terminal breaks long lines where they fit, also after its size changes, copied text has no line breaks of its own, and tools such as `grep` find an item whole.

`--color always` and `--color never` override the choice of colors, and so do the environment variables `NO_COLOR` and `CLICOLOR_FORCE`, in that order. JSON never has colors. When the reader of a pipe stops early, as `head` does, the command ends without an error.

### Names from analyzed files

An analyzed file chooses the names of its functions and sections, and its strings. A hostile file could give a function a name with escape sequences that hide lines of the report, or with characters that reverse the text after them, so that the terminal shows something other than what Capibara wrote. Every role therefore writes control characters and invisible characters as escapes, such as `\u{1b}`. The same goes for errors, warnings, and the descriptions of packs in the shared index.

### Help

`capibara help` lists every command, in groups by their purpose, and the topics. A topic explains one part of Capibara, such as the report, the verdicts, or the query language, or one metric. Tests keep the help correct: they parse every example command, compile every example query, look up every field of the report that a metric names in the JSON Schema, and check that every command is in the list.

Only the help tells users about commands. Reports, errors, and warnings say what Capibara found or what went wrong, and never which command to run next, and a test checks this. When `explain` gets a name that no rule has, the error lists the rules whose names contain it.

### Exit statuses

| Status | Meaning |
|---|---|
| 0 | The command did what it was asked to. Finding nothing isn't an error. |
| 1 | The command failed, or a check of `pack lint`, `pack test`, `pack verify`, or `index check` did. |
| 2 | The command line has a mistake. |

## The fact cache

The cache keeps fact databases as fact snapshots, the text format that rule packs already use for their tests. A snapshot's metadata records the key of its entry, and an entry is used only if its metadata matches the key in full, so stale facts are never reused. The key has the following parts:

- The SHA-256 hash of the file.
- The Capibara version and an identifier of the build: the size and modification time of the running program. A rebuilt program never reuses the facts of an older build.
- The version of the fact schema.
- The profile, because normalization and the formal metrics add facts.
- The options for raw code: architecture, base address, and operating system.
- A digest of the library signatures that the packs ship, because signatures decide which functions the facts call library functions.

Entries are written to a temporary file and renamed, so a reader never sees half an entry, and an entry that can't be read is removed. The cache is in `CAPIBARA_CACHE` or the system's directory for caches, such as `~/.cache/capibara`. It holds at most 1,024 MB unless `CAPIBARA_CACHE_MB` says otherwise, and when it is full, the entries used least recently go first. `CAPIBARA_CACHE_MB=0` turns it off. When the cache stores the facts of a file, it removes the entries for the file from other builds of the same version, which no build of this version can use. Without that rule, every rebuild would leave a copy of every file's facts, 143 MB for python3.

`analyze`, `extract`, `explain`, and `query` use the cache, and `--no-cache` turns it off for one command. `capibara cache list` lists the entries, and `capibara cache clear` removes them.

The cache stores text snapshots, not a binary format. The following table shows what that costs on python3, the largest file measured.

| Measurement | Value |
|---|---|
| Facts | 4,670,786 |
| Size of the snapshot | 143 MB |
| Time of a query that extracts the facts | 40 s |
| Time of a query that reads them from the cache | 2.2 s |

Reading is fast enough that a binary format would mainly save disk space. The size limit bounds the space, so the cache keeps the format of snapshots, which people can read.

## Queries

A query is the body of a clause in the rule language: literals separated by commas. It can use everything that a rule can use: the predicates of the fact schema, the derived predicates such as `within` and `flows`, the built-in string tests, negation, comparisons, counts, atoms restricted to sources with `from`, and the matches of rules through `capability`. It can also use the helper predicates of the packs, when only one pack defines the name.

The compiler turns a query into one more clause, whose head lists the query's variables in the order they first appear, and checks it with the rules of the packs, so a query gets the same error messages as a rule. The compiled program keeps only the clauses that the query needs. Each row of the results is a distinct set of values of the variables, and the rows are sorted. A query without variables answers yes or no.

```
$ capibara query obfuscated-pe-x86_64.exe \
    'call_api(S, Library, Name) from api_hashing, in_function(S, F), function_name(F, Function)'
S            Library         Name                 F            Function
0x14000141d  "kernel32.dll"  "VirtualAlloc"       0x1400013f0  "allocate_executable"
0x140001437  "kernel32.dll"  "IsDebuggerPresent"  0x140001420  "debugger_present"
0x1400014e9  "kernel32.dll"  "CreateProcessA"     0x140001440  "run_payload"
0x140001538  "kernel32.dll"  "LoadLibraryA"       0x140001500  "persist"
4 rows
```

The text form writes values as the rule language does. The columns line up on a terminal, and elsewhere tabs separate the values. The count goes to standard error. With `--json`, the results have the columns with their types, the rows, the total before `--limit`, and whether evaluation ran out of its budget. Integers are hexadecimal strings, as in the report, because JSON numbers lose precision above 2^53.

`--profile` chooses whose facts to query: `fast` has only the facts from before normalization, and `default` and `deep` add those that normalization finds within their limits. `explain` and `extract` keep `--no-normalize`, which means the fast profile.

## Schemas

### Fact schema 1.1

Adding a predicate, a source, or a value of an argument that names a kind, such as a new kind of edge, is a minor change. Changing the meaning or the arguments of a predicate, or removing one, is a major change. Extraction that finds more or fewer facts of a predicate doesn't change the version. The starter pack needs schema `^1.0`.

`capibara schema facts` prints the schema: its sources, its predicates with their arguments and types, and the derived predicates with the comments that describe them in `schema/derived.rules`. `--json` writes the same as JSON. Agents need this list to write queries, so the MCP server offers it as a tool.

### Report schema 1.1

`schema/report.schema.json` is a JSON Schema, of the 2020-12 draft, that describes every field of the report, and `capibara schema report` prints it. The report is structured so that scripts read it without parsing text:

- The evidence of a capability is a list of facts, each with its depth in the derivation, the clause that derived it, and the normalization pass that found it.
- The inputs of a witness are registers, bytes of memory, and free values, each with fields of its own: a byte of memory has its address and the number of calls that the path skipped before it read the byte.
- Explanations and query results write every integer in hexadecimal, as the report does.

A minor version of the report may add fields, and values to lists that the schema describes as open, such as formats, architectures, and kinds of packing signs. The schema lists closed sets of values, such as verdicts and scopes, as enumerations, and describes open ones in words, so that a reader that validates with schema 1.0 accepts reports of version 1.1. Readers should ignore fields that they don't know.

A test validates the reports of seven files with the fast and default profiles, of shellcode, and of a file analyzed without packs. Its validator implements the parts of JSON Schema that the schema uses, and it is stricter than the schema: an object may not have a property that the schema doesn't describe, so every field of the report is documented. The test also checks that the reports give every property a value, except two that need a .NET assembly or a pack with signatures, and another test checks that the validator finds five kinds of planted errors. The `jsonschema` package for Python, version 4.19.2, validated the same reports during development.

### Query and explanation schemas

`schema/query.schema.json` and `schema/explanation.schema.json` describe what `query --json` and `explain --json` write, which are also the results of the MCP tools of the same names. The same test validates real output against them.

## The MCP server

`capibara mcp` reads JSON-RPC messages from standard input and writes answers to standard output, one per line, as the stdio transport of MCP says. Logs go to standard error. The command is a default feature of the command line crate, so a build can leave it out.

### Protocol

Revision 2026-07-28 of MCP removed the `initialize` handshake: a client calls `server/discover`, and every request carries the protocol version and the client's capabilities in its `_meta`. Older revisions open a session with `initialize`. The server serves both. A request with a version in its `_meta` follows revision 2026-07-28, and other requests follow the revision that `initialize` chose, from 2024-11-05 to 2025-11-25. Clients of 2025-06-18 and later get structured results and output schemas, which older revisions don't have.

| Method | Answer |
|---|---|
| `server/discover` | The supported version, the tools capability, instructions, and the server's name and version. |
| `initialize` | The revision that the client asked for if the server supports it, and otherwise 2025-11-25. |
| `tools/list` | The six tools, with their input schemas, and output schemas for query and explain. |
| `tools/call` | The tool's result as JSON, as structured content and as text, or an error result that says what went wrong. |
| `ping` | An empty result, for older clients. |

An unsupported version gets error -32022 with the supported versions, a request without a version before `initialize` gets error -32602, and an unknown tool gets error -32602. Failures of a tool, such as a query with an error or a file that can't be read, are results with `isError` set, so that the agent sees the message and can correct its call. Lines that aren't JSON or UTF-8 get a parse error, and messages that aren't objects, or whose ids aren't strings or numbers, get error -32600. A batch, which revision 2025-03-26 allows, gets an array of answers.

### Tools

| Tool | What it returns |
|---|---|
| `analyze` | The report of a file. |
| `query` | The results of a query, at most 100 rows unless the call asks for more. |
| `explain` | The explanation of a rule's matches, at most 10 unless the call asks for more. |
| `list_functions` | The functions of a file by entry, with their names, library, size, and whether they are thunks or have their address taken, in pages. |
| `list_rules` | The packs and their rules, with what each rule detects and its ATT&CK and MBC identifiers. |
| `fact_schema` | The fact schema, as `capibara schema facts --json` writes it. |

The descriptions of query and fact_schema summarize the query language, so that an agent can write queries without other documentation.

Reports can be long for an agent to read. For gzip, without rules, the JSON report is 120 KB, and 113 KB of it is the list of decided and extremely biased branches. By default, analyze leaves out the lists of individual branches and expressions, which the schema allows, though their totals remain: the report of gzip is then 7.5 KB. Queries of the facts `decided_by`, `branch_bias`, and `mixed_expression` give the same data for the branches that the agent cares about, and `detail` set to `full` returns the whole report.

### Safety and resources

The tools read only regular files under the directories that `--root` names, and the command requires at least one, so that what a client can read never depends on the directory that the server starts in. Without this limit, a client that an attacker controls through a prompt injection could make the server read any file of the user's, such as a private key, and return its strings through a query. The server checks a path as written before anything touches the disk, so that a path outside the directories is never opened and gets the same message whether it exists or not. It then resolves the path's symbolic links and checks it again, refuses FIFOs and devices, which could block it, and reads only the file that it checked.

The server handles one request at a time. It keeps the facts of the two most recent files in memory, so queries after an analysis take 0.1 to 0.5 seconds on python3, and the fact cache keeps the rest. A reader thread reads messages while a tool runs, so a client can cancel a request that waits or runs. A cancelled request gets no answer, though a running analysis still finishes, because the pipeline has no points where it can stop. When a request has a progress token, the server sends a progress notification every five seconds until the tool finishes, so that clients with timeouts know that it is working. A panic in a tool becomes an error result instead of ending the server.

### Using the server

An MCP client starts the server as a command. A typical configuration is the following:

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

The server uses the installed packs unless `--no-installed` says otherwise, and `--pack` adds packs from directories.

## Reading reports from scripts

An external script can run Capibara and parse its report by using only the published schema. [examples/scripts/summarize_report.py](../examples/scripts/summarize_report.py) shows how. It uses only the Python standard library: it runs `capibara analyze --json`, checks that the report's major version is 1, and prints the capabilities, their locations and verdicts, the hidden API references, the decided branches, and the warnings. When the `jsonschema` package is installed, it also validates the report against `schema/report.schema.json`. A test runs the script on a test program that hides its calls and checks its output.
