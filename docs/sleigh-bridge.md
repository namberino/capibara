# The Sleigh bridge

This document describes how Capibara lifts machine code with Ghidra's Sleigh library: how it builds the library, how Rust calls it, and how tests and fuzzing check the decoding. The design document, [design.md](design.md), gives the reasons for the overall approach.

## Summary

- Capibara builds Ghidra 12.2's C++ Sleigh library with the `lifting-bits/sleigh` CMake project, from sources vendored under `third_party/`. The build never touches the network.
- The x86, x86-64, and ARM64 specifications are compiled at build time and embedded in the executable. They load from memory, so nothing is written to disk at run time.
- A small C++ shim and a `cxx` bridge expose lifting and disassembly to Rust. The shim catches every exception and never calls back into Rust.
- The shim reuses Sleigh's instruction cache when stale entries can't be reached, which makes lifting one instruction per call about 45 times faster than discarding the cache on every call.
- A differential harness compares Sleigh with the iced-x86 decoder on real code and on generated instructions. On 579 million instructions of real code, the decoders disagree on about 0.01%, and every class of disagreement has a written cause.
- Fuzzing runs the loader, the bridge, and code recovery on generated inputs. The two problems it found in the loader and the bridge, an integer overflow in the PE loader and an out-of-bounds read in Sleigh that made over-long instructions decode differently from run to run, are fixed or avoided, and both inputs are regression tests.
- The differential harness found several Sleigh specification bugs that change p-code semantics. They are listed in [Specification bugs](#specification-bugs) and are candidates for reports to Ghidra.

## Building Sleigh

The `capibara-sleigh` build script does four things:

1. It configures the vendored `lifting-bits/sleigh` CMake project. `FETCHCONTENT_SOURCE_DIR_GHIDRASOURCE` points at `third_party/ghidra`, and `FETCHCONTENT_FULLY_DISCONNECTED` makes CMake fail instead of downloading. Only the library and the Sleigh compiler are built.
2. It compiles `x86.slaspec`, `x86-64.slaspec`, and `AARCH64.slaspec` with the Sleigh compiler from the same build.
3. It reads the language definitions (`x86.ldefs`, `AARCH64.ldefs`) and processor specifications (`x86.pspec`, `x86-64.pspec`, `AARCH64.pspec`) and generates a Rust table with the program counter, the default context values, and the compiled specification bytes.
4. It compiles the C++ shim and the `cxx` bridge, and links everything with the zlib that `libz-sys` builds.

CMake doesn't apply patches to a source directory given through `FETCHCONTENT_SOURCE_DIR_GHIDRASOURCE`, so `scripts/vendor-sleigh.sh` applies the ten stable patches from `lifting-bits/sleigh` before it copies the Ghidra sources. See [third_party/README.md](../third_party/README.md).

A clean debug build of `capibara-sleigh` takes about 33 seconds on a 10-core machine. A traced clean build made no network connections.

## Embedded specifications

Ghidra's library has no public function that loads a specification from memory. Its `Sleigh::initialize` reads a file path from a document, but it calls the protected `SleighBase::decode` to do the work. The shim subclasses `Sleigh`, feeds the embedded bytes to `decode` through an input stream, and then calls `initialize` with an empty document, which only creates the caches. Loading the x86-64 specification takes about 50 milliseconds.

The compressed specifications add about 1.4 MB to the executable. The release `capibara` binary is about 66 MB, or 55 MB without its symbols. Most of that is compiled code, including Z3 and the WebAssembly runtime, which are linked statically.

## The bridge

The Rust API is in `capibara_sleigh`:

```rust
let language = Language::by_id(Language::X86_64).unwrap();
let mut sleigh = Sleigh::new(language)?;
let lifted = sleigh.lift(0x1000, &bytes, 16);
let asm = sleigh.disassemble(0x1000, &bytes)?;
```

`Sleigh` implements the `Lifter` trait from `capibara-ir`, so the rest of Capibara doesn't depend on Sleigh. A `Language` carries a compiled specification together with its default context values, program counter, and instruction length limit.

### Lift results

`lift` returns the instructions it lifted and the reason it stopped:

| Stop reason | Meaning |
|---|---|
| `EndOfBytes` | The call used every byte. This takes precedence over the limit. |
| `Limit` | The call lifted the maximum number of instructions. |
| `ControlFlow` | The last instruction contains a branch, call, or return whose target is outside the instruction. Branches between p-code operations of one instruction don't count. |
| `Error` | The next instruction couldn't be lifted. The error has an address and a kind. |

Error kinds are `InvalidInstruction`, `Truncated` (the instruction runs past the bytes), `AddressOutOfRange`, `Misaligned`, and `Internal`. An instruction that decodes but has no p-code in its specification is returned with `unimplemented` set and no operations. The x86 specifications have no such instructions.

REP-prefixed string instructions branch to their own address and to the next instruction, so they end a lift call with `ControlFlow`. Code recovery handles these targets.

### P-code conventions

- Operation codes match Ghidra's numbering. A test checks every name against Ghidra's C++ table.
- In Ghidra's C++ code, the first input of `LOAD` and `STORE` holds a pointer to the address space. The shim replaces it with the space's index.
- The first input of `CALLOTHER` is an index into the language's user-defined operations. The x86 specification defines 1617 of them and the x86-64 specification 1711.
- The text format follows Ghidra's p-code listings, with register names, `LOAD ram(RSP)`, `CALLOTHER "cpuid", EAX`, and relative branch indexes such as `CBRANCH +3, $U7ca00:1`.

### Instructions without semantics

Some instructions appear as `CALLOTHER` operations, as the test corpus and system binaries show:

- `cpuid` becomes a chain of `CALLOTHER` operations, one for each leaf that the specification models, such as `cpuid_basic_info` and `cpuid_Version_info`, followed by loads from the returned buffer.
- `rdtsc`, `syscall`, `int3` (as `swi`), and `ud2` (as `invalidInstructionException`) are `CALLOTHER` operations.
- AES-NI (`aesenc`, `aesenclast`), SHA (`sha256rnds2`, `sha256msg1`), and `crc32` are `CALLOTHER` operations.
- Many SIMD operations are `CALLOTHER` operations, such as `pshufb`, `vpshufb_avx2`, and `vpaddd_avx512f`.
- Locked instructions are wrapped in `CALLOTHER "LOCK"` and `CALLOTHER "UNLOCK"`.
- `popcnt`, `pdep`, `pext`, and `pclmulqdq` have full p-code.

These names are stable within a specification version, so facts name them, as in `callother(Site, "cpuid")`.

### Instruction length limit

x86 processors reject instructions longer than 15 bytes, but Sleigh's x86 specification accepts any number of prefixes. Sleigh copies 16 bytes of each instruction into a buffer, and `ParserContext::getInstructionBytes` checks only where a field starts against that buffer, not where it ends. A field that starts near the end of the buffer reads past it, into other members of the parser object. The fuzzer found an 18-byte instruction whose displacement changed from run to run because of this.

The shim therefore rejects any instruction longer than the language's limit, which is 15 bytes for x86 and 4 for ARM64, and never accepts more than the 16 bytes that Sleigh buffers.

### Caching

Sleigh caches decoded instructions by address. Without care, a call could return the decoding of other bytes that an earlier call passed at the same address. Discarding the caches before every call is correct but costs about 55 microseconds.

The shim instead remembers the last 64 fetches. Sleigh fetches 16 bytes per instruction and keeps at most 8 decoded instructions, so every live cache entry comes from one of these fetches. Before each call, the shim compares the new bytes with every remembered fetch that starts inside the new buffer, and discards the caches only if one differs or a context value changed. Fetches that start outside the buffer can't be reached, because a call decodes only inside its buffer.

| Workload | Time per instruction |
|---|---|
| 40,000 instructions in one call | 1.4 microseconds |
| One instruction per call, caches discarded every call | 60 microseconds |
| One instruction per call, with the fetch check | 1.3 microseconds |

A randomized test lifts and disassembles thousands of byte strings at overlapping addresses and checks every result against a translator whose caches were just discarded. Removing the fetch check makes that test fail. The fuzzer runs the same comparison on every input.

### Threads

Each `Sleigh` owns its translator, load image, and context database. Ghidra's one-time global setup, which registers the names of XML elements and attributes, runs once under `std::call_once`. A `Sleigh` can move between threads but isn't shared. A test lifts the same code on eight threads at once and checks that every result is equal.

## The loader

The loader maps the file for lifting. ELF regions come from `PT_LOAD` segments, because malware often damages section headers and the kernel ignores them. Code sections come from section headers when they point into mapped memory, and from executable segments otherwise. PE regions follow the Windows loader, including its rules for a virtual size of zero and for raw data offsets. Raw code, such as shellcode, loads with `--raw`.

## Test corpus

`testdata/src/features.c` is a benign program that uses many kinds of x86 instructions, including AES-NI, SHA, PCLMUL, CRC32, BMI2, AVX2, x87, `cpuid`, `rdtsc`, locked atomics, string instructions, jump tables, and indirect calls. It also copies patterns that malware uses, such as hashing API names and decoding strings with XOR, so that tests can check Capibara's analyses on code with known behavior. `scripts/build-testdata.sh` builds it as 32-bit and 64-bit ELF and PE files, without a Windows toolchain: PE files are linked with `rust-lld` against import libraries made by `llvm-dlltool`. The repository doesn't contain the built files.

## Differential testing

The `capibara-difftest` crate compares Sleigh with iced-x86, a widely used x86 decoder written in Rust. For each instruction it checks, in order, whether each decoder accepts the bytes, the length, the mnemonic, the registers that iced-x86 prints, and the target of relative branches. The first check that fails names the class of the disagreement, together with the mode and the mnemonic.

The comparison uses the mnemonics that iced-x86 prints, which include pseudo-op names such as `PCLMULLQLQDQ` that Sleigh also uses. It treats names that differ only by convention as equal, such as `JZ` and `JE`, `LOOPZ` and `LOOPE`, and `CALL FAR` and `CALLF`.

### Finding causes

For each disagreement, the harness looks for its cause by changing the instruction in specific ways and comparing again. Each change comes with a condition that keeps the result honest. For example, a removed prefix counts as ignored by the processor only if iced-x86 decodes the same instruction without it, and a changed VEX field counts only if the decoders then agree on the same mnemonic. When a change makes the decoders agree, the class gets a tag that names the cause:

| Tag | Change that made the decoders agree |
|---|---|
| `multi_rex`, `rex_misplaced`, `dup_prefix`, `mixed_rep`, `multi_segment`, `mandatory_66` | Rewriting the prefixes into the ones a processor acts on. |
| `ignored_<prefix>` | Removing one prefix that the processor ignores. |
| `invalid_with_<prefix>` | Removing a prefix that makes the instruction invalid and that Sleigh ignores. |
| `vex_field`, `evex_field` | Changing up to three VEX or EVEX fields. |
| `modrm_mod` | Setting the mod field of the ModRM byte to 11. |
| `obsolete`, `amd`, `lax` | Decoding with iced-x86's options for old processors, AMD processors, or no validity checks. |
| `not_in_64bit` | Decoding the bytes in 32-bit mode. |
| `r12_index` | Replacing R12D with R13D as a scaled index. |

Classes without a tag have causes that the harness can't test automatically. Their causes come from reading the examples and Sleigh's specification files.

`crates/capibara-difftest/known-differences.toml` explains every class seen, with the reason in plain words. The tests fail on any class that the file doesn't explain, so new disagreements can't go unnoticed when the vendored sources change.

### Results

| Code | Files | Instructions compared | Disagreements | Rate |
|---|---|---|---|---|
| Test corpus in `testdata/bin` | 7 | 3,954 | 0 | 0% |
| ELF executables in `/usr/bin` on Ubuntu | 1,738 | 390,122,335 | 27,039 | 0.0069% |
| ELF libraries in `/usr/lib/x86_64-linux-gnu`, each counted once | 1,056 | 182,200,160 | 32,091 | 0.0176% |
| PE files: Python 3.13.1 for 32-bit and 64-bit Windows, and one PE file that ships with Nmap | 60 | 6,485,246 | 1,365 | 0.0210% |
| All real code | 2,854 | 578,807,741 | 60,495 | 0.0105% |
| Generated instructions, 200,000 in each mode | None | 400,000 | 14,500 | 3.6% |

Of the generated instructions, 189,689 were rejected by both decoders, which counts as agreement. Every class of disagreement in this table, 2,771 from generated instructions and several hundred from real code, has an entry in `known-differences.toml`. The `/usr/bin` run skipped 552 files that aren't PE or ELF files, such as scripts.

The generated instructions come from a generator that picks prefixes, opcode maps, and opcodes, so that it reaches the VEX, EVEX, and three-byte maps often. Most of the disagreements there come from prefix combinations and field values that compilers never emit.

On real code, most disagreements are on bytes that aren't instructions: linear sweep also decodes data inside code sections, such as jump tables and padding. The rest are encodings that compilers rarely emit.

### Specification bugs

These disagreements are bugs in Ghidra's x86 specification that change what the p-code computes or how long an instruction is. They matter for Capibara because anti-disassembly code can use them to make Sleigh-based tools see different code than the processor runs. Each is a candidate for a report to Ghidra.

| Bug | Effect |
|---|---|
| The memory forms of `INC` in `lockable.sinc` don't check the reg field. | `FE /2` to `FE /7` and `FF /7` decode as `INC` instead of being invalid. |
| `90` with a REX prefix whose R or X bit is set decodes as `XCHG EAX,EAX`. | The p-code clears the upper half of RAX, where processors run a `NOP`. |
| `MOVDQ2Q` swaps the reg and r/m fields. | The p-code writes the wrong MMX register. |
| With an address-size prefix in 64-bit mode, R12D as a scaled index is dropped. | The p-code computes the wrong address. |
| With an address-size prefix in 64-bit mode, REX is ignored for some instructions. | `MOV BPL, imm8` becomes `MOV CH, imm8`, and `PEXTRQ` becomes `PEXTRD`. |
| `RDSSPQ` ignores REX.B. | The p-code writes RDX instead of R10. |
| `GF2P8MULB` and `VGF2P8MULB` read an immediate byte they don't have. | The instructions that follow are decoded from the wrong offset. |
| `VGETMANTSD` with suppressed exceptions, and the register form of `VRNDSCALESS`, read no immediate byte. | The instructions that follow are decoded from the wrong offset. Compilers emit `VRNDSCALESS` for rounding with AVX-512. |
| AVX-512 gathers, such as `VGATHERDPS`, use the general-purpose register that the index field names instead of the vector register. | The p-code loads one element from one wrong address. |
| The EVEX forms of `VPBROADCASTB`, `W`, `D`, and `Q` with a general-purpose source call a user operation with no inputs. | The value from the source register disappears from data flow. |
| A far `JMP` with an immediate pointer is accepted in 64-bit mode, and `MOV` to CS is accepted. | Sleigh decodes instructions that processors reject. |
| `ParserContext::getInstructionBytes` checks only the start of a field against its buffer. | Over-long instructions decode differently from run to run. The shim's length limit avoids this. |

The specifications also have gaps in coverage:

- The 32-bit specification has no FMA3 or SGX instructions, because Ghidra includes those files only in the 64-bit specification, and it doesn't decode `CLFLUSHOPT`.
- Sleigh has no AMD XOP or FMA4 instructions. The OpenSSL library in the measured PE files has XOP code.
- Sleigh has no VEX forms of AVX-VNNI or AVX-IFMA, no 256-bit VEX form of VPCLMULQDQ, and no Key Locker, SM3, SM4, or SHA512 instructions.

## Fuzzing

The `fuzz/` directory has three libFuzzer targets in the `cargo-fuzz` layout. `scripts/fuzz.sh` builds and runs them with the nightly toolchain, without needing `cargo-fuzz` installed. When the build script sees the fuzzing configuration, it compiles the Sleigh C++ code with clang, coverage instrumentation, and AddressSanitizer, so the fuzzer sees coverage inside Sleigh.

- `load` loads each input as a file and checks the loader's invariants.
- `lift` lifts and disassembles each input with two translators, one that keeps its caches and one that discards them, and checks that the results are equal and satisfy the `Lifter` contract.
- `recover` recovers functions from each input as raw code; [core-pipeline.md](core-pipeline.md#code-recovery) describes what it checks.

| Target | Run | Result |
|---|---|---|
| `load` | First minute | Found an overflow: a PE header region at an image base near the top of the address space. Fixed. |
| `load` | 5 minutes, 11 million inputs | No failures. |
| `load` | 20 minutes, 24 million inputs | No failures. |
| `lift` | First minute | Found the over-long instruction read in Sleigh. Worked around with the length limit. |
| `lift` | 10 minutes, 440,000 inputs | No failures. |
| `lift` | 20 minutes, 461,000 inputs | No failures. |

Both crashing inputs are regression tests in `crates/capibara-loader/tests/regressions` and `crates/capibara-sleigh/tests/regressions`.
