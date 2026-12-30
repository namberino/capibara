//! Obfuscation metrics.
//!
//! This crate computes the classical metrics: well-known, inexpensive
//! measures that serve as a baseline for the metrics that other analyses
//! ground in formal methods. Each value is computed from what code
//! recovery found, so it describes work that Capibara actually did.

mod branches;
mod expressions;
mod linear;

pub use capibara_interp::Outcome;
pub use expressions::{
    BitVector, ExpressionMetrics, Folding, Simplified, SimplifyLimits, Sink, function_expressions,
    is_mixed, operations, rules as simplify_rules, simplify, to_expression,
};

pub use branches::{
    Bias, BiasMethod, BranchLimits, BranchMetrics, Decider, Formal, FormalLimits, ProofSize,
    branch_metrics, fingerprint, formal_metrics, formal_metrics_of, function_branches, sat_solver,
};

use capibara_disasm::{CallTarget, Flow, Function, Program};
use capibara_ir::Dominators;
use capibara_loader::{Arch, Image};
use iced_x86::{Decoder, DecoderOptions};
use serde::{Deserialize, Serialize};

/// The entropy of a section.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SectionEntropy {
    /// The section name.
    pub name: String,
    /// The Shannon entropy of its bytes in the file, in bits per byte.
    pub entropy: f64,
    /// True if the section is executable.
    pub executable: bool,
}

/// The classical metrics of one function.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FunctionMetrics {
    /// The entry address.
    pub entry: u64,
    /// The number of basic blocks.
    pub blocks: usize,
    /// The number of instructions.
    pub instructions: usize,
    /// One more than the number of decisions, over the blocks that the
    /// entry reaches.
    pub cyclomatic_complexity: usize,
    /// The number of loops.
    pub loops: usize,
    /// Indirect jumps, resolved or not.
    pub indirect_jumps: usize,
    /// Indirect jumps whose targets recovery couldn't find.
    pub unresolved_jumps: usize,
    /// Calls through a computed address.
    pub indirect_calls: usize,
    /// The flattening score: the largest share, over the loops of the
    /// function, of the other blocks that are in the loop and jump back to
    /// its header, directly or through a block that only jumps to the
    /// header. After control-flow flattening, every block jumps back to the
    /// dispatcher; in ordinary loops, only a few do. From 0 to 1; 0 for
    /// functions with fewer than four blocks.
    pub flattening: f64,
}

/// The classical metrics of a file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileMetrics {
    /// The entropy of each section.
    pub sections: Vec<SectionEntropy>,
    /// The number of functions.
    pub functions: usize,
    /// The number of instructions.
    pub instructions: usize,
    /// The number of calls, direct and indirect.
    pub calls: usize,
    /// The share of calls through a computed address.
    pub indirect_call_share: f64,
    /// The share of indirect jumps whose targets recovery couldn't find.
    pub unresolved_jump_share: f64,
    /// The number of imports.
    pub imports: usize,
    /// Imports per KiB of code.
    pub imports_per_kib: f64,
    /// The number of instructions that start inside another instruction.
    pub overlapping_instructions: usize,
    /// The number of instructions that Sleigh decodes but iced-x86 decodes
    /// differently or not at all: encodings that compilers don't emit and
    /// that obfuscators use against disassemblers.
    pub decoder_disagreements: usize,
    /// The highest cyclomatic complexity of a function.
    pub max_cyclomatic_complexity: usize,
    /// The highest flattening score of a function with at least eight
    /// blocks.
    pub max_flattening: f64,
}

/// Computes the classical metrics of a function.
pub fn function_metrics(program: &Program, function: &Function) -> FunctionMetrics {
    let (graph, _) = function.graph();
    let dominators = Dominators::new(&graph);
    let loops = capibara_ir::find_loops(&graph, &dominators);
    let reachable = graph.reverse_postorder();
    let mut flattening = 0.0;
    if reachable.len() >= 4 {
        for found in &loops {
            let header = found.header;
            let in_loop = |block: usize| found.blocks.binary_search(&block).is_ok();
            // Blocks that only jump to the header, such as a shared latch.
            let latch = |block: usize| in_loop(block) && graph.successors(block) == [header];
            let back = found
                .blocks
                .iter()
                .filter(|&&block| {
                    block != header
                        && graph
                            .successors(block)
                            .iter()
                            .any(|&successor| successor == header || latch(successor))
                })
                .count();
            let score = back as f64 / (reachable.len() - 1) as f64;
            if score > flattening {
                flattening = score;
            }
        }
    }
    let mut indirect_jumps = 0;
    let mut indirect_calls = 0;
    for address in function.instructions() {
        match program.instructions.get(&address).map(|insn| insn.flow) {
            Some(Flow::IndirectJump) => indirect_jumps += 1,
            Some(Flow::IndirectCall) => indirect_calls += 1,
            _ => {}
        }
    }
    FunctionMetrics {
        entry: function.entry,
        blocks: function.blocks.len(),
        instructions: function.instructions().count(),
        cyclomatic_complexity: function.cyclomatic_complexity(),
        loops: loops.len(),
        indirect_jumps,
        unresolved_jumps: function.unresolved_jumps.len(),
        indirect_calls,
        flattening,
    }
}

/// Counts the instructions whose length or validity iced-x86 sees
/// differently from Sleigh.
fn decoder_disagreements(image: &Image, program: &Program) -> usize {
    let bitness = match image.arch {
        Arch::X86 => 32,
        Arch::X86_64 => 64,
        // iced-x86 decodes only x86.
        Arch::Aarch64 => return 0,
    };
    program
        .instructions
        .iter()
        .filter(|(address, insn)| {
            let Some(bytes) = image.bytes_from(**address) else {
                return false;
            };
            let bytes = &bytes[..bytes.len().min(16)];
            let mut decoder = Decoder::with_ip(bitness, bytes, **address, DecoderOptions::NONE);
            let decoded = decoder.decode();
            decoded.is_invalid() || decoded.len() != usize::from(insn.instruction.length)
        })
        .count()
}

/// Computes the classical metrics of a file and of each of its functions.
pub fn classical(image: &Image, program: &Program) -> (FileMetrics, Vec<FunctionMetrics>) {
    let functions: Vec<FunctionMetrics> = program
        .functions
        .values()
        .map(|function| function_metrics(program, function))
        .collect();
    let calls: usize = program
        .functions
        .values()
        .map(|f| f.calls.iter().filter(|call| !call.tail).count())
        .sum();
    let indirect_calls = program
        .functions
        .values()
        .flat_map(|function| &function.calls)
        .filter(|call| !call.tail && call.indirect && !matches!(call.target, CallTarget::Import(_)))
        .count();
    let indirect_jumps: usize = functions.iter().map(|metrics| metrics.indirect_jumps).sum();
    let unresolved_jumps: usize = functions
        .iter()
        .map(|metrics| metrics.unresolved_jumps)
        .sum();
    let code_size: u64 = image.code_sections.iter().map(|section| section.size).sum();
    let share = |part: usize, whole: usize| {
        if whole == 0 {
            0.0
        } else {
            part as f64 / whole as f64
        }
    };
    let file = FileMetrics {
        sections: image
            .sections
            .iter()
            .map(|section| SectionEntropy {
                name: section.name.clone(),
                entropy: section.entropy,
                executable: section.permissions.execute,
            })
            .collect(),
        functions: program.functions.len(),
        instructions: program.instructions.len(),
        calls,
        indirect_call_share: share(indirect_calls, calls),
        unresolved_jump_share: share(unresolved_jumps, indirect_jumps),
        imports: image.imports.len(),
        imports_per_kib: if code_size == 0 {
            0.0
        } else {
            image.imports.len() as f64 * 1024.0 / code_size as f64
        },
        overlapping_instructions: program.overlapping_instructions(),
        decoder_disagreements: decoder_disagreements(image, program),
        max_cyclomatic_complexity: functions
            .iter()
            .map(|metrics| metrics.cyclomatic_complexity)
            .max()
            .unwrap_or(0),
        max_flattening: functions
            .iter()
            .filter(|metrics| metrics.blocks >= 8)
            .map(|metrics| metrics.flattening)
            .fold(0.0, f64::max),
    };
    (file, functions)
}
