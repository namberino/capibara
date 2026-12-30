//! The report that `capibara analyze` writes.
//!
//! The report has a versioned schema, so that scripts and language-model
//! agents can rely on its fields. Addresses are hexadecimal strings with a
//! `0x` prefix, because JSON numbers lose precision above 2^53. Everything
//! is sorted, and nothing depends on time, so the same input, rules, and
//! version always give the same report.

use std::collections::BTreeMap;

use capibara_metrics::{
    BranchMetrics, Decider, ExpressionMetrics, FileMetrics, FunctionMetrics, ProofSize, Sink,
};
use serde::{Deserialize, Serialize};

/// The version of the report schema.
pub const SCHEMA_VERSION: &str = "1.1.0";

/// The published JSON Schema of the JSON report, which describes every
/// field.
pub const JSON_SCHEMA: &str = include_str!("../../../schema/report.schema.json");

/// Writes an address as the report does.
pub fn address(value: u64) -> String {
    format!("{value:#x}")
}

/// A sign that the file is packed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackingSign {
    /// The kind of sign.
    pub kind: String,
    /// The section or packer it applies to.
    pub detail: String,
}

/// The analyzed file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// The SHA-256 hash, in lowercase hexadecimal.
    pub sha256: String,
    /// The size in bytes.
    pub size: u64,
    /// The format: pe, elf, or raw.
    pub format: String,
    /// The architecture: x86 or x86_64.
    pub arch: String,
    /// The address at which Capibara loaded the file, which every address
    /// in the report assumes: the preferred base of PE files, and zero for
    /// position-independent ELF files.
    pub base_address: String,
    /// The operating system that the file targets.
    pub os: String,
    /// Signs that the file is packed.
    pub packing_signs: Vec<PackingSign>,
    /// For .NET assemblies, il_only or mixed_mode.
    pub dotnet: Option<String>,
}

/// An installed rule pack that the analysis used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackInfo {
    /// The pack name.
    pub name: String,
    /// The version.
    pub version: String,
}

/// How the analysis ran.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    /// The version of the fact schema.
    pub fact_schema: String,
    /// The number of functions recovered.
    pub functions: usize,
    /// The number of instructions in them.
    pub instructions: usize,
    /// The number of instructions decoded, including ones outside any
    /// function.
    pub decoded: usize,
    /// The rounds of code recovery.
    pub recovery_rounds: usize,
    /// True if code recovery ran out of budget.
    pub recovery_partial: bool,
    /// The number of facts extracted.
    pub facts: usize,
    /// The rule packs.
    pub packs: Vec<PackInfo>,
    /// The number of rules.
    pub rules: usize,
    /// The join steps that rule evaluation took.
    pub rule_steps: u64,
    /// The budget of join steps.
    pub rule_budget: u64,
    /// True if rule evaluation ran out of budget.
    pub rules_partial: bool,
    /// The analysis profile: fast, default, or deep.
    pub profile: String,
    /// The number of match locations by verdict.
    pub verdicts: VerdictCounts,
    /// What normalization did, if it ran.
    pub normalization: Option<NormalizationReport>,
}

/// What normalization did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizationReport {
    /// The rounds of emulation and code recovery.
    pub rounds: usize,
    /// The functions emulated.
    pub functions_emulated: usize,
    /// The instructions emulated.
    pub instructions_emulated: usize,
    /// True if normalization stopped at a limit before it was done.
    pub partial: bool,
    /// The functions that the program finds at run time.
    pub imports: Vec<RecoveredImport>,
    /// The strings that the program builds or decodes at run time, at most
    /// 1,000.
    pub strings: Vec<RecoveredString>,
    /// The number of strings recovered, including any beyond the list.
    pub strings_total: usize,
}

/// A function that the program finds at run time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredImport {
    /// The normalization pass that found it: runtime_imports, api_hashing,
    /// or recovery for a copy of an imported function's address.
    pub pass: String,
    /// The library, in lowercase.
    pub library: String,
    /// The function.
    pub name: String,
    /// The global variable that holds its address, if the program stores
    /// it in one.
    pub slot: Option<String>,
}

/// A string that the program builds or decodes at run time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredString {
    /// The normalization pass that found it: stack_strings or
    /// string_decryption.
    pub pass: String,
    /// The text.
    pub text: String,
    /// ascii or utf16.
    pub encoding: String,
    /// The instruction that the string belongs to.
    pub site: String,
}

/// The number of match locations with each verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCounts {
    /// Locations with a witness that replayed.
    pub confirmed: usize,
    /// Locations that may run.
    pub possible: usize,
    /// Locations that no entry point reaches.
    pub unreachable: usize,
}

/// A place where a rule matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// The address of the function, block, or instruction, or of the file
    /// base for file rules.
    pub address: String,
    /// The entry of the function that holds the location, for block and
    /// instruction rules.
    pub function: Option<String>,
    /// A name of that function, from a symbol, an export, or a signature.
    pub function_name: Option<String>,
    /// The library, when the function is library code that Capibara
    /// identified, such as zlib.
    pub library: Option<String>,
    /// The verdict: confirmed, possible, or unreachable.
    pub verdict: String,
    /// Why a possible match isn't confirmed.
    pub reason: Option<String>,
    /// For a confirmed match, the witness that reaches it.
    pub witness: Option<WitnessReport>,
    /// For a match that the facts from before normalization don't show,
    /// the normalization pass whose facts it needs, or several when no
    /// single pass suffices.
    pub hidden_by: Option<String>,
}

/// A step of a witness's call chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainStep {
    /// The function's entry.
    pub function: String,
    /// The call or jump that leaves the function for the next one.
    pub leaves_at: Option<String>,
}

/// The value that a witness gives a register on entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterValue {
    /// The register, as Sleigh names it, such as RCX.
    pub register: String,
    /// The value, in hexadecimal.
    pub value: String,
}

/// The value that a witness gives a byte of memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryValue {
    /// The address of the byte.
    pub address: String,
    /// The number of calls that the path skipped before it read the byte.
    /// A skipped call may have changed memory, so a byte read after one is
    /// a new input.
    pub skipped_calls: u64,
    /// The value, in hexadecimal.
    pub value: String,
}

/// The value that a witness gives the result of a call that it doesn't
/// follow, or of an operation without modeled semantics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeValue {
    /// The instruction that produced the value.
    pub site: String,
    /// The value, in hexadecimal.
    pub value: String,
}

/// An execution witness: a chain of calls from an entry point, and the
/// inputs that drive execution to the match. Capibara replayed it with
/// concrete values before reporting it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessReport {
    /// The calls from the entry point to the function of the match.
    pub chain: Vec<ChainStep>,
    /// The stack pointer on entry.
    pub stack_pointer: String,
    /// The registers on entry that the path reads.
    pub registers: Vec<RegisterValue>,
    /// Memory that the path reads and that neither the file nor the path
    /// wrote, by byte.
    pub memory: Vec<MemoryValue>,
    /// Results of calls that the witness doesn't follow, and of operations
    /// without modeled semantics, in the order the path meets them.
    pub free_values: Vec<FreeValue>,
}

/// A fact in the derivation of a match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceFact {
    /// How deep the fact is in the derivation: 0 for the match, and two
    /// more for each level of facts that derive another.
    pub depth: usize,
    /// The fact, as the rule language writes it, such as
    /// call_api(0x401020, "kernel32.dll", "VirtualAlloc"). Matches of
    /// rules have the predicate rule: and the rule's full name.
    pub fact: String,
    /// The clause that derived the fact, for derived facts.
    pub clause: Option<String>,
    /// The normalization pass that found the fact, for facts that only
    /// normalization shows.
    pub source: Option<String>,
}

/// A capability that a rule found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// The rule's full name, with the pack name.
    pub rule: String,
    /// What the rule detects, from its metadata.
    pub name: String,
    /// The pack.
    pub pack: String,
    /// The scope: file, function, block, or instruction.
    pub scope: String,
    /// The strongest verdict of the locations: confirmed if any location
    /// is, then possible, then unreachable.
    pub verdict: String,
    /// MITRE ATT&CK identifiers from the rule's metadata.
    pub attack: Vec<String>,
    /// Malware Behavior Catalog identifiers from the rule's metadata.
    pub mbc: Vec<String>,
    /// Where the rule matched.
    pub locations: Vec<Location>,
    /// The derivation of the first match: the match, the clause that
    /// derived it, and the facts that matched the clause's body, each
    /// followed by its own derivation.
    pub evidence: Vec<EvidenceFact>,
}

/// The metrics of a function, with its address as a string.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FunctionReport {
    /// The entry address.
    pub entry: String,
    /// A name, if the function has one.
    pub name: Option<String>,
    /// The basic blocks that the entry reaches.
    pub blocks: usize,
    /// The instructions in the function.
    pub instructions: usize,
    /// One more than the number of decisions.
    pub cyclomatic_complexity: usize,
    /// The natural loops.
    pub loops: usize,
    /// The indirect jumps, resolved or not.
    pub indirect_jumps: usize,
    /// The indirect jumps that code recovery couldn't resolve.
    pub unresolved_jumps: usize,
    /// The indirect calls.
    pub indirect_calls: usize,
    /// The share of loop blocks that jump back to the loop header, from 0
    /// to 1.
    pub flattening: f64,
}

impl FunctionReport {
    /// Reports a function's metrics under a name.
    pub fn new(metrics: &FunctionMetrics, name: Option<String>) -> FunctionReport {
        FunctionReport {
            entry: address(metrics.entry),
            name,
            blocks: metrics.blocks,
            instructions: metrics.instructions,
            cyclomatic_complexity: metrics.cyclomatic_complexity,
            loops: metrics.loops,
            indirect_jumps: metrics.indirect_jumps,
            unresolved_jumps: metrics.unresolved_jumps,
            indirect_calls: metrics.indirect_calls,
            flattening: metrics.flattening,
        }
    }
}

/// The obfuscation metrics.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    /// The file-level classical metrics.
    pub file: FileMetrics,
    /// The functions with the highest flattening scores, then the highest
    /// cyclomatic complexity, at most ten.
    pub functions: Vec<FunctionReport>,
    /// How much of what rules match only normalization shows, if
    /// normalization ran.
    pub hidden_features: Option<HiddenFeatures>,
    /// The metrics of conditional branches, if the profile computed them.
    #[serde(default)]
    pub branches: Option<BranchSummary>,
    /// The expression simplification ratio, if the profile computed it.
    #[serde(default)]
    pub expressions: Option<ExpressionSummary>,
}

/// The ratio at or above which a report lists a simplified expression.
pub const LISTED_RATIO: f64 = 1.5;

/// The most expressions that a report lists.
pub const MAX_LISTED_EXPRESSIONS: usize = 200;

/// How much simplification shrinks the expressions of a file that mix
/// arithmetic and bitwise operations.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ExpressionSummary {
    /// The mixed expressions simplified.
    pub expressions: usize,
    /// Their operations before simplification.
    pub operations_before: usize,
    /// Their operations after simplification.
    pub operations_after: usize,
    /// The ratio of the totals, counting one more on each side.
    pub ratio: f64,
    /// The highest ratio of one expression.
    pub max_ratio: f64,
    /// The expressions with a ratio of at least 2.
    pub at_least_two: usize,
    /// The call arguments that simplify to constants.
    pub constants: usize,
    /// The functions with the highest ratios, at most ten.
    pub functions: Vec<FunctionExpressions>,
    /// The expressions with a ratio of at least [`LISTED_RATIO`], highest
    /// first, at most [`MAX_LISTED_EXPRESSIONS`].
    pub listed: Vec<ExpressionReport>,
}

/// The simplification of the expressions of a function.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FunctionExpressions {
    /// The entry address.
    pub entry: String,
    /// A name, if the function has one.
    pub name: Option<String>,
    /// The mixed expressions simplified.
    pub expressions: usize,
    /// The highest ratio.
    pub max_ratio: f64,
}

/// One simplified expression.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExpressionReport {
    /// The instruction that uses the value.
    pub site: String,
    /// The function.
    pub function: String,
    /// What the value is: condition, argument N, store, or return.
    pub sink: String,
    /// The operations before simplification.
    pub before: usize,
    /// The operations after.
    pub after: usize,
    /// The ratio, counting one more on each side.
    pub ratio: f64,
    /// The constant that the expression always equals, if it does.
    pub constant: Option<String>,
    /// The simplified expression, in prefix notation, if it is smaller.
    pub simplified: Option<String>,
}

impl ExpressionSummary {
    /// Summarizes the simplified expressions of a file, naming functions
    /// with `name_of`.
    pub fn new(
        expressions: &[ExpressionMetrics],
        name_of: impl Fn(u64) -> Option<String>,
    ) -> ExpressionSummary {
        let operations_before: usize = expressions.iter().map(|e| e.before).sum();
        let operations_after: usize = expressions.iter().map(|e| e.after).sum();
        let mut functions: BTreeMap<u64, FunctionExpressions> = BTreeMap::new();
        for expression in expressions {
            let function =
                functions
                    .entry(expression.function)
                    .or_insert_with(|| FunctionExpressions {
                        entry: address(expression.function),
                        name: name_of(expression.function),
                        expressions: 0,
                        max_ratio: 0.0,
                    });
            function.expressions += 1;
            function.max_ratio = function.max_ratio.max(expression.ratio());
        }
        let mut ranked: Vec<FunctionExpressions> = functions.into_values().collect();
        ranked.sort_by(|a, b| {
            b.max_ratio
                .total_cmp(&a.max_ratio)
                .then(a.entry.cmp(&b.entry))
        });
        ranked.truncate(10);
        let mut listed: Vec<ExpressionReport> = expressions
            .iter()
            .filter(|expression| {
                expression.ratio() >= LISTED_RATIO || expression.constant.is_some()
            })
            .map(|expression| ExpressionReport {
                site: address(expression.site),
                function: address(expression.function),
                sink: match expression.sink {
                    Sink::Condition => "condition".to_string(),
                    Sink::Argument(index) => format!("argument {index}"),
                    Sink::Store => "store".to_string(),
                    Sink::Return => "return".to_string(),
                },
                before: expression.before,
                after: expression.after,
                ratio: expression.ratio(),
                constant: expression.constant.map(address),
                simplified: expression.simplified.clone(),
            })
            .collect();
        listed.sort_by(|a, b| b.ratio.total_cmp(&a.ratio).then(a.site.cmp(&b.site)));
        listed.truncate(MAX_LISTED_EXPRESSIONS);
        ExpressionSummary {
            expressions: expressions.len(),
            operations_before,
            operations_after,
            ratio: (operations_before + 1) as f64 / (operations_after + 1) as f64,
            max_ratio: expressions
                .iter()
                .map(ExpressionMetrics::ratio)
                .fold(0.0, f64::max),
            at_least_two: expressions.iter().filter(|e| e.ratio() >= 2.0).count(),
            constants: expressions
                .iter()
                .filter(|e| matches!(e.sink, Sink::Argument(_)) && e.constant.is_some())
                .count(),
            functions: ranked,
            listed,
        }
    }
}

/// The share of inputs on the rarer side below which a branch counts as
/// extremely biased: one in 4,096. The bound from 16,384 samples without a
/// hit, 3 in 16,384, falls below it.
pub const EXTREME_BIAS: f64 = 1.0 / 4_096.0;

/// The most branches that a report lists.
pub const MAX_LISTED_BRANCHES: usize = 1000;

/// The metrics of the conditional branches of a file: abstraction depth,
/// branch bias, and proof size.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BranchSummary {
    /// The conditional branches.
    pub branches: usize,
    /// The branches by the first analysis that decides them.
    pub depth: DepthCounts,
    /// The branches that no analysis decides, by the share of inputs on
    /// their rarer side.
    pub bias: BiasCounts,
    /// The proofs of the branches that the solver decides.
    pub proofs: ProofCounts,
    /// The SAT solver whose proofs the proof sizes count, with its version.
    pub sat_solver: String,
    /// The functions with the most decided branches, then the most
    /// extremely biased ones, at most ten.
    pub functions: Vec<FunctionBranches>,
    /// The branches that some analysis decides and the extremely biased
    /// ones, in address order, at most [`MAX_LISTED_BRANCHES`].
    pub listed: Vec<BranchReport>,
    /// The number of such branches, listed or not.
    pub listed_total: usize,
}

/// Branches by abstraction depth.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepthCounts {
    /// Decided first by constant propagation.
    pub constants: usize,
    /// Decided first by known bits.
    pub known_bits: usize,
    /// Decided first by intervals.
    pub intervals: usize,
    /// Decided first by congruences.
    pub congruences: usize,
    /// Decided only by the SMT solver.
    pub smt: usize,
    /// Decided by no analysis.
    pub undecided: usize,
}

impl DepthCounts {
    /// The branches that some analysis decides.
    pub fn decided(&self) -> usize {
        self.constants + self.known_bits + self.intervals + self.congruences + self.smt
    }
}

/// Undecided branches by the share of inputs on their rarer side.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiasCounts {
    /// At least a quarter.
    pub balanced: usize,
    /// From 1 percent to a quarter.
    pub skewed: usize,
    /// From [`EXTREME_BIAS`] to 1 percent.
    pub rare: usize,
    /// Less than [`EXTREME_BIAS`].
    pub extreme: usize,
    /// Without a computed bias.
    pub unknown: usize,
}

/// The proofs that the SAT solver produced.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofCounts {
    /// The proofs that finished.
    pub proofs: usize,
    /// The proofs that reached the conflict limit.
    pub incomplete: usize,
    /// The conflicts of all proofs.
    pub conflicts: u64,
    /// The clauses that all proofs derive.
    pub clauses: u64,
    /// The clauses of the largest proof.
    pub largest: u64,
}

/// The branch metrics of a function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionBranches {
    /// The entry address.
    pub entry: String,
    /// A name, if the function has one.
    pub name: Option<String>,
    /// The conditional branches.
    pub branches: usize,
    /// The branches that some analysis decides.
    pub decided: usize,
    /// The deepest abstraction depth of its branches.
    pub deepest: Option<String>,
    /// The undecided branches with extreme bias.
    pub extreme: usize,
    /// The clauses of the proofs of its branches.
    pub proof_clauses: u64,
}

/// The metrics of one branch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BranchReport {
    /// The address of the conditional jump.
    pub address: String,
    /// The function that contains it.
    pub function: String,
    /// The analyses that decide it, cheapest first.
    pub decided_by: Vec<String>,
    /// What the first deciding analysis proves: taken, not_taken, or
    /// unreachable, or unknown.
    pub outcome: String,
    /// The input bits of its condition that can change the outcome.
    pub input_bits: Option<u64>,
    /// The share of inputs that take it.
    pub bias: Option<f64>,
    /// How the bias was computed.
    pub bias_method: Option<String>,
    /// The size of the solver's proof, for branches that it decides.
    pub proof: Option<ProofSize>,
}

fn depth_name(decider: Decider) -> String {
    decider.name().to_string()
}

impl BranchSummary {
    /// Summarizes the metrics of every branch of a file, naming functions
    /// with `name_of`.
    pub fn new(
        branches: &[BranchMetrics],
        sat_solver: &str,
        name_of: impl Fn(u64) -> Option<String>,
    ) -> BranchSummary {
        let mut summary = BranchSummary {
            branches: branches.len(),
            sat_solver: sat_solver.to_string(),
            ..BranchSummary::default()
        };
        let mut functions: BTreeMap<u64, FunctionBranches> = BTreeMap::new();
        for branch in branches {
            let function = functions
                .entry(branch.function)
                .or_insert_with(|| FunctionBranches {
                    entry: address(branch.function),
                    name: name_of(branch.function),
                    branches: 0,
                    decided: 0,
                    deepest: None,
                    extreme: 0,
                    proof_clauses: 0,
                });
            function.branches += 1;
            let rare = branch.bias.map(|bias| bias.rare());
            let extreme = rare.is_some_and(|rare| rare > 0.0 && rare < EXTREME_BIAS);
            match branch.depth() {
                Some(depth) => {
                    match depth {
                        Decider::Constants => summary.depth.constants += 1,
                        Decider::KnownBits => summary.depth.known_bits += 1,
                        Decider::Intervals => summary.depth.intervals += 1,
                        Decider::Congruences => summary.depth.congruences += 1,
                        Decider::Smt => summary.depth.smt += 1,
                    }
                    function.decided += 1;
                    let deeper = function.deepest.as_deref().is_none_or(|deepest| {
                        Decider::ALL
                            .iter()
                            .position(|decider| decider.name() == deepest)
                            < Decider::ALL.iter().position(|&decider| decider == depth)
                    });
                    if deeper {
                        function.deepest = Some(depth_name(depth));
                    }
                }
                None => {
                    summary.depth.undecided += 1;
                    match rare {
                        None => summary.bias.unknown += 1,
                        Some(rare) if rare >= 0.25 => summary.bias.balanced += 1,
                        Some(rare) if rare >= 0.01 => summary.bias.skewed += 1,
                        Some(rare) if rare >= EXTREME_BIAS => summary.bias.rare += 1,
                        Some(_) => summary.bias.extreme += 1,
                    }
                    if extreme {
                        function.extreme += 1;
                    }
                }
            }
            if let Some(proof) = branch.proof {
                if proof.complete {
                    summary.proofs.proofs += 1;
                } else {
                    summary.proofs.incomplete += 1;
                }
                summary.proofs.conflicts += proof.conflicts;
                summary.proofs.clauses += proof.clauses;
                summary.proofs.largest = summary.proofs.largest.max(proof.clauses);
                function.proof_clauses += proof.clauses;
            }
            if branch.depth().is_some() || (branch.depth().is_none() && extreme) {
                summary.listed_total += 1;
                if summary.listed.len() < MAX_LISTED_BRANCHES {
                    summary.listed.push(BranchReport {
                        address: address(branch.address),
                        function: address(branch.function),
                        decided_by: branch.decided_by.iter().map(|&d| depth_name(d)).collect(),
                        outcome: branch.outcome_name().to_string(),
                        input_bits: branch.input_bits,
                        bias: branch.bias.map(|bias| bias.taken),
                        bias_method: branch.bias.map(|bias| bias.method.name().to_string()),
                        proof: branch.proof,
                    });
                }
            }
        }
        let mut ranked: Vec<FunctionBranches> = functions
            .into_values()
            .filter(|function| function.decided > 0 || function.extreme > 0)
            .collect();
        ranked.sort_by(|a, b| {
            b.decided
                .cmp(&a.decided)
                .then(b.extreme.cmp(&a.extreme))
                .then(a.entry.cmp(&b.entry))
        });
        ranked.truncate(10);
        summary.functions = ranked;
        summary.listed.sort_by(|a, b| a.address.cmp(&b.address));
        summary
    }
}

/// The hidden feature ratio: the share of each kind of feature that only
/// normalization shows, with the passes that show it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HiddenFeatures {
    /// Calls to API functions, by site and function.
    pub api_references: HiddenCount,
    /// Strings, by address and text.
    pub strings: HiddenCount,
    /// Match locations of rules that reports list.
    pub rule_matches: HiddenCount,
    /// Constants, by value and number.
    #[serde(default)]
    pub constants: HiddenCount,
}

/// How many features of a kind there are and how many of them only
/// normalization shows.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HiddenCount {
    /// All features of the kind, before and after normalization.
    pub total: usize,
    /// The features that only normalization shows.
    pub hidden: usize,
    /// hidden divided by total, or 0 when there are none.
    pub ratio: f64,
    /// The hidden features by the pass that shows them.
    pub by_pass: BTreeMap<String, usize>,
}

impl HiddenCount {
    /// Counts features from their total and the pass that shows each hidden
    /// one.
    pub fn new<'a>(total: usize, hidden: impl IntoIterator<Item = &'a str>) -> HiddenCount {
        let mut by_pass: BTreeMap<String, usize> = BTreeMap::new();
        for pass in hidden {
            *by_pass.entry(pass.to_string()).or_default() += 1;
        }
        let hidden: usize = by_pass.values().sum();
        HiddenCount {
            total,
            hidden,
            ratio: if total == 0 {
                0.0
            } else {
                hidden as f64 / total as f64
            },
            by_pass,
        }
    }
}

/// The report of one analysis.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// The version of the report schema.
    pub schema_version: String,
    /// The version of Capibara.
    pub tool_version: String,
    /// The file.
    pub sample: Sample,
    /// How the analysis ran.
    pub analysis: Analysis,
    /// The capabilities, by rule name.
    pub capabilities: Vec<Capability>,
    /// The metrics.
    pub metrics: Metrics,
    /// Partial results, damage that the loader worked around, and other
    /// problems, in the order found.
    pub warnings: Vec<String>,
}

impl Report {
    /// Writes the report as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("reports serialize");
        text.push('\n');
        text
    }
}
