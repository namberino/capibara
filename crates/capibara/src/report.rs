//! The report of an analysis: rule matches with their verdicts and
//! evidence, and the metrics.

use std::collections::{BTreeMap, HashSet};

use anyhow::Result;
use capibara_facts::schema;
use capibara_facts::{Facts, ORIGINAL, Term};
use capibara_interp::{
    Context as SearchContext, Limits, Reachability, Target, Verdict, Witness, decide,
};
use capibara_loader::{Arch, EntryKind, Format};
use capibara_metrics::sat_solver;
use capibara_report::{
    Analysis, BranchSummary, Capability, ChainStep, EvidenceFact, ExpressionSummary, FreeValue,
    FunctionReport, Location, MemoryValue, Metrics, NormalizationReport, PackInfo, PackingSign,
    RecoveredImport, RecoveredString, RegisterValue, Report, Sample, VerdictCounts, WitnessReport,
    address,
};
use capibara_rules::{Compiled, Match, Run, Scope, explain_tree, run};

use crate::pipeline::{Analyzed, Profile};
use crate::rules::RuleSet;

/// Decides verdicts on match locations within the limits of a profile.
struct Verdicts<'a> {
    context: SearchContext<'a>,
    reachability: Reachability,
    limits: Option<Limits>,
    /// Searches left, for profiles that limit them.
    searches_left: Option<usize>,
    counts: VerdictCounts,
}

impl<'a> Verdicts<'a> {
    fn new(analyzed: &'a Analyzed, profile: Profile) -> Verdicts<'a> {
        let image = &analyzed.image;
        // Entry points of the program first, then other entries, then the
        // functions whose address the program takes.
        let mut roots: Vec<u64> = image
            .entry_points
            .iter()
            .filter(|entry| entry.kind == EntryKind::Program)
            .map(|entry| entry.address)
            .collect();
        roots.extend(image.entry_points.iter().map(|entry| entry.address));
        roots.extend(
            analyzed
                .facts
                .relation("address_taken")
                .filter_map(|terms| terms[0].as_int()),
        );
        let mut seen = HashSet::new();
        roots.retain(|root| seen.insert(*root));
        let reachability = Reachability::without(&analyzed.program, &roots, &analyzed.infeasible);
        let context = SearchContext::new(image, &analyzed.program, &analyzed.language, roots);
        let (limits, searches_left) = match profile {
            Profile::Fast => (None, None),
            Profile::Default => (Some(Limits::default()), Some(DEFAULT_SEARCHES)),
            Profile::Deep => (
                Some(Limits {
                    chains: 8,
                    paths: 128,
                    visits: 8,
                    steps: 500_000,
                    solver_resources: 20_000_000,
                }),
                None,
            ),
        };
        Verdicts {
            context,
            reachability,
            limits,
            searches_left,
            counts: VerdictCounts::default(),
        }
    }

    /// Returns the verdict on a location, the reason that a possible match
    /// isn't confirmed, and the witness of a confirmed one.
    fn decide(
        &mut self,
        target: Option<Target>,
    ) -> (&'static str, Option<String>, Option<WitnessReport>) {
        let Some(target) = target else {
            self.counts.possible += 1;
            return (
                "possible",
                Some("file rules have no code to reach".into()),
                None,
            );
        };
        let reachable = if target.site == target.function {
            self.reachability.reaches_function(target.function)
        } else {
            self.reachability.reaches(self.context.program, target.site)
        };
        if !reachable {
            self.counts.unreachable += 1;
            return ("unreachable", None, None);
        }
        let Some(limits) = self.limits else {
            self.counts.possible += 1;
            return (
                "possible",
                Some("the fast profile doesn't search for witnesses".into()),
                None,
            );
        };
        if self.searches_left == Some(0) {
            self.counts.possible += 1;
            return (
                "possible",
                Some("the profile's limit on witness searches was reached".into()),
                None,
            );
        }
        if let Some(left) = &mut self.searches_left {
            *left -= 1;
        }
        match decide(&self.context, &self.reachability, target, &limits) {
            Verdict::Confirmed(witness) => {
                self.counts.confirmed += 1;
                ("confirmed", None, Some(witness_report(&witness)))
            }
            Verdict::Possible(reason) => {
                self.counts.possible += 1;
                ("possible", Some(reason), None)
            }
            Verdict::Unreachable => {
                self.counts.unreachable += 1;
                ("unreachable", None, None)
            }
        }
    }
}

/// The most witness searches that the default profile runs for one file.
const DEFAULT_SEARCHES: usize = 256;

/// Writes bytes, least significant first, as a hexadecimal number.
fn hex_bytes(bytes: &[u8]) -> String {
    let digits: String = bytes
        .iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let trimmed = digits.trim_start_matches('0');
    format!("0x{}", if trimmed.is_empty() { "0" } else { trimmed })
}

fn witness_report(witness: &Witness) -> WitnessReport {
    WitnessReport {
        chain: witness
            .chain
            .iter()
            .map(|step| ChainStep {
                function: address(step.function),
                leaves_at: step.leaves_at.map(address),
            })
            .collect(),
        stack_pointer: address(witness.stack_pointer),
        registers: witness
            .registers
            .iter()
            .map(|(name, bytes)| RegisterValue {
                register: name.clone(),
                value: hex_bytes(bytes),
            })
            .collect(),
        memory: witness
            .memory
            .iter()
            .map(|(&(epoch, at), &byte)| MemoryValue {
                address: address(at),
                skipped_calls: u64::from(epoch),
                value: hex_bytes(&[byte]),
            })
            .collect(),
        free_values: witness
            .free_values
            .iter()
            .map(|free| FreeValue {
                site: address(free.site),
                value: hex_bytes(&free.bytes),
            })
            .collect(),
    }
}

/// Returns the derivation of a match as evidence.
fn evidence(compiled: &Compiled, result: &Run, found: &Match, facts: &Facts) -> Vec<EvidenceFact> {
    explain_tree(compiled, result, found)
        .into_iter()
        .map(|fact| {
            let terms: Vec<String> = fact.terms.iter().map(Term::to_string).collect();
            EvidenceFact {
                depth: fact.depth,
                fact: format!("{}({})", fact.predicate, terms.join(", ")),
                source: facts
                    .source_of(&fact.predicate, &fact.terms)
                    .filter(|&source| source != ORIGINAL)
                    .map(str::to_string),
                clause: fact.clause,
            }
        })
        .collect()
}

fn format_name(format: Format) -> &'static str {
    match format {
        Format::Pe => "pe",
        Format::Elf => "elf",
        Format::Raw => "raw",
    }
}

fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 => "x86",
        Arch::X86_64 => "x86_64",
    }
}

/// Builds the report of an analysis: runs the rules within a budget of join
/// steps, decides the verdict of each match location within the limits of
/// the profile, and gathers the metrics.
pub fn build_report(
    analyzed: &Analyzed,
    rules: &RuleSet,
    budget: u64,
    profile: Profile,
) -> Result<Report> {
    let (packs, compiled) = (&rules.packs, &rules.compiled);
    let Analyzed {
        image,
        program,
        facts,
        language: _,
        normalization,
        classical: (file_metrics, function_metrics),
        branches,
        expressions,
        infeasible: _,
        plugin_messages,
    } = analyzed;
    let result = run(compiled, facts, budget)?;
    let hidden = match normalization {
        Some(_) => Some(crate::hidden::hidden_features(
            compiled, facts, &result, budget,
        )?),
        None => None,
    };
    let mut warnings: Vec<String> = image.warnings.clone();
    if packs.is_empty() {
        warnings.push("no rule packs are installed, so no capabilities were looked for; install one with capibara pack add".into());
    }
    if program.partial {
        warnings.push("code recovery ran out of budget; results cover the code it found".into());
    }
    if result.outcome.partial {
        warnings
            .push("rule evaluation ran out of budget; some rules may be missing matches".into());
    }
    if let Some(clr) = &image.clr {
        warnings.push(format!(
            "this is a .NET assembly{}; Capibara doesn't analyze .NET code yet",
            if clr.il_only { "" } else { " with native code" }
        ));
    }
    warnings.extend(plugin_messages.iter().cloned());

    // The function that holds each address, for locations.
    let mut owner: BTreeMap<u64, u64> = BTreeMap::new();
    for function in program.functions.values() {
        for block in &function.blocks {
            owner.entry(block.start).or_insert(function.entry);
            for &site in &block.instructions {
                owner.entry(site).or_insert(function.entry);
            }
        }
    }
    // Library functions, from the facts, by entry.
    let mut libraries: BTreeMap<u64, (String, String)> = BTreeMap::new();
    for terms in facts.relation("library_function") {
        if let (Some(entry), Some(library), Some(name)) =
            (terms[0].as_int(), terms[1].as_str(), terms[2].as_str())
        {
            libraries
                .entry(entry)
                .or_insert_with(|| (library.to_string(), name.to_string()));
        }
    }
    let name_of = |entry: u64| {
        program
            .functions
            .get(&entry)
            .and_then(|function| function.name.clone())
            .or_else(|| libraries.get(&entry).map(|(_, name)| name.clone()))
    };

    let mut verdicts = Verdicts::new(analyzed, profile);
    let mut capabilities: BTreeMap<usize, Capability> = BTreeMap::new();
    for found in &result.matches {
        let rule = &compiled.rules[found.rule];
        if rule.is_library() {
            continue;
        }
        let capability = capabilities
            .entry(found.rule)
            .or_insert_with(|| Capability {
                rule: rule.name.clone(),
                name: rule
                    .meta_strings("name")
                    .into_iter()
                    .next()
                    .unwrap_or_default(),
                pack: rule.pack.clone(),
                scope: rule.scope.name().into(),
                verdict: "possible".into(),
                attack: rule.meta_strings("attack"),
                mbc: rule.meta_strings("mbc"),
                locations: Vec::new(),
                evidence: evidence(compiled, &result, found, facts),
            });
        let function = match rule.scope {
            Scope::File => None,
            Scope::Function => Some(found.location),
            Scope::Block | Scope::Instruction => owner.get(&found.location).copied(),
        };
        let target = match (rule.scope, function) {
            (Scope::File, _) | (_, None) => None,
            (_, Some(function)) => Some(Target {
                function,
                site: found.location,
            }),
        };
        let (verdict, reason, witness) = verdicts.decide(target);
        capability.locations.push(Location {
            address: address(if rule.scope == Scope::File {
                image.base
            } else {
                found.location
            }),
            function: function.map(address),
            function_name: function.and_then(name_of),
            library: function
                .and_then(|entry| libraries.get(&entry).map(|(library, _)| library.clone())),
            verdict: verdict.into(),
            reason,
            witness,
            hidden_by: hidden
                .as_ref()
                .and_then(|hidden| hidden.matches.get(&(found.rule, found.location)).cloned()),
        });
    }
    for capability in capabilities.values_mut() {
        let strongest = ["confirmed", "possible", "unreachable"]
            .into_iter()
            .find(|verdict| {
                capability
                    .locations
                    .iter()
                    .any(|location| location.verdict == *verdict)
            })
            .unwrap_or("possible");
        capability.verdict = strongest.into();
    }
    let mut capabilities: Vec<Capability> = capabilities.into_values().collect();
    capabilities.sort_by(|a, b| a.rule.cmp(&b.rule));

    let mut ranked = function_metrics.clone();
    ranked.sort_by(|a, b| {
        b.flattening
            .total_cmp(&a.flattening)
            .then(b.cyclomatic_complexity.cmp(&a.cyclomatic_complexity))
            .then(a.entry.cmp(&b.entry))
    });
    let functions = ranked
        .into_iter()
        .take(10)
        .map(|metrics| FunctionReport::new(&metrics, name_of(metrics.entry)))
        .collect();
    Ok(Report {
        schema_version: capibara_report::SCHEMA_VERSION.into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        sample: Sample {
            sha256: image.sha256.clone(),
            size: image.file_size,
            format: format_name(image.format).into(),
            arch: arch_name(image.arch).into(),
            base_address: address(image.base),
            os: image.os.to_string(),
            packing_signs: image
                .packing_signs
                .iter()
                .map(|sign| PackingSign {
                    kind: sign.kind.to_string(),
                    detail: sign.detail.clone(),
                })
                .collect(),
            dotnet: image
                .clr
                .as_ref()
                .map(|clr| if clr.il_only { "il_only" } else { "mixed_mode" }.into()),
        },
        analysis: Analysis {
            fact_schema: schema().version.clone(),
            functions: program.functions.len(),
            instructions: program.instructions.len(),
            decoded: program.decoded,
            recovery_rounds: program.rounds,
            recovery_partial: program.partial,
            facts: facts.len(),
            packs: packs
                .iter()
                .map(|pack| PackInfo {
                    name: pack.manifest.name.clone(),
                    version: pack.manifest.version.to_string(),
                })
                .collect(),
            rules: compiled.rules.len(),
            rule_steps: result.outcome.steps,
            rule_budget: budget,
            rules_partial: result.outcome.partial,
            profile: profile.name().into(),
            verdicts: verdicts.counts.clone(),
            normalization: normalization.as_ref().map(normalization_report),
        },
        capabilities,
        metrics: Metrics {
            file: file_metrics.clone(),
            functions,
            hidden_features: hidden.map(|hidden| hidden.features),
            branches: branches
                .as_ref()
                .map(|branches| BranchSummary::new(branches, &sat_solver(), name_of)),
            expressions: expressions
                .as_ref()
                .map(|expressions| ExpressionSummary::new(expressions, name_of)),
        },
        warnings,
    })
}

/// The most recovered strings that reports list.
const REPORTED_STRINGS: usize = 1000;

fn normalization_report(summary: &capibara_normalize::Summary) -> NormalizationReport {
    NormalizationReport {
        rounds: summary.rounds,
        functions_emulated: summary.emulated,
        instructions_emulated: summary.steps,
        partial: summary.partial,
        imports: summary
            .imports
            .iter()
            .map(|import| RecoveredImport {
                pass: import.pass.into(),
                library: import.library.clone(),
                name: import.name.clone(),
                slot: (import.slot < capibara_normalize::SYNTHETIC).then(|| address(import.slot)),
            })
            .collect(),
        strings: summary
            .strings
            .iter()
            .take(REPORTED_STRINGS)
            .map(|string| RecoveredString {
                pass: string.pass.into(),
                text: string.text.clone(),
                encoding: string.encoding.into(),
                site: address(string.site),
            })
            .collect(),
        strings_total: summary.strings.len(),
    }
}
