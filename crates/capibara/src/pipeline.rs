//! The analysis of a file: loading, code recovery, fact extraction,
//! normalization, and the formal metrics.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use anyhow::{Context, Result};
use capibara_disasm::{Options, Program, recover};
use capibara_facts::{Facts, Signatures, extract_with_signatures};
use capibara_ir::Lifter;
use capibara_loader::{Arch, Image, Os};
use capibara_metrics::{
    BranchLimits, BranchMetrics, ExpressionMetrics, FileMetrics, Formal, FormalLimits,
    FunctionMetrics, SimplifyLimits, classical, fingerprint, formal_metrics, formal_metrics_of,
};
use capibara_sleigh::{Language, Sleigh};

/// How much work an analysis spends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Skips normalization, the formal metrics, and the search for
    /// execution witnesses.
    Fast,
    /// Runs everything within moderate limits.
    #[default]
    Default,
    /// Runs everything with higher limits.
    Deep,
}

impl Profile {
    /// Every profile, from the least work to the most.
    pub const ALL: [Profile; 3] = [Profile::Fast, Profile::Default, Profile::Deep];

    /// Returns the profile's name: fast, default, or deep.
    pub fn name(self) -> &'static str {
        match self {
            Profile::Fast => "fast",
            Profile::Default => "default",
            Profile::Deep => "deep",
        }
    }

    /// Returns the profile with a name.
    pub fn parse(name: &str) -> Option<Profile> {
        Profile::ALL
            .into_iter()
            .find(|profile| profile.name() == name)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Code without a file format, such as shellcode, and where it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Raw {
    /// The architecture of the code.
    pub arch: Arch,
    /// The address of the first byte.
    pub base: u64,
    /// The operating system that the code runs on, which rules can test
    /// and whose process normalization emulates it in. When it is
    /// unknown, normalization emulates a Windows process.
    pub os: Os,
}

impl fmt::Display for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {:#x} on {}", self.arch, self.base, self.os)
    }
}

/// A file after loading, code recovery, fact extraction, and
/// normalization.
pub struct Analyzed {
    /// The memory image.
    pub image: Image,
    /// The recovered code.
    pub program: Program,
    /// The facts, those that normalization adds included.
    pub facts: Facts,
    /// The language that lifted the code.
    pub language: capibara_ir::LanguageInfo,
    /// What normalization did, if it ran.
    pub normalization: Option<capibara_normalize::Summary>,
    /// The classical metrics of the file as it is, before normalization.
    pub classical: (FileMetrics, Vec<FunctionMetrics>),
    /// The metrics of the conditional branches, if they were computed.
    pub branches: Option<Vec<BranchMetrics>>,
    /// The simplified expressions, if they were computed.
    pub expressions: Option<Vec<ExpressionMetrics>>,
    /// The edges that constant branches never take, as pairs of block
    /// addresses.
    pub infeasible: HashSet<(u64, u64)>,
    /// The messages and failures of the plugins that ran, which the report
    /// lists with its warnings.
    pub plugin_messages: Vec<String>,
}

impl Analyzed {
    /// Runs the plugins of a rule set, adding the facts that they add.
    /// Store the facts in the cache before, so that the cache holds the
    /// facts of analysis alone.
    pub fn run_plugins(&mut self, rules: &crate::RuleSet) {
        let messages = rules.run_plugins(&self.image, &mut self.facts);
        self.plugin_messages.extend(messages);
    }
}

/// What a profile runs after code recovery and fact extraction.
struct Passes {
    /// The normalization passes of M3, if they run.
    normalization: Option<capibara_normalize::Options>,
    /// The branch metrics, expression simplification, and their passes,
    /// if they run.
    formal: Option<FormalLimits>,
}

impl Passes {
    /// The passes of a profile.
    fn of(profile: Profile) -> Passes {
        match profile {
            Profile::Fast => Passes {
                normalization: None,
                formal: None,
            },
            Profile::Default => Passes {
                normalization: Some(capibara_normalize::Options::default()),
                formal: Some(FormalLimits {
                    branches: BranchLimits::default(),
                    expressions: Some(SimplifyLimits::default()),
                }),
            },
            Profile::Deep => Passes {
                normalization: Some(capibara_normalize::Options {
                    emulation: capibara_interp::EmulationLimits {
                        steps: 5_000_000,
                        depth: 16,
                        idle: 2_000_000,
                    },
                    max_roots: 2048,
                    max_steps: 200_000_000,
                    max_rounds: 5,
                    ..capibara_normalize::Options::default()
                }),
                formal: Some(FormalLimits {
                    branches: BranchLimits::deep(),
                    expressions: Some(SimplifyLimits {
                        iterations: 20,
                        nodes: 50_000,
                        per_function: 1024,
                        ..SimplifyLimits::default()
                    }),
                }),
            },
        }
    }
}

/// Loads a file, or raw code, into a memory image.
pub fn load(data: &[u8], raw: Option<Raw>) -> Result<Image> {
    Ok(match raw {
        Some(raw) => {
            let mut image = capibara_loader::load_raw(data, raw.arch, raw.base);
            image.os = raw.os;
            image
        }
        None => capibara_loader::load(data)?,
    })
}

/// Analyzes a file, or raw code: loads it, recovers its code, and
/// extracts its facts, identifying library functions with `signatures`,
/// then runs what the profile runs after that: normalization and the
/// formal metrics. The search for witnesses runs later, when a report is
/// built.
pub fn analyze(
    data: &[u8],
    raw: Option<Raw>,
    signatures: &Signatures,
    profile: Profile,
) -> Result<Analyzed> {
    let passes = Passes::of(profile);
    let image = load(data, raw)?;
    let language = Language::by_id(image.arch.sleigh_language())
        .with_context(|| format!("no embedded language for {}", image.arch))?;
    let mut sleigh = Sleigh::new(language)?;
    let program = recover(&image, &mut sleigh, &Options::default());
    let language = sleigh.language().clone();
    // The formal metrics need only the recovered code, so they run while
    // facts are extracted. Normalization may change some functions, whose
    // metrics are computed again below.
    let fingerprints: BTreeMap<u64, u64> = program
        .functions
        .iter()
        .map(|(&entry, function)| (entry, fingerprint(function)))
        .collect();
    let (facts, formal) = std::thread::scope(|scope| {
        let formal = passes.formal.as_ref().map(|limits| {
            let (image, program, language) = (&image, &program, &language);
            scope.spawn(move || formal_metrics(image, program, language, limits))
        });
        let facts = extract_with_signatures(data, &image, &program, sleigh.language(), signatures);
        let formal = formal.map(|handle| handle.join().expect("the formal metrics don't panic"));
        (facts, formal)
    });
    let metrics = classical(&image, &program);
    let mut analyzed = match &passes.normalization {
        None => Analyzed {
            image,
            program,
            facts,
            language,
            normalization: None,
            classical: metrics,
            branches: None,
            expressions: None,
            infeasible: HashSet::new(),
            plugin_messages: Vec::new(),
        },
        Some(options) => {
            let normalized = capibara_normalize::normalize(
                data,
                image,
                program,
                facts,
                &mut sleigh,
                signatures,
                options,
            );
            Analyzed {
                image: normalized.image,
                program: normalized.program,
                facts: normalized.facts,
                language,
                normalization: Some(normalized.summary),
                classical: metrics,
                branches: None,
                expressions: None,
                infeasible: HashSet::new(),
                plugin_messages: Vec::new(),
            }
        }
    };
    if let (Some(limits), Some(mut formal)) = (&passes.formal, formal) {
        // Normalization may have changed functions or added them: compute
        // their metrics on the code as it left them.
        let changed: BTreeSet<u64> = analyzed
            .program
            .functions
            .iter()
            .filter(|(entry, function)| fingerprints.get(entry) != Some(&fingerprint(function)))
            .map(|(&entry, _)| entry)
            .collect();
        let fresh = if changed.is_empty() {
            Formal::default()
        } else {
            formal_metrics_of(
                &analyzed.image,
                &analyzed.program,
                &analyzed.language,
                limits,
                Some(&changed),
            )
        };
        let program = &analyzed.program;
        formal.merge(fresh, &changed, |entry| {
            program.functions.contains_key(&entry)
        });
        let infeasible = capibara_normalize::add_branch_facts(
            &mut analyzed.facts,
            &analyzed.program,
            &formal.branches,
        );
        capibara_normalize::add_expression_facts(&mut analyzed.facts, &formal.expressions);
        analyzed.infeasible = infeasible.into_iter().collect();
        analyzed.branches = Some(formal.branches);
        analyzed.expressions = limits.expressions.map(|_| formal.expressions);
    }
    Ok(analyzed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_have_names() {
        for profile in Profile::ALL {
            assert_eq!(Profile::parse(profile.name()), Some(profile));
        }
        assert_eq!(Profile::parse("quick"), None);
        assert_eq!(Profile::default().to_string(), "default");
    }
}
