//! Compares Sleigh's x86 decoding with the iced-x86 decoder.
//!
//! Both decoders read the same bytes, and the comparison checks five things
//! in order: whether each decoder accepts the bytes, the instruction length,
//! the mnemonic, the registers in the operands, and the target of relative
//! branches. The first check that fails names the class of the
//! disagreement, together with the mnemonic involved.
//!
//! Each disagreement is either a bug in one decoder or a known difference
//! in conventions. The known differences are listed, with the reason for
//! each, in `known-differences.toml`. Tests fail on any class that isn't
//! listed there, so every disagreement stays explained.

mod compare;
mod known;
mod random;

use std::collections::BTreeMap;

use capibara_loader::Image;
use capibara_sleigh::Sleigh;
use serde::Serialize;

pub use compare::{Bitness, DiffKind, Outcome, compare};
pub use known::{KnownDifference, KnownDifferences};
pub use random::InstructionGenerator;

/// Identifies a class of disagreements.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Class {
    /// The processor mode, 32 or 64.
    pub bits: u32,
    /// What disagreed.
    pub kind: DiffKind,
    /// The mnemonic involved, from iced-x86 when it decoded the bytes and
    /// from Sleigh otherwise, in lowercase.
    pub mnemonic: String,
}

/// One disagreement, kept as an example of its class.
#[derive(Clone, Debug, Serialize)]
pub struct Example {
    /// The address of the instruction.
    pub address: String,
    /// The instruction bytes, in hexadecimal.
    pub bytes: String,
    /// The bytes after the instruction that the decoders also saw, in
    /// hexadecimal.
    pub following: String,
    /// The iced-x86 decoding.
    pub iced: String,
    /// The Sleigh decoding.
    pub sleigh: String,
}

/// Counts for one class of disagreements.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ClassStats {
    /// How many instructions fell into the class.
    pub count: u64,
    /// A few examples.
    pub examples: Vec<Example>,
}

/// The result of comparing many instructions.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    /// How many instructions were compared.
    pub compared: u64,
    /// How many instructions both decoders rejected.
    pub both_invalid: u64,
    /// How many instructions both decoders decoded the same way.
    pub agreed: u64,
    /// Disagreements, by class.
    pub classes: BTreeMap<String, ClassStats>,
    /// How many examples to keep for each class.
    #[serde(skip)]
    pub max_examples: usize,
}

impl Report {
    /// Creates an empty report that keeps up to `max_examples` examples for
    /// each class.
    pub fn new(max_examples: usize) -> Report {
        Report {
            max_examples,
            ..Report::default()
        }
    }

    /// Adds the outcome of one comparison.
    pub fn add(&mut self, outcome: &Outcome) {
        self.compared += 1;
        match outcome {
            Outcome::BothInvalid => self.both_invalid += 1,
            Outcome::Agree { .. } => self.agreed += 1,
            Outcome::Disagree { class, example, .. } => {
                let stats = self.classes.entry(class.key()).or_default();
                stats.count += 1;
                if stats.examples.len() < self.max_examples {
                    stats.examples.push(example.clone());
                }
            }
        }
    }

    /// Returns the number of disagreements.
    pub fn disagreements(&self) -> u64 {
        self.classes.values().map(|stats| stats.count).sum()
    }

    /// Returns the share of compared instructions that disagree.
    pub fn disagreement_rate(&self) -> f64 {
        if self.compared == 0 {
            0.0
        } else {
            self.disagreements() as f64 / self.compared as f64
        }
    }

    /// Adds every count and example of another report.
    pub fn merge(&mut self, other: Report) {
        self.compared += other.compared;
        self.both_invalid += other.both_invalid;
        self.agreed += other.agreed;
        for (key, stats) in other.classes {
            let entry = self.classes.entry(key).or_default();
            entry.count += stats.count;
            for example in stats.examples {
                if entry.examples.len() < self.max_examples {
                    entry.examples.push(example);
                }
            }
        }
    }
}

impl Class {
    /// Returns the class as `bits:kind:mnemonic`, such as
    /// `64:sleigh_rejects:vprotd@xop`, the form that
    /// `known-differences.toml` uses.
    pub fn key(&self) -> String {
        format!("{}:{}:{}", self.bits, self.kind.name(), self.mnemonic)
    }
}

/// Compares every instruction in the code sections of an image.
///
/// The sweep follows iced-x86's lengths, so that one disagreement doesn't
/// shift the rest of the sweep. Where iced-x86 rejects the bytes, it
/// follows Sleigh, and where both reject them, it moves on by one byte.
pub fn compare_image(sleigh: &mut Sleigh, image: &Image, report: &mut Report) {
    let bitness = match image.arch {
        capibara_loader::Arch::X86 => Bitness::Bits32,
        capibara_loader::Arch::X86_64 => Bitness::Bits64,
        // iced-x86 decodes only x86.
        capibara_loader::Arch::Aarch64 => return,
    };
    for section in &image.code_sections {
        let bytes = image.code_bytes(section);
        let mut offset = 0usize;
        while offset < bytes.len() {
            let Some(address) = section.address.checked_add(offset as u64) else {
                break;
            };
            let outcome = compare(sleigh, bitness, address, &bytes[offset..]);
            report.add(&outcome);
            offset += outcome.advance().max(1);
        }
    }
}

/// Compares the first instruction of `count` generated byte strings.
pub fn compare_random(
    sleigh: &mut Sleigh,
    bitness: Bitness,
    seed: u64,
    count: u64,
    report: &mut Report,
) {
    let mut generator = InstructionGenerator::new(seed, bitness);
    for i in 0..count {
        // A new address for each sample, so that Sleigh never has to
        // discard a cached decoding of other bytes at the same address.
        let address = 0x1000_0000 + (i % 0x100_0000) * 0x20;
        let bytes = generator.next_bytes();
        let outcome = compare(sleigh, bitness, address, &bytes);
        report.add(&outcome);
    }
}
