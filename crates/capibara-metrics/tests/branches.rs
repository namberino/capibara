//! Tests of the branch metrics on a program whose branches have known
//! answers.

use std::path::PathBuf;
use std::sync::OnceLock;

use capibara_disasm::{Options, Program, recover};
use capibara_interp::Outcome;
use capibara_ir::Lifter;
use capibara_loader::{Image, load};
use capibara_metrics::{BiasMethod, BranchLimits, BranchMetrics, Decider, branch_metrics};
use capibara_sleigh::{Language, Sleigh};

struct Loaded {
    image: Image,
    program: Program,
    metrics: Vec<BranchMetrics>,
}

/// The test program for x86-64, analyzed once for all tests.
fn opaque() -> &'static Loaded {
    static LOADED: OnceLock<Loaded> = OnceLock::new();
    LOADED.get_or_init(|| loaded("opaque-elf-x86_64"))
}

/// The test program for ARM64, analyzed once for all tests.
fn opaque_arm64() -> &'static Loaded {
    static LOADED: OnceLock<Loaded> = OnceLock::new();
    LOADED.get_or_init(|| loaded("opaque-elf-aarch64"))
}

fn loaded(name: &str) -> Loaded {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    // The deep limits, which count rare sides with hashing.
    let metrics = branch_metrics(&image, &program, sleigh.language(), &BranchLimits::deep());
    Loaded {
        image,
        program,
        metrics,
    }
}

impl Loaded {
    fn branches(&self, name: &str) -> Vec<&BranchMetrics> {
        let entry = self
            .program
            .functions
            .values()
            .find(|function| function.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no function {name}"))
            .entry;
        self.metrics
            .iter()
            .filter(|metrics| metrics.function == entry)
            .collect()
    }

    /// The only branch that some analysis decides.
    fn decided(&self, name: &str) -> &BranchMetrics {
        let decided: Vec<&BranchMetrics> = self
            .branches(name)
            .into_iter()
            .filter(|metrics| !metrics.decided_by.is_empty())
            .collect();
        assert_eq!(decided.len(), 1, "{name}: {decided:#?}");
        decided[0]
    }

    /// The only branch of a function.
    fn only(&self, name: &str) -> &BranchMetrics {
        let branches = self.branches(name);
        assert_eq!(branches.len(), 1, "{name}: {branches:#?}");
        branches[0]
    }
}

#[test]
fn abstraction_depth_follows_the_series() {
    capibara_testdata::require!();
    for loaded in [opaque(), opaque_arm64()] {
        let _ = &loaded.image;
        let cases = [
            ("depth_constants", Decider::Constants),
            ("depth_known_bits_or", Decider::KnownBits),
            ("depth_known_bits_shift", Decider::KnownBits),
            ("depth_intervals_remainder", Decider::Intervals),
            ("depth_intervals_loop", Decider::Intervals),
            ("depth_congruences_stride", Decider::Congruences),
            ("depth_smt_product", Decider::Smt),
            ("depth_smt_squares", Decider::Smt),
        ];
        for (name, depth) in cases {
            let branch = loaded.decided(name);
            assert_eq!(branch.depth(), Some(depth), "{name}: {branch:#?}");
            assert!(
                matches!(branch.outcome, Outcome::Taken | Outcome::NotTaken),
                "{name}: {branch:#?}"
            );
            // The bias is what the analysis proved, even where the slice,
            // without loop invariants, takes both sides.
            let bias = branch.bias.expect("decided branches have a bias");
            let proved = if branch.outcome == Outcome::Taken {
                1.0
            } else {
                0.0
            };
            assert_eq!(bias.taken, proved, "{name}: {branch:#?}");
            assert_eq!(bias.method, BiasMethod::Exact, "{name}");
        }
        // The solver sees the arithmetic facts but not loop invariants.
        let constants = loaded.decided("depth_constants");
        assert!(constants.decided_by.contains(&Decider::Smt));
        let remainder = loaded.decided("depth_intervals_remainder");
        assert!(remainder.decided_by.contains(&Decider::Smt));
        let stride = loaded.decided("depth_congruences_stride");
        assert_eq!(stride.decided_by, vec![Decider::Congruences]);
        for name in ["bias_half", "bias_rare", "bias_byte", "bias_global_zero"] {
            assert!(loaded.only(name).decided_by.is_empty(), "{name}");
        }
    }
}

#[test]
fn proofs_measure_the_solver_work() {
    capibara_testdata::require!();
    for loaded in [opaque(), opaque_arm64()] {
        let product = loaded.decided("depth_smt_product").proof.unwrap();
        let squares = loaded.decided("depth_smt_squares").proof.unwrap();
        let remainder = loaded.decided("depth_intervals_remainder").proof.unwrap();
        assert!(product.complete && squares.complete && remainder.complete);
        // Bit-blasting folds the low bit of x * (x + 1) to a constant, so the
        // proof is one empty clause. The squares need reasoning modulo 8, and a
        // remainder by 10, which intervals decide at once, needs a search.
        assert_eq!(product.clauses, 1, "{product:?}");
        assert!(squares.clauses > product.clauses, "{product:?} {squares:?}");
        assert!(remainder.conflicts > 100, "{remainder:?}");
        // Branches that only the abstract analyses decide have no proof.
        assert_eq!(loaded.decided("depth_congruences_stride").proof, None);
    }
}

#[test]
fn bias_counts_the_inputs_on_each_side() {
    capibara_testdata::require!();
    for loaded in [opaque(), opaque_arm64()] {
        // The branch tests one bit, so the two values are enumerated.
        let half = loaded.only("bias_half");
        assert_eq!(half.input_bits, Some(1));
        assert_eq!(half.bias.unwrap().taken, 0.5);
        assert_eq!(half.bias.unwrap().method, BiasMethod::Exact);
        // One input of 2^32 is the magic number. The parameter arrives in a
        // 64-bit register, but only its low half matters.
        let rare = loaded.only("bias_rare");
        assert_eq!(rare.input_bits, Some(32));
        let bias = rare.bias.unwrap();
        assert_eq!(bias.method, BiasMethod::Counted);
        assert_eq!(bias.rare(), 2f64.powi(-32));
        // Three low bytes of 256.
        let byte = loaded.only("bias_byte").bias.unwrap();
        assert_eq!((byte.method, byte.rare()), (BiasMethod::Exact, 3.0 / 256.0));
        // The loop counter is below 100 for 100 of its 2^32 values.
        let loop_branches = loaded.branches("depth_intervals_loop");
        let counter = loop_branches
            .iter()
            .find(|branch| branch.decided_by.is_empty())
            .unwrap()
            .bias
            .unwrap();
        assert_eq!(counter.method, BiasMethod::Estimated);
        let expected = 100.0 * 2f64.powi(-32);
        assert!(
            counter.rare() > expected / 4.0 && counter.rare() < expected * 4.0,
            "{counter:?}"
        );
        // The product of 2^31 pairs is all ones: 2^31 of 2^64 inputs, too few
        // for samples to see.
        let global = loaded.only("bias_global_zero").bias.unwrap();
        assert!(
            matches!(global.method, BiasMethod::Estimated | BiasMethod::Bounded),
            "{global:?}"
        );
        assert!(global.rare() < 1e-3, "{global:?}");
    }
}

#[test]
fn metrics_repeat_exactly() {
    capibara_testdata::require!();
    let again = loaded("opaque-elf-x86_64").metrics;
    assert_eq!(again, opaque().metrics);
}
