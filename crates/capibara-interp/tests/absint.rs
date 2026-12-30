//! Tests of the abstract interpreter on a program whose branches have
//! known answers.

use std::collections::BTreeMap;
use std::path::PathBuf;

use capibara_disasm::{Function, Options, Program, recover};
use capibara_interp::{Analysis, AnalysisLimits, Outcome, analyze_branches, find_branches};
use capibara_ir::Lifter;
use capibara_loader::{Arch, Image, load, load_raw};
use capibara_sleigh::{Language, Sleigh};

/// The builds of the program for each architecture.
const OPAQUE: [&str; 2] = ["opaque-elf-x86_64", "opaque-elf-aarch64"];

struct Loaded {
    image: Image,
    program: Program,
    sleigh: Sleigh,
}

fn loaded(name: &str) -> Loaded {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    recovered(load(&std::fs::read(path).unwrap()).unwrap())
}

fn recovered(image: Image) -> Loaded {
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    Loaded {
        image,
        program,
        sleigh,
    }
}

/// The outcomes of each analysis for each branch of a function, by the
/// address of the branch.
fn outcomes(loaded: &Loaded, name: &str) -> BTreeMap<u64, Vec<(Analysis, Outcome)>> {
    let function = loaded
        .program
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no function {name}"));
    outcomes_of(loaded, function)
}

fn outcomes_of(loaded: &Loaded, function: &Function) -> BTreeMap<u64, Vec<(Analysis, Outcome)>> {
    let name = function.entry;
    let language = loaded.sleigh.language();
    let model = loaded.program.call_model(&loaded.image, language);
    let ssa = loaded.program.ssa(function, language, &model);
    let (graph, starts) = function.graph();
    let branches = find_branches(&graph, &starts, &ssa);
    let mut result: BTreeMap<u64, Vec<(Analysis, Outcome)>> = BTreeMap::new();
    for analysis in Analysis::ALL {
        let found = analyze_branches(
            analysis,
            function,
            &ssa,
            &branches,
            &loaded.image,
            &AnalysisLimits::default(),
        );
        assert!(found.complete, "{name:x}: {analysis:?} gave up");
        for (branch, outcome) in branches.iter().zip(found.outcomes) {
            result
                .entry(branch.address)
                .or_default()
                .push((analysis, outcome));
        }
    }
    result
}

/// The analyses that decide each decided branch, and the number of
/// branches that no analysis decides.
fn decisions(loaded: &Loaded, name: &str) -> (Vec<Vec<Analysis>>, usize) {
    let mut decided = Vec::new();
    let mut undecided = 0;
    for (_, results) in outcomes(loaded, name) {
        let deciders: Vec<Analysis> = results
            .iter()
            .filter(|(_, outcome)| outcome.is_decided())
            .map(|(analysis, _)| *analysis)
            .collect();
        if deciders.is_empty() {
            undecided += 1;
        } else {
            decided.push(deciders);
        }
    }
    (decided, undecided)
}

#[test]
fn analyses_decide_the_branches_they_should() {
    capibara_testdata::require!();
    let loaded: BTreeMap<&str, Loaded> = OPAQUE.iter().map(|&name| (name, loaded(name))).collect();
    use Analysis::*;
    let cases: &[(&str, &[Analysis], usize)] = &[
        (
            "depth_constants",
            &[Constants, KnownBits, Intervals, Congruences],
            0,
        ),
        (
            "depth_known_bits_or",
            &[KnownBits, Intervals, Congruences],
            0,
        ),
        ("depth_known_bits_shift", &[KnownBits, Congruences], 0),
        ("depth_intervals_remainder", &[Intervals, Congruences], 0),
        // The loop condition itself stays undecided.
        ("depth_intervals_loop", &[Intervals, Congruences], 1),
        ("depth_congruences_stride", &[Congruences], 1),
        ("depth_smt_product", &[], 1),
        ("depth_smt_squares", &[], 1),
        ("bias_half", &[], 1),
        ("bias_rare", &[], 1),
        ("bias_byte", &[], 1),
        ("bias_global_zero", &[], 1),
    ];
    let mut failures = Vec::new();
    for (program, &(name, expected, undecided)) in OPAQUE
        .iter()
        .flat_map(|program| cases.iter().map(move |case| (program, case)))
    {
        let (decided, left) = decisions(&loaded[program], name);
        let expected_decided: Vec<Vec<Analysis>> = if expected.is_empty() {
            Vec::new()
        } else {
            vec![expected.to_vec()]
        };
        if decided != expected_decided || left != undecided {
            failures.push(format!(
                "{program} {name}: decided {decided:?} with {left} undecided, expected {expected_decided:?} with {undecided} undecided"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn branches_behind_decided_branches_are_unreachable() {
    capibara_testdata::require!();
    for name in OPAQUE {
        let loaded = loaded(name);
        let results = outcomes(&loaded, "depth_known_bits_dead");
        assert_eq!(results.len(), 2, "{results:?}");
        let (outer, inner) = {
            let mut values = results.values();
            (values.next().unwrap(), values.next().unwrap())
        };
        // Constant propagation decides neither branch.
        assert_eq!(outer[0], (Analysis::Constants, Outcome::Unknown));
        assert_eq!(inner[0], (Analysis::Constants, Outcome::Unknown));
        // Known bits decide the outer branch, and so the inner one can't run.
        assert!(outer[1].1 == Outcome::Taken || outer[1].1 == Outcome::NotTaken);
        assert_eq!(inner[1], (Analysis::KnownBits, Outcome::Unreachable));
    }
}

#[test]
#[ignore]
fn print_ssa() {
    let loaded = loaded("opaque-elf-x86_64");
    let name = std::env::var("FUNCTION").unwrap();
    let function = loaded
        .program
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some(name.as_str()))
        .unwrap();
    let language = loaded.sleigh.language();
    let model = loaded.program.call_model(&loaded.image, language);
    let ssa = loaded.program.ssa(function, language, &model);
    for (index, block) in ssa.blocks.iter().enumerate() {
        println!("block {index}");
        for phi in &block.phis {
            println!("  phi {:?} = {:?}", phi.output, phi.inputs);
        }
        for op in &block.ops {
            let cell = op.output.map(|id| ssa.value(id).cell);
            println!(
                "  {:x} {:?} = {:?} {:?}  {:?}",
                op.address, op.output, op.opcode, op.inputs, cell
            );
        }
    }
}

#[test]
#[ignore]
fn trace_function() {
    let loaded = loaded("opaque-elf-x86_64");
    let name = std::env::var("FUNCTION").unwrap();
    println!("{:?}", outcomes(&loaded, &name));
}

/// A loop runs twice, with 3 and then 5, and looks through an operation in
/// an earlier block for the number, so the block must run again when the
/// number changes although nothing that it reads directly does.
#[test]
fn values_from_other_blocks_stay_current() {
    // mov ecx, 3; loop: mov al, cl; jp +1; nop; movzx ebx, al; jp +1; nop;
    // cmp ebx, 4; ja out; mov ecx, 5; dec esi; jne loop; out: ret
    let part_of_register = vec![
        0xb9, 0x03, 0x00, 0x00, 0x00, 0x88, 0xc8, 0x7a, 0x01, 0x90, 0x0f, 0xb6, 0xd8, 0x7a, 0x01,
        0x90, 0x83, 0xfb, 0x04, 0x77, 0x09, 0xb9, 0x05, 0x00, 0x00, 0x00, 0xff, 0xce, 0x75, 0xe7,
        0xc3,
    ];
    let words: [u32; 14] = [
        0x5280_0061, // mov w1, #3
        0x1ac1_0802, // loop: udiv w2, w0, w1
        0x1b01_7c43, // mul w3, w2, w1
        0x3400_0046, // cbz w6, +8
        0xd503_201f, // nop
        0x4b03_0004, // sub w4, w0, w3
        0x3400_0046, // cbz w6, +8
        0xd503_201f, // nop
        0x7100_0c9f, // cmp w4, #3
        0x5400_0082, // b.hs out
        0x5280_00a1, // mov w1, #5
        0x7100_04a5, // subs w5, w5, #1
        0x54ff_fea1, // b.ne loop
        0xd65f_03c0, // out: ret
    ];
    let remainder = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut wrong = Vec::new();
    for (arch, code, branch) in [
        (Arch::X86_64, part_of_register, 0x1013),
        (Arch::Aarch64, remainder, 0x1024),
    ] {
        let loaded = recovered(load_raw(&code, arch, 0x1000));
        let results = outcomes_of(&loaded, &loaded.program.functions[&0x1000]);
        wrong.extend(
            results[&branch]
                .iter()
                .filter(|(_, outcome)| *outcome != Outcome::Unknown)
                .map(|decision| (arch, *decision)),
        );
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
