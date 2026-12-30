//! Checks that every disagreement between Sleigh and iced-x86 is explained.

use std::path::PathBuf;

use capibara_difftest::{Bitness, KnownDifferences, Report, compare_image, compare_random};
use capibara_sleigh::{Language, Sleigh};

fn sleigh(id: &str) -> Sleigh {
    Sleigh::new(Language::by_id(id).unwrap()).unwrap()
}

/// The corpus is compiler output, which uses none of the encodings where
/// the decoders differ, so they must agree on every instruction.
#[test]
fn decoders_agree_on_the_corpus() {
    capibara_testdata::require!();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bin");
    let mut x86 = sleigh(Language::X86);
    let mut x86_64 = sleigh(Language::X86_64);
    let mut report = Report::new(3);
    let mut files = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let data = std::fs::read(&path).unwrap();
        // Files of raw code, such as shellcode, name their architecture.
        let image = if path.extension().is_some_and(|extension| extension == "bin") {
            let arch = if path.to_string_lossy().contains("x86_64") {
                capibara_loader::Arch::X86_64
            } else {
                capibara_loader::Arch::X86
            };
            capibara_loader::load_raw(&data, arch, 0)
        } else {
            capibara_loader::load(&data).unwrap()
        };
        let sleigh = match image.arch {
            capibara_loader::Arch::X86 => &mut x86,
            capibara_loader::Arch::X86_64 => &mut x86_64,
            // iced-x86 decodes only x86.
            capibara_loader::Arch::Aarch64 => continue,
        };
        compare_image(sleigh, &image, &mut report);
        files += 1;
    }
    assert!(files >= 7);
    assert!(report.compared > 3000);
    assert_eq!(report.disagreements(), 0, "{:#?}", report.classes);
}

/// Generated instructions reach many odd encodings. Each class of
/// disagreement must have an entry in known-differences.toml.
#[test]
fn every_disagreement_on_generated_instructions_is_explained() {
    let mut report = Report::new(1);
    compare_random(
        &mut sleigh(Language::X86),
        Bitness::Bits32,
        1,
        20_000,
        &mut report,
    );
    compare_random(
        &mut sleigh(Language::X86_64),
        Bitness::Bits64,
        1,
        20_000,
        &mut report,
    );
    assert!(
        report.disagreements() > 0,
        "the generator should reach odd encodings"
    );
    let known = KnownDifferences::builtin();
    let unexplained = known.unexplained(&report);
    assert!(
        unexplained.is_empty(),
        "unexplained classes: {unexplained:#?}"
    );
}
