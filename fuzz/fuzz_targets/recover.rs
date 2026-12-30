//! Fuzzes code recovery on raw code.
//!
//! The first byte selects the architecture; the rest is code loaded at
//! 0x1000. Recovery must finish within its budget and produce consistent
//! functions: every block's instructions are decoded, every edge goes to a
//! block of the same function, and jump table cases point at code.

#![no_main]

use std::cell::RefCell;

use capibara_disasm::{Options, recover};
use capibara_loader::{Arch, load_raw};
use capibara_sleigh::{Language, Sleigh};
use libfuzzer_sys::fuzz_target;

thread_local! {
    // Loading a specification is slow, so each thread keeps one translator
    // per architecture.
    static SLEIGH: RefCell<[Sleigh; 3]> = RefCell::new([
        Sleigh::new(Language::by_id(Language::X86).unwrap()).unwrap(),
        Sleigh::new(Language::by_id(Language::X86_64).unwrap()).unwrap(),
        Sleigh::new(Language::by_id(Language::AARCH64).unwrap()).unwrap(),
    ]);
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, code)) = data.split_first() else {
        return;
    };
    let mode = usize::from(selector & 3) % 3;
    let arch = [Arch::X86, Arch::X86_64, Arch::Aarch64][mode];
    let image = load_raw(code, arch, 0x1000);
    let options = Options {
        max_instructions: 20_000,
        ..Options::default()
    };
    let program = SLEIGH.with(|sleigh| {
        let mut sleigh = sleigh.borrow_mut();
        recover(&image, &mut sleigh[mode], &options)
    });
    for function in program.functions.values() {
        let starts: Vec<u64> = function.blocks.iter().map(|block| block.start).collect();
        for block in &function.blocks {
            assert!(!block.instructions.is_empty());
            assert_eq!(block.instructions[0], block.start);
            for address in &block.instructions {
                assert!(program.instructions.contains_key(address));
            }
            for edge in &block.successors {
                assert!(
                    starts.contains(&edge.target),
                    "{edge:?} leaves the function"
                );
            }
        }
        for table in &function.jump_tables {
            for &(_, target) in &table.cases {
                assert!(image.is_executable(target));
            }
        }
    }
});
