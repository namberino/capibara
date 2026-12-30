//! Fuzzes the Sleigh bridge.
//!
//! The first nine bytes choose the mode, the instruction limit, and the
//! address. The rest are the instruction bytes. Each input is lifted and
//! disassembled twice: once by a translator that keeps its caches between
//! inputs, and once by one that discards them first. The results must be
//! equal, and must satisfy the invariants of the Lifter trait.

#![no_main]

use std::cell::RefCell;

use capibara_ir::{Lifted, Lifter, Stop};
use capibara_sleigh::{Language, Sleigh};
use libfuzzer_sys::fuzz_target;

struct Translators {
    cached: Sleigh,
    reference: Sleigh,
}

impl Translators {
    fn new(id: &str) -> Translators {
        let language = Language::by_id(id).expect("embedded language");
        Translators {
            cached: Sleigh::new(language).expect("load specification"),
            reference: Sleigh::new(language).expect("load specification"),
        }
    }
}

thread_local! {
    static TRANSLATORS: RefCell<[Translators; 3]> = RefCell::new([
        Translators::new(Language::X86),
        Translators::new(Language::X86_64),
        Translators::new(Language::AARCH64),
    ]);
}

/// Panics if the result breaks an invariant of the Lifter trait.
fn check(address: u64, bytes: &[u8], max: usize, lifted: &Lifted) {
    assert!(lifted.instructions.len() <= max);
    let mut next = address;
    let mut used = 0usize;
    for instruction in &lifted.instructions {
        assert_eq!(instruction.address, next, "instructions must be contiguous");
        assert!(instruction.length > 0);
        assert!(!instruction.unimplemented || instruction.ops.is_empty());
        used += usize::from(instruction.length);
        next = instruction.next_address();
    }
    assert!(used <= bytes.len(), "instructions must fit in the bytes");
    match &lifted.stop {
        // Running out of bytes takes precedence over reaching the limit.
        Stop::Limit => assert!(lifted.instructions.len() == max && used < bytes.len()),
        Stop::EndOfBytes => assert_eq!(used, bytes.len()),
        Stop::ControlFlow => assert!(!lifted.instructions.is_empty()),
        Stop::Error(error) => assert_eq!(
            error.address, next,
            "errors come after the last instruction"
        ),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 9 {
        return;
    }
    let (control, bytes) = data.split_at(9);
    let mode = usize::from(control[0] & 3) % 3;
    let max = usize::from(control[0] >> 2) % 8;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&control[1..9]);
    // Keep most addresses in a small window, so that inputs often reuse
    // addresses that the cache has seen, and use the full range otherwise.
    let address = match raw[7] {
        0 => u64::from_le_bytes(raw),
        _ => 0x1000 + u64::from(raw[0] & 0x3f),
    };
    TRANSLATORS.with(|translators| {
        let mut translators = translators.borrow_mut();
        let pair = &mut translators[mode];
        let default = Language::by_id(pair.reference.language_id())
            .expect("embedded language")
            .context_defaults()[0];
        let lifted = pair.cached.lift(address, bytes, max);
        check(address, bytes, max, &lifted);
        pair.reference
            .set_context(default.0, default.1)
            .expect("context");
        assert_eq!(lifted, pair.reference.lift(address, bytes, max));

        let asm = pair.cached.disassemble(address, bytes);
        pair.reference
            .set_context(default.0, default.1)
            .expect("context");
        assert_eq!(asm, pair.reference.disassemble(address, bytes));
        if let (Ok(asm), Some(first)) = (&asm, lifted.instructions.first()) {
            assert_eq!(asm.length, first.length, "lift and disassemble must agree");
        }
    });
});
