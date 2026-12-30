//! Library functions identified by signatures.
//!
//! Statically linked library code can make up most of a file. A signature
//! identifies a library function by its size and a hash of its bytes, with
//! the bytes that depend on where the code and its data were placed set
//! to zero: displacements of calls and jumps that leave the function,
//! displacements relative to the instruction pointer, and displacements and
//! immediates that are addresses in the image. The same library code then
//! has the same signature in every file that links it, wherever it lands.
//!
//! Signatures are text files that rule packs ship under `signatures/`:
//!
//! ```text
//! # Comments start with a number sign.
//! library zlib
//! x86_64 412 3f2a9c1e5b7d8a90 inflate
//! ```
//!
//! A `library` line names the library of the entries that follow. Each
//! entry has the architecture, the size of the function in bytes, the hash
//! in hexadecimal, and the function's name. `capibara signatures` makes
//! them from a file that has symbols.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use capibara_disasm::{Function, Program};
use capibara_loader::{Arch, Format, Image};
use iced_x86::{Decoder, DecoderOptions};

use crate::aarch64::Masks;

/// Functions smaller than this, in bytes, get no signature by default, since
/// small functions are too alike to tell apart.
pub const DEFAULT_MIN_SIZE: u64 = 24;

/// A signature of one library function.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signature {
    /// The architecture of the code.
    pub arch: Arch,
    /// The size of the function in bytes.
    pub size: u64,
    /// The hash of the function's bytes, with the bytes that depend on
    /// addresses masked.
    pub hash: u64,
    /// The library.
    pub library: String,
    /// The function's name.
    pub name: String,
}

/// A set of signatures to look functions up in.
#[derive(Clone, Debug, Default)]
pub struct Signatures {
    entries: HashMap<(Arch, u64, u64), BTreeSet<(String, String)>>,
    min_size: u64,
}

impl Signatures {
    /// Creates an empty set.
    pub fn new() -> Signatures {
        Signatures::default()
    }

    /// Adds signatures.
    pub fn extend(&mut self, signatures: impl IntoIterator<Item = Signature>) {
        for signature in signatures {
            self.min_size = if self.entries.is_empty() {
                signature.size
            } else {
                self.min_size.min(signature.size)
            };
            self.entries
                .entry((signature.arch, signature.size, signature.hash))
                .or_default()
                .insert((signature.library, signature.name));
        }
    }

    /// Returns the number of distinct function bodies.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the set has no signatures.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// An error in a signature file.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{file}:{line}: {message}")]
pub struct SignatureError {
    /// The file.
    pub file: String,
    /// The line, from 1.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

/// Parses a signature file.
pub fn parse_signatures(text: &str, file: &str) -> Result<Vec<Signature>, SignatureError> {
    let mut library: Option<String> = None;
    let mut signatures = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let error = |message: String| SignatureError {
            file: file.to_string(),
            line: index + 1,
            message,
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix("library ") {
            library = Some(name.trim().to_string());
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [arch, size, hash, name] = fields.as_slice() else {
            return Err(error(
                "expected an architecture, a size, a hash, and a name".into(),
            ));
        };
        let arch = match *arch {
            "x86" => Arch::X86,
            "x86_64" => Arch::X86_64,
            "aarch64" => Arch::Aarch64,
            other => return Err(error(format!("unknown architecture {other}"))),
        };
        let size = size
            .parse()
            .map_err(|_| error(format!("invalid size {size}")))?;
        let hash =
            u64::from_str_radix(hash, 16).map_err(|_| error(format!("invalid hash {hash}")))?;
        let Some(library) = &library else {
            return Err(error("a library line must come before the entries".into()));
        };
        signatures.push(Signature {
            arch,
            size,
            hash,
            library: library.clone(),
            name: (*name).to_string(),
        });
    }
    Ok(signatures)
}

/// Writes signatures in the text format, grouped by library and sorted.
pub fn write_signatures(signatures: &[Signature]) -> String {
    let mut by_library: BTreeMap<&str, Vec<&Signature>> = BTreeMap::new();
    for signature in signatures {
        by_library
            .entry(signature.library.as_str())
            .or_default()
            .push(signature);
    }
    let mut text =
        String::from("# Capibara function signatures: architecture, size, hash, name.\n");
    for (library, mut entries) in by_library {
        entries.sort();
        entries.dedup();
        let _ = writeln!(text, "library {library}");
        for signature in entries {
            let arch = match signature.arch {
                Arch::X86 => "x86",
                Arch::X86_64 => "x86_64",
                Arch::Aarch64 => "aarch64",
            };
            let _ = writeln!(
                text,
                "{arch} {} {:016x} {}",
                signature.size, signature.hash, signature.name
            );
        }
    }
    text
}

/// Returns the size and hash of a function, or `None` if its bytes can't
/// be read or decoded.
pub fn function_hash(image: &Image, program: &Program, function: &Function) -> Option<(u64, u64)> {
    let bitness = match image.arch {
        Arch::X86 => 32,
        Arch::X86_64 | Arch::Aarch64 => 64,
    };
    let own: BTreeSet<u64> = function.instructions().collect();
    // Runs of code with no gap wider than alignment padding. Compilers
    // move rarely run parts of a function, such as gcc's .cold parts, far
    // away, so a branch between runs depends on the layout of the file.
    let mut chunk_of: BTreeMap<u64, usize> = BTreeMap::new();
    let mut chunk = 0;
    let mut end = None;
    for &address in &own {
        if end.is_some_and(|end: u64| address > end + MAX_GAP) {
            chunk += 1;
        }
        chunk_of.insert(address, chunk);
        let length = program
            .instructions
            .get(&address)
            .map_or(1, |insn| u64::from(insn.instruction.length));
        end = Some(address + length);
    }
    let same_run = |from: u64, to: u64| chunk_of.get(&from) == chunk_of.get(&to);
    let mut masks = Masks::default();
    let mut hash = FNV_OFFSET;
    let mut size = 0u64;
    let mut add = |bytes: &[u8]| {
        for byte in bytes {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(FNV_PRIME);
        }
        size += bytes.len() as u64;
    };
    for &address in &own {
        let insn = program.instructions.get(&address)?;
        let length = usize::from(insn.instruction.length);
        let mut bytes = vec![0u8; length];
        if !image.read(address, &mut bytes) {
            return None;
        }
        if image.arch == Arch::Aarch64 {
            masks.apply(insn, &mut bytes, same_run)?;
            add(&bytes);
            continue;
        }
        let mut decoder = Decoder::with_ip(bitness, &bytes, address, DecoderOptions::NONE);
        let decoded = decoder.decode();
        if decoded.is_invalid() || decoded.len() != length {
            return None;
        }
        let offsets = decoder.get_constant_offsets(&decoded);
        let is_address = |value: u64| value != 0 && image.read_u8(value).is_some();
        let mut mask = |offset: usize, size: usize| {
            for byte in bytes.iter_mut().skip(offset).take(size) {
                *byte = 0;
            }
        };
        let branch = decoded.is_call_near()
            || decoded.is_jmp_short_or_near()
            || decoded.is_jcc_short_or_near();
        if offsets.has_immediate() {
            // iced-x86 gives the displacement of a branch as its immediate.
            let masked = if branch {
                !same_run(address, decoded.near_branch_target())
            } else {
                offsets.immediate_size() >= 4
                    && immediate_operand(&decoded)
                        .is_some_and(|operand| is_address(decoded.immediate(operand)))
            };
            if masked {
                mask(offsets.immediate_offset(), offsets.immediate_size());
            }
        }
        if offsets.has_displacement()
            && (decoded.is_ip_rel_memory_operand()
                || (offsets.displacement_size() >= 4
                    && is_address(decoded.memory_displacement64())))
        {
            mask(offsets.displacement_offset(), offsets.displacement_size());
        }
        add(&bytes);
    }
    (size > 0).then_some((size, hash))
}

/// The first operand that is an immediate, for reading its value.
fn immediate_operand(instruction: &iced_x86::Instruction) -> Option<u32> {
    (0..instruction.op_count()).find(|&operand| {
        matches!(
            instruction.op_kind(operand),
            iced_x86::OpKind::Immediate8
                | iced_x86::OpKind::Immediate16
                | iced_x86::OpKind::Immediate32
                | iced_x86::OpKind::Immediate64
                | iced_x86::OpKind::Immediate8to16
                | iced_x86::OpKind::Immediate8to32
                | iced_x86::OpKind::Immediate8to64
                | iced_x86::OpKind::Immediate32to64
        )
    })
}

/// The widest gap between instructions, in bytes, that alignment padding
/// leaves within one run of a function's code.
const MAX_GAP: u64 = 32;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Makes signatures for the functions of a file that have names from
/// symbols and at least `min_size` bytes, as functions of `library`.
pub fn make_signatures(
    image: &Image,
    program: &Program,
    library: &str,
    min_size: u64,
) -> Vec<Signature> {
    let mut signatures = Vec::new();
    for function in program.functions.values() {
        let Some(name) = &function.name else {
            continue;
        };
        // gcc names the parts of functions that it moves away with .cold.
        // Without symbols, they are parts of the functions that jump to
        // them, not functions.
        if function.thunk.is_some() || name.contains(".cold") {
            continue;
        }
        let Some((size, hash)) = function_hash(image, program, function) else {
            continue;
        };
        if size < min_size {
            continue;
        }
        signatures.push(Signature {
            arch: image.arch,
            size,
            hash,
            library: library.to_string(),
            name: without_version(name).to_string(),
        });
    }
    signatures.sort();
    signatures.dedup();
    signatures
}

/// Returns a symbol name without its ELF symbol version, such as
/// `@GLIBC_2.2.5`.
fn without_version(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

/// A function identified as library code.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LibraryFunction {
    /// The function's entry.
    pub function: u64,
    /// The library.
    pub library: String,
    /// The function's name in the library.
    pub name: String,
}

/// Identifies library functions: by signature, and in ELF files by a
/// symbol that names a function of the C library.
pub fn identify(image: &Image, program: &Program, signatures: &Signatures) -> Vec<LibraryFunction> {
    let mut found = BTreeSet::new();
    for function in program.functions.values() {
        if function.thunk.is_some() {
            continue;
        }
        if image.format == Format::Elf
            && let Some(name) = &function.name
        {
            let name = capibara_platform::normalize(name);
            if capibara_platform::prototype(image.arch, Format::Elf, "", name).is_some() {
                found.insert(LibraryFunction {
                    function: function.entry,
                    library: "libc".into(),
                    name: name.to_string(),
                });
            }
        }
        if signatures.is_empty() {
            continue;
        }
        let Some((size, hash)) = function_hash(image, program, function) else {
            continue;
        };
        if size < signatures.min_size {
            continue;
        }
        if let Some(entries) = signatures.entries.get(&(image.arch, size, hash)) {
            for (library, name) in entries {
                found.insert(LibraryFunction {
                    function: function.entry,
                    library: library.clone(),
                    name: name.clone(),
                });
            }
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_signatures() {
        let text = "# Test.\nlibrary zlib\nx86_64 412 3f2a9c1e5b7d8a90 inflate\n\nlibrary mini\nx86 30 00000000000000ff add\n";
        let signatures = parse_signatures(text, "test.sig").unwrap();
        assert_eq!(signatures.len(), 2);
        assert_eq!(signatures[0].library, "zlib");
        assert_eq!(signatures[0].hash, 0x3f2a9c1e5b7d8a90);
        assert_eq!(signatures[1].arch, Arch::X86);
        let again = parse_signatures(&write_signatures(&signatures), "again.sig").unwrap();
        let mut sorted = signatures.clone();
        sorted.sort_by(|a, b| a.library.cmp(&b.library));
        assert_eq!(again, sorted);
    }

    #[test]
    fn reports_bad_lines() {
        let error = parse_signatures("x86 1 2 f\n", "a.sig").unwrap_err();
        assert_eq!(error.line, 1);
        assert!(error.message.contains("library line"));
        let error = parse_signatures("library a\narm 1 2 f\n", "a.sig").unwrap_err();
        assert_eq!(
            (error.line, error.message.as_str()),
            (2, "unknown architecture arm")
        );
        let error = parse_signatures("library a\nx86 1 zz f\n", "a.sig").unwrap_err();
        assert!(error.message.contains("invalid hash"));
        let error = parse_signatures("library a\nx86 1\n", "a.sig").unwrap_err();
        assert!(error.message.contains("expected"));
    }
}
