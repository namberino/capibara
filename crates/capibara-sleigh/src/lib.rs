//! A bridge to Ghidra's C++ Sleigh library.
//!
//! This crate builds the Sleigh library from the sources vendored under
//! `third_party/`, compiles the processor specifications at build time, and
//! embeds them in the executable. [`Sleigh`] implements the
//! [`capibara_ir::Lifter`] trait.
//!
//! ```
//! use capibara_ir::Lifter;
//! use capibara_sleigh::{Language, Sleigh};
//!
//! let language = Language::by_id(Language::X86_64).unwrap();
//! let mut sleigh = Sleigh::new(language).unwrap();
//! // push rbp; mov rbp, rsp; ret
//! let lifted = sleigh.lift(0x1000, &[0x55, 0x48, 0x89, 0xe5, 0xc3], 16);
//! assert_eq!(lifted.instructions.len(), 3);
//! ```
//!
//! # Threads
//!
//! A [`Sleigh`] keeps internal caches and isn't safe to share. Each thread
//! creates its own. A `Sleigh` can move between threads.

mod ffi;

use capibara_ir::{
    AddressSpace, Disassembly, Instruction, LanguageInfo, LiftError, LiftErrorKind, Lifted, Lifter,
    Opcode, PcodeOp, Register, Registers, SpaceId, SpaceKind, Stop, Varnode,
};
use cxx::UniquePtr;
use thiserror::Error;

use ffi::bridge;

// The Sleigh library calls zlib to read compressed specifications. Naming
// the crate makes sure that the linker sees its library.
use libz_sys as _;

/// A language whose compiled specification is embedded at build time.
struct LanguageDef {
    id: &'static str,
    processor: &'static str,
    description: &'static str,
    sla: &'static [u8],
    program_counter: &'static str,
    context: &'static [(&'static str, u32)],
    max_instruction_length: u8,
}

include!(concat!(env!("OUT_DIR"), "/languages.rs"));

/// A processor language that Capibara can lift.
#[derive(Clone, Copy)]
pub struct Language {
    def: &'static LanguageDef,
}

impl Language {
    /// 32-bit x86.
    pub const X86: &'static str = "x86:LE:32:default";
    /// 64-bit x86.
    pub const X86_64: &'static str = "x86:LE:64:default";
    /// 64-bit ARM, little-endian.
    pub const AARCH64: &'static str = "AARCH64:LE:64:v8A";

    /// Returns every embedded language.
    pub fn all() -> impl Iterator<Item = Language> {
        LANGUAGES.iter().map(|def| Language { def })
    }

    /// Returns the language with the given Ghidra language identifier.
    pub fn by_id(id: &str) -> Option<Language> {
        Language::all().find(|language| language.id() == id)
    }

    /// The Ghidra language identifier, such as `x86:LE:64:default`.
    pub fn id(&self) -> &'static str {
        self.def.id
    }

    /// The Ghidra processor name, such as `x86`.
    pub fn processor(&self) -> &'static str {
        self.def.processor
    }

    /// A short description from the language definition.
    pub fn description(&self) -> &'static str {
        self.def.description
    }

    /// The default values of the context variables, from the processor
    /// specification.
    pub fn context_defaults(&self) -> &'static [(&'static str, u32)] {
        self.def.context
    }

    /// The longest instruction that the processor accepts, in bytes.
    /// Longer instructions are invalid.
    pub fn max_instruction_length(&self) -> u8 {
        self.def.max_instruction_length
    }
}

impl std::fmt::Debug for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Language").field(&self.def.id).finish()
    }
}

/// An error from setting up a [`Sleigh`] translator.
#[derive(Debug, Error)]
pub enum SleighError {
    /// The compiled specification couldn't be loaded.
    #[error("failed to load the specification for {language}: {message}")]
    Load {
        /// The language identifier.
        language: &'static str,
        /// The message from Sleigh.
        message: String,
    },
    /// A context variable couldn't be set.
    #[error("failed to set context variable {name}: {message}")]
    Context {
        /// The name of the variable.
        name: String,
        /// The message from Sleigh.
        message: String,
    },
    /// The specification describes something that Capibara doesn't support.
    #[error("unsupported specification: {0}")]
    Unsupported(String),
}

/// A Sleigh translator for one language.
pub struct Sleigh {
    context: UniquePtr<bridge::Context>,
    language: Language,
    info: LanguageInfo,
}

impl Sleigh {
    /// Creates a translator and applies the language's default context.
    pub fn new(language: Language) -> Result<Sleigh, SleighError> {
        let mut message = String::new();
        let context = bridge::new_context(language.def.sla, &mut message);
        if context.is_null() {
            return Err(SleighError::Load {
                language: language.id(),
                message,
            });
        }
        let info = describe(&context, language)?;
        let mut context = context;
        context
            .pin_mut()
            .set_max_length(u32::from(language.max_instruction_length()));
        let mut sleigh = Sleigh {
            context,
            language,
            info,
        };
        for &(name, value) in language.context_defaults() {
            sleigh.set_context(name, value)?;
        }
        Ok(sleigh)
    }

    /// Returns the language of this translator.
    pub fn language_id(&self) -> &'static str {
        self.language.id()
    }

    /// Sets the default value of a context variable, such as `addrsize` for
    /// x86. The value applies to every later call.
    pub fn set_context(&mut self, name: &str, value: u32) -> Result<(), SleighError> {
        let mut message = String::new();
        if self
            .context
            .pin_mut()
            .set_context_default(name, value, &mut message)
        {
            Ok(())
        } else {
            Err(SleighError::Context {
                name: name.to_string(),
                message,
            })
        }
    }
}

impl Sleigh {
    /// Returns how many times this translator has discarded Sleigh's
    /// internal caches. Tests use it to check that caches are reused when
    /// that is safe.
    #[doc(hidden)]
    pub fn cache_resets(&self) -> u64 {
        self.context
            .as_ref()
            .map_or(0, |context| context.reset_count())
    }
}

impl Lifter for Sleigh {
    fn language(&self) -> &LanguageInfo {
        &self.info
    }

    fn lift(&mut self, address: u64, bytes: &[u8], max: usize) -> Lifted {
        let mut raw = bridge::RawLift::default();
        self.context.pin_mut().lift(address, bytes, max, &mut raw);
        convert_lift(&raw)
    }

    fn disassemble(&mut self, address: u64, bytes: &[u8]) -> Result<Disassembly, LiftError> {
        let mut raw = bridge::RawDisassembly::default();
        self.context.pin_mut().disassemble(address, bytes, &mut raw);
        if !raw.ok {
            return Err(LiftError {
                address,
                kind: error_kind(raw.error_kind),
                message: raw.error_message,
            });
        }
        let length =
            u8::try_from(raw.length).map_err(|_| internal(address, "instruction too long"))?;
        Ok(Disassembly {
            address,
            length,
            mnemonic: raw.mnemonic,
            operands: raw.operands,
        })
    }
}

/// Reads the address spaces, registers, and user operations.
fn describe(
    context: &UniquePtr<bridge::Context>,
    language: Language,
) -> Result<LanguageInfo, SleighError> {
    let mut raw = bridge::RawLanguage::default();
    let mut message = String::new();
    let context = context.as_ref().expect("context isn't null");
    if !context.describe(&mut raw, &mut message) {
        return Err(SleighError::Load {
            language: language.id(),
            message,
        });
    }
    let mut spaces = Vec::with_capacity(raw.spaces.len());
    for space in &raw.spaces {
        let kind = SpaceKind::from_raw(space.kind).ok_or_else(|| {
            SleighError::Unsupported(format!("space {} has type {}", space.name, space.kind))
        })?;
        spaces.push(AddressSpace {
            id: SpaceId(space.index),
            name: space.name.clone(),
            kind,
            address_size: space.address_size,
            word_size: space.word_size,
            big_endian: space.big_endian,
        });
    }
    let registers = raw
        .registers
        .iter()
        .map(|register| Register {
            name: register.name.clone(),
            varnode: convert_varnode(register.location),
        })
        .collect();
    Ok(LanguageInfo {
        id: language.id().to_string(),
        spaces,
        code_space: SpaceId(raw.code_space),
        unique_space: SpaceId(raw.unique_space),
        constant_space: SpaceId(raw.constant_space),
        registers: Registers::new(registers),
        user_ops: raw.user_ops,
        program_counter: language.def.program_counter.to_string(),
    })
}

fn convert_varnode(raw: bridge::RawVarnode) -> Varnode {
    Varnode::new(SpaceId(raw.space), raw.offset, raw.size)
}

fn error_kind(raw: u32) -> LiftErrorKind {
    match raw {
        0 => LiftErrorKind::InvalidInstruction,
        1 => LiftErrorKind::Truncated,
        2 => LiftErrorKind::AddressOutOfRange,
        3 => LiftErrorKind::Misaligned,
        _ => LiftErrorKind::Internal,
    }
}

fn internal(address: u64, message: &str) -> LiftError {
    LiftError {
        address,
        kind: LiftErrorKind::Internal,
        message: message.to_string(),
    }
}

/// Converts the flat arrays from the shim into instructions. Every index is
/// checked, so a bug in the shim becomes an error rather than a panic.
fn convert_lift(raw: &bridge::RawLift) -> Lifted {
    let mut instructions = Vec::with_capacity(raw.instructions.len());
    for instruction in &raw.instructions {
        match convert_instruction(raw, instruction) {
            Ok(instruction) => instructions.push(instruction),
            Err(error) => {
                return Lifted {
                    instructions,
                    stop: Stop::Error(error),
                };
            }
        }
    }
    let stop = match raw.stop {
        0 => Stop::Limit,
        1 => Stop::EndOfBytes,
        2 => Stop::ControlFlow,
        3 => Stop::Error(LiftError {
            address: raw.error_address,
            kind: error_kind(raw.error_kind),
            message: raw.error_message.clone(),
        }),
        other => Stop::Error(internal(
            raw.error_address,
            &format!("unknown stop reason {other}"),
        )),
    };
    Lifted { instructions, stop }
}

fn convert_instruction(
    raw: &bridge::RawLift,
    instruction: &bridge::RawInstruction,
) -> Result<Instruction, LiftError> {
    let address = instruction.address;
    let length =
        u8::try_from(instruction.length).map_err(|_| internal(address, "instruction too long"))?;
    let ops = slice(&raw.ops, instruction.op_start, instruction.op_count)
        .ok_or_else(|| internal(address, "operation range out of bounds"))?;
    let mut converted = Vec::with_capacity(ops.len());
    for op in ops {
        let opcode = Opcode::from_raw(op.opcode)
            .ok_or_else(|| internal(address, &format!("unknown opcode {}", op.opcode)))?;
        let inputs = slice(&raw.inputs, op.input_start, op.input_count)
            .ok_or_else(|| internal(address, "input range out of bounds"))?;
        converted.push(PcodeOp {
            opcode,
            output: op.has_output.then(|| convert_varnode(op.output)),
            inputs: inputs.iter().copied().map(convert_varnode).collect(),
        });
    }
    Ok(Instruction {
        address,
        length,
        ops: converted,
        unimplemented: instruction.unimplemented,
    })
}

fn slice<T>(items: &[T], start: u32, count: u32) -> Option<&[T]> {
    let start = usize::try_from(start).ok()?;
    let end = start.checked_add(usize::try_from(count).ok()?)?;
    items.get(start..end)
}

/// Returns the name that Ghidra's C++ code gives a raw operation code. Tests
/// use it to check that [`Opcode`] matches Ghidra.
#[doc(hidden)]
pub fn ghidra_opcode_name(opcode: u32) -> String {
    bridge::opcode_name(opcode)
}
