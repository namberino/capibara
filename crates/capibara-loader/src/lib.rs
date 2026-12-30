//! Loads PE and ELF files into a memory image.
//!
//! The memory image follows what the operating system's loader maps, not
//! what the section headers claim:
//!
//! - For ELF files, the regions are the `PT_LOAD` segments. Malware often
//!   corrupts or removes section headers, and the kernel ignores them.
//!   Files without segments, such as relocatable objects, fall back to the
//!   allocated sections.
//! - For PE files, the regions are the headers and the sections, placed at
//!   the image base as Windows places them.
//!
//! Besides the memory image, the loader reads what later stages need to
//! find code and to describe the file: imports, exports, entry points,
//! symbols, pointers that relocations reveal, function starts from
//! exception-handling data, and signs of packing. It reads these through the
//! memory image wherever the operating system does, so that the results
//! match what runs.
//!
//! Every input is treated as hostile. Truncated files load as far as their
//! bytes go, sizes are checked for overflow, and every table has a limit on
//! the number of entries read. Damage that the loader works around is
//! recorded in [`Image::warnings`].

mod elf;
mod memory;
mod packing;
mod pe;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use packing::{HIGH_ENTROPY, PackingSign, PackingSignKind, entropy};

/// The format of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Portable Executable, used by Windows.
    Pe,
    /// Executable and Linkable Format, used by Linux and other systems.
    Elf,
    /// Raw code without headers, such as shellcode.
    Raw,
}

/// The processor architecture of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    X86_64,
    /// 64-bit ARM, little-endian.
    Aarch64,
}

impl Arch {
    /// Returns the identifier of the Sleigh language for this architecture.
    pub fn sleigh_language(self) -> &'static str {
        match self {
            Arch::X86 => "x86:LE:32:default",
            Arch::X86_64 => "x86:LE:64:default",
            Arch::Aarch64 => "AARCH64:LE:64:v8A",
        }
    }

    /// Returns the size of a pointer in bytes.
    pub fn pointer_size(self) -> u8 {
        match self {
            Arch::X86 => 4,
            Arch::X86_64 | Arch::Aarch64 => 8,
        }
    }

    /// Returns the name of the register that holds the return address of a
    /// call in the Sleigh language, or `None` if calls push it.
    pub fn link_register(self) -> Option<&'static str> {
        match self {
            Arch::X86 | Arch::X86_64 => None,
            Arch::Aarch64 => Some("x30"),
        }
    }

    /// Returns the name of the stack pointer in the Sleigh language.
    pub fn stack_pointer(self) -> &'static str {
        match self {
            Arch::X86 => "ESP",
            Arch::X86_64 => "RSP",
            Arch::Aarch64 => "sp",
        }
    }
}

/// The operating system that a file targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    /// Microsoft Windows.
    Windows,
    /// Linux with a GNU or compatible C library.
    Linux,
    /// Android.
    Android,
    /// FreeBSD.
    FreeBsd,
    /// GNU Hurd.
    Hurd,
    /// The file doesn't say, or names a system that Capibara doesn't know.
    Unknown,
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Format::Pe => "PE",
            Format::Elf => "ELF",
            Format::Raw => "raw",
        })
    }
}

impl std::fmt::Display for Arch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Arch::X86 => "x86",
            Arch::X86_64 => "x86-64",
            Arch::Aarch64 => "AArch64",
        })
    }
}

impl std::fmt::Display for Os {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Os::Windows => "windows",
            Os::Linux => "linux",
            Os::Android => "android",
            Os::FreeBsd => "freebsd",
            Os::Hurd => "hurd",
            Os::Unknown => "unknown",
        })
    }
}

/// Memory access permissions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    /// The memory can be read.
    pub read: bool,
    /// The memory can be written.
    pub write: bool,
    /// The memory can be executed.
    pub execute: bool,
}

impl std::fmt::Display for Permissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let flag = |set: bool, letter: char| if set { letter } else { '-' };
        write!(
            f,
            "{}{}{}",
            flag(self.read, 'r'),
            flag(self.write, 'w'),
            flag(self.execute, 'x')
        )
    }
}

/// A range of memory that the loader maps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    /// A name for the region, such as a section name or `segment 0`.
    pub name: String,
    /// The virtual address of the first byte.
    pub address: u64,
    /// The size in memory. Bytes past the end of `data` read as zero.
    pub size: u64,
    /// The bytes that the file provides. This can be shorter than `size`.
    #[serde(skip)]
    pub data: Vec<u8>,
    /// The access permissions.
    pub permissions: Permissions,
}

impl Region {
    /// Returns true if the region contains the address.
    pub fn contains(&self, address: u64) -> bool {
        address
            .checked_sub(self.address)
            .is_some_and(|offset| offset < self.size)
    }
}

/// A section, as the file's section headers describe it.
///
/// For ELF files without section headers, the sections are the segments.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Section {
    /// The section name.
    pub name: String,
    /// The virtual address of the first byte.
    pub address: u64,
    /// The size in memory.
    pub size: u64,
    /// The number of bytes that the file provides.
    pub file_size: u64,
    /// The access permissions.
    pub permissions: Permissions,
    /// The Shannon entropy of the bytes that the file provides, in bits per
    /// byte, from 0 to 8.
    pub entropy: f64,
}

impl Section {
    /// Returns true if the section contains the address.
    pub fn contains(&self, address: u64) -> bool {
        address
            .checked_sub(self.address)
            .is_some_and(|offset| offset < self.size)
    }
}

/// A named range of code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSection {
    /// The section name, or a region name if the file has no usable
    /// section headers.
    pub name: String,
    /// The virtual address of the first byte.
    pub address: u64,
    /// The size in bytes.
    pub size: u64,
}

/// How an imported function is named.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportName {
    /// By name.
    Name(String),
    /// By ordinal number, which only PE files use.
    Ordinal(u16),
}

impl std::fmt::Display for ImportName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportName::Name(name) => f.write_str(name),
            ImportName::Ordinal(ordinal) => write!(f, "#{ordinal}"),
        }
    }
}

/// A function or variable that the file imports from a library.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// The library, in lowercase, such as `kernel32.dll` or `libc.so.6`.
    /// Empty for ELF imports whose library the file doesn't record.
    pub library: String,
    /// The imported name or ordinal.
    pub name: ImportName,
    /// The address of the slot that receives the imported address: the
    /// import address table entry in PE files, and the global offset table
    /// entry in ELF files. Zero if the file has no slot for the import.
    pub address: u64,
    /// True for PE imports that Windows loads on first use.
    pub delayed: bool,
    /// For functions that the file doesn't import but that normalization
    /// found it to look up at run time, the name of the normalization pass
    /// that found them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
}

/// A function or variable that the file exports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    /// The exported name, if the export has one.
    pub name: Option<String>,
    /// The ordinal number, for PE files.
    pub ordinal: Option<u32>,
    /// The address, unless the export forwards to another library.
    pub address: Option<u64>,
    /// The target of a forwarded PE export, such as `NTDLL.RtlAllocateHeap`.
    pub forward: Option<String>,
}

/// Why execution can start at an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// The program's entry point.
    Program,
    /// An exported function.
    Export,
    /// A PE thread-local storage callback, which runs before the entry point.
    TlsCallback,
    /// An ELF function that runs before `main`, from `DT_INIT` or
    /// `DT_INIT_ARRAY`.
    Init,
    /// An ELF function from `DT_PREINIT_ARRAY`.
    PreInit,
    /// An ELF function that runs at exit, from `DT_FINI` or `DT_FINI_ARRAY`.
    Fini,
}

impl std::fmt::Display for EntryKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EntryKind::Program => "program",
            EntryKind::Export => "export",
            EntryKind::TlsCallback => "tls_callback",
            EntryKind::Init => "init",
            EntryKind::PreInit => "preinit",
            EntryKind::Fini => "fini",
        })
    }
}

/// An address where execution can start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPoint {
    /// The address.
    pub address: u64,
    /// Why execution can start there.
    pub kind: EntryKind,
}

/// Where a symbol comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolSource {
    /// The ELF `.symtab` section.
    SymbolTable,
    /// The ELF dynamic symbol table.
    DynamicSymbolTable,
    /// The COFF symbol table of a PE file, which MinGW toolchains keep.
    Coff,
}

/// A named function in the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Symbol {
    /// The name, as the file stores it.
    pub name: String,
    /// The address of the function.
    pub address: u64,
    /// The size in bytes, if the file records it.
    pub size: Option<u64>,
    /// Where the symbol comes from.
    pub source: SymbolSource,
}

/// The kind of data that a function start comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionStartSource {
    /// A `RUNTIME_FUNCTION` entry in the `.pdata` section of a 64-bit PE
    /// file.
    Pdata,
    /// A frame description entry in the ELF `.eh_frame` section.
    EhFrame,
    /// The table of safe exception handlers of a 32-bit PE file.
    SafeSeh,
    /// The table of valid indirect call targets for Control Flow Guard.
    ControlFlowGuard,
}

/// The start of a function or a function fragment, from data that the
/// compiler emits for exception handling or for Control Flow Guard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionStart {
    /// The address of the first instruction.
    pub address: u64,
    /// The size in bytes, if the data records it.
    pub size: Option<u64>,
    /// True if the range continues a function that starts elsewhere: a
    /// chained `.pdata` entry, or an ELF unwind entry whose frame is already
    /// set up at its first instruction, as for the rarely run parts that
    /// compilers move out of functions.
    pub fragment: bool,
    /// Where the address comes from.
    pub source: FunctionStartSource,
    /// The landing pads that the unwinder transfers control to when an
    /// exception passes through a call in the range, from the
    /// language-specific data of ELF unwind entries.
    pub landing_pads: Vec<LandingPad>,
}

/// Code that runs when an exception passes through calls in a range of
/// addresses, such as C++ destructors or a catch block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandingPad {
    /// The first address of the calls that the pad covers.
    pub start: u64,
    /// The address after the last call that the pad covers.
    pub end: u64,
    /// The address of the landing pad.
    pub pad: u64,
}

/// A memory slot that holds an address after the loader applies
/// relocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pointer {
    /// The address of the slot.
    pub slot: u64,
    /// The address that the slot holds.
    pub target: u64,
    /// True if the dynamic linker instead calls the target, a function that
    /// chooses one of several versions of another, and stores its result.
    pub resolver: bool,
}

/// Information from the header of a .NET assembly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Clr {
    /// True if the assembly contains only .NET code, without native code.
    pub il_only: bool,
}

/// A file loaded into memory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Image {
    /// The file format.
    pub format: Format,
    /// The processor architecture.
    pub arch: Arch,
    /// The operating system that the file targets.
    pub os: Os,
    /// The SHA-256 hash of the file, in lowercase hexadecimal.
    pub sha256: String,
    /// The size of the file in bytes.
    pub file_size: u64,
    /// The address where execution starts, if the file has one.
    pub entry: Option<u64>,
    /// The address at which the image is loaded: the PE image base, or the
    /// lowest ELF segment address.
    pub base: u64,
    /// The mapped memory, in file order.
    pub regions: Vec<Region>,
    /// The sections, in file order.
    pub sections: Vec<Section>,
    /// The code sections, in file order.
    pub code_sections: Vec<CodeSection>,
    /// The libraries that the file needs, in lowercase and in file order.
    pub libraries: Vec<String>,
    /// The imported functions and variables, in file order.
    pub imports: Vec<Import>,
    /// The exported functions and variables, in file order.
    pub exports: Vec<Export>,
    /// The addresses where execution can start, sorted by address and kind,
    /// without duplicates. The program entry point is included. Other entry
    /// points are in mapped memory.
    pub entry_points: Vec<EntryPoint>,
    /// The function symbols, sorted by address.
    pub symbols: Vec<Symbol>,
    /// Function starts from exception-handling and Control Flow Guard data,
    /// sorted by address.
    pub function_starts: Vec<FunctionStart>,
    /// Slots that relocations show to hold addresses, sorted by slot.
    #[serde(skip)]
    pub pointers: Vec<Pointer>,
    /// The slots that hold Control Flow Guard's check and dispatch
    /// functions, from the PE load configuration. Code calls the check
    /// function through its slot before every indirect call.
    #[serde(default)]
    pub guard_slots: Vec<u64>,
    /// The address of the ELF global offset table that PLT entries use,
    /// from `DT_PLTGOT`. 32-bit position-independent code reaches imports
    /// through this address.
    pub got: Option<u64>,
    /// The .NET header, if the file is a .NET assembly.
    pub clr: Option<Clr>,
    /// Signs that the file is packed.
    pub packing_signs: Vec<PackingSign>,
    /// Damage that the loader worked around, in the order found.
    pub warnings: Vec<String>,
}

impl Image {
    /// Returns the first region that contains the address.
    pub fn region_containing(&self, address: u64) -> Option<&Region> {
        self.regions.iter().find(|region| region.contains(address))
    }

    /// Returns the first section that contains the address.
    pub fn section_containing(&self, address: u64) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.contains(address))
    }

    /// Returns true if the address is in mapped memory that can be executed.
    pub fn is_executable(&self, address: u64) -> bool {
        self.region_containing(address)
            .is_some_and(|region| region.permissions.execute)
            || self.code_sections.iter().any(|section| {
                address
                    .checked_sub(section.address)
                    .is_some_and(|offset| offset < section.size)
            })
    }

    /// Returns the bytes from `address` to the end of the file data of the
    /// region that contains it. Returns an empty slice if the address is in
    /// the zero-filled part of a region, and `None` if no region contains it.
    pub fn bytes_from(&self, address: u64) -> Option<&[u8]> {
        let region = self.region_containing(address)?;
        let offset = usize::try_from(address - region.address).ok()?;
        Some(region.data.get(offset..).unwrap_or(&[]))
    }

    /// Returns the file bytes of a code section. The result is shorter than
    /// the section if the file doesn't provide all of its bytes.
    pub fn code_bytes(&self, section: &CodeSection) -> &[u8] {
        let bytes = self.bytes_from(section.address).unwrap_or(&[]);
        let size = usize::try_from(section.size).unwrap_or(usize::MAX);
        &bytes[..bytes.len().min(size)]
    }

    /// Returns the import whose slot is at `address`.
    pub fn import_at(&self, address: u64) -> Option<&Import> {
        if address == 0 {
            return None;
        }
        self.imports.iter().find(|import| import.address == address)
    }
}

/// An error from loading a file.
#[derive(Debug, Error)]
pub enum LoadError {
    /// The file isn't a PE or ELF file.
    #[error("unsupported file format: {0}; Capibara reads PE and ELF files")]
    UnsupportedFormat(String),
    /// The file is for a processor that Capibara doesn't support yet.
    #[error("unsupported architecture: {0}")]
    UnsupportedArch(String),
    /// The file's headers are damaged beyond use.
    #[error("malformed file: {0}")]
    Malformed(String),
}

impl From<object::Error> for LoadError {
    fn from(error: object::Error) -> LoadError {
        LoadError::Malformed(error.to_string())
    }
}

/// Loads a PE or ELF file.
pub fn load(data: &[u8]) -> Result<Image, LoadError> {
    use object::FileKind;
    let mut image = match FileKind::parse(data) {
        Ok(FileKind::Elf32) => elf::load::<object::elf::FileHeader32<object::Endianness>>(data),
        Ok(FileKind::Elf64) => elf::load::<object::elf::FileHeader64<object::Endianness>>(data),
        Ok(FileKind::Pe32) => pe::load::<object::pe::ImageNtHeaders32>(data),
        Ok(FileKind::Pe64) => pe::load::<object::pe::ImageNtHeaders64>(data),
        Ok(kind) => Err(LoadError::UnsupportedFormat(format!("{kind:?}"))),
        Err(_) => Err(LoadError::UnsupportedFormat("unknown".into())),
    }?;
    finish(&mut image, data);
    Ok(image)
}

/// Treats `data` as raw code for `arch`, loaded at `base`.
///
/// The whole file becomes one readable, writable, and executable region and
/// one code section. The entry point is the first byte.
pub fn load_raw(data: &[u8], arch: Arch, base: u64) -> Image {
    let room = (u64::MAX - base).saturating_add(1);
    let size = (data.len() as u64).min(room);
    let bytes = data[..data.len().min(usize::try_from(size).unwrap_or(usize::MAX))].to_vec();
    let permissions = Permissions {
        read: true,
        write: true,
        execute: true,
    };
    let mut image = Image {
        format: Format::Raw,
        arch,
        os: Os::Unknown,
        sha256: String::new(),
        file_size: 0,
        entry: (size > 0).then_some(base),
        base,
        sections: vec![Section {
            name: "raw".into(),
            address: base,
            size,
            file_size: size,
            permissions,
            entropy: entropy(&bytes),
        }],
        regions: vec![Region {
            name: "raw".into(),
            address: base,
            size,
            data: bytes,
            permissions,
        }],
        code_sections: vec![CodeSection {
            name: "raw".into(),
            address: base,
            size,
        }],
        libraries: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        entry_points: Vec::new(),
        symbols: Vec::new(),
        function_starts: Vec::new(),
        pointers: Vec::new(),
        guard_slots: Vec::new(),
        got: None,
        clr: None,
        packing_signs: Vec::new(),
        warnings: Vec::new(),
    };
    finish(&mut image, data);
    image
}

/// Fills in what every format shares: the hash, the program entry point in
/// the entry list, a canonical order, and the signs of packing.
fn finish(image: &mut Image, data: &[u8]) {
    image.sha256 = Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    image.file_size = data.len() as u64;
    // Callbacks and exports that point outside the image would crash the
    // program if called, so they aren't entry points. The program entry
    // point stays, because the report must show where it points.
    let regions = &image.regions;
    image
        .entry_points
        .retain(|entry| regions.iter().any(|region| region.contains(entry.address)));
    if let Some(entry) = image.entry {
        image.entry_points.push(EntryPoint {
            address: entry,
            kind: EntryKind::Program,
        });
    }
    image
        .entry_points
        .sort_by_key(|entry| (entry.address, entry.kind));
    image
        .entry_points
        .dedup_by_key(|entry| (entry.address, entry.kind));
    image.symbols.sort_by(|a, b| {
        (a.address, &a.name, a.source as u8).cmp(&(b.address, &b.name, b.source as u8))
    });
    image
        .symbols
        .dedup_by(|a, b| a.address == b.address && a.name == b.name);
    image
        .function_starts
        .sort_by_key(|start| (start.address, start.source as u8, start.fragment));
    image
        .function_starts
        .dedup_by_key(|start| (start.address, start.source as u8));
    image.pointers.sort_by_key(|pointer| pointer.slot);
    image.pointers.dedup_by_key(|pointer| pointer.slot);
    image.packing_signs = packing::detect(image, data);
    fill_pointers(image);
}

/// Writes the pointers that the dynamic linker fills in into the image's
/// memory, so that every analysis reads what the program reads. LLVM's
/// linker, which Android uses, leaves these slots zero in the file.
fn fill_pointers(image: &mut Image) {
    let size = usize::from(image.arch.pointer_size());
    for pointer in image.pointers.iter().filter(|pointer| !pointer.resolver) {
        let Some(region) = image
            .regions
            .iter_mut()
            .find(|region| region.contains(pointer.slot))
        else {
            continue;
        };
        let start = (pointer.slot - region.address) as usize;
        if let Some(slot) = region.data.get_mut(start..start.saturating_add(size)) {
            slot.copy_from_slice(&pointer.target.to_le_bytes()[..size]);
        }
    }
}

/// Returns the size of a region, cut short so that it ends at the top of the
/// address space. Returns `None` for empty regions.
pub(crate) fn clamp_size(address: u64, size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let room = u64::MAX - address;
    Some(size.min(room.saturating_add(1)).max(1))
}

/// Returns the bytes of `data` in `offset..offset + size`, cut short at the
/// end of the file. Damaged files often claim more bytes than they have.
fn file_bytes(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    let Ok(start) = usize::try_from(offset) else {
        return Vec::new();
    };
    if start >= data.len() {
        return Vec::new();
    }
    let available = data.len() - start;
    let size = usize::try_from(size).unwrap_or(usize::MAX).min(available);
    data[start..start + size].to_vec()
}

/// Limits on the number of entries that the loader reads from each table,
/// so that a hostile file can't make loading slow.
pub(crate) mod limits {
    /// Import descriptors or ELF needed libraries.
    pub(crate) const LIBRARIES: usize = 4096;
    /// Imports in total.
    pub(crate) const IMPORTS: usize = 1 << 18;
    /// Exports in total.
    pub(crate) const EXPORTS: usize = 1 << 18;
    /// Symbols in total.
    pub(crate) const SYMBOLS: usize = 1 << 22;
    /// Relocations in total.
    pub(crate) const RELOCATIONS: usize = 1 << 22;
    /// Entries in exception-handling and Control Flow Guard tables.
    pub(crate) const FUNCTION_STARTS: usize = 1 << 22;
    /// TLS callbacks and initialization array entries.
    pub(crate) const CALLBACKS: usize = 4096;
    /// Bytes in a name.
    pub(crate) const NAME: usize = 4096;
    /// PE sections. The Windows loader rejects files with more.
    pub(crate) const PE_SECTIONS: usize = 96;
    /// ELF segments that map memory. Linux accepts at most 64 KiB of
    /// program headers.
    pub(crate) const SEGMENTS: usize = 1024;
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn image_with_region(address: u64, size: u64, data: Vec<u8>) -> Image {
        let mut image = load_raw(&data, Arch::X86_64, address);
        image.format = Format::Elf;
        image.regions[0].size = size;
        image.regions[0].permissions = Permissions::default();
        image.code_sections.clear();
        image
    }

    #[test]
    fn bytes_from_respects_region_bounds() {
        let image = image_with_region(0x1000, 0x10, vec![1, 2, 3, 4]);
        assert_eq!(image.bytes_from(0x1000), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(image.bytes_from(0x1003), Some(&[4u8][..]));
        assert_eq!(image.bytes_from(0x1008), Some(&[][..]));
        assert_eq!(image.bytes_from(0x1010), None);
        assert_eq!(image.bytes_from(0xfff), None);
    }

    #[test]
    fn regions_at_the_top_of_memory_dont_overflow() {
        let image = image_with_region(u64::MAX - 1, 2, vec![0xc3]);
        assert!(image.region_containing(u64::MAX).is_some());
        assert_eq!(image.bytes_from(u64::MAX), Some(&[][..]));
    }

    #[test]
    fn file_bytes_clamps_to_the_file() {
        let data = [1u8, 2, 3];
        assert_eq!(file_bytes(&data, 1, 10), vec![2, 3]);
        assert_eq!(file_bytes(&data, 3, 1), Vec::<u8>::new());
        assert_eq!(file_bytes(&data, u64::MAX, u64::MAX), Vec::<u8>::new());
    }

    #[test]
    fn clamp_size_stops_at_the_top_of_memory() {
        assert_eq!(clamp_size(0x1000, 0), None);
        assert_eq!(clamp_size(0x1000, 0x10), Some(0x10));
        assert_eq!(clamp_size(u64::MAX, 0x10), Some(1));
        assert_eq!(clamp_size(u64::MAX - 1, u64::MAX), Some(2));
        assert_eq!(clamp_size(0, u64::MAX), Some(u64::MAX));
    }

    #[test]
    fn rejects_other_formats() {
        assert!(matches!(
            load(b"not a binary"),
            Err(LoadError::UnsupportedFormat(_))
        ));
        assert!(matches!(load(&[]), Err(LoadError::UnsupportedFormat(_))));
    }

    #[test]
    fn loads_raw_code() {
        let image = load_raw(&[0x55, 0xc3], Arch::X86_64, 0x1000);
        assert_eq!(image.format, Format::Raw);
        assert_eq!(image.entry, Some(0x1000));
        assert_eq!(
            image.entry_points,
            vec![EntryPoint {
                address: 0x1000,
                kind: EntryKind::Program
            }]
        );
        assert_eq!(image.code_bytes(&image.code_sections[0]), &[0x55, 0xc3]);
        assert!(image.regions[0].permissions.execute);
        assert_eq!(image.file_size, 2);
        // A file that would run past the top of memory is cut short.
        let image = load_raw(&[1, 2, 3], Arch::X86, u64::MAX - 1);
        assert_eq!(image.regions[0].data, vec![1, 2]);
        assert!(image.region_containing(u64::MAX).is_some());
        // An empty file has no entry point.
        assert_eq!(load_raw(&[], Arch::X86, 0).entry, None);
    }

    #[test]
    fn hashes_the_file() {
        let image = load_raw(b"abc", Arch::X86, 0);
        assert_eq!(
            image.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn maps_architectures_to_languages() {
        assert_eq!(Arch::X86.sleigh_language(), "x86:LE:32:default");
        assert_eq!(Arch::X86_64.sleigh_language(), "x86:LE:64:default");
        assert_eq!(Arch::X86.pointer_size(), 4);
        assert_eq!(Arch::X86_64.pointer_size(), 8);
        assert_eq!(Arch::Aarch64.sleigh_language(), "AARCH64:LE:64:v8A");
        assert_eq!(Arch::Aarch64.pointer_size(), 8);
    }

    #[test]
    fn formats_permissions() {
        let permissions = Permissions {
            read: true,
            write: false,
            execute: true,
        };
        assert_eq!(permissions.to_string(), "r-x");
        assert_eq!(Permissions::default().to_string(), "---");
    }
}
