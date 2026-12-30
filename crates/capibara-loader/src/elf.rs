//! ELF loading.
//!
//! The dynamic section, the dynamic symbols, and the relocations are read
//! through the memory image from the `PT_DYNAMIC` segment, as the dynamic
//! linker reads them, so they are found even when the section headers are
//! missing or wrong. The static symbol table and the `.eh_frame` section
//! come from the section headers when the file has them.

use std::collections::HashMap;

use object::elf;
use object::read::elf::{FileHeader, ProgramHeader, SectionHeader};

use crate::{
    Arch, CodeSection, EntryKind, EntryPoint, Export, Format, FunctionStart, FunctionStartSource,
    Image, Import, ImportName, LandingPad, LoadError, Os, Permissions, Pointer, Region, Section,
    Symbol, SymbolSource, clamp_size, entropy, file_bytes, limits,
};

// Dynamic section tags.
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_STRSZ: u64 = 10;
const DT_INIT: u64 = 12;
const DT_FINI: u64 = 13;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_INIT_ARRAY: u64 = 25;
const DT_FINI_ARRAY: u64 = 26;
const DT_INIT_ARRAYSZ: u64 = 27;
const DT_FINI_ARRAYSZ: u64 = 28;
const DT_PREINIT_ARRAY: u64 = 32;
const DT_PREINIT_ARRAYSZ: u64 = 33;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
// Android's own tags for packed relocations, from before DT_RELR was
// standard. The NDK writes them for libraries that also run on Android 9.
const DT_ANDROID_REL: u64 = 0x6000_000f;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELR: u64 = 0x6fff_e000;
const DT_ANDROID_RELRSZ: u64 = 0x6fff_e001;
const DT_VERSYM: u64 = 0x6fff_fff0;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;

// Relocation types. The values that the two x86 architectures share have
// the same meaning in both.
const R_ABSOLUTE: u32 = 1;
const R_GLOB_DAT: u32 = 6;
const R_JUMP_SLOT: u32 = 7;
const R_RELATIVE: u32 = 8;
const R_X86_64_IRELATIVE: u32 = 37;
const R_X86_64_RELATIVE64: u32 = 38;
const R_386_IRELATIVE: u32 = 42;
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;
const R_AARCH64_IRELATIVE: u32 = 1032;

/// What the dynamic linker writes for a relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelocationKind {
    /// An address in the file: the addend.
    Relative,
    /// What the function at an address in the file returns.
    Resolver,
    /// The address of a symbol plus the addend.
    Absolute,
    /// The address of a symbol.
    Symbol,
}

/// Returns what a relocation type means, or `None` for the types that don't
/// store the address of code or data.
fn relocation_kind(arch: Arch, kind: u32) -> Option<RelocationKind> {
    match (arch, kind) {
        (Arch::X86, R_RELATIVE)
        | (Arch::X86_64, R_RELATIVE | R_X86_64_RELATIVE64)
        | (Arch::Aarch64, R_AARCH64_RELATIVE) => Some(RelocationKind::Relative),
        (Arch::X86, R_386_IRELATIVE)
        | (Arch::X86_64, R_X86_64_IRELATIVE)
        | (Arch::Aarch64, R_AARCH64_IRELATIVE) => Some(RelocationKind::Resolver),
        (Arch::X86 | Arch::X86_64, R_ABSOLUTE) | (Arch::Aarch64, R_AARCH64_ABS64) => {
            Some(RelocationKind::Absolute)
        }
        (Arch::X86 | Arch::X86_64, R_GLOB_DAT | R_JUMP_SLOT)
        | (Arch::Aarch64, R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT) => Some(RelocationKind::Symbol),
        _ => None,
    }
}

// Symbol types.
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;

// Symbol bindings.
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;

pub(crate) fn load<Elf>(data: &[u8]) -> Result<Image, LoadError>
where
    Elf: FileHeader<Endian = object::Endianness>,
{
    let header = Elf::parse(data)?;
    let endian = header.endian()?;
    let arch = match (header.e_machine(endian), header.is_class_64()) {
        (elf::EM_X86_64, true) => Arch::X86_64,
        (elf::EM_386, false) => Arch::X86,
        (elf::EM_AARCH64, true) => Arch::Aarch64,
        (elf::EM_X86_64, false) => return Err(LoadError::UnsupportedArch("x86-64 x32 ABI".into())),
        (machine, _) => return Err(LoadError::UnsupportedArch(format!("ELF machine {machine}"))),
    };
    if endian != object::Endianness::Little {
        return Err(LoadError::Malformed(format!("big-endian {arch} file")));
    }

    // A damaged section table shouldn't stop loading: the kernel ignores it.
    let section_table = header.sections(endian, data).ok();

    let mut regions = segment_regions(header, endian, data);
    if regions.is_empty()
        && let Some(table) = &section_table
    {
        regions = section_regions(table, endian, data);
    }

    let mut sections = Vec::new();
    let mut code_sections = Vec::new();
    // Static symbol table and its string table, and the .eh_frame section.
    let mut symtab = None;
    let mut eh_frame = None;
    if let Some(table) = &section_table {
        for section in table.iter() {
            let name = table
                .section_name(endian, section)
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .unwrap_or_default();
            let kind = section.sh_type(endian);
            let address: u64 = section.sh_addr(endian).into();
            let size: u64 = section.sh_size(endian).into();
            let offset: u64 = section.sh_offset(endian).into();
            if kind == elf::SHT_SYMTAB {
                let link = section.sh_link(endian) as usize;
                let strings = table
                    .section(object::SectionIndex(link))
                    .ok()
                    .map(|strings| {
                        let offset: u64 = strings.sh_offset(endian).into();
                        let size: u64 = strings.sh_size(endian).into();
                        (offset, size)
                    });
                symtab = Some(((offset, size), strings));
            }
            let flags = section.sh_flags(endian);
            if !flags.contains(elf::SHF_ALLOC) || size == 0 {
                continue;
            }
            if name == ".eh_frame" {
                eh_frame = Some((address, size));
            }
            let nobits = kind == elf::SHT_NOBITS;
            let bytes = if nobits {
                Vec::new()
            } else {
                file_bytes(data, offset, size)
            };
            let permissions = Permissions {
                read: true,
                write: flags.contains(elf::SHF_WRITE),
                execute: flags.contains(elf::SHF_EXECINSTR),
            };
            sections.push(Section {
                name: name.clone(),
                address,
                size,
                file_size: bytes.len() as u64,
                permissions,
                entropy: entropy(&bytes),
            });
            if !permissions.execute || nobits {
                continue;
            }
            // Ignore code sections that point outside the mapped memory.
            let mapped = regions.iter().any(|region| {
                region.contains(address)
                    && address
                        .checked_add(size - 1)
                        .is_some_and(|last| region.contains(last))
            });
            if mapped {
                code_sections.push(CodeSection {
                    name,
                    address,
                    size,
                });
            }
        }
    }
    if sections.is_empty() {
        sections = regions
            .iter()
            .map(|region| Section {
                name: region.name.clone(),
                address: region.address,
                size: region.size,
                file_size: region.data.len() as u64,
                permissions: region.permissions,
                entropy: entropy(&region.data),
            })
            .collect();
    }
    if code_sections.is_empty() {
        code_sections = regions
            .iter()
            .filter(|region| region.permissions.execute)
            .map(|region| CodeSection {
                name: region.name.clone(),
                address: region.address,
                size: region.size,
            })
            .collect();
    }

    let entry: u64 = header.e_entry(endian).into();
    let entry = (entry != 0 || header.e_type(endian) == elf::ET_EXEC).then_some(entry);
    let base = regions
        .iter()
        .map(|region| region.address)
        .min()
        .unwrap_or(0);
    let mut image = Image {
        format: Format::Elf,
        arch,
        os: Os::Unknown,
        sha256: String::new(),
        file_size: 0,
        entry,
        base,
        regions,
        sections,
        code_sections,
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

    let segments = header.program_headers(endian, data).unwrap_or(&[]);
    let mut interpreter = None;
    let mut notes = Vec::new();
    let mut eh_frame_hdr = None;
    let mut dynamic = None;
    for segment in segments {
        let address: u64 = segment.p_vaddr(endian).into();
        let size: u64 = segment.p_memsz(endian).into();
        let offset: u64 = segment.p_offset(endian).into();
        let file_size: u64 = segment.p_filesz(endian).into();
        match segment.p_type(endian) {
            elf::PT_DYNAMIC => dynamic = Some((address, size)),
            elf::PT_INTERP => {
                let bytes = file_bytes(data, offset, file_size.min(limits::NAME as u64));
                let end = bytes
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(bytes.len());
                interpreter = Some(String::from_utf8_lossy(&bytes[..end]).into_owned());
            }
            elf::PT_NOTE => notes.push(file_bytes(data, offset, file_size.min(1 << 16))),
            elf::PT_GNU_EH_FRAME => eh_frame_hdr = Some(address),
            _ => {}
        }
    }

    if let Some((address, size)) = dynamic {
        read_dynamic(&mut image, address, size, section_table.as_ref(), endian);
    }
    if let Some(((offset, size), Some(strings))) = symtab {
        read_static_symbols(&mut image, data, offset, size, strings);
    }
    let eh_frame = eh_frame.or_else(|| {
        let address = eh_frame_hdr.and_then(|address| eh_frame_from_header(&image, address))?;
        let region = image.region_containing(address)?;
        Some((address, region.address + region.size - address))
    });
    if let Some((address, size)) = eh_frame {
        read_eh_frame(&mut image, address, size);
    }
    image.os = detect_os(data, interpreter.as_deref(), &notes, &image.libraries);
    Ok(image)
}

/// Builds regions from the `PT_LOAD` segments.
fn segment_regions<Elf>(header: &Elf, endian: Elf::Endian, data: &[u8]) -> Vec<Region>
where
    Elf: FileHeader,
{
    let Ok(segments) = header.program_headers(endian, data) else {
        return Vec::new();
    };
    let mut regions = Vec::new();
    for segment in segments {
        if segment.p_type(endian) != elf::PT_LOAD {
            continue;
        }
        // Linux accepts at most 64 KiB of program headers, about a thousand
        // segments.
        if regions.len() >= limits::SEGMENTS {
            break;
        }
        let address: u64 = segment.p_vaddr(endian).into();
        let offset: u64 = segment.p_offset(endian).into();
        let file_size: u64 = segment.p_filesz(endian).into();
        let memory_size: u64 = segment.p_memsz(endian).into();
        let bytes = file_bytes(data, offset, file_size.min(memory_size));
        let Some(size) = clamp_size(address, memory_size) else {
            continue;
        };
        let flags = segment.p_flags(endian);
        regions.push(Region {
            name: format!("segment {}", regions.len()),
            address,
            size,
            data: bytes,
            permissions: Permissions {
                read: flags.contains(elf::PF_R),
                write: flags.contains(elf::PF_W),
                execute: flags.contains(elf::PF_X),
            },
        });
    }
    regions
}

/// Builds regions from the allocated sections, for files without segments.
fn section_regions<'data, Elf>(
    sections: &object::read::elf::SectionTable<'data, Elf, &'data [u8]>,
    endian: Elf::Endian,
    data: &'data [u8],
) -> Vec<Region>
where
    Elf: FileHeader,
{
    let mut regions = Vec::new();
    for section in sections.iter() {
        let flags = section.sh_flags(endian);
        if !flags.contains(elf::SHF_ALLOC) {
            continue;
        }
        let address: u64 = section.sh_addr(endian).into();
        let size: u64 = section.sh_size(endian).into();
        let Some(size) = clamp_size(address, size) else {
            continue;
        };
        let bytes = if section.sh_type(endian) == elf::SHT_NOBITS {
            Vec::new()
        } else {
            file_bytes(data, section.sh_offset(endian).into(), size)
        };
        let name = sections
            .section_name(endian, section)
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .unwrap_or_default();
        regions.push(Region {
            name,
            address,
            size,
            data: bytes,
            permissions: Permissions {
                read: true,
                write: flags.contains(elf::SHF_WRITE),
                execute: flags.contains(elf::SHF_EXECINSTR),
            },
        });
    }
    regions
}

/// A symbol table entry, in a form shared by both classes.
#[derive(Clone, Debug, Default)]
struct RawSymbol {
    name: u32,
    value: u64,
    size: u64,
    kind: u8,
    binding: u8,
    section: u16,
}

impl RawSymbol {
    /// Returns the size of an entry.
    fn entry_size(arch: Arch) -> usize {
        match arch {
            Arch::X86 => 16,
            Arch::X86_64 | Arch::Aarch64 => 24,
        }
    }

    /// Parses an entry. `bytes` must hold at least one entry.
    fn parse(bytes: &[u8], arch: Arch) -> RawSymbol {
        let u16_at = |offset: usize| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let u32_at =
            |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let u64_at =
            |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        let (value, size, info, section) = match arch {
            Arch::X86 => (
                u64::from(u32_at(4)),
                u64::from(u32_at(8)),
                bytes[12],
                u16_at(14),
            ),
            Arch::X86_64 | Arch::Aarch64 => (u64_at(8), u64_at(16), bytes[4], u16_at(6)),
        };
        RawSymbol {
            name: u32_at(0),
            value,
            size,
            kind: info & 0xf,
            binding: info >> 4,
            section,
        }
    }

    fn is_function(&self) -> bool {
        self.kind == STT_FUNC || self.kind == STT_GNU_IFUNC
    }

    fn is_defined(&self) -> bool {
        self.section != 0
    }
}

/// The values of the dynamic section that Capibara uses.
#[derive(Default)]
struct Dynamic {
    values: HashMap<u64, u64>,
    needed: Vec<u64>,
}

impl Dynamic {
    fn get(&self, tag: u64) -> Option<u64> {
        self.values.get(&tag).copied()
    }
}

/// Reads the dynamic section and everything it points to.
fn read_dynamic<'data, Elf>(
    image: &mut Image,
    address: u64,
    size: u64,
    section_table: Option<&object::read::elf::SectionTable<'data, Elf, &'data [u8]>>,
    endian: Elf::Endian,
) where
    Elf: FileHeader,
{
    let word = u64::from(image.arch.pointer_size());
    let mut dynamic = Dynamic::default();
    let size = size.min(image.file_backed(address));
    for index in 0..(size / (2 * word)).min(limits::LIBRARIES as u64 * 4) {
        let entry = address.wrapping_add(index.wrapping_mul(2 * word));
        let (Some(tag), Some(value)) = (
            image.read_pointer(entry),
            image.read_pointer(entry.wrapping_add(word)),
        ) else {
            break;
        };
        match tag {
            DT_NULL => break,
            DT_NEEDED => dynamic.needed.push(value),
            _ => {
                dynamic.values.entry(tag).or_insert(value);
            }
        }
    }

    let strings = dynamic.get(DT_STRTAB);
    let string_at = |image: &Image, offset: u64| -> Option<String> {
        let address = strings?.checked_add(offset)?;
        if let Some(limit) = dynamic.get(DT_STRSZ)
            && offset >= limit
        {
            return None;
        }
        image
            .read_c_string(address, limits::NAME)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    };
    for &offset in dynamic.needed.iter().take(limits::LIBRARIES) {
        if let Some(name) = string_at(image, offset) {
            image.libraries.push(name.to_lowercase());
        }
    }
    image.got = dynamic.get(DT_PLTGOT);

    // Dynamic symbols.
    let section_count = section_table.and_then(|table| {
        table
            .iter()
            .find(|section| section.sh_type(endian) == elf::SHT_DYNSYM)
            .map(|section| {
                let size: u64 = section.sh_size(endian).into();
                size / RawSymbol::entry_size(image.arch) as u64
            })
    });
    let count = section_count
        .or_else(|| dynamic_symbol_count(image, &dynamic))
        .unwrap_or(0)
        .min(limits::SYMBOLS as u64) as usize;
    let mut symbols = Vec::new();
    if let Some(table) = dynamic.get(DT_SYMTAB) {
        let entry_size = RawSymbol::entry_size(image.arch);
        let count = count.min(image.file_backed(table) as usize / entry_size);
        let mut buffer = vec![0u8; entry_size];
        for index in 0..count {
            if !image.read(table.wrapping_add((index * entry_size) as u64), &mut buffer) {
                break;
            }
            symbols.push(RawSymbol::parse(&buffer, image.arch));
        }
    }
    let names: Vec<String> = symbols
        .iter()
        .map(|symbol| string_at(image, u64::from(symbol.name)).unwrap_or_default())
        .collect();
    let libraries = symbol_libraries(image, &dynamic, symbols.len(), &string_at);

    // Relocations first, so that arrays of pointers can be read after the
    // dynamic linker would have filled them in.
    let mut imports = Vec::new();
    let mut pointers = Vec::new();
    let mut relocation_tables = Vec::new();
    if let (Some(table), Some(size)) = (dynamic.get(DT_RELA), dynamic.get(DT_RELASZ)) {
        relocation_tables.push((table, size, true));
    }
    if let (Some(table), Some(size)) = (dynamic.get(DT_REL), dynamic.get(DT_RELSZ)) {
        relocation_tables.push((table, size, false));
    }
    if let (Some(table), Some(size)) = (dynamic.get(DT_JMPREL), dynamic.get(DT_PLTRELSZ)) {
        let rela = match dynamic.get(DT_PLTREL) {
            Some(DT_REL) => false,
            Some(_) => true,
            None => image.arch != Arch::X86,
        };
        relocation_tables.push((table, size, rela));
    }
    let mut total = 0;
    for (table, size, rela) in relocation_tables {
        let entry_size = match (image.arch, rela) {
            (Arch::X86, false) => 8,
            (Arch::X86, true) => 12,
            (Arch::X86_64 | Arch::Aarch64, false) => 16,
            (Arch::X86_64 | Arch::Aarch64, true) => 24,
        };
        let count = size.min(image.file_backed(table)) / entry_size;
        for index in 0..count {
            if total >= limits::RELOCATIONS {
                break;
            }
            total += 1;
            let entry = table.wrapping_add(index * entry_size);
            let Some(relocation) = read_relocation(image, entry, rela) else {
                break;
            };
            let symbol = symbols.get(relocation.symbol as usize);
            let name = names.get(relocation.symbol as usize);
            let Some(kind) = relocation_kind(image.arch, relocation.kind) else {
                continue;
            };
            let mask = word_mask(word);
            if matches!(kind, RelocationKind::Relative | RelocationKind::Resolver) {
                if let Some(target) = relocation.addend(image) {
                    pointers.push(Pointer {
                        slot: relocation.offset,
                        target: target & mask,
                        resolver: kind == RelocationKind::Resolver,
                    });
                }
                continue;
            }
            let (Some(symbol), Some(name)) = (symbol, name) else {
                continue;
            };
            if symbol.is_defined() {
                // Slots that the dynamic linker fills from the file's own
                // symbols hold the symbol's address.
                let addend = match kind {
                    RelocationKind::Absolute => relocation.addend(image),
                    _ => Some(0),
                };
                if let Some(addend) = addend {
                    pointers.push(Pointer {
                        slot: relocation.offset,
                        target: symbol.value.wrapping_add(addend) & mask,
                        resolver: symbol.kind == STT_GNU_IFUNC,
                    });
                }
            } else if !name.is_empty() && imports.len() < limits::IMPORTS {
                imports.push(Import {
                    library: libraries
                        .get(relocation.symbol as usize)
                        .cloned()
                        .unwrap_or_default(),
                    name: ImportName::Name(name.clone()),
                    address: relocation.offset,
                    delayed: false,
                    resolved_by: None,
                });
            }
        }
    }
    for (table, size) in [(DT_RELR, DT_RELRSZ), (DT_ANDROID_RELR, DT_ANDROID_RELRSZ)] {
        if let (Some(table), Some(size)) = (dynamic.get(table), dynamic.get(size)) {
            read_relr(image, table, size, limits::RELOCATIONS, &mut pointers);
        }
    }
    // shortcut: Android's APS2 tables aren't decoded, so their pointers and
    // imports are missing; decode them when a file needs it.
    if dynamic.get(DT_ANDROID_RELA).is_some() || dynamic.get(DT_ANDROID_REL).is_some() {
        image
            .warnings
            .push("skipped packed Android relocations (APS2)".into());
    }
    if total.max(pointers.len()) >= limits::RELOCATIONS {
        image.warnings.push("too many relocations".into());
    }
    image.pointers.extend(pointers);

    // Undefined symbols that no relocation names are still imports.
    let imported: std::collections::HashSet<&str> = imports
        .iter()
        .filter_map(|import| match &import.name {
            ImportName::Name(name) => Some(name.as_str()),
            ImportName::Ordinal(_) => None,
        })
        .collect();
    let mut unreferenced = Vec::new();
    let mut exports = Vec::new();
    let mut entry_points = Vec::new();
    let mut function_symbols = Vec::new();
    for (index, symbol) in symbols.iter().enumerate() {
        let name = &names[index];
        if name.is_empty() {
            continue;
        }
        let global = symbol.binding == STB_GLOBAL || symbol.binding == STB_WEAK;
        if !symbol.is_defined() {
            let wanted = symbol.is_function() || symbol.kind == STT_OBJECT || symbol.kind == 0;
            if global && wanted && !imported.contains(name.as_str()) {
                unreferenced.push(Import {
                    library: libraries.get(index).cloned().unwrap_or_default(),
                    name: ImportName::Name(name.clone()),
                    address: 0,
                    delayed: false,
                    resolved_by: None,
                });
            }
            continue;
        }
        if symbol.is_function() && symbol.value != 0 {
            function_symbols.push(Symbol {
                name: name.clone(),
                address: symbol.value,
                size: (symbol.size != 0).then_some(symbol.size),
                source: SymbolSource::DynamicSymbolTable,
            });
        }
        let exported = global && (symbol.is_function() || symbol.kind == STT_OBJECT);
        if !exported || exports.len() >= limits::EXPORTS {
            continue;
        }
        if symbol.is_function() && image.is_executable(symbol.value) {
            entry_points.push(EntryPoint {
                address: symbol.value,
                kind: EntryKind::Export,
            });
        }
        exports.push(Export {
            name: Some(name.clone()),
            ordinal: None,
            address: Some(symbol.value),
            forward: None,
        });
    }
    imports.extend(unreferenced);
    image.imports = imports;
    image.exports = exports;
    image.symbols.extend(function_symbols);
    image.entry_points.extend(entry_points);

    // Functions that run before and after the program.
    let mut entries = Vec::new();
    for (tag, kind) in [(DT_INIT, EntryKind::Init), (DT_FINI, EntryKind::Fini)] {
        if let Some(address) = dynamic.get(tag).filter(|&address| address != 0) {
            entries.push(EntryPoint { address, kind });
        }
    }
    for (array, size, kind) in [
        (DT_INIT_ARRAY, DT_INIT_ARRAYSZ, EntryKind::Init),
        (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, EntryKind::PreInit),
        (DT_FINI_ARRAY, DT_FINI_ARRAYSZ, EntryKind::Fini),
    ] {
        let (Some(array), Some(size)) = (dynamic.get(array), dynamic.get(size)) else {
            continue;
        };
        let count = (size.min(image.file_backed(array)) / word).min(limits::CALLBACKS as u64);
        for index in 0..count {
            let slot = array.wrapping_add(index * word);
            let address = image
                .pointers
                .binary_search_by_key(&slot, |pointer| pointer.slot)
                .ok()
                .map(|found| image.pointers[found].target)
                .or_else(|| image.read_pointer(slot));
            // Zero and all ones are markers, not functions.
            if let Some(address) =
                address.filter(|&address| address != 0 && address != word_mask(word))
            {
                entries.push(EntryPoint { address, kind });
            }
        }
    }
    image.entry_points.extend(entries);
}

/// Returns a value with every bit of a word set.
fn word_mask(word: u64) -> u64 {
    if word >= 8 {
        u64::MAX
    } else {
        (1 << (word * 8)) - 1
    }
}

/// A relocation entry.
struct Relocation {
    offset: u64,
    kind: u32,
    symbol: u32,
    /// The explicit addend, for tables with addends.
    explicit_addend: Option<u64>,
}

impl Relocation {
    /// Returns the addend: the explicit one, or the value in the slot.
    fn addend(&self, image: &Image) -> Option<u64> {
        self.explicit_addend
            .or_else(|| image.read_pointer(self.offset))
    }
}

/// Reads one relocation entry.
fn read_relocation(image: &Image, entry: u64, rela: bool) -> Option<Relocation> {
    Some(match image.arch {
        Arch::X86 => {
            let info = image.read_u32(entry.wrapping_add(4))?;
            Relocation {
                offset: u64::from(image.read_u32(entry)?),
                kind: info & 0xff,
                symbol: info >> 8,
                explicit_addend: if rela {
                    Some(u64::from(image.read_u32(entry.wrapping_add(8))?))
                } else {
                    None
                },
            }
        }
        Arch::X86_64 | Arch::Aarch64 => {
            let info = image.read_u64(entry.wrapping_add(8))?;
            Relocation {
                offset: image.read_u64(entry)?,
                kind: info as u32,
                symbol: (info >> 32) as u32,
                explicit_addend: if rela {
                    Some(image.read_u64(entry.wrapping_add(16))?)
                } else {
                    None
                },
            }
        }
    })
}

/// Reads packed relative relocations. Each even entry is the address of a
/// slot, and each odd entry is a bitmap of the slots that follow. One entry
/// can add 63 pointers, so `limit` is on all pointers of the file.
fn read_relr(image: &Image, table: u64, size: u64, limit: usize, pointers: &mut Vec<Pointer>) {
    let word = u64::from(image.arch.pointer_size());
    let bits = word * 8 - 1;
    let mut next = 0u64;
    let size = size.min(image.file_backed(table));
    for index in 0..size / word {
        if pointers.len() >= limit {
            break;
        }
        let Some(entry) = image.read_pointer(table.wrapping_add(index * word)) else {
            break;
        };
        let mut push = |slot: u64| {
            if pointers.len() < limit
                && let Some(target) = image.read_pointer(slot)
            {
                pointers.push(Pointer {
                    slot,
                    target,
                    resolver: false,
                });
            }
        };
        if entry & 1 == 0 {
            push(entry);
            next = entry.wrapping_add(word);
        } else {
            for bit in 0..bits {
                if (entry >> (bit + 1)) & 1 != 0 {
                    push(next.wrapping_add(bit * word));
                }
            }
            next = next.wrapping_add(bits * word);
        }
    }
}

/// Counts the dynamic symbols from the hash tables, for files without
/// section headers.
fn dynamic_symbol_count(image: &Image, dynamic: &Dynamic) -> Option<u64> {
    if let Some(hash) = dynamic.get(DT_HASH) {
        // The second word of the table is the number of symbols.
        return image.read_u32(hash.wrapping_add(4)).map(u64::from);
    }
    let table = dynamic.get(DT_GNU_HASH)?;
    let buckets = u64::from(image.read_u32(table)?);
    let first = u64::from(image.read_u32(table.wrapping_add(4))?);
    let bloom_words = u64::from(image.read_u32(table.wrapping_add(8))?);
    let bucket_start = table
        .wrapping_add(16)
        .wrapping_add(bloom_words * u64::from(image.arch.pointer_size()));
    let mut highest = 0;
    let buckets = buckets.min(image.file_backed(bucket_start) / 4);
    for index in 0..buckets.min(limits::SYMBOLS as u64) {
        highest = highest.max(u64::from(
            image.read_u32(bucket_start.wrapping_add(index * 4))?,
        ));
    }
    if highest < first {
        return Some(first);
    }
    // Walk the chain of the highest bucket until an entry marks its end.
    let chains = bucket_start.wrapping_add(buckets * 4);
    let mut index = highest;
    let chain_length = image.file_backed(chains.wrapping_add((highest - first) * 4)) / 4;
    while index - highest < chain_length.min(limits::SYMBOLS as u64) {
        let value = image.read_u32(chains.wrapping_add((index - first) * 4))?;
        if value & 1 != 0 {
            return Some(index + 1);
        }
        index += 1;
    }
    None
}

/// Returns the library of each dynamic symbol, from the symbol versions.
/// Symbols without a version requirement get an empty name.
fn symbol_libraries(
    image: &Image,
    dynamic: &Dynamic,
    count: usize,
    string_at: &dyn Fn(&Image, u64) -> Option<String>,
) -> Vec<String> {
    let (Some(versym), Some(verneed)) = (dynamic.get(DT_VERSYM), dynamic.get(DT_VERNEED)) else {
        return Vec::new();
    };
    // Version index to library name.
    let mut files = HashMap::new();
    let mut need = verneed;
    for _ in 0..dynamic
        .get(DT_VERNEEDNUM)
        .unwrap_or(0)
        .min(limits::LIBRARIES as u64)
    {
        let (Some(aux_count), Some(file), Some(aux), Some(next)) = (
            image.read_u16(need.wrapping_add(2)),
            image.read_u32(need.wrapping_add(4)),
            image.read_u32(need.wrapping_add(8)),
            image.read_u32(need.wrapping_add(12)),
        ) else {
            break;
        };
        let library = string_at(image, u64::from(file))
            .unwrap_or_default()
            .to_lowercase();
        let mut entry = need.wrapping_add(u64::from(aux));
        for _ in 0..aux_count {
            let (Some(index), Some(next)) = (
                image.read_u16(entry.wrapping_add(6)),
                image.read_u32(entry.wrapping_add(12)),
            ) else {
                break;
            };
            files.insert(index & 0x7fff, library.clone());
            if next == 0 {
                break;
            }
            entry = entry.wrapping_add(u64::from(next));
        }
        if next == 0 {
            break;
        }
        need = need.wrapping_add(u64::from(next));
    }
    (0..count)
        .map(|index| {
            image
                .read_u16(versym.wrapping_add(index as u64 * 2))
                .and_then(|version| files.get(&(version & 0x7fff)).cloned())
                .unwrap_or_default()
        })
        .collect()
}

/// Reads function symbols from the static symbol table.
fn read_static_symbols(
    image: &mut Image,
    data: &[u8],
    offset: u64,
    size: u64,
    strings: (u64, u64),
) {
    let entry_size = RawSymbol::entry_size(image.arch);
    let table = file_bytes(data, offset, size);
    let names = file_bytes(data, strings.0, strings.1);
    let mut symbols = Vec::new();
    for entry in table.chunks_exact(entry_size).take(limits::SYMBOLS) {
        let symbol = RawSymbol::parse(entry, image.arch);
        if !symbol.is_function() || !symbol.is_defined() || symbol.value == 0 {
            continue;
        }
        let name = names.get(symbol.name as usize..).unwrap_or(&[]);
        let end = name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name.len());
        let name = String::from_utf8_lossy(&name[..end.min(limits::NAME)]).into_owned();
        if name.is_empty() {
            continue;
        }
        symbols.push(Symbol {
            name,
            address: symbol.value,
            size: (symbol.size != 0).then_some(symbol.size),
            source: SymbolSource::SymbolTable,
        });
    }
    image.symbols.extend(symbols);
}

/// Returns the address of `.eh_frame` from the `.eh_frame_hdr` section that
/// the `PT_GNU_EH_FRAME` segment points to.
fn eh_frame_from_header(image: &Image, header: u64) -> Option<u64> {
    let version = image.read_u8(header)?;
    let encoding = image.read_u8(header.wrapping_add(1))?;
    if version != 1 {
        return None;
    }
    let field = header.wrapping_add(4);
    // Only the encodings that linkers write: four or eight bytes, absolute
    // or relative to the field.
    let value = match encoding & 0x0f {
        0x03 => u64::from(image.read_u32(field)?),
        0x0b => i64::from(image.read_u32(field)? as i32) as u64,
        0x04 | 0x0c => image.read_u64(field)?,
        _ => return None,
    };
    match encoding & 0x70 {
        0x00 => Some(value),
        0x10 => Some(field.wrapping_add(value)),
        _ => None,
    }
}

/// Reads the function starts from the frame description entries in
/// `.eh_frame`.
fn read_eh_frame(image: &mut Image, address: u64, size: u64) {
    use gimli::{
        BaseAddresses, CfaRule, CieOrFde, EhFrame, LittleEndian, Register, UnwindContext,
        UnwindSection,
    };

    // Only the bytes that the file provides can hold entries.
    let Some(available) = image.bytes_from(address) else {
        return;
    };
    let bytes = &available[..available
        .len()
        .min(usize::try_from(size).unwrap_or(usize::MAX))];
    let mut eh_frame = EhFrame::new(bytes, LittleEndian);
    eh_frame.set_address_size(image.arch.pointer_size());
    let mut bases = BaseAddresses::default().set_eh_frame(address);
    if let Some(got) = image.got {
        bases = bases.set_got(got);
    }
    // At a function's first instruction, the frame address is the stack
    // pointer plus the return address: DWARF register 7 (RSP) plus 8, or
    // register 4 (ESP) plus 4. On ARM64, calls push nothing: register 31
    // (SP) plus 0.
    let entry_frame = match image.arch {
        Arch::X86 => (Register(4), 4),
        Arch::X86_64 => (Register(7), 8),
        Arch::Aarch64 => (Register(31), 0),
    };
    let mut context = Box::new(UnwindContext::new());
    let mut entries = eh_frame.entries(&bases);
    let mut starts = Vec::new();
    while starts.len() < limits::FUNCTION_STARTS {
        let entry = match entries.next() {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(_) => {
                image.warnings.push(format!(
                    "stopped reading .eh_frame at {address:#x}: malformed entry"
                ));
                break;
            }
        };
        let CieOrFde::Fde(partial) = entry else {
            continue;
        };
        let Ok(fde) =
            partial.parse(|section, bases, offset| section.cie_from_offset(bases, offset))
        else {
            continue;
        };
        let start = fde.initial_address();
        if start == 0 || fde.len() == 0 {
            continue;
        }
        let fragment = fde
            .rows(&eh_frame, &bases, &mut context)
            .ok()
            .and_then(|mut rows| rows.next_row().ok().flatten().map(|row| row.cfa().clone()))
            .is_some_and(|cfa| match cfa {
                CfaRule::RegisterAndOffset { register, offset } => {
                    (register, offset) != entry_frame
                }
                CfaRule::Expression(_) => true,
            });
        let landing_pads = match fde.lsda() {
            Some(gimli::Pointer::Direct(lsda)) => read_lsda(image, lsda, start),
            _ => Vec::new(),
        };
        starts.push(FunctionStart {
            address: start,
            size: Some(fde.len()),
            fragment,
            source: FunctionStartSource::EhFrame,
            landing_pads,
        });
    }
    image.function_starts.extend(starts);
}

/// Reads the call-site table of the language-specific data that C++ and
/// Rust compilers write for a function, which `.gcc_except_table` holds.
fn read_lsda(image: &Image, lsda: u64, function: u64) -> Vec<LandingPad> {
    const OMIT: u8 = 0xff;
    let mut reader = EncodedReader {
        image,
        position: lsda,
    };
    let mut pads = Vec::new();
    let mut read = || -> Option<()> {
        let landing_base = match reader.byte()? {
            OMIT => function,
            encoding => reader.encoded(encoding)?,
        };
        if reader.byte()? != OMIT {
            // The offset of the type table, which isn't needed.
            reader.uleb128()?;
        }
        let call_site_encoding = reader.byte()?;
        let table_length = reader
            .uleb128()?
            .min(reader.image.file_backed(reader.position));
        let table_end = reader.position.checked_add(table_length)?;
        let mut entries = 0;
        while reader.position < table_end && entries < limits::CALLBACKS {
            entries += 1;
            let start = reader.encoded(call_site_encoding)?;
            let length = reader.encoded(call_site_encoding)?;
            let pad = reader.encoded(call_site_encoding)?;
            reader.uleb128()?;
            if pad != 0 {
                let start = function.wrapping_add(start);
                pads.push(LandingPad {
                    start,
                    end: start.wrapping_add(length),
                    pad: landing_base.wrapping_add(pad),
                });
            }
        }
        Some(())
    };
    read();
    pads
}

/// Reads the pointer encodings of exception-handling data from memory.
struct EncodedReader<'a> {
    image: &'a Image,
    position: u64,
}

impl EncodedReader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let value = self.image.read_u8(self.position)?;
        self.position = self.position.wrapping_add(1);
        Some(value)
    }

    fn uleb128(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn sleb128(&mut self) -> Option<u64> {
        let mut value = 0i64;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            value |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    value |= -1i64 << shift;
                }
                return Some(value as u64);
            }
            if shift >= 64 {
                return None;
            }
        }
    }

    /// Reads a value in one of the `DW_EH_PE` encodings. Only the
    /// encodings that call-site tables use are supported: absolute values
    /// and values relative to the field.
    fn encoded(&mut self, encoding: u8) -> Option<u64> {
        let field = self.position;
        let value = match encoding & 0x0f {
            0x00 => {
                let size = u64::from(self.image.arch.pointer_size());
                let value = self.image.read_pointer(self.position)?;
                self.position = self.position.wrapping_add(size);
                value
            }
            0x01 => self.uleb128()?,
            0x02 => self.fixed(2, false)?,
            0x03 => self.fixed(4, false)?,
            0x04 => self.fixed(8, false)?,
            0x09 => self.sleb128()?,
            0x0a => self.fixed(2, true)?,
            0x0b => self.fixed(4, true)?,
            0x0c => self.fixed(8, true)?,
            _ => return None,
        };
        match encoding & 0x70 {
            0x00 => Some(value),
            0x10 => Some(field.wrapping_add(value)),
            _ => None,
        }
    }

    fn fixed(&mut self, size: u64, signed: bool) -> Option<u64> {
        let mut buffer = [0u8; 8];
        if !self.image.read(self.position, &mut buffer[..size as usize]) {
            return None;
        }
        self.position = self.position.wrapping_add(size);
        let value = u64::from_le_bytes(buffer);
        if signed && size < 8 {
            let shift = 64 - size * 8;
            return Some((((value << shift) as i64) >> shift) as u64);
        }
        Some(value)
    }
}

/// Works out the operating system from the ABI byte, the interpreter, the
/// notes, and the needed libraries.
fn detect_os(
    data: &[u8],
    interpreter: Option<&str>,
    notes: &[Vec<u8>],
    libraries: &[String],
) -> Os {
    // The OS ABI byte of the identification.
    match data.get(7) {
        Some(3) => return Os::Linux,
        Some(4) => return Os::Hurd,
        Some(9) => return Os::FreeBsd,
        _ => {}
    }
    if let Some(interpreter) = interpreter {
        if interpreter.starts_with("/system/bin/linker") {
            return Os::Android;
        }
        if interpreter.contains("ld-linux") || interpreter.contains("ld-musl") {
            return Os::Linux;
        }
        if interpreter.contains("ld-elf.so") {
            return Os::FreeBsd;
        }
    }
    for note in notes {
        if let Some(os) = os_from_notes(note) {
            return os;
        }
    }
    if libraries
        .iter()
        .any(|library| library == "libc.so.6" || library.starts_with("libc.musl"))
    {
        return Os::Linux;
    }
    Os::Unknown
}

/// Looks for an ABI note in the contents of a note segment.
fn os_from_notes(bytes: &[u8]) -> Option<Os> {
    let mut offset = 0usize;
    let align = |value: usize| value.checked_add(3).map(|value| value & !3);
    while offset.checked_add(12)? <= bytes.len() {
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let name_size = u32_at(offset) as usize;
        let desc_size = u32_at(offset + 4) as usize;
        let kind = u32_at(offset + 8);
        let name_start = offset + 12;
        let desc_start = name_start.checked_add(align(name_size)?)?;
        let name = bytes.get(name_start..name_start.checked_add(name_size)?)?;
        let name = name.strip_suffix(&[0]).unwrap_or(name);
        let desc = bytes.get(desc_start..desc_start.checked_add(desc_size)?)?;
        match (name, kind) {
            (b"GNU", 1) if desc.len() >= 4 => {
                return match u32::from_le_bytes(desc[..4].try_into().unwrap()) {
                    0 => Some(Os::Linux),
                    1 => Some(Os::Hurd),
                    3 => Some(Os::FreeBsd),
                    _ => None,
                };
            }
            (b"Android", _) => return Some(Os::Android),
            (b"FreeBSD", _) => return Some(Os::FreeBsd),
            _ => {}
        }
        offset = desc_start.checked_add(align(desc_size)?)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(name: &[u8], kind: u32, desc: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend((name.len() as u32 + 1).to_le_bytes());
        bytes.extend((desc.len() as u32).to_le_bytes());
        bytes.extend(kind.to_le_bytes());
        bytes.extend(name);
        bytes.push(0);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        bytes.extend(desc);
        bytes
    }

    #[test]
    fn reads_abi_notes() {
        let linux = note(b"GNU", 1, &[0, 0, 0, 0, 3, 0, 0, 0]);
        assert_eq!(os_from_notes(&linux), Some(Os::Linux));
        let hurd = note(b"GNU", 1, &[1, 0, 0, 0]);
        assert_eq!(os_from_notes(&hurd), Some(Os::Hurd));
        let mut both = note(b"GNU", 3, &[0xaa; 20]);
        both.extend(note(b"Android", 1, &[0; 4]));
        assert_eq!(os_from_notes(&both), Some(Os::Android));
        // Truncated and nonsense notes don't panic.
        assert_eq!(os_from_notes(&linux[..14]), None);
        assert_eq!(os_from_notes(&[0xff; 64]), None);
    }

    #[test]
    fn detects_the_os_from_the_interpreter() {
        let header = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        assert_eq!(
            detect_os(&header, Some("/lib64/ld-linux-x86-64.so.2"), &[], &[]),
            Os::Linux
        );
        assert_eq!(
            detect_os(&header, Some("/system/bin/linker64"), &[], &[]),
            Os::Android
        );
        assert_eq!(detect_os(&header, None, &[], &[]), Os::Unknown);
        let mut freebsd = header;
        freebsd[7] = 9;
        assert_eq!(detect_os(&freebsd, None, &[], &[]), Os::FreeBsd);
    }

    #[test]
    fn word_masks() {
        assert_eq!(word_mask(4), 0xffff_ffff);
        assert_eq!(word_mask(8), u64::MAX);
    }

    #[test]
    fn packed_relocations_stop_at_the_limit() {
        // The first slot, and then a bitmap of the 63 after it.
        let mut data = [0x1000u64.to_le_bytes(), u64::MAX.to_le_bytes()].concat();
        data.resize(0x400, 0);
        let image = crate::load_raw(&data, Arch::Aarch64, 0x1000);
        for (limit, expected) in [(1000, 64), (10, 10), (1, 1)] {
            let mut pointers = Vec::new();
            read_relr(&image, 0x1000, 16, limit, &mut pointers);
            assert_eq!(pointers.len(), expected);
        }
    }
}
