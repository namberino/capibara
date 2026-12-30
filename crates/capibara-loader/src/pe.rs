//! PE loading.
//!
//! The mapping follows the Windows loader where it differs from the headers:
//! a section with a virtual size of zero uses its raw size, and raw data
//! offsets are rounded down to 512 bytes when the file alignment is at least
//! that large.
//!
//! The data directories are read through the memory image, as the Windows
//! loader reads them, so that they can point into any section or into the
//! headers.

use object::LittleEndian as LE;
use object::pe;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};

use crate::{
    Arch, Clr, CodeSection, EntryKind, EntryPoint, Export, Format, FunctionStart,
    FunctionStartSource, Image, Import, ImportName, LoadError, Os, Permissions, Pointer, Region,
    Section, Symbol, SymbolSource, clamp_size, entropy, file_bytes, limits,
};

/// Windows rounds raw data offsets down to this size.
const SECTOR_SIZE: u32 = 0x200;

/// The data directories that Capibara reads.
#[derive(Default)]
struct Directories {
    export: Option<Directory>,
    import: Option<Directory>,
    exception: Option<Directory>,
    base_relocation: Option<Directory>,
    tls: Option<Directory>,
    load_config: Option<Directory>,
    delay_import: Option<Directory>,
    clr: Option<Directory>,
}

/// The location of a data directory.
#[derive(Clone, Copy)]
struct Directory {
    address: u64,
    size: u32,
}

pub(crate) fn load<Pe: ImageNtHeaders>(data: &[u8]) -> Result<Image, LoadError> {
    let dos = pe::ImageDosHeader::parse(data)?;
    let mut offset = dos.nt_headers_offset().into();
    let (nt, data_directories) = Pe::parse(data, &mut offset)?;
    let arch = match nt.file_header().machine.get(LE) {
        pe::IMAGE_FILE_MACHINE_I386 => Arch::X86,
        pe::IMAGE_FILE_MACHINE_AMD64 => Arch::X86_64,
        machine => {
            return Err(LoadError::UnsupportedArch(format!(
                "PE machine {machine:#x}"
            )));
        }
    };
    let optional = nt.optional_header();
    let image_base = optional.image_base();
    let file_alignment = optional.file_alignment();
    let section_alignment = optional.section_alignment();

    let mut regions = Vec::new();
    let headers_size = u64::from(optional.size_of_headers());
    if let Some(size) = clamp_size(image_base, align_up(headers_size, section_alignment)) {
        regions.push(Region {
            name: "headers".into(),
            address: image_base,
            size,
            data: file_bytes(data, 0, headers_size),
            permissions: Permissions {
                read: true,
                write: false,
                execute: false,
            },
        });
    }

    let mut sections = Vec::new();
    let mut code_sections = Vec::new();
    // The relative address of each section, for COFF symbols.
    let mut section_addresses = Vec::new();
    let mut warnings = Vec::new();
    let section_table = nt.sections(data, offset)?;
    if section_table.len() > limits::PE_SECTIONS {
        warnings.push(format!(
            "{} sections, more than Windows loads; reading the first {}",
            section_table.len(),
            limits::PE_SECTIONS
        ));
    }
    for section in section_table.iter().take(limits::PE_SECTIONS) {
        let rva = section.virtual_address.get(LE);
        section_addresses.push(rva);
        let Some(address) = image_base.checked_add(u64::from(rva)) else {
            continue;
        };
        let raw_size = section.size_of_raw_data.get(LE);
        let virtual_size = match section.virtual_size.get(LE) {
            0 => raw_size,
            size => size,
        };
        if virtual_size == 0 {
            continue;
        }
        let mut raw_offset = section.pointer_to_raw_data.get(LE);
        if file_alignment >= SECTOR_SIZE {
            raw_offset &= !(SECTOR_SIZE - 1);
        }
        let bytes = file_bytes(
            data,
            u64::from(raw_offset),
            u64::from(raw_size.min(virtual_size)),
        );
        let Some(size) = clamp_size(
            address,
            align_up(u64::from(virtual_size), section_alignment),
        ) else {
            continue;
        };
        let characteristics = section.characteristics.get(LE);
        let permissions = Permissions {
            read: characteristics.contains(pe::IMAGE_SCN_MEM_READ),
            write: characteristics.contains(pe::IMAGE_SCN_MEM_WRITE),
            execute: characteristics.contains(pe::IMAGE_SCN_MEM_EXECUTE),
        };
        let name = section_name(section.raw_name());
        if permissions.execute || characteristics.contains(pe::IMAGE_SCN_CNT_CODE) {
            code_sections.push(CodeSection {
                name: name.clone(),
                address,
                size: u64::from(virtual_size).min(size),
            });
        }
        sections.push(Section {
            name: name.clone(),
            address,
            size: u64::from(virtual_size).min(size),
            file_size: bytes.len() as u64,
            permissions,
            entropy: entropy(&bytes),
        });
        regions.push(Region {
            name,
            address,
            size,
            data: bytes,
            permissions,
        });
    }

    let entry_rva = optional.address_of_entry_point();
    let entry = (entry_rva != 0)
        .then(|| image_base.checked_add(u64::from(entry_rva)))
        .flatten();

    // Without executable sections, fall back to the section that holds the
    // entry point.
    if code_sections.is_empty()
        && let Some(region) = entry.and_then(|entry| {
            regions
                .iter()
                .find(|region| region.contains(entry) && region.name != "headers")
        })
    {
        code_sections.push(CodeSection {
            name: region.name.clone(),
            address: region.address,
            size: region.size,
        });
    }

    let mut directories = Directories::default();
    for (index, directory) in data_directories.enumerate() {
        let rva = directory.virtual_address.get(LE);
        let size = directory.size.get(LE);
        if rva == 0 {
            continue;
        }
        let Some(address) = image_base.checked_add(u64::from(rva)) else {
            continue;
        };
        let directory = Some(Directory { address, size });
        match index {
            pe::IMAGE_DIRECTORY_ENTRY_EXPORT => directories.export = directory,
            pe::IMAGE_DIRECTORY_ENTRY_IMPORT => directories.import = directory,
            pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION => directories.exception = directory,
            pe::IMAGE_DIRECTORY_ENTRY_BASERELOC => directories.base_relocation = directory,
            pe::IMAGE_DIRECTORY_ENTRY_TLS => directories.tls = directory,
            pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG => directories.load_config = directory,
            pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT => directories.delay_import = directory,
            pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR => directories.clr = directory,
            _ => {}
        }
    }

    let mut image = Image {
        format: Format::Pe,
        arch,
        os: Os::Windows,
        sha256: String::new(),
        file_size: 0,
        entry,
        base: image_base,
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
        warnings,
    };

    if let Some(directory) = directories.import {
        read_imports(&mut image, directory);
    }
    if let Some(directory) = directories.delay_import {
        read_delay_imports(&mut image, directory);
    }
    if let Some(directory) = directories.export {
        read_exports(&mut image, directory);
    }
    if let Some(directory) = directories.base_relocation {
        read_base_relocations(&mut image, directory);
    }
    if let Some(directory) = directories.tls {
        read_tls_callbacks(&mut image, directory);
    }
    if let Some(directory) = directories.exception
        && arch == Arch::X86_64
    {
        read_runtime_functions(&mut image, directory);
    }
    if let Some(directory) = directories.load_config {
        read_load_config(&mut image, directory);
    }
    if let Some(directory) = directories.clr {
        // The .NET header is 72 bytes. Flag 1 marks assemblies without
        // native code.
        image.clr = Some(Clr {
            il_only: image
                .read_u32(directory.address.wrapping_add(16))
                .is_some_and(|flags| flags & 1 != 0),
        });
    }
    read_coff_symbols::<Pe>(&mut image, nt, data, &section_addresses);
    Ok(image)
}

/// Returns the relative address in `value`, as an absolute address.
fn rva(image: &Image, value: u32) -> Option<u64> {
    image.base.checked_add(u64::from(value))
}

/// Reads a name and converts it to text, replacing invalid UTF-8.
fn read_name(image: &Image, address: u64) -> Option<String> {
    image
        .read_c_string(address, limits::NAME)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Reads the import directory.
fn read_imports(image: &mut Image, directory: Directory) {
    let pointer_size = u64::from(image.arch.pointer_size());
    let mut imports = Vec::new();
    let mut libraries = Vec::new();
    let mut descriptor = directory.address;
    for _ in 0..limits::LIBRARIES {
        let mut entry = [0u8; 20];
        if !image.read(descriptor, &mut entry) {
            image
                .warnings
                .push(format!("import descriptor at {descriptor:#x} isn't mapped"));
            break;
        }
        if entry.iter().all(|&byte| byte == 0) {
            break;
        }
        let field =
            |index: usize| u32::from_le_bytes(entry[index * 4..index * 4 + 4].try_into().unwrap());
        let (original_first_thunk, name, first_thunk) = (field(0), field(3), field(4));
        let library = rva(image, name)
            .and_then(|address| read_name(image, address))
            .unwrap_or_default()
            .to_lowercase();
        libraries.push(library.clone());
        let lookup = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        if let (Some(lookup), Some(slots)) = (rva(image, lookup), rva(image, first_thunk)) {
            read_thunks(
                image,
                &library,
                lookup,
                slots,
                pointer_size,
                false,
                &mut imports,
            );
        }
        descriptor = descriptor.wrapping_add(20);
        if imports.len() >= limits::IMPORTS {
            image.warnings.push("too many imports".into());
            break;
        }
    }
    image.imports.extend(imports);
    image.libraries.extend(libraries);
}

/// Reads one library's import lookup table. `lookup` is the address of the
/// lookup table and `slots` the address of the import address table.
fn read_thunks(
    image: &Image,
    library: &str,
    lookup: u64,
    slots: u64,
    pointer_size: u64,
    delayed: bool,
    imports: &mut Vec<Import>,
) {
    let ordinal_flag = 1u64 << (pointer_size * 8 - 1);
    for index in 0..limits::IMPORTS as u64 {
        let Some(thunk) = image.read_pointer(lookup.wrapping_add(index * pointer_size)) else {
            break;
        };
        if thunk == 0 || imports.len() >= limits::IMPORTS {
            break;
        }
        let name = if thunk & ordinal_flag != 0 {
            ImportName::Ordinal(thunk as u16)
        } else {
            // The low 31 bits hold the address of a hint and a name.
            let Some(name) = rva(image, (thunk & 0x7fff_ffff) as u32)
                .and_then(|address| read_name(image, address.wrapping_add(2)))
            else {
                continue;
            };
            ImportName::Name(name)
        };
        imports.push(Import {
            library: library.to_string(),
            name,
            address: slots.wrapping_add(index * pointer_size),
            delayed,
            resolved_by: None,
        });
    }
}

/// Reads the delay-load import directory.
fn read_delay_imports(image: &mut Image, directory: Directory) {
    let pointer_size = u64::from(image.arch.pointer_size());
    let mut imports = Vec::new();
    let mut libraries = Vec::new();
    let mut descriptor = directory.address;
    for _ in 0..limits::LIBRARIES {
        let mut entry = [0u8; 32];
        if !image.read(descriptor, &mut entry) || entry.iter().all(|&byte| byte == 0) {
            break;
        }
        let field =
            |index: usize| u32::from_le_bytes(entry[index * 4..index * 4 + 4].try_into().unwrap());
        let (attributes, name, slots, lookup) = (field(0), field(1), field(3), field(4));
        // Old linkers wrote absolute addresses instead of relative ones,
        // which attribute bit 0 tells apart.
        let address = |value: u32| {
            if attributes & 1 != 0 {
                rva(image, value)
            } else {
                Some(u64::from(value))
            }
        };
        let library = address(name)
            .and_then(|address| read_name(image, address))
            .unwrap_or_default()
            .to_lowercase();
        libraries.push(library.clone());
        if let (Some(lookup), Some(slots)) = (address(lookup), address(slots)) {
            read_thunks(
                image,
                &library,
                lookup,
                slots,
                pointer_size,
                true,
                &mut imports,
            );
        }
        descriptor = descriptor.wrapping_add(32);
        if imports.len() >= limits::IMPORTS {
            break;
        }
    }
    image.imports.extend(imports);
    image.libraries.extend(libraries);
}

/// Reads the export directory.
fn read_exports(image: &mut Image, directory: Directory) {
    let mut header = [0u8; 40];
    if !image.read(directory.address, &mut header) {
        image.warnings.push("export directory isn't mapped".into());
        return;
    }
    let field = |offset: usize| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
    let ordinal_base = field(16);
    let (Some(functions), Some(names), Some(ordinals)) = (
        rva(image, field(28)),
        rva(image, field(32)),
        rva(image, field(36)),
    ) else {
        return;
    };
    let function_count = (field(20) as usize)
        .min(limits::EXPORTS)
        .min(image.file_backed(functions) as usize / 4);
    let name_count = (field(24) as usize)
        .min(limits::EXPORTS)
        .min(image.file_backed(names) as usize / 4);
    if field(20) as usize > limits::EXPORTS {
        image.warnings.push("too many exports".into());
    }

    let mut export_names: Vec<Option<String>> = vec![None; function_count];
    for index in 0..name_count as u64 {
        let (Some(name), Some(ordinal)) = (
            image.read_u32(names.wrapping_add(index * 4)),
            image.read_u16(ordinals.wrapping_add(index * 2)),
        ) else {
            break;
        };
        if let Some(slot) = export_names.get_mut(usize::from(ordinal))
            && slot.is_none()
        {
            *slot = rva(image, name).and_then(|address| read_name(image, address));
        }
    }

    let directory_end = directory.address.saturating_add(u64::from(directory.size));
    let mut exports = Vec::new();
    let mut entry_points = Vec::new();
    for (index, name) in export_names.into_iter().enumerate() {
        let Some(function) = image.read_u32(functions.wrapping_add(index as u64 * 4)) else {
            break;
        };
        if function == 0 {
            continue;
        }
        let Some(address) = rva(image, function) else {
            continue;
        };
        let ordinal = ordinal_base.checked_add(index as u32);
        // An address inside the export directory names a forward target.
        if (directory.address..directory_end).contains(&address) {
            exports.push(Export {
                name,
                ordinal,
                address: None,
                forward: read_name(image, address),
            });
            continue;
        }
        if image.is_executable(address) {
            entry_points.push(EntryPoint {
                address,
                kind: EntryKind::Export,
            });
        }
        exports.push(Export {
            name,
            ordinal,
            address: Some(address),
            forward: None,
        });
    }
    image.exports = exports;
    image.entry_points.extend(entry_points);
}

/// Reads the base relocations, which name every slot that holds an
/// absolute address.
fn read_base_relocations(image: &mut Image, directory: Directory) {
    let end = directory.address.saturating_add(u64::from(directory.size));
    let mut block = directory.address;
    let mut pointers = Vec::new();
    while block.saturating_add(8) <= end && pointers.len() < limits::RELOCATIONS {
        let (Some(page), Some(size)) =
            (image.read_u32(block), image.read_u32(block.wrapping_add(4)))
        else {
            break;
        };
        if size < 8 {
            break;
        }
        let entries = u64::from((size - 8) / 2).min(image.file_backed(block) / 2);
        for index in 0..entries {
            let Some(entry) = image.read_u16(block.wrapping_add(8 + index * 2)) else {
                break;
            };
            let kind = entry >> 12;
            let Some(slot) =
                rva(image, page).and_then(|page| page.checked_add(u64::from(entry & 0xfff)))
            else {
                continue;
            };
            let target = match kind {
                // IMAGE_REL_BASED_HIGHLOW and IMAGE_REL_BASED_DIR64.
                3 => image.read_u32(slot).map(u64::from),
                10 => image.read_u64(slot),
                _ => None,
            };
            if let Some(target) = target {
                pointers.push(Pointer {
                    slot,
                    target,
                    resolver: false,
                });
            }
        }
        block = block.saturating_add(u64::from(size));
    }
    image.pointers.extend(pointers);
}

/// Reads the TLS callbacks, which Windows calls before the entry point.
fn read_tls_callbacks(image: &mut Image, directory: Directory) {
    let pointer_size = u64::from(image.arch.pointer_size());
    // The callback list is the fourth pointer-sized field.
    let Some(list) = image.read_pointer(directory.address.wrapping_add(3 * pointer_size)) else {
        return;
    };
    for index in 0..limits::CALLBACKS as u64 {
        match image.read_pointer(list.wrapping_add(index * pointer_size)) {
            Some(0) | None => break,
            Some(address) => image.entry_points.push(EntryPoint {
                address,
                kind: EntryKind::TlsCallback,
            }),
        }
    }
}

/// Reads the `RUNTIME_FUNCTION` entries of a 64-bit file.
fn read_runtime_functions(image: &mut Image, directory: Directory) {
    let size = u64::from(directory.size).min(image.file_backed(directory.address));
    let count = (size / 12).min(limits::FUNCTION_STARTS as u64);
    let mut starts = Vec::new();
    for index in 0..count {
        let entry = directory.address.wrapping_add(index * 12);
        let (Some(begin), Some(end), Some(unwind)) = (
            image.read_u32(entry),
            image.read_u32(entry.wrapping_add(4)),
            image.read_u32(entry.wrapping_add(8)),
        ) else {
            break;
        };
        if begin == 0 && end == 0 {
            continue;
        }
        let Some(address) = rva(image, begin) else {
            continue;
        };
        // The unwind information starts with a version in the low three
        // bits and flags in the high five. Flag 4 chains this range to the
        // unwind information of the function it belongs to. An odd address
        // points to another entry instead, which also makes a fragment.
        let fragment = unwind & 1 != 0
            || rva(image, unwind)
                .and_then(|address| image.read_u8(address))
                .is_some_and(|byte| (byte >> 3) & 4 != 0);
        starts.push(FunctionStart {
            address,
            size: end.checked_sub(begin).map(u64::from),
            fragment,
            source: FunctionStartSource::Pdata,
            landing_pads: Vec::new(),
        });
    }
    image.function_starts.extend(starts);
}

/// Reads the safe exception handler table, the Control Flow Guard function
/// table, and the slots of Control Flow Guard's functions from the load
/// configuration.
fn read_load_config(image: &mut Image, directory: Directory) {
    let Some(size) = image.read_u32(directory.address) else {
        return;
    };
    let size = u64::from(size);
    // Offsets of the fields, which differ between 32-bit and 64-bit files.
    let (seh_table, guard_table, guard_flags) = match image.arch {
        Arch::X86 => (Some(0x40), 0x50, 0x58),
        Arch::X86_64 | Arch::Aarch64 => (None, 0x80, 0x90),
    };
    let pointer_size = u64::from(image.arch.pointer_size());
    let field = |offset: u64| {
        (offset + pointer_size <= size)
            .then(|| image.read_pointer(directory.address.wrapping_add(offset)))
            .flatten()
    };
    let mut starts = Vec::new();
    if let Some(offset) = seh_table
        && let (Some(table), Some(count)) = (field(offset), field(offset + pointer_size))
    {
        let count = count.min(image.file_backed(table) / 4);
        for index in 0..count.min(limits::FUNCTION_STARTS as u64) {
            let Some(address) = image
                .read_u32(table.wrapping_add(index * 4))
                .and_then(|value| rva(image, value))
            else {
                break;
            };
            starts.push(FunctionStart {
                address,
                size: None,
                fragment: false,
                source: FunctionStartSource::SafeSeh,
                landing_pads: Vec::new(),
            });
        }
    }
    if let (Some(table), Some(count)) = (field(guard_table), field(guard_table + pointer_size)) {
        // Each entry is a relative address followed by metadata bytes whose
        // number is in the top four bits of the guard flags.
        let flags = if guard_flags + 4 <= size {
            image
                .read_u32(directory.address.wrapping_add(guard_flags))
                .unwrap_or(0)
        } else {
            0
        };
        let stride = 4 + u64::from(flags >> 28);
        let count = count.min(image.file_backed(table) / stride);
        for index in 0..count.min(limits::FUNCTION_STARTS as u64) {
            let Some(address) = image
                .read_u32(table.wrapping_add(index * stride))
                .and_then(|value| rva(image, value))
            else {
                break;
            };
            starts.push(FunctionStart {
                address,
                size: None,
                fragment: false,
                source: FunctionStartSource::ControlFlowGuard,
                landing_pads: Vec::new(),
            });
        }
    }
    // The check and dispatch function pointers come just before the
    // function table.
    let slots: Vec<u64> = [guard_table - 2 * pointer_size, guard_table - pointer_size]
        .into_iter()
        .filter_map(field)
        .filter(|&slot| slot != 0 && image.region_containing(slot).is_some())
        .collect();
    image.function_starts.extend(starts);
    image.guard_slots.extend(slots);
}

/// Reads function symbols from the COFF symbol table, which MinGW
/// toolchains keep in executables.
fn read_coff_symbols<Pe: ImageNtHeaders>(
    image: &mut Image,
    nt: &Pe,
    data: &[u8],
    section_addresses: &[u32],
) {
    const RECORD: usize = 18;
    let header = nt.file_header();
    let Ok(table) = usize::try_from(header.pointer_to_symbol_table.get(LE)) else {
        return;
    };
    let count = header.number_of_symbols.get(LE) as usize;
    if table == 0 || count == 0 {
        return;
    }
    let Some(records) = count
        .checked_mul(RECORD)
        .and_then(|size| data.get(table..table.checked_add(size)?))
    else {
        image
            .warnings
            .push("COFF symbol table runs past the end of the file".into());
        return;
    };
    let strings = &data[table + records.len()..];
    let mut symbols = Vec::new();
    let mut index = 0;
    while index < count && symbols.len() < limits::SYMBOLS {
        let record = &records[index * RECORD..(index + 1) * RECORD];
        let aux = usize::from(record[17]);
        index += 1 + aux;
        let value = u32::from_le_bytes(record[8..12].try_into().unwrap());
        let section = i16::from_le_bytes(record[12..14].try_into().unwrap());
        let kind = u16::from_le_bytes(record[14..16].try_into().unwrap());
        let class = record[16];
        // Functions have the derived type "function" in bits 4 and 5, and
        // external or static storage.
        let function = (kind >> 4) & 3 == 2;
        // IMAGE_SYM_CLASS_EXTERNAL and IMAGE_SYM_CLASS_STATIC.
        let storage = class == 2 || class == 3;
        if !function || !storage || section < 1 {
            continue;
        }
        let Some(&section_rva) = section_addresses.get(section as usize - 1) else {
            continue;
        };
        let name = if record[..4] == [0, 0, 0, 0] {
            let offset = u32::from_le_bytes(record[4..8].try_into().unwrap()) as usize;
            let bytes = strings.get(offset..).unwrap_or(&[]);
            let end = bytes
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end.min(limits::NAME)]).into_owned()
        } else {
            section_name(&record[..8])
        };
        let Some(address) =
            rva(image, section_rva).and_then(|base| base.checked_add(u64::from(value)))
        else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        symbols.push(Symbol {
            name,
            address,
            size: None,
            source: SymbolSource::Coff,
        });
    }
    image.symbols.extend(symbols);
}

/// Rounds `value` up to a multiple of `alignment`, if the alignment is a
/// power of two. Other alignments, and results that would overflow, leave
/// the value unchanged.
fn align_up(value: u64, alignment: u32) -> u64 {
    let alignment = u64::from(alignment);
    if alignment <= 1 || !alignment.is_power_of_two() {
        return value;
    }
    value
        .checked_add(alignment - 1)
        .map_or(value, |sum| sum & !(alignment - 1))
}

/// Converts an 8-byte section name, which is padded with zeros.
fn section_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_handles_odd_alignments() {
        assert_eq!(align_up(0x1001, 0x1000), 0x2000);
        assert_eq!(align_up(0x1000, 0x1000), 0x1000);
        assert_eq!(align_up(0x1001, 0), 0x1001);
        assert_eq!(align_up(0x1001, 3), 0x1001);
        assert_eq!(align_up(u64::MAX, 0x1000), u64::MAX);
    }

    #[test]
    fn section_names_stop_at_the_first_zero() {
        assert_eq!(section_name(b".text\0\0\0"), ".text");
        assert_eq!(section_name(b"12345678"), "12345678");
    }
}
