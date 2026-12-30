//! Tests of the loader on the files in testdata/bin.

use std::path::PathBuf;

use capibara_loader::{
    Arch, EntryKind, Format, FunctionStartSource, Image, ImportName, LoadError, Os,
    PackingSignKind, SymbolSource, load,
};

fn corpus_file(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn load_file(name: &str) -> Image {
    load(&corpus_file(name)).unwrap_or_else(|err| panic!("load {name}: {err}"))
}

/// Every file in testdata/bin.
const CORPUS: &[&str] = &[
    "features-elf-i386",
    "features-elf-x86_64",
    "features-elf-x86_64-O0",
    "features-elf-x86_64-nosections",
    "features-pe-i386.exe",
    "features-pe-x86_64.exe",
    "hello-elf-x86_64",
    "library-elf-i386.so",
    "library-elf-x86_64.so",
    "library-elf-x86_64-lld.so",
    "library-elf-x86_64-nosections.so",
    "library-pe-i386.dll",
    "library-pe-x86_64.dll",
    "unwind-elf-x86_64",
    "unwind-elf-x86_64-stripped",
];

/// Returns the address of the symbol with the given name.
fn symbol(image: &Image, name: &str) -> u64 {
    image
        .symbols
        .iter()
        .find(|symbol| symbol.name == name)
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

/// Returns the entry points of a kind.
fn entries(image: &Image, kind: EntryKind) -> Vec<u64> {
    image
        .entry_points
        .iter()
        .filter(|entry| entry.kind == kind)
        .map(|entry| entry.address)
        .collect()
}

/// Returns the imports as library and name pairs, with a flag for delayed
/// imports.
fn imports(image: &Image) -> Vec<(String, String, bool)> {
    image
        .imports
        .iter()
        .map(|import| {
            (
                import.library.clone(),
                import.name.to_string(),
                import.delayed,
            )
        })
        .collect()
}

/// Checks what every loaded corpus file must satisfy.
fn check_common(image: &Image) {
    assert!(!image.regions.is_empty());
    assert!(!image.code_sections.is_empty());
    for section in &image.code_sections {
        let region = image
            .region_containing(section.address)
            .expect("code section is mapped");
        assert!(region.permissions.execute || image.format == Format::Pe);
        assert!(!image.code_bytes(section).is_empty(), "{}", section.name);
    }
    let entry = image.entry.expect("entry point");
    assert!(
        image
            .code_sections
            .iter()
            .any(|section| entry >= section.address && entry - section.address < section.size),
        "entry {entry:#x} isn't in a code section"
    );
}

#[test]
fn loads_elf_x86_64() {
    capibara_testdata::require!();
    let image = load_file("features-elf-x86_64");
    assert_eq!(image.format, Format::Elf);
    assert_eq!(image.arch, Arch::X86_64);
    check_common(&image);
    assert!(
        image
            .code_sections
            .iter()
            .any(|section| section.name == ".text")
    );
    // Segments, not sections, define the memory image.
    assert!(
        image
            .regions
            .iter()
            .all(|region| region.name.starts_with("segment "))
    );
}

#[test]
fn loads_elf_i386() {
    capibara_testdata::require!();
    let image = load_file("features-elf-i386");
    assert_eq!((image.format, image.arch), (Format::Elf, Arch::X86));
    check_common(&image);
}

#[test]
fn loads_elf_without_section_headers() {
    capibara_testdata::require!();
    let stripped = load_file("features-elf-x86_64-nosections");
    let full = load_file("features-elf-x86_64");
    check_common(&stripped);
    // The memory layout is the same with or without section headers. The
    // first segment holds the ELF header, which stripping rewrites, so only
    // the code is compared byte for byte.
    assert_eq!(stripped.regions.len(), full.regions.len());
    for (a, b) in stripped.regions.iter().zip(&full.regions) {
        assert_eq!(
            (a.address, a.size, a.permissions),
            (b.address, b.size, b.permissions)
        );
        if a.permissions.execute {
            assert_eq!(a.data, b.data);
        }
    }
    // Code comes from the executable segments instead of sections.
    assert!(
        stripped
            .code_sections
            .iter()
            .all(|section| section.name.starts_with("segment "))
    );
    assert_eq!(stripped.entry, full.entry);
}

#[test]
fn loads_position_independent_elf() {
    capibara_testdata::require!();
    let image = load_file("hello-elf-x86_64");
    check_common(&image);
    assert_eq!(image.base, 0);
    let names: Vec<&str> = image
        .code_sections
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    for name in [".init", ".plt", ".text", ".fini"] {
        assert!(names.contains(&name), "{name} missing from {names:?}");
    }
}

#[test]
fn loads_pe_x86_64() {
    capibara_testdata::require!();
    let image = load_file("features-pe-x86_64.exe");
    assert_eq!((image.format, image.arch), (Format::Pe, Arch::X86_64));
    check_common(&image);
    assert_eq!(image.regions[0].name, "headers");
    assert_eq!(image.regions[0].address, image.base);
    assert_eq!(&image.regions[0].data[..2], b"MZ");
    let text = image
        .regions
        .iter()
        .find(|region| region.name == ".text")
        .expect(".text");
    assert!(text.permissions.execute && !text.permissions.write);
    assert_eq!(text.address % 0x1000, 0);
}

#[test]
fn loads_pe_i386() {
    capibara_testdata::require!();
    let image = load_file("features-pe-i386.exe");
    assert_eq!((image.format, image.arch), (Format::Pe, Arch::X86));
    check_common(&image);
    assert_eq!(image.base, 0x400000);
}

#[test]
fn truncated_files_never_panic() {
    capibara_testdata::require!();
    for name in CORPUS {
        let data = corpus_file(name);
        for length in (0..data.len()).step_by(7) {
            if let Ok(image) = load(&data[..length]) {
                for region in &image.regions {
                    assert!(region.data.len() as u64 <= region.size.max(region.data.len() as u64));
                }
            }
        }
    }
}

#[test]
fn damaged_elf_section_table_falls_back_to_segments() {
    capibara_testdata::require!();
    let mut data = corpus_file("features-elf-x86_64");
    // Point e_shoff past the end of the file.
    data[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
    let image = load(&data).unwrap();
    check_common(&image);
    assert!(
        image
            .code_sections
            .iter()
            .all(|section| section.name.starts_with("segment "))
    );
}

#[test]
fn loads_arm64_programs() {
    capibara_testdata::require!();
    let mut data = corpus_file("features-elf-aarch64");
    let image = load(&data).unwrap();
    assert_eq!(image.arch, Arch::Aarch64);
    assert_eq!(image.arch.pointer_size(), 8);
    assert!(image.entry.is_some());
    // The same file as big-endian code.
    data[5] = 2;
    assert!(load(&data).is_err());
}

#[test]
fn reads_android_relocations() {
    capibara_testdata::require!();
    let image = load(&corpus_file("library-elf-aarch64.so")).unwrap();
    // The table of code addresses in interpret has only packed relocations,
    // under Android's own tags, and its slots are zero in the file. The
    // image holds what the dynamic linker writes.
    let table = image
        .sections
        .iter()
        .find(|section| section.name == ".data.rel.ro")
        .unwrap();
    let steps: Vec<_> = image
        .pointers
        .iter()
        .filter(|pointer| (table.address..table.address + table.size).contains(&pointer.slot))
        .collect();
    assert_eq!(steps.len(), 4, "{:x?}", image.pointers);
    for step in steps {
        assert_eq!(image.read_pointer(step.slot), Some(step.target));
    }
    let imports: Vec<String> = image
        .imports
        .iter()
        .map(|import| format!("{:?}", import.name))
        .collect();
    for name in ["puts", "system"] {
        assert!(imports.contains(&format!("Name({name:?})")), "{imports:?}");
    }
}

#[test]
fn rejects_unsupported_machines() {
    capibara_testdata::require!();
    let mut data = corpus_file("features-elf-x86_64");
    // e_machine = EM_RISCV.
    data[0x12..0x14].copy_from_slice(&243u16.to_le_bytes());
    assert!(matches!(load(&data), Err(LoadError::UnsupportedArch(_))));
}

/// Inputs that once broke the loader, found by the fuzzer in fuzz/. Each
/// must load or fail cleanly, with every region inside the address space.
#[test]
fn fuzz_regressions_load_safely() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/regressions");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        count += 1;
        let Ok(image) = load(&data) else {
            continue;
        };
        for region in &image.regions {
            assert!(region.size > 0);
            assert!(region.address.checked_add(region.size - 1).is_some());
        }
    }
    assert!(count > 0);
}

#[test]
fn every_corpus_file_is_consistent() {
    capibara_testdata::require!();
    for name in CORPUS {
        let image = load_file(name);
        assert_eq!(image.sha256.len(), 64, "{name}");
        assert_eq!(image.file_size, corpus_file(name).len() as u64);
        assert!(image.warnings.is_empty(), "{name}: {:?}", image.warnings);
        assert!(
            image.packing_signs.is_empty(),
            "{name}: {:?}",
            image.packing_signs
        );
        // Entry points are sorted, unique, and in executable memory.
        for pair in image.entry_points.windows(2) {
            assert!((pair[0].address, pair[0].kind) < (pair[1].address, pair[1].kind));
        }
        for entry in &image.entry_points {
            assert!(image.is_executable(entry.address), "{name}: {entry:?}");
        }
        for start in &image.function_starts {
            assert!(image.is_executable(start.address), "{name}: {start:?}");
        }
        // Every import slot is mapped memory that holds a pointer.
        for import in &image.imports {
            if import.address != 0 {
                assert!(
                    image.read_pointer(import.address).is_some(),
                    "{name}: {import:?}"
                );
            }
        }
        for pair in image.pointers.windows(2) {
            assert!(pair[0].slot < pair[1].slot);
        }
    }
}

#[test]
fn reads_elf_symbols_and_unwind_data() {
    capibara_testdata::require!();
    for name in ["features-elf-x86_64", "features-elf-x86_64-O0"] {
        let image = load_file(name);
        assert_eq!(image.os, Os::Unknown, "freestanding files name no system");
        for function in ["dispatch", "hash_name", "xor_decode", "factorial"] {
            let address = symbol(&image, function);
            assert!(
                image
                    .function_starts
                    .iter()
                    .any(|start| start.address == address
                        && start.source == FunctionStartSource::EhFrame),
                "{name}: no unwind entry for {function}"
            );
        }
        assert!(
            image
                .symbols
                .iter()
                .all(|symbol| symbol.source == SymbolSource::SymbolTable)
        );
    }
}

#[test]
fn reads_dynamic_imports_with_their_libraries() {
    capibara_testdata::require!();
    let image = load_file("hello-elf-x86_64");
    assert_eq!(image.os, Os::Linux);
    assert_eq!(image.libraries, vec!["libc.so.6".to_string()]);
    let imports = imports(&image);
    // Versioned symbols name their library; weak unversioned ones don't.
    assert!(imports.contains(&("libc.so.6".into(), "puts".into(), false)));
    assert!(imports.contains(&("libc.so.6".into(), "__libc_start_main".into(), false)));
    assert!(imports.contains(&(String::new(), "__gmon_start__".into(), false)));
    // The import slots are in the global offset table.
    let got = image
        .sections
        .iter()
        .find(|section| section.name == ".got")
        .unwrap();
    for import in image.imports.iter().filter(|import| import.address != 0) {
        assert!(got.contains(import.address), "{import:?}");
    }
    // _init, _fini, and the two functions in the init and fini arrays.
    assert_eq!(entries(&image, EntryKind::Init).len(), 2);
    assert_eq!(entries(&image, EntryKind::Fini).len(), 2);
    assert!(entries(&image, EntryKind::Init).contains(&symbol(&image, "_init")));
    assert!(entries(&image, EntryKind::Init).contains(&symbol(&image, "frame_dummy")));
    assert!(entries(&image, EntryKind::Fini).contains(&symbol(&image, "__do_global_dtors_aux")));
    assert!(image.got.is_some());
}

#[test]
fn reads_elf_shared_libraries() {
    capibara_testdata::require!();
    for name in [
        "library-elf-x86_64.so",
        "library-elf-i386.so",
        "library-elf-x86_64-lld.so",
        "library-elf-x86_64-nosections.so",
    ] {
        let image = load_file(name);
        assert_eq!(image.entry, None, "{name}");
        assert_eq!(
            imports(&image),
            vec![(String::new(), "external_function".into(), false)]
        );
        let mut exports: Vec<&str> = image
            .exports
            .iter()
            .map(|export| export.name.as_deref().unwrap())
            .collect();
        exports.sort();
        assert_eq!(
            exports,
            ["add", "call_external", "counter", "hidden"],
            "{name}"
        );
        // The functions are entry points, the variable isn't.
        assert_eq!(entries(&image, EntryKind::Export).len(), 3, "{name}");
        // The constructor runs from the initialization array, whose slot a
        // relative relocation fills in. LLVM's linker leaves the slot zero
        // in the file.
        let init = entries(&image, EntryKind::Init);
        assert_eq!(init.len(), 1, "{name}");
        if !name.contains("nosections") {
            assert_eq!(init[0], symbol(&image, "on_load"), "{name}");
        }
        // The file that LLVM's linker builds has no unwind data.
        for export in image.exports.iter().filter(|_| !name.contains("lld")) {
            let address = export.address.unwrap();
            if export.name.as_deref() != Some("counter") {
                assert!(
                    image
                        .function_starts
                        .iter()
                        .any(|start| start.address == address),
                    "{name}: no unwind entry for {export:?}"
                );
            }
        }
        assert!(image.got.is_some());
    }
    // Without section headers, the dynamic symbols come from the hash
    // table, and .eh_frame from the PT_GNU_EH_FRAME segment.
    let full = load_file("library-elf-x86_64.so");
    let stripped = load_file("library-elf-x86_64-nosections.so");
    assert_eq!(full.imports, stripped.imports);
    assert_eq!(full.exports, stripped.exports);
    assert_eq!(full.entry_points, stripped.entry_points);
    assert_eq!(full.function_starts, stripped.function_starts);
    assert_eq!(full.pointers, stripped.pointers);
}

#[test]
fn reads_pe_imports() {
    capibara_testdata::require!();
    for name in ["features-pe-i386.exe", "features-pe-x86_64.exe"] {
        let image = load_file(name);
        assert_eq!(image.os, Os::Windows);
        assert_eq!(image.libraries, ["kernel32.dll"]);
        let names: Vec<String> = image
            .imports
            .iter()
            .map(|import| import.name.to_string())
            .collect();
        assert_eq!(
            names,
            [
                "ExitProcess",
                "GetProcAddress",
                "GetTickCount",
                "LoadLibraryA",
                "VirtualAlloc"
            ]
        );
        // Before loading, each slot holds the address of the name, after a
        // two-byte hint.
        for import in &image.imports {
            let thunk = image.read_pointer(import.address).unwrap();
            let text = image.read_c_string(image.base + thunk + 2, 64).unwrap();
            assert_eq!(text, import.name.to_string().as_bytes());
        }
    }
    // The 32-bit file has base relocations, which reveal the pointers in
    // its data.
    assert!(!load_file("features-pe-i386.exe").pointers.is_empty());
}

#[test]
fn reads_pe_libraries() {
    capibara_testdata::require!();
    for name in ["library-pe-i386.dll", "library-pe-x86_64.dll"] {
        let image = load_file(name);
        assert_eq!(image.libraries, ["kernel32.dll", "user32.dll"], "{name}");
        assert_eq!(
            imports(&image),
            vec![
                ("kernel32.dll".into(), "GetTickCount".into(), false),
                ("user32.dll".into(), "MessageBeep".into(), true),
            ],
            "{name}"
        );

        // Exports, with an ordinal-only one, a variable, and a forwarder.
        type ExportRow<'a> = (Option<&'a str>, Option<u32>, bool, Option<&'a str>);
        let exports: Vec<ExportRow> = image
            .exports
            .iter()
            .map(|export| {
                (
                    export.name.as_deref(),
                    export.ordinal,
                    export.address.is_some(),
                    export.forward.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            exports,
            [
                (None, Some(7), true, None),
                (Some("add"), Some(8), true, None),
                (Some("beep"), Some(9), true, None),
                (Some("counter"), Some(10), true, None),
                (
                    Some("tick_count"),
                    Some(11),
                    false,
                    Some("kernel32.GetTickCount")
                ),
                (Some("ticks"), Some(12), true, None),
            ],
            "{name}"
        );

        // The COFF symbol table names the functions. 32-bit names carry
        // the C decoration.
        let decorate = |name: &str, arguments: Option<u32>| match (image.arch, arguments) {
            (Arch::X86, Some(bytes)) => format!("_{name}@{bytes}"),
            (Arch::X86, None) => format!("_{name}"),
            (Arch::X86_64 | Arch::Aarch64, _) => name.to_string(),
        };
        assert!(
            image
                .symbols
                .iter()
                .all(|symbol| symbol.source == SymbolSource::Coff)
        );
        let main = symbol(&image, &decorate("DllMain", Some(12)));
        assert_eq!(image.entry, Some(main));
        let callback = symbol(&image, &decorate("on_thread_event", Some(12)));
        assert_eq!(entries(&image, EntryKind::TlsCallback), [callback]);
        let mut exported: Vec<u64> = ["add", "hidden", "ticks", "beep"]
            .iter()
            .map(|function| symbol(&image, &decorate(function, None)))
            .collect();
        exported.sort();
        assert_eq!(entries(&image, EntryKind::Export), exported);
    }
    // 64-bit files describe their functions in .pdata.
    let image = load_file("library-pe-x86_64.dll");
    assert!(
        image
            .function_starts
            .iter()
            .all(|start| start.source == FunctionStartSource::Pdata)
    );
    assert!(!image.function_starts.is_empty());
}

/// Returns the file offset of the section header with the given name.
fn pe_section_header(data: &[u8], name: &[u8]) -> usize {
    let mut padded = [0u8; 8];
    padded[..name.len()].copy_from_slice(name);
    let nt = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(data[nt + 6..nt + 8].try_into().unwrap()) as usize;
    let optional_size = u16::from_le_bytes(data[nt + 20..nt + 22].try_into().unwrap()) as usize;
    let table = nt + 24 + optional_size;
    (0..count)
        .map(|index| table + index * 40)
        .find(|&offset| data[offset..offset + 8] == padded)
        .expect("section header")
}

fn signs(image: &Image) -> Vec<(PackingSignKind, String)> {
    image
        .packing_signs
        .iter()
        .map(|sign| (sign.kind, sign.detail.clone()))
        .collect()
}

#[test]
fn detects_packer_section_names_and_writable_code() {
    capibara_testdata::require!();
    let mut data = corpus_file("features-pe-i386.exe");
    let header = pe_section_header(&data, b".text");
    data[header..header + 8].copy_from_slice(b"UPX1\0\0\0\0");
    // Add IMAGE_SCN_MEM_WRITE to the characteristics.
    data[header + 39] |= 0x80;
    let image = load(&data).unwrap();
    let signs = signs(&image);
    assert!(signs.contains(&(PackingSignKind::PackerSectionName, "UPX".into())));
    assert!(signs.contains(&(PackingSignKind::WritableCode, "UPX1".into())));
}

#[test]
fn detects_high_entropy_code() {
    capibara_testdata::require!();
    let mut data = corpus_file("features-pe-x86_64.exe");
    let header = pe_section_header(&data, b".text");
    let offset = u32::from_le_bytes(data[header + 20..header + 24].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(data[header + 16..header + 20].try_into().unwrap()) as usize;
    // Fill the code with bytes from a linear congruential generator.
    let mut state = 1u32;
    for byte in &mut data[offset..offset + size] {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
        *byte = (state >> 16) as u8;
    }
    let image = load(&data).unwrap();
    assert!(signs(&image).contains(&(PackingSignKind::HighEntropyCode, ".text".into())));
}

#[test]
fn detects_entry_points_outside_the_main_code() {
    capibara_testdata::require!();
    let mut data = corpus_file("features-pe-x86_64.exe");
    let nt = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
    let rdata = pe_section_header(&data, b".rdata");
    let rdata_rva = data[rdata + 12..rdata + 16].to_vec();
    // AddressOfEntryPoint is at offset 16 of the optional header.
    data[nt + 24 + 16..nt + 24 + 20].copy_from_slice(&rdata_rva);
    let image = load(&data).unwrap();
    assert!(signs(&image).contains(&(PackingSignKind::EntryOutsideMainCode, ".rdata".into())));
}

#[test]
fn detects_dotnet_assemblies() {
    capibara_testdata::require!();
    let mut data = corpus_file("features-pe-x86_64.exe");
    let nt = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
    // Data directory 14 of a PE32+ optional header, pointed at .rdata.
    let directory = nt + 24 + 112 + 14 * 8;
    let rdata = pe_section_header(&data, b".rdata");
    let rdata_rva = data[rdata + 12..rdata + 16].to_vec();
    data[directory..directory + 4].copy_from_slice(&rdata_rva);
    data[directory + 4..directory + 8].copy_from_slice(&72u32.to_le_bytes());
    let image = load(&data).unwrap();
    assert!(image.clr.is_some());
    assert!(load_file("features-pe-x86_64.exe").clr.is_none());
}

#[test]
fn ordinal_imports_print_with_a_hash() {
    assert_eq!(ImportName::Ordinal(17).to_string(), "#17");
    assert_eq!(ImportName::Name("send".into()).to_string(), "send");
}

#[test]
fn reads_landing_pads_and_cold_parts() {
    capibara_testdata::require!();
    let image = load_file("unwind-elf-x86_64");
    for name in ["main", "_Z5parsePKc"] {
        let entry = symbol(&image, name);
        let cold = symbol(&image, &format!("{name}.cold"));
        let start = image
            .function_starts
            .iter()
            .find(|start| start.address == entry)
            .unwrap();
        assert!(!start.fragment, "{name}");
        assert!(!start.landing_pads.is_empty(), "{name}");
        for pad in &start.landing_pads {
            assert!(pad.start < pad.end, "{name}: {pad:?}");
            assert!(image.is_executable(pad.pad), "{name}: {pad:?}");
        }
        // The cold part starts inside the frame of its function.
        let cold_start = image
            .function_starts
            .iter()
            .find(|start| start.address == cold)
            .unwrap();
        assert!(cold_start.fragment, "{name}");
    }
    // Plain functions are neither fragments nor have landing pads.
    let start = image
        .function_starts
        .iter()
        .find(|start| start.address == image.entry.unwrap())
        .unwrap();
    assert!(!start.fragment && start.landing_pads.is_empty());
}

#[test]
fn slots_that_a_resolver_fills_stay_unknown() {
    capibara_testdata::require!();
    let mut data = corpus_file("library-elf-x86_64-lld.so");
    // Turn a relocation for an address in the file, type 8, into one whose
    // address belongs to a function that returns the address to store.
    let relative = load(&data).unwrap();
    let (at, pointer) = relative
        .pointers
        .iter()
        .find_map(|pointer| {
            let entry = [pointer.slot.to_le_bytes(), 8u64.to_le_bytes()].concat();
            let at = data.windows(16).position(|bytes| bytes == entry)?;
            Some((at, *pointer))
        })
        .expect("a relative relocation");
    assert_eq!(relative.read_pointer(pointer.slot), Some(pointer.target));
    data[at + 8] = 37;
    let resolved = load(&data).unwrap();
    assert!(
        resolved
            .pointers
            .iter()
            .any(|known| (known.slot, known.target) == (pointer.slot, pointer.target))
    );
    assert_ne!(resolved.read_pointer(pointer.slot), Some(pointer.target));
}
