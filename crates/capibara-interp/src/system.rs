//! A model of the process that a program runs in, for the emulator.
//!
//! On Windows, the model has the structures that code reads to find
//! modules and their functions without imports: the thread environment
//! block, the process environment block, the loader's lists of modules,
//! and for each module a PE header with an export directory. The modules
//! export the functions that the platform data knows for their library,
//! and each exported function is a stub address that the emulator
//! recognizes when execution reaches it. On Linux, the model has a thread
//! block for the stack protector and libraries for `dlopen` and `dlsym`.
//!
//! The model's memory is read-only data that the machine reads through the
//! driver; stores by the program go to the machine's memory as usual.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use capibara_loader::{Arch, Format, Image, ImportName, Os};
use capibara_platform::exported_names;

/// The size of the area that holds the model's structures, modules, and
/// heap.
const AREA_SIZE: u64 = 0x0800_0000;
/// Where the thread and process structures are, in the area.
const PROCESS: u64 = 0;
/// The size of the thread and process structures.
const PROCESS_SIZE: u64 = 0x1_0000;
/// Where the modules are, in the area.
const MODULES: u64 = 0x0010_0000;
/// The space that each module takes.
const MODULE_SIZE: u64 = 0x0020_0000;
/// The most modules.
const MAX_MODULES: usize = 32;
/// Where the heap is, in the area.
const HEAP: u64 = 0x0420_0000;
/// Where execution goes when the emulated function returns, in the area.
const RETURN: u64 = 0x07ff_fff0;
/// The bytes between exported function stubs.
const STUB_SIZE: u64 = 16;
/// The most functions that a module can gain at run time, beyond the ones
/// in its export directory.
const EXTRA_EXPORTS: u64 = 2048;
/// Where the export directory starts in a module.
const EXPORT_DIRECTORY: usize = 0x200;

/// The offsets of the thread and process structures, from the start of the
/// area.
const TEB: u64 = PROCESS;
const PEB: u64 = PROCESS + 0x1000;
const LOADER: u64 = PROCESS + 0x2000;
const ENTRIES: u64 = PROCESS + 0x3000;
const ENTRY_SIZE: u64 = 0x400;

/// How the program found the address of a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FoundBy {
    /// From the file's imports.
    Import,
    /// By name, through a function such as `GetProcAddress` or `dlsym`.
    Name,
    /// By reading an export directory, usually to compare hashes of names.
    ExportTable,
}

/// A module in the model.
#[derive(Clone, Debug)]
pub struct Module {
    /// The name in the loader's lists, such as `KERNEL32.DLL`.
    pub name: String,
    /// The library name in lowercase, such as `kernel32.dll`.
    pub library: String,
    /// The address that the module is loaded at.
    pub base: u64,
    /// The functions: those of the export directory, sorted, then those
    /// that the program asked for by name and the platform data doesn't
    /// list.
    pub exports: Vec<String>,
    /// The number of functions in the export directory.
    directory_exports: usize,
    /// Where the first function stub is, relative to the base.
    stubs: u64,
    /// Where the export directory's table of function addresses is,
    /// relative to the base.
    function_table: u64,
    /// The module's memory from its base: headers and export directory.
    bytes: Arc<Vec<u8>>,
    /// True for the analyzed file itself, whose memory is the image.
    pub is_image: bool,
}

/// The process model.
#[derive(Clone, Debug)]
pub struct System {
    arch: Arch,
    format: Format,
    /// The start of the area that holds everything but the stack.
    area: u64,
    /// The address of the analyzed file.
    image_base: u64,
    /// The top of the stack.
    stack_top: u64,
    /// The modules, in load order.
    pub modules: Vec<Module>,
    /// The thread and process structures.
    process: Arc<Vec<u8>>,
    /// The next free address of the heap.
    heap_next: u64,
    /// The function addresses that a function such as `GetProcAddress`
    /// returned.
    by_name: HashSet<u64>,
    /// The function addresses whose entries in an export directory the
    /// program read.
    walked: HashSet<u64>,
    /// The bytes of modules that the program read, such as the names of
    /// their exports.
    module_reads: usize,
}

fn put(bytes: &mut Vec<u8>, offset: usize, value: &[u8]) {
    if bytes.len() < offset + value.len() {
        bytes.resize(offset + value.len(), 0);
    }
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

fn put_u16(bytes: &mut Vec<u8>, offset: usize, value: u16) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put_u32(bytes: &mut Vec<u8>, offset: usize, value: u32) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put_pointer(bytes: &mut Vec<u8>, offset: usize, value: u64, size: u32) {
    put(bytes, offset, &value.to_le_bytes()[..size as usize]);
}

fn align(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

/// Builds the headers and export directory of a module, and returns the
/// bytes, the offset of the first stub, and the offset of the table of
/// function addresses.
fn module_bytes(arch: Arch, base: u64, library: &str, exports: &[String]) -> (Vec<u8>, u64, u64) {
    let wide = arch == Arch::X86_64;
    let mut bytes = Vec::new();
    put(&mut bytes, 0, b"MZ");
    put_u32(&mut bytes, 0x3c, 0x80);
    put(&mut bytes, 0x80, b"PE\0\0");
    put_u16(&mut bytes, 0x84, if wide { 0x8664 } else { 0x14c });
    put_u16(&mut bytes, 0x94, if wide { 0xf0 } else { 0xe0 });
    // An executable DLL that handles addresses above 2 GB.
    put_u16(&mut bytes, 0x96, 0x2022);
    let optional = 0x98;
    put_u16(&mut bytes, optional, if wide { 0x20b } else { 0x10b });
    if wide {
        put(&mut bytes, optional + 0x18, &base.to_le_bytes());
        put_u32(&mut bytes, optional + 0x6c, 16);
    } else {
        put_u32(&mut bytes, optional + 0x1c, base as u32);
        put_u32(&mut bytes, optional + 0x5c, 16);
    }
    let directory_entry = optional + if wide { 0x70 } else { 0x60 };

    let count = exports.len();
    let functions = EXPORT_DIRECTORY + 0x28;
    let names = functions + 4 * count;
    let ordinals = names + 4 * count;
    let mut text = ordinals + 2 * count;
    let library_name = text;
    put(&mut bytes, library_name, library.as_bytes());
    text += library.len() + 1;
    let mut name_offsets = Vec::with_capacity(count);
    for name in exports {
        name_offsets.push(text);
        put(&mut bytes, text, name.as_bytes());
        text += name.len() + 1;
    }
    let directory_end = text;
    let stubs = align(directory_end, 0x1000);
    let size = align(
        stubs + (count + EXTRA_EXPORTS as usize) * STUB_SIZE as usize,
        0x1000,
    );

    put_u32(&mut bytes, EXPORT_DIRECTORY + 0x0c, library_name as u32);
    put_u32(&mut bytes, EXPORT_DIRECTORY + 0x10, 1);
    put_u32(&mut bytes, EXPORT_DIRECTORY + 0x14, count as u32);
    put_u32(&mut bytes, EXPORT_DIRECTORY + 0x18, count as u32);
    put_u32(&mut bytes, EXPORT_DIRECTORY + 0x1c, functions as u32);
    put_u32(&mut bytes, EXPORT_DIRECTORY + 0x20, names as u32);
    put_u32(&mut bytes, EXPORT_DIRECTORY + 0x24, ordinals as u32);
    for (index, offset) in name_offsets.iter().enumerate() {
        put_u32(
            &mut bytes,
            functions + 4 * index,
            (stubs + index * STUB_SIZE as usize) as u32,
        );
        put_u32(&mut bytes, names + 4 * index, *offset as u32);
        put_u16(&mut bytes, ordinals + 2 * index, index as u16);
    }
    put_u32(&mut bytes, directory_entry, EXPORT_DIRECTORY as u32);
    put_u32(
        &mut bytes,
        directory_entry + 4,
        (directory_end - EXPORT_DIRECTORY) as u32,
    );
    put_u32(&mut bytes, optional + 0x38, size as u32);
    (bytes, stubs as u64, functions as u64)
}

/// Returns the canonical library name for a name that a program passes to
/// a loader function: the file name in lowercase, with `.dll` added on
/// Windows when it has no extension.
pub fn library_key(format: Format, name: &str) -> String {
    let file = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    if format == Format::Pe && !file.contains('.') {
        format!("{file}.dll")
    } else {
        file
    }
}

/// Returns the name that the Windows loader lists for a library: the stem in
/// capitals and the extension in lowercase, as for most system libraries,
/// with the exceptions that Windows 10 shows.
fn listed_name(library: &str) -> String {
    match library {
        "ntdll.dll" => "ntdll.dll".into(),
        "kernel32.dll" => "KERNEL32.DLL".into(),
        "kernelbase.dll" => "KERNELBASE.dll".into(),
        "msvcrt.dll" => "msvcrt.dll".into(),
        _ => match library.rsplit_once('.') {
            Some((stem, extension)) => format!("{}.{extension}", stem.to_ascii_uppercase()),
            None => library.to_ascii_uppercase(),
        },
    }
}

/// Returns the format whose process the model imitates for a file. Raw
/// code, such as shellcode, runs in a Linux process if the user said it
/// runs on Linux, and in a Windows process otherwise, since code without a
/// loader most often finds its functions through the Windows module list.
pub fn model_format(image: &Image) -> Format {
    match (image.format, image.os) {
        (Format::Raw, Os::Linux | Os::Android) => Format::Elf,
        (Format::Raw, _) => Format::Pe,
        (format, _) => format,
    }
}

impl System {
    /// Builds the model for a file. The stack grows down from `stack_top`.
    pub fn new(image: &Image, stack_top: u64) -> System {
        // Addresses whose high bytes aren't printable characters, so that
        // pointers into the model never look like parts of strings.
        let candidates: &[u64] = match image.arch {
            Arch::X86 => &[0x1800_0000, 0x0800_0000, 0x8800_0000, 0x9800_0000],
            Arch::X86_64 | Arch::Aarch64 => &[0x7ff0_0000_0000, 0x5ff0_0000_0000, 0x3ff0_0000_0000],
        };
        let free = |start: u64| {
            let end = start + AREA_SIZE;
            !(start..end).contains(&stack_top)
                && image.regions.iter().all(|region| {
                    let region_end = region.address.saturating_add(region.size);
                    region_end <= start || region.address >= end
                })
        };
        let area = candidates
            .iter()
            .copied()
            .find(|&start| free(start))
            .unwrap_or(candidates[0]);
        let format = model_format(image);
        let mut system = System {
            arch: image.arch,
            format,
            area,
            image_base: image.base,
            stack_top,
            modules: Vec::new(),
            process: Arc::new(Vec::new()),
            heap_next: area + HEAP,
            by_name: HashSet::new(),
            walked: HashSet::new(),
            module_reads: 0,
        };
        match format {
            // Raw code runs in a host program, which has a module of its own.
            Format::Pe if image.format == Format::Raw => {
                for library in ["host.exe", "ntdll.dll", "kernel32.dll", "kernelbase.dll"] {
                    system.add_module(library);
                }
            }
            Format::Pe => {
                system.modules.push(Module {
                    name: "program.exe".into(),
                    library: "program.exe".into(),
                    base: image.base,
                    exports: Vec::new(),
                    directory_exports: 0,
                    stubs: 0,
                    function_table: 0,
                    bytes: Arc::new(Vec::new()),
                    is_image: true,
                });
                for library in ["ntdll.dll", "kernel32.dll", "kernelbase.dll"] {
                    system.add_module(library);
                }
            }
            _ => {
                system.add_module("libc.so.6");
            }
        }
        for library in &image.libraries {
            let key = library_key(format, library);
            if system.module(&key).is_none() {
                system.add_module(&key);
            }
        }
        system.build_process();
        system
    }

    /// Returns the address that execution returns to when the emulated
    /// function returns.
    pub fn return_address(&self) -> u64 {
        self.area + RETURN
    }

    /// Returns the address of the thread environment block, or of the
    /// thread block on Linux, which the segment registers point to.
    pub fn thread_block(&self) -> u64 {
        self.area + TEB
    }

    /// Returns the address that heap functions return as the heap's handle.
    pub fn heap_handle(&self) -> u64 {
        self.area + HEAP
    }

    /// Returns the module of a canonical library name.
    pub fn module(&self, library: &str) -> Option<usize> {
        self.modules
            .iter()
            .position(|module| module.library == library)
    }

    /// Returns the module loaded at an address, which loader functions
    /// return as a handle.
    pub fn module_at(&self, base: u64) -> Option<usize> {
        self.modules.iter().position(|module| module.base == base)
    }

    /// Loads a library by the name that a program passes, and returns its
    /// module, or None when the model has no room for more modules.
    pub fn load(&mut self, name: &str) -> Option<usize> {
        let key = library_key(self.format, name);
        if let Some(index) = self.module(&key) {
            return Some(index);
        }
        let index = self.add_module(&key)?;
        self.build_process();
        Some(index)
    }

    fn add_module(&mut self, library: &str) -> Option<usize> {
        let slots = self
            .modules
            .iter()
            .filter(|module| !module.is_image)
            .count();
        if slots >= MAX_MODULES {
            return None;
        }
        let base = self.area + MODULES + slots as u64 * MODULE_SIZE;
        let mut exports: Vec<String> = exported_names(self.format, library)
            .into_iter()
            .map(str::to_string)
            .collect();
        exports.sort();
        let (bytes, stubs, function_table) = if self.format == Format::Pe {
            module_bytes(self.arch, base, library, &exports)
        } else {
            (Vec::new(), 0x1000, 0)
        };
        self.modules.push(Module {
            name: listed_name(library),
            library: library.to_string(),
            base,
            directory_exports: exports.len(),
            exports,
            stubs,
            function_table,
            bytes: Arc::new(bytes),
            is_image: false,
        });
        Some(self.modules.len() - 1)
    }

    /// Returns the address of a function of a module, adding the function
    /// if the module doesn't list it yet. None if the module has no room.
    pub fn function_address(&mut self, module: usize, name: &str) -> Option<u64> {
        let entry = &mut self.modules[module];
        if entry.is_image {
            return None;
        }
        let index = match entry.exports[..entry.directory_exports]
            .binary_search_by(|export| export.as_str().cmp(name))
        {
            Ok(index) => index,
            Err(_) => match entry.exports[entry.directory_exports..]
                .iter()
                .position(|export| export == name)
            {
                Some(index) => entry.directory_exports + index,
                None => {
                    if (entry.exports.len() - entry.directory_exports) as u64 >= EXTRA_EXPORTS {
                        return None;
                    }
                    entry.exports.push(name.to_string());
                    entry.exports.len() - 1
                }
            },
        };
        Some(entry.base + entry.stubs + index as u64 * STUB_SIZE)
    }

    /// Returns the address of an imported function, for filling the slots
    /// of the file's imports.
    pub fn import_address(&mut self, library: &str, name: &ImportName) -> Option<u64> {
        let key = if library.is_empty() {
            "libc.so.6".to_string()
        } else {
            library_key(self.format, library)
        };
        let module = self.load(&key)?;
        let name = match name {
            ImportName::Name(name) => name.clone(),
            ImportName::Ordinal(ordinal) => capibara_platform::ordinal_name(&key, *ordinal)
                .map_or_else(|| format!("#{ordinal}"), str::to_string),
        };
        self.function_address(module, &name)
    }

    /// Records that a function such as `GetProcAddress` returned an address.
    pub fn found_by_name(&mut self, address: u64) {
        self.by_name.insert(address);
    }

    /// Returns the function whose stub is at an address, by module and
    /// index into its exports, and how the program found it.
    pub fn function_at(&self, address: u64) -> Option<(usize, usize, FoundBy)> {
        let start = self.area + MODULES;
        if address < start || address >= start + MAX_MODULES as u64 * MODULE_SIZE {
            return None;
        }
        let module = self.modules.iter().position(|module| {
            !module.is_image && (module.base..module.base + MODULE_SIZE).contains(&address)
        })?;
        let entry = &self.modules[module];
        let offset = address.checked_sub(entry.base + entry.stubs)?;
        if offset % STUB_SIZE != 0 {
            return None;
        }
        let index = (offset / STUB_SIZE) as usize;
        if index >= entry.exports.len() {
            return None;
        }
        let found = if self.walked.contains(&address) {
            FoundBy::ExportTable
        } else if self.by_name.contains(&address) {
            FoundBy::Name
        } else {
            FoundBy::Import
        };
        Some((module, index, found))
    }

    /// Allocates heap memory, or returns 0 when the heap is full.
    pub fn allocate(&mut self, size: u64) -> u64 {
        let start = self.heap_next.div_ceil(16) * 16;
        let end = start.saturating_add(size.max(1));
        if end > self.area + RETURN - 0x10_0000 {
            return 0;
        }
        self.heap_next = end;
        start
    }

    /// Returns true if an address is in the heap.
    pub fn is_heap(&self, address: u64) -> bool {
        (self.area + HEAP..self.heap_next).contains(&address)
    }

    /// Returns a byte of the model's memory, which the program hasn't
    /// written, and notes reads of export directories.
    pub fn byte(&mut self, address: u64) -> u8 {
        if let Some(function) = self.function_table_entry(address) {
            self.walked.insert(function);
        }
        if (self.area + MODULES..self.area + MODULES + MAX_MODULES as u64 * MODULE_SIZE)
            .contains(&address)
        {
            self.module_reads += 1;
        }
        self.peek(address)
    }

    /// Returns how many bytes of modules the program read, which code that
    /// walks export directories does all the time and other code never
    /// does.
    pub fn module_reads(&self) -> usize {
        self.module_reads
    }

    /// Returns the function whose address an export directory holds at
    /// `address`, if `address` is in the table of function addresses.
    fn function_table_entry(&self, address: u64) -> Option<u64> {
        let offset = address.checked_sub(self.area + MODULES)?;
        if offset >= MAX_MODULES as u64 * MODULE_SIZE {
            return None;
        }
        let base = self.area + MODULES + offset / MODULE_SIZE * MODULE_SIZE;
        let module = self
            .modules
            .iter()
            .find(|module| !module.is_image && module.base == base)?;
        let relative = address - base;
        let table = module.function_table;
        if table == 0 || !(table..table + 4 * module.directory_exports as u64).contains(&relative) {
            return None;
        }
        Some(base + module.stubs + (relative - table) / 4 * STUB_SIZE)
    }

    /// Returns a byte of the model's memory without noting the read.
    pub fn peek(&self, address: u64) -> u8 {
        let Some(offset) = address.checked_sub(self.area) else {
            return 0;
        };
        if offset < PROCESS_SIZE {
            return self.process.get(offset as usize).copied().unwrap_or(0);
        }
        if (MODULES..MODULES + MAX_MODULES as u64 * MODULE_SIZE).contains(&offset) {
            let slot = (offset - MODULES) / MODULE_SIZE;
            let base = self.area + MODULES + slot * MODULE_SIZE;
            let Some(module) = self
                .modules
                .iter()
                .find(|module| !module.is_image && module.base == base)
            else {
                return 0;
            };
            let relative = address - base;
            return module.bytes.get(relative as usize).copied().unwrap_or(0);
        }
        0
    }

    /// Builds the thread and process structures for the current modules.
    fn build_process(&mut self) {
        let mut bytes = Vec::new();
        let size = self.arch.pointer_size();
        let pointer = u32::from(size);
        let area = self.area;
        let at = |offset: u64| (offset - PROCESS) as usize;
        match self.format {
            Format::Pe => {
                let wide = size == 8;
                let teb = area + TEB;
                let peb = area + PEB;
                let loader = area + LOADER;
                // The thread environment block.
                let (stack_base, stack_limit, own, peb_field) = if wide {
                    (0x08, 0x10, 0x30, 0x60)
                } else {
                    (0x04, 0x08, 0x18, 0x30)
                };
                if !wide {
                    put_u32(&mut bytes, at(TEB), u32::MAX);
                }
                put_pointer(&mut bytes, at(TEB) + stack_base, self.stack_top, pointer);
                put_pointer(
                    &mut bytes,
                    at(TEB) + stack_limit,
                    self.stack_top - 0x10_0000,
                    pointer,
                );
                put_pointer(&mut bytes, at(TEB) + own, teb, pointer);
                put_pointer(&mut bytes, at(TEB) + peb_field, peb, pointer);
                // The process environment block.
                let (image_field, loader_field, heap_field, processors) = if wide {
                    (0x10, 0x18, 0x30, 0xb8)
                } else {
                    (0x08, 0x0c, 0x18, 0x64)
                };
                put_pointer(&mut bytes, at(PEB) + image_field, self.image_base, pointer);
                put_pointer(&mut bytes, at(PEB) + loader_field, loader, pointer);
                put_pointer(
                    &mut bytes,
                    at(PEB) + heap_field,
                    self.heap_handle(),
                    pointer,
                );
                put_u32(&mut bytes, at(PEB) + processors, 4);
                // The loader data and its three lists: load order, memory
                // order, and initialization order, which leaves out the
                // program.
                let link = 2 * size as usize;
                let heads: [usize; 3] = if wide {
                    [0x10, 0x20, 0x30]
                } else {
                    [0x0c, 0x14, 0x1c]
                };
                put_u32(&mut bytes, at(LOADER), if wide { 0x58 } else { 0x30 });
                put(&mut bytes, at(LOADER) + 4, &[1]);
                let entry = |index: usize| area + ENTRIES + index as u64 * ENTRY_SIZE;
                let load_order: Vec<usize> = (0..self.modules.len()).collect();
                let mut initialization: Vec<usize> = load_order
                    .iter()
                    .copied()
                    .filter(|&index| !self.modules[index].is_image)
                    .collect();
                // Windows initializes kernelbase.dll before kernel32.dll.
                if let (Some(kernel32), Some(kernelbase)) = (
                    initialization
                        .iter()
                        .position(|&index| self.modules[index].library == "kernel32.dll"),
                    initialization
                        .iter()
                        .position(|&index| self.modules[index].library == "kernelbase.dll"),
                ) && kernelbase > kernel32
                {
                    let moved = initialization.remove(kernelbase);
                    initialization.insert(kernel32, moved);
                }
                let lists: [&[usize]; 3] = [&load_order, &load_order, &initialization];
                for (list, order) in lists.iter().enumerate() {
                    let head = loader + heads[list] as u64;
                    let node = |position: Option<usize>| match position {
                        Some(position) => entry(order[position]) + (list * link) as u64,
                        None => head,
                    };
                    let first = (!order.is_empty()).then_some(0);
                    let last = order.len().checked_sub(1);
                    put_pointer(&mut bytes, at(head - area), node(first), pointer);
                    put_pointer(
                        &mut bytes,
                        at(head - area) + size as usize,
                        node(last),
                        pointer,
                    );
                    for position in 0..order.len() {
                        let here = at(node(Some(position)) - area);
                        let next = (position + 1 < order.len()).then_some(position + 1);
                        let previous = position.checked_sub(1);
                        put_pointer(&mut bytes, here, node(next), pointer);
                        put_pointer(&mut bytes, here + size as usize, node(previous), pointer);
                    }
                }
                // The entries.
                let (base_field, size_field, full_field, name_field) = if wide {
                    (0x30, 0x40, 0x48, 0x58)
                } else {
                    (0x18, 0x20, 0x24, 0x2c)
                };
                for (index, module) in self.modules.iter().enumerate() {
                    let start = at(entry(index) - area);
                    put_pointer(&mut bytes, start + base_field, module.base, pointer);
                    let image_size = if module.is_image {
                        0x10_0000
                    } else {
                        MODULE_SIZE
                    };
                    put_u32(&mut bytes, start + size_field, image_size as u32);
                    let full = if module.is_image {
                        format!("C:\\Users\\user\\{}", module.name)
                    } else {
                        format!("C:\\Windows\\System32\\{}", module.name)
                    };
                    for (field, text, offset) in [
                        (full_field, &full, 0x100),
                        (name_field, &module.name, 0x300),
                    ] {
                        let units: Vec<u16> = text.encode_utf16().collect();
                        let buffer = entry(index) + offset;
                        let length = (2 * units.len()) as u16;
                        put_u16(&mut bytes, start + field, length);
                        put_u16(&mut bytes, start + field + 2, length + 2);
                        put_pointer(&mut bytes, start + field + size as usize, buffer, pointer);
                        for (position, unit) in units.iter().enumerate() {
                            put_u16(&mut bytes, start + offset as usize + 2 * position, *unit);
                        }
                    }
                }
            }
            _ => {
                // The thread block that FS on x86-64, GS on x86, and
                // tpidr_el0 on ARM64 point to:
                // a pointer to itself, and a stack protector value.
                let thread = area + TEB;
                put_pointer(&mut bytes, at(TEB), thread, pointer);
                let canary = if size == 8 { 0x28 } else { 0x14 };
                // Like the C library's, with a zero low byte, and with no
                // printable bytes, so that it never extends a string next
                // to it on the stack.
                put_pointer(&mut bytes, at(TEB) + canary, 0x8f9a_b1c0_d3e5_f600, pointer);
            }
        }
        self.process = Arc::new(bytes);
    }

    /// Returns the libraries that a program loaded, in order.
    pub fn libraries(&self) -> BTreeSet<&str> {
        self.modules
            .iter()
            .filter(|module| !module.is_image)
            .map(|module| module.library.as_str())
            .collect()
    }
}
