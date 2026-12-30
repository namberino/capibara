//! Calling conventions, read from Ghidra's compiler specifications.
//!
//! Ghidra describes each compiler's calling conventions in a `.cspec` file
//! next to the Sleigh specification of the processor. Capibara embeds the
//! vendored files and reads them at run time, so that its view of where
//! arguments live always matches the register names of the Sleigh
//! specification it lifts with.

use std::sync::OnceLock;

use capibara_loader::{Arch, Format};

/// Where a value lives when a function is called.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Location {
    /// A register, named as in the Sleigh specification.
    Register(String),
    /// The stack, at an offset from the stack pointer on entry to the
    /// function, when the stack pointer points at the return address.
    Stack(u64),
    /// A value split across registers, most significant part first.
    Join(Vec<String>),
}

/// The class of a value, which decides which registers can hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueClass {
    /// Integers and pointers.
    General,
    /// Floating-point values.
    Float,
}

/// One possible location for a parameter or return value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamEntry {
    /// The location. For stack entries, the offset of the first slot.
    pub location: Location,
    /// The class of values that the entry holds.
    pub class: ValueClass,
    /// The smallest value in bytes that the entry holds.
    pub min_size: u32,
    /// The largest value in bytes that the entry holds.
    pub max_size: u32,
    /// For stack entries, the size of each slot.
    pub align: u32,
    /// Entries in the same group share one position: using one of them uses
    /// them all. Windows on x86-64 groups each general register with a
    /// floating-point register.
    pub group: usize,
}

/// A calling convention.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Convention {
    /// The name, such as `__stdcall`.
    pub name: String,
    /// The number of bytes that a call removes from the stack, counting the
    /// return address. `None` means that the callee removes its own stack
    /// arguments, which depends on how many it has.
    pub extrapop: Option<u64>,
    /// The number of bytes that the call instruction pushes.
    pub stack_shift: u64,
    /// The locations of parameters, in the order they are assigned.
    pub inputs: Vec<ParamEntry>,
    /// The locations of return values.
    pub outputs: Vec<ParamEntry>,
    /// Registers that a call leaves unchanged.
    pub unaffected: Vec<String>,
    /// Registers that a call may change, apart from the return registers.
    pub killed_by_call: Vec<String>,
}

impl Convention {
    /// Returns the locations of parameters of the given classes and sizes,
    /// assigned in order the way Ghidra assigns them: each parameter takes
    /// the first unused entry of its class that can hold it, and the stack
    /// holds the rest.
    pub fn assign(&self, parameters: &[(ValueClass, u32)]) -> Vec<Location> {
        let mut used_groups = Vec::new();
        let mut stack_offsets: Vec<u64> = Vec::new();
        let mut locations = Vec::with_capacity(parameters.len());
        for &(class, size) in parameters {
            let register = self.inputs.iter().find(|entry| {
                !matches!(entry.location, Location::Stack(_))
                    && entry.class == class
                    && (entry.min_size..=entry.max_size).contains(&size)
                    && !used_groups.contains(&entry.group)
            });
            if let Some(entry) = register {
                // Entries are used in order, so a later parameter can't go
                // back to an earlier, unused entry of the same class.
                for other in &self.inputs {
                    if other.class == entry.class && other.group <= entry.group {
                        used_groups.push(other.group);
                    }
                }
                used_groups.push(entry.group);
                locations.push(entry.location.clone());
                continue;
            }
            let stack = self.inputs.iter().enumerate().find(|(_, entry)| {
                matches!(entry.location, Location::Stack(_)) && size <= entry.max_size
            });
            match stack {
                Some((index, entry)) => {
                    let Location::Stack(base) = entry.location else {
                        unreachable!()
                    };
                    if stack_offsets.len() <= index {
                        stack_offsets.resize(index + 1, 0);
                    }
                    let align = u64::from(entry.align.max(1));
                    let slot = u64::from(size).div_ceil(align) * align;
                    locations.push(Location::Stack(base + stack_offsets[index]));
                    stack_offsets[index] += slot;
                }
                None => locations.push(Location::Stack(0)),
            }
        }
        locations
    }

    /// Returns the location of parameter `index` when every parameter up to
    /// it is a general value of `size` bytes, which is the common case for
    /// operating system functions.
    pub fn general_argument(&self, index: usize, size: u32) -> Location {
        let parameters = vec![(ValueClass::General, size); index + 1];
        self.assign(&parameters)
            .pop()
            .expect("one location per parameter")
    }

    /// Returns the number of bytes by which a call changes the stack
    /// pointer, counting the return address, for a callee with `stack_bytes`
    /// bytes of stack arguments.
    pub fn stack_change(&self, stack_bytes: u64) -> u64 {
        self.extrapop.unwrap_or(self.stack_shift + stack_bytes)
    }

    /// Returns true if the callee removes its own stack arguments.
    pub fn callee_cleans(&self) -> bool {
        self.extrapop.is_none()
    }
}

/// The conventions of one compiler, from one `.cspec` file.
#[derive(Clone, Debug)]
pub struct CompilerSpec {
    /// The file name without the extension, such as `x86-64-win`.
    pub name: &'static str,
    /// The conventions, with the default first.
    pub conventions: Vec<Convention>,
}

impl CompilerSpec {
    /// Returns the default convention.
    pub fn default_convention(&self) -> &Convention {
        &self.conventions[0]
    }

    /// Returns the convention with the given name.
    pub fn convention(&self, name: &str) -> Option<&Convention> {
        self.conventions
            .iter()
            .find(|convention| convention.name == name)
    }
}

macro_rules! cspec {
    ($processor:literal, $name:literal) => {
        (
            $name,
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../third_party/ghidra/Ghidra/Processors/",
                $processor,
                "/data/languages/",
                $name,
                ".cspec"
            )),
        )
    };
}

/// The embedded specifications.
const SOURCES: [(&str, &str); 5] = [
    cspec!("x86", "x86win"),
    cspec!("x86", "x86gcc"),
    cspec!("x86", "x86-64-win"),
    cspec!("x86", "x86-64-gcc"),
    cspec!("AARCH64", "AARCH64"),
];

/// Returns the compiler specification for files of a format and
/// architecture: Visual Studio conventions for PE files, and GCC
/// conventions otherwise, as Ghidra picks them.
pub fn compiler_spec(arch: Arch, format: Format) -> &'static CompilerSpec {
    static SPECS: OnceLock<Vec<CompilerSpec>> = OnceLock::new();
    let specs = SPECS.get_or_init(|| {
        SOURCES
            .iter()
            .map(|(name, text)| parse(name, text).expect("embedded compiler specification"))
            .collect()
    });
    let name = match (arch, format) {
        (Arch::X86, Format::Pe) => "x86win",
        (Arch::X86, _) => "x86gcc",
        (Arch::X86_64, Format::Pe) => "x86-64-win",
        (Arch::X86_64, _) => "x86-64-gcc",
        (Arch::Aarch64, _) => "AARCH64",
    };
    specs
        .iter()
        .find(|spec| spec.name == name)
        .expect("every architecture has a specification")
}

/// Parses a `.cspec` file.
pub(crate) fn parse(name: &'static str, text: &str) -> Result<CompilerSpec, String> {
    let document = roxmltree::Document::parse(text).map_err(|error| error.to_string())?;
    let root = document.root_element();
    let mut conventions = Vec::new();
    for node in root.children().filter(|node| node.is_element()) {
        match node.tag_name().name() {
            "default_proto" => {
                if let Some(prototype) = child(node, "prototype") {
                    conventions.insert(0, parse_prototype(prototype)?);
                }
            }
            "prototype" => conventions.push(parse_prototype(node)?),
            _ => {}
        }
    }
    if conventions.is_empty() {
        return Err(format!("{name} has no prototypes"));
    }
    Ok(CompilerSpec { name, conventions })
}

fn child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
}

fn number(node: roxmltree::Node<'_, '_>, attribute: &str, default: u64) -> Result<u64, String> {
    match node.attribute(attribute) {
        None => Ok(default),
        Some(text) => {
            let parsed = match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => text.parse(),
            };
            parsed.map_err(|_| format!("bad number {text:?} in {attribute}"))
        }
    }
}

fn parse_prototype(node: roxmltree::Node<'_, '_>) -> Result<Convention, String> {
    let name = node.attribute("name").unwrap_or_default().to_string();
    let extrapop = match node.attribute("extrapop") {
        Some("unknown") => None,
        _ => Some(number(node, "extrapop", 0)?),
    };
    let stack_shift = number(node, "stackshift", 0)?;
    let inputs = child(node, "input")
        .map(parse_entries)
        .transpose()?
        .unwrap_or_default();
    let outputs = child(node, "output")
        .map(parse_entries)
        .transpose()?
        .unwrap_or_default();
    Ok(Convention {
        name,
        extrapop,
        stack_shift,
        inputs,
        outputs,
        unaffected: child(node, "unaffected").map(registers).unwrap_or_default(),
        killed_by_call: child(node, "killedbycall")
            .map(registers)
            .unwrap_or_default(),
    })
}

/// Parses the entries of an `input` or `output` element. Each entry
/// outside a `group` element is a group of its own.
fn parse_entries(node: roxmltree::Node<'_, '_>) -> Result<Vec<ParamEntry>, String> {
    let mut entries = Vec::new();
    let mut group = 0;
    for element in node.children().filter(|node| node.is_element()) {
        match element.tag_name().name() {
            // The address of a large returned value, which isn't a parameter.
            "pentry" if element.attribute("storage") == Some("hiddenret") => {}
            "pentry" => {
                entries.push(parse_entry(element, group)?);
                group += 1;
            }
            "group" => {
                for entry in element
                    .children()
                    .filter(|node| node.is_element() && node.tag_name().name() == "pentry")
                {
                    entries.push(parse_entry(entry, group)?);
                }
                group += 1;
            }
            _ => {}
        }
    }
    Ok(entries)
}

fn parse_entry(node: roxmltree::Node<'_, '_>, group: usize) -> Result<ParamEntry, String> {
    let location = if let Some(register) = child(node, "register") {
        Location::Register(register.attribute("name").unwrap_or_default().to_string())
    } else if let Some(address) = child(node, "addr") {
        match address.attribute("space") {
            Some("stack") => Location::Stack(number(address, "offset", 0)?),
            Some("join") => Location::Join(
                (1..)
                    .map_while(|index| address.attribute(format!("piece{index}").as_str()))
                    .map(str::to_string)
                    .collect(),
            ),
            space => return Err(format!("unexpected parameter space {space:?}")),
        }
    } else {
        return Err("parameter entry without a location".into());
    };
    let class = match node.attribute("metatype").or(node.attribute("storage")) {
        Some("float") => ValueClass::Float,
        _ => ValueClass::General,
    };
    Ok(ParamEntry {
        location,
        class,
        min_size: number(node, "minsize", 1)? as u32,
        max_size: number(node, "maxsize", 0)? as u32,
        align: number(node, "align", 0)? as u32,
        group,
    })
}

fn registers(node: roxmltree::Node<'_, '_>) -> Vec<String> {
    node.children()
        .filter(|node| node.is_element() && node.tag_name().name() == "register")
        .filter_map(|node| node.attribute("name"))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register(name: &str) -> Location {
        Location::Register(name.into())
    }

    #[test]
    fn every_embedded_specification_parses() {
        for (name, text) in SOURCES {
            let spec = parse(name, text).unwrap();
            assert!(!spec.conventions.is_empty());
        }
    }

    #[test]
    fn windows_x86_64_arguments_share_positions() {
        let spec = compiler_spec(Arch::X86_64, Format::Pe);
        let convention = spec.default_convention();
        assert_eq!(convention.name, "__fastcall");
        let general = (ValueClass::General, 8);
        let float = (ValueClass::Float, 8);
        assert_eq!(
            convention.assign(&[general, float, general, general, general, general]),
            [
                register("RCX"),
                register("XMM1_Qa"),
                register("R8"),
                register("R9"),
                Location::Stack(0x28),
                Location::Stack(0x30),
            ]
        );
        assert_eq!(convention.stack_change(0), 8);
        assert!(!convention.callee_cleans());
    }

    #[test]
    fn system_v_x86_64_counts_classes_separately() {
        let spec = compiler_spec(Arch::X86_64, Format::Elf);
        let convention = spec.default_convention();
        let general = (ValueClass::General, 8);
        let float = (ValueClass::Float, 8);
        assert_eq!(
            convention.assign(&[general, float, general, float]),
            [
                register("RDI"),
                register("XMM0_Qa"),
                register("RSI"),
                register("XMM1_Qa"),
            ]
        );
        assert_eq!(convention.general_argument(5, 8), register("R9"));
        assert_eq!(convention.general_argument(6, 8), Location::Stack(8));
        assert_eq!(convention.general_argument(7, 8), Location::Stack(16));
    }

    #[test]
    fn arm64_passes_eight_arguments_in_registers() {
        let convention = compiler_spec(Arch::Aarch64, Format::Elf).default_convention();
        assert_eq!(convention.general_argument(0, 8), register("x0"));
        assert_eq!(convention.general_argument(7, 8), register("x7"));
        assert_eq!(convention.general_argument(8, 8), Location::Stack(0));
        assert_eq!(convention.general_argument(9, 8), Location::Stack(8));
        assert_eq!(
            convention.assign(&[(ValueClass::Float, 8), (ValueClass::General, 4)]),
            [register("q0"), register("x0")]
        );
        // Calls push nothing.
        assert_eq!(convention.stack_change(0), 0);
    }

    #[test]
    fn windows_x86_conventions() {
        let spec = compiler_spec(Arch::X86, Format::Pe);
        let stdcall = spec.default_convention();
        assert_eq!(stdcall.name, "__stdcall");
        assert!(stdcall.callee_cleans());
        assert_eq!(stdcall.general_argument(0, 4), Location::Stack(4));
        assert_eq!(stdcall.general_argument(2, 4), Location::Stack(12));
        // Three arguments: the return address and 12 bytes of arguments.
        assert_eq!(stdcall.stack_change(12), 16);

        let cdecl = spec.convention("__cdecl").unwrap();
        assert!(!cdecl.callee_cleans());
        assert_eq!(cdecl.stack_change(12), 4);

        let fastcall = spec.convention("__fastcall").unwrap();
        assert_eq!(fastcall.general_argument(0, 4), register("ECX"));
        assert_eq!(fastcall.general_argument(1, 4), register("EDX"));
        assert_eq!(fastcall.general_argument(2, 4), Location::Stack(4));

        let thiscall = spec.convention("__thiscall").unwrap();
        assert_eq!(thiscall.general_argument(0, 4), register("ECX"));
        assert_eq!(thiscall.general_argument(1, 4), Location::Stack(4));
    }

    #[test]
    fn eight_byte_values_take_two_stack_slots_on_x86() {
        let spec = compiler_spec(Arch::X86, Format::Elf);
        let cdecl = spec.default_convention();
        assert_eq!(cdecl.name, "__cdecl");
        assert_eq!(
            cdecl.assign(&[(ValueClass::General, 8), (ValueClass::General, 4)]),
            [Location::Stack(4), Location::Stack(12)]
        );
    }

    #[test]
    fn return_values_and_preserved_registers() {
        let spec = compiler_spec(Arch::X86, Format::Pe);
        let stdcall = spec.default_convention();
        assert!(
            stdcall
                .outputs
                .iter()
                .any(|entry| entry.location == register("EAX"))
        );
        assert!(
            stdcall
                .outputs
                .iter()
                .any(|entry| entry.location == Location::Join(vec!["EDX".into(), "EAX".into()]))
        );
        assert!(stdcall.unaffected.contains(&"EBX".to_string()));
        assert!(stdcall.killed_by_call.contains(&"ECX".to_string()));
    }

    #[test]
    fn rejects_broken_specifications() {
        assert!(parse("broken", "<compiler_spec>").is_err());
        assert!(parse("empty", "<compiler_spec/>").is_err());
        let bad_space = r#"<compiler_spec><prototype name="p"><input>
            <pentry><addr space="ram" offset="0"/></pentry></input></prototype></compiler_spec>"#;
        assert!(parse("bad", bad_space).is_err());
    }
}
