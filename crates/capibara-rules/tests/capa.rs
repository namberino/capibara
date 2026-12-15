//! Tests of the import of capa rules, with rules written in capa's format
//! and run against snapshots of the test programs.

use std::collections::BTreeSet;
use std::io::BufReader;
use std::path::PathBuf;

use capibara_facts::{Facts, read_snapshot};
use capibara_rules::{
    CapaFile, ComKind, ComNames, DEFAULT_BUDGET, PackSource, compile, import_capa,
    import_capa_with, run,
};

fn snapshot(name: &str) -> Facts {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/packs/starter/tests/snapshots")
        .join(name);
    let file = std::fs::File::open(&path).unwrap();
    read_snapshot(&mut BufReader::new(file)).unwrap().0
}

fn file(path: &str, text: &str) -> CapaFile {
    CapaFile {
        path: PathBuf::from(path),
        text: text.to_string(),
    }
}

const RULES: &[(&str, &str)] = &[
    (
        "host-interaction/process/allocate-rwx-memory.yml",
        r#"
rule:
  meta:
    name: allocate RWX memory
    namespace: host-interaction/process/inject
    authors:
      - someone@example.com
    scopes:
      static: function
      dynamic: call
    att&ck:
      - Defense Evasion::Process Injection [T1055]
    mbc:
      - Memory::Allocate Memory [C0007]
    examples:
      - 0123456789abcdef0123456789abcdef:0x401000
  features:
    - and:
      - description: allocates memory that is executable
      - or:
        - api: kernel32.VirtualAlloc
        - api: VirtualAllocEx
      - number: 0x40 = PAGE_EXECUTE_READWRITE
"#,
    ),
    (
        "linking/runtime-linking/link-at-runtime.yml",
        r#"
rule:
  meta:
    name: link function at runtime on Windows
    namespace: linking/runtime-linking
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - os: windows
      - api: kernel32.LoadLibrary
      - api: GetProcAddress
      - optional:
        - api: kernel32.FreeLibrary
"#,
    ),
    (
        "data-manipulation/hashing/fnv/hash-data-using-fnv.yml",
        r#"
rule:
  meta:
    name: hash data using FNV
    namespace: data-manipulation/hashing/fnv
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - number: 0x811C9DC5 = offset basis
      - instruction:
        - mnemonic: imul
        - number: 0x1000193
"#,
    ),
    (
        "anti-analysis/anti-vm/vm-detection/execute-cpuid.yml",
        r#"
rule:
  meta:
    name: execute anti-VM instructions
    namespace: anti-analysis/anti-vm/vm-detection
    scopes:
      static: instruction
      dynamic: unsupported
  features:
    - or:
      - mnemonic: cpuid
      - mnemonic: vpcext
"#,
    ),
    (
        "anti-analysis/timing/check-timing.yml",
        r#"
rule:
  meta:
    name: check for time delay with RDTSC
    namespace: anti-analysis/timing
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - mnemonic: rdtsc
      - not:
        - api: Sleep
"#,
    ),
    (
        "data-manipulation/encoding/xor/encode-using-xor.yml",
        r#"
rule:
  meta:
    name: encode data using XOR
    namespace: data-manipulation/encoding/xor
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - characteristic: loop
      - basic block:
        - and:
          - characteristic: nzxor
      - count(basic blocks): 2 or more
"#,
    ),
    (
        "nursery/many-xors.yml",
        r#"
rule:
  meta:
    name: contain many XORs
    namespace: nursery
    scopes:
      static: function
      dynamic: unsupported
  features:
    - count(characteristic(nzxor)): 100 or more
"#,
    ),
    (
        "lib/contain-loop.yml",
        r#"
rule:
  meta:
    name: contain loop
    lib: true
    scopes:
      static: function
      dynamic: unsupported
  features:
    - characteristic: loop
"#,
    ),
    (
        "collection/uses-lib.yml",
        r#"
rule:
  meta:
    name: hash in a loop
    namespace: collection
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - match: contain loop
      - match: data-manipulation/hashing
"#,
    ),
    (
        "executable/pe/kernel32-imports.yml",
        r#"
rule:
  meta:
    name: import from kernel32 and contain a GetTickCount string
    namespace: executable/pe
    scopes:
      static: file
      dynamic: file
  features:
    - and:
      - format: pe
      - import: kernel32.GetTickCount
      - section: .rdata
      - string: /gettickcount/i
      - 2 or more:
        - export: nothing
        - substring: "Library"
        - string: kernel32.dll
"#,
    ),
    (
        "dotnet/uses-dotnet.yml",
        r#"
rule:
  meta:
    name: use .NET reflection
    namespace: load-code/dotnet
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - namespace: System.Reflection
      - api: System.Reflection.Assembly::Load
"#,
    ),
    (
        "dynamic/only-dynamic.yml",
        r#"
rule:
  meta:
    name: only dynamic
    scopes:
      static: unsupported
      dynamic: call
  features:
    - api: CreateFileW
"#,
    ),
    ("broken/not-yaml.yml", "rule: [unclosed\n"),
];

fn imported() -> capibara_rules::Imported {
    let files: Vec<CapaFile> = RULES.iter().map(|(path, text)| file(path, text)).collect();
    import_capa(&files, "capa")
}

fn matched(facts: &Facts) -> BTreeSet<String> {
    let imported = imported();
    let source = PackSource {
        name: "capa".into(),
        files: imported
            .files
            .iter()
            .map(|(path, text)| (path.display().to_string(), text.clone()))
            .collect(),
        facts: Vec::new(),
    };
    let (compiled, diagnostics) = compile(&[source]);
    let compiled = compiled.unwrap_or_else(|| panic!("{diagnostics:?}"));
    let result = run(&compiled, facts, DEFAULT_BUDGET).unwrap();
    result
        .matches
        .iter()
        .map(|found| compiled.rules[found.rule].name.clone())
        .collect()
}

#[test]
fn translates_supported_rules_and_skips_the_rest() {
    let imported = imported();
    let skipped: Vec<String> = imported
        .skipped
        .iter()
        .map(|(path, reason)| format!("{}: {reason}", path.display()))
        .collect();
    assert_eq!(skipped.len(), 3, "{skipped:#?}");
    assert!(
        skipped[0].starts_with("broken/not-yaml.yml: "),
        "{skipped:#?}"
    );
    assert!(
        skipped[1].contains("namespace is a .NET feature"),
        "{skipped:#?}"
    );
    assert!(
        skipped[2].contains("only in dynamic analysis"),
        "{skipped:#?}"
    );
    assert_eq!(imported.files.len(), RULES.len() - 3);
    let (path, text) = imported
        .files
        .iter()
        .find(|(path, _)| path.ends_with("allocate-rwx-memory.rule"))
        .unwrap();
    assert_eq!(
        path,
        &PathBuf::from("host-interaction/process/allocate-rwx-memory.rule")
    );
    assert!(
        text.contains("rule host_interaction.process.inject.allocate_rwx_memory {"),
        "{text}"
    );
    assert!(text.contains("attack = [\"T1055\"]"), "{text}");
    assert!(text.contains("mbc = [\"C0007\"]"), "{text}");
    // capa ignores the library of API names, except for ordinals.
    assert!(text.contains(", _, \"VirtualAllocW\")"), "{text}");
    assert!(!text.contains("kernel32"), "{text}");
    let ordinal = import_capa(
        &[file(
            "recv.yml",
            "rule:\n  meta:\n    name: receive\n    scopes:\n      static: function\n  features:\n    - api: ws2_32.#16\n",
        )],
        "capa",
    );
    assert!(
        ordinal.files[0].1.contains("\"ws2_32.dll\", \"#16\""),
        "{}",
        ordinal.files[0].1
    );
    let lib = imported
        .files
        .iter()
        .find(|(path, _)| path.ends_with("contain-loop.rule"))
        .unwrap();
    assert!(lib.1.contains("lib = true"), "{}", lib.1);
}

#[test]
fn imported_rules_match_like_capa() {
    let pe = matched(&snapshot("features-pe-x86_64.cfacts"));
    for rule in [
        "capa.host_interaction.process.inject.allocate_rwx_memory",
        "capa.linking.runtime_linking.link_function_at_runtime_on_windows",
        "capa.data_manipulation.hashing.fnv.hash_data_using_fnv",
        "capa.anti_analysis.anti_vm.vm_detection.execute_anti_vm_instructions",
        "capa.anti_analysis.timing.check_for_time_delay_with_rdtsc",
        "capa.data_manipulation.encoding.xor.encode_data_using_xor",
        "capa.contain_loop",
        "capa.collection.hash_in_a_loop",
        "capa.executable.pe.import_from_kernel32_and_contain_a_gettickcount_string",
    ] {
        assert!(pe.contains(rule), "{rule} didn't match: {pe:#?}");
    }
    assert!(!pe.contains("capa.nursery.contain_many_xors"), "{pe:#?}");

    let elf = matched(&snapshot("features-elf-x86_64.cfacts"));
    for rule in [
        "capa.host_interaction.process.inject.allocate_rwx_memory",
        "capa.linking.runtime_linking.link_function_at_runtime_on_windows",
        "capa.executable.pe.import_from_kernel32_and_contain_a_gettickcount_string",
    ] {
        assert!(!elf.contains(rule), "{rule} matched: {elf:#?}");
    }
    assert!(
        elf.contains("capa.data_manipulation.hashing.fnv.hash_data_using_fnv"),
        "{elf:#?}"
    );
}

#[test]
fn rules_that_need_impossible_rules_are_skipped() {
    let files = vec![
        file(
            "a.yml",
            "rule:\n  meta:\n    name: dotnet only\n    scopes:\n      static: function\n  features:\n    - class: System.Object\n",
        ),
        file(
            "b.yml",
            "rule:\n  meta:\n    name: needs a\n    scopes:\n      static: function\n  features:\n    - and:\n      - match: dotnet only\n      - mnemonic: xor\n",
        ),
        file(
            "c.yml",
            "rule:\n  meta:\n    name: bad regex\n    scopes:\n      static: function\n  features:\n    - string: /(?<=a)b/\n",
        ),
    ];
    let imported = import_capa(&files, "capa");
    assert!(imported.files.is_empty(), "{:#?}", imported.files);
    let reasons: Vec<&str> = imported
        .skipped
        .iter()
        .map(|(_, reason)| reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 3, "{reasons:#?}");
    assert!(
        reasons[1].contains("match of dotnet only, which can't match"),
        "{reasons:#?}"
    );
    assert!(reasons[2].contains("regular expression"), "{reasons:#?}");
}

#[test]
fn translates_descriptions_file_subscopes_and_counts_of_matches() {
    let files = vec![
        file(
            "xor-loop.yml",
            "rule:\n  meta:\n    name: xor in a loop\n    scopes:\n      static: function\n  features:\n    - and:\n      - characteristic: nzxor = exclusive or\n      - characteristic: loop\n",
        ),
        file(
            "many.yml",
            "rule:\n  meta:\n    name: many xor loops\n    scopes:\n      static: file\n  features:\n    - count(match(xor in a loop)): 2 or more\n",
        ),
        file(
            "one.yml",
            "rule:\n  meta:\n    name: contain an FNV function\n    scopes:\n      static: file\n  features:\n    - and:\n      - format: pe\n      - function:\n        - number: 0x811C9DC5\n        - mnemonic: imul\n",
        ),
    ];
    let imported = import_capa(&files, "capa");
    assert!(imported.skipped.is_empty(), "{:#?}", imported.skipped);
    let source = PackSource {
        name: "capa".into(),
        files: imported
            .files
            .iter()
            .map(|(path, text)| (path.display().to_string(), text.clone()))
            .collect(),
        facts: Vec::new(),
    };
    let (compiled, diagnostics) = compile(&[source]);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let compiled = compiled.unwrap();
    let pe = snapshot("features-pe-x86_64.cfacts");
    let result = run(&compiled, &pe, DEFAULT_BUDGET).unwrap();
    let names: BTreeSet<&str> = result
        .matches
        .iter()
        .map(|found| compiled.rules[found.rule].name.as_str())
        .collect();
    // The test program has two functions with exclusive or in a loop.
    assert!(names.contains("capa.xor_in_a_loop"), "{names:?}");
    assert!(names.contains("capa.many_xor_loops"), "{names:?}");
    assert!(names.contains("capa.contain_an_fnv_function"), "{names:?}");
    let elf = snapshot("features-elf-x86_64.cfacts");
    let result = run(&compiled, &elf, DEFAULT_BUDGET).unwrap();
    assert!(
        !result
            .matches
            .iter()
            .any(|found| compiled.rules[found.rule].name == "capa.contain_an_fnv_function")
    );
}

/// Translates a checkout of capa's rules, when CAPA_RULES names one, and
/// checks that the translation compiles without warnings. The rules aren't
/// part of the repository.
#[test]
fn translates_capa_rules_when_available() {
    let Some(root) = std::env::var_os("CAPA_RULES") else {
        eprintln!("CAPA_RULES isn't set; skipping");
        return;
    };
    let root = PathBuf::from(root);
    let mut files = Vec::new();
    let mut directories = vec![root.clone()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            if path.is_dir() {
                directories.push(path);
            } else if name.ends_with(".yml") {
                files.push(CapaFile {
                    path: path.strip_prefix(&root).unwrap().to_path_buf(),
                    text: std::fs::read_to_string(&path).unwrap(),
                });
            }
        }
    }
    let imported = import_capa(&files, "capa");
    let translated = imported.files.len() as f64 / files.len() as f64;
    assert!(
        translated > 0.9,
        "only {} of {} rules translated",
        imported.files.len(),
        files.len()
    );
    // Every skipped rule needs a feature that the schema can't express.
    for (path, reason) in &imported.skipped {
        assert!(
            !reason.contains("doesn't compile"),
            "{}: {reason}",
            path.display()
        );
        assert!(
            !reason.contains("unknown feature") || reason.contains("unmanaged call"),
            "{}: {reason}",
            path.display()
        );
    }
    let source = PackSource {
        name: "capa".into(),
        files: imported
            .files
            .iter()
            .map(|(path, text)| (path.display().to_string(), text.clone()))
            .collect(),
        facts: Vec::new(),
    };
    let (compiled, diagnostics) = compile(&[source]);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let compiled = compiled.unwrap();
    for name in ["features-pe-x86_64.cfacts", "features-elf-x86_64.cfacts"] {
        let result = run(&compiled, &snapshot(name), DEFAULT_BUDGET).unwrap();
        assert!(!result.outcome.partial, "{name}");
        assert!(!result.matches.is_empty(), "{name}");
    }
}

#[test]
fn translates_com_names_into_guids() {
    let rule = |features: &str| {
        file(
            "wmi.yml",
            &format!(
                "rule:\n  meta:\n    name: connect to WMI\n    scopes:\n      static: function\n  features:\n{features}"
            ),
        )
    };
    let imported = import_capa(
        &[rule(
            "    - and:\n      - api: ole32.CoCreateInstance\n      - com/class: WbemLocator\n      - com/interface: IWbemLocator\n",
        )],
        "capa",
    );
    let text = &imported.files[0].1;
    // A GUID appears as text, or as its bytes with the first three groups
    // little-endian, as the comments of capa's rule spell out.
    assert!(
        text.contains("\"4590f811-1d3a-11d0-891f-00aa004b2e24\""),
        "{text}"
    );
    assert!(
        text.contains("\"11f890453a1dd011891f00aa004b2e24\""),
        "{text}"
    );
    assert!(
        text.contains("\"87a612dc7f73cf11884d00aa004b2e24\""),
        "{text}"
    );
    let source = PackSource {
        name: "capa".into(),
        files: vec![("wmi.rule".into(), text.clone())],
        facts: Vec::new(),
    };
    let (compiled, diagnostics) = compile(&[source]);
    assert!(compiled.is_some(), "{diagnostics:?}");

    // A name that isn't in the table makes the rule impossible, unless
    // the table comes from capa's COM database.
    let unknown = rule("    - com/class: ExampleClass\n");
    let imported = import_capa(std::slice::from_ref(&unknown), "capa");
    assert!(imported.files.is_empty());
    assert!(
        imported.skipped[0]
            .1
            .contains("the COM class ExampleClass isn't in the table"),
        "{:?}",
        imported.skipped
    );
    let mut com = ComNames::builtin();
    let count = com.add_capa_database(
        ComKind::Class,
        "COM_CLASSES: dict[str, list[str]] = {\n    \"ExampleClass\": [\"00000001-0002-0003-0405-060708090a0b\", \"00000001-0002-0003-0405-060708090a0c\"],\n    \"Broken\": [\"not a guid\"],\n    \"LongName\": [\n        \"00000002-0002-0003-0405-060708090a0b\"\n    ],\n}\n",
    );
    assert_eq!(count, 2);
    assert_eq!(
        com.guids(ComKind::Class, "LongName"),
        ["00000002-0002-0003-0405-060708090a0b"]
    );
    let imported = import_capa_with(&[unknown], "capa", &com);
    let text = &imported.files[0].1;
    assert!(
        text.contains("\"01000000020003000405060708090a0b\""),
        "{text}"
    );
    assert!(
        text.contains("\"01000000020003000405060708090a0c\""),
        "{text}"
    );
}

#[test]
fn counts_file_characteristics() {
    let imported = import_capa(
        &[file(
            "embedded.yml",
            "rule:\n  meta:\n    name: contain an embedded PE file\n    scopes:\n      static: file\n  features:\n    - or:\n      - count(characteristic(embedded pe)): 1 or more\n      - count(string(This program cannot be run in DOS mode.)): 2 or more\n",
        )],
        "capa",
    );
    assert!(imported.skipped.is_empty(), "{:?}", imported.skipped);
    let text = &imported.files[0].1;
    assert!(
        text.contains("match() :-\n    file_characteristic(\"embedded_pe\")."),
        "{text}"
    );
}

#[test]
fn translates_calls_into_arguments() {
    let rule = |file_name: &str, name: &str, call: &str| {
        file(
            file_name,
            &format!(
                "rule:\n  meta:\n    name: {name}\n    scopes:\n      static: function\n      dynamic: call\n  features:\n    - or:\n      - call:\n{call}"
            ),
        )
    };
    let files = [
        rule(
            "rwx.yml",
            "allocate RWX memory",
            "        - and:\n          - api: kernel32.VirtualAlloc\n          - number: 0x40 = PAGE_EXECUTE_READWRITE\n",
        ),
        rule(
            "rw.yml",
            "allocate RW memory",
            "        - and:\n          - api: kernel32.VirtualAlloc\n          - number: 0x4 = PAGE_READWRITE\n",
        ),
        rule(
            "resolve.yml",
            "resolve GetTickCount",
            "        - and:\n          - api: GetProcAddress\n          - string: GetTickCount\n",
        ),
        rule(
            "load.yml",
            "load kernel32",
            "        - and:\n          - api: LoadLibrary\n          - string: /KERNEL32\\.DLL$/i\n",
        ),
        rule(
            "offset.yml",
            "read a field",
            "        - and:\n          - api: ReadFile\n          - offset: 0x10\n",
        ),
    ];
    let imported = import_capa(&files, "capa");
    // An offset isn't an argument, so the last rule can never match.
    assert_eq!(imported.skipped.len(), 1, "{:?}", imported.skipped);
    assert!(
        imported.skipped[0].1.contains("in a call"),
        "{:?}",
        imported.skipped
    );
    let text = &imported.files[0].1;
    assert!(text.contains("arg(") && text.contains("const("), "{text}");
    let source = PackSource {
        name: "capa".into(),
        files: imported
            .files
            .iter()
            .map(|(path, text)| (path.display().to_string(), text.clone()))
            .collect(),
        facts: Vec::new(),
    };
    let (compiled, diagnostics) = compile(&[source]);
    let compiled = compiled.unwrap_or_else(|| panic!("{diagnostics:?}"));
    // The test program calls VirtualAlloc with PAGE_EXECUTE_READWRITE,
    // GetProcAddress with "GetTickCount", and LoadLibraryA with
    // "kernel32.dll".
    let result = run(
        &compiled,
        &snapshot("features-pe-x86_64.cfacts"),
        DEFAULT_BUDGET,
    )
    .unwrap();
    let matched: BTreeSet<&str> = result
        .matches
        .iter()
        .map(|found| compiled.rules[found.rule].name.as_str())
        .collect();
    assert_eq!(
        matched,
        BTreeSet::from([
            "capa.allocate_rwx_memory",
            "capa.load_kernel32",
            "capa.resolve_gettickcount"
        ])
    );
}
