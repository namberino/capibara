//! Builds Ghidra's Sleigh library, compiles the processor specifications, and
//! compiles the C++ shim.
//!
//! The build has four steps:
//!
//! 1. Configure and build the vendored `lifting-bits/sleigh` CMake project
//!    against the vendored Ghidra sources. The build is offline: CMake is
//!    told never to download anything.
//! 2. Compile the `.slaspec` file of each embedded language with the Sleigh
//!    compiler from the same build.
//! 3. Read each language's `.ldefs` and `.pspec` files and generate a Rust
//!    table that embeds the compiled specifications.
//! 4. Compile the shim and the `cxx` bridge, and link everything.
//!
//! Environment variables:
//!
//! - `CAPIBARA_SLEIGH_BUILD_TYPE` sets the CMake build type. The default is
//!   `Release`, because the Sleigh library is slow without optimization.
//! - `CAPIBARA_SLEIGH_CXXFLAGS` adds flags to every C++ compilation.
//! - `CXX` selects the C++ compiler, as for any `cc` crate build.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The languages to embed: processor directory, language identifier, and
/// the longest instruction that the processor accepts, in bytes. Sleigh's
/// specifications don't record that limit.
const LANGUAGES: &[(&str, &str, u8)] = &[
    ("x86", "x86:LE:32:default", 15),
    ("x86", "x86:LE:64:default", 15),
    ("AARCH64", "AARCH64:LE:64:v8A", 4),
];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let third_party = manifest_dir.join("../../third_party");
    let sleigh_src = third_party.join("sleigh");
    let ghidra_src = third_party.join("ghidra");
    check_vendored_sources(&sleigh_src, &ghidra_src);

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=cpp");
    println!("cargo:rerun-if-changed={}", sleigh_src.display());
    println!("cargo:rerun-if-changed={}", ghidra_src.display());
    println!("cargo:rerun-if-env-changed=CAPIBARA_SLEIGH_BUILD_TYPE");
    println!("cargo:rerun-if-env-changed=CAPIBARA_SLEIGH_CXXFLAGS");

    let flags = CxxFlags::from_env();
    let build_dir = out_dir.join("sleigh-build");
    let build_type = env::var("CAPIBARA_SLEIGH_BUILD_TYPE").unwrap_or_else(|_| "Release".into());
    build_sleigh(&sleigh_src, &ghidra_src, &build_dir, &build_type, &flags);

    let languages = compile_specs(&ghidra_src, &build_dir, &out_dir);
    write_language_table(&languages, &out_dir);

    compile_shim(&build_dir, &flags);
    println!("cargo:rustc-link-search=native={}", build_dir.display());
    let library = if build_type == "Debug" {
        "sla_dbg"
    } else {
        "sla"
    };
    println!("cargo:rustc-link-lib=static={library}");
}

/// Fails with instructions if the vendored sources are missing.
fn check_vendored_sources(sleigh_src: &Path, ghidra_src: &Path) {
    let required = [
        sleigh_src.join("CMakeLists.txt"),
        ghidra_src.join("Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.hh"),
    ];
    for path in required {
        if !path.exists() {
            panic!(
                "missing vendored source {}. Run scripts/vendor-sleigh.sh to restore third_party/.",
                path.display()
            );
        }
    }
}

/// The C++ compiler and the extra flags that every C++ compilation uses.
struct CxxFlags {
    compiler: PathBuf,
    extra: Vec<String>,
}

impl CxxFlags {
    fn from_env() -> CxxFlags {
        let mut build = cc::Build::new();
        build.cpp(true);
        // Fuzzing builds instrument the C++ code too, so that the fuzzer sees
        // coverage inside Sleigh. This needs clang.
        let fuzzing = env::var_os("CARGO_CFG_FUZZING").is_some();
        if fuzzing && env::var_os("CXX").is_none() {
            build.compiler("clang++");
        }
        let compiler = build.get_compiler().path().to_path_buf();

        let mut extra: Vec<String> = env::var("CAPIBARA_SLEIGH_CXXFLAGS")
            .map(|flags| flags.split_whitespace().map(String::from).collect())
            .unwrap_or_default();
        if fuzzing {
            extra.push("-fsanitize=fuzzer-no-link".into());
        }
        if let Ok(sanitizers) = env::var("CARGO_CFG_SANITIZE") {
            for sanitizer in sanitizers.split(',') {
                extra.push(format!("-fsanitize={sanitizer}"));
            }
        }
        CxxFlags { compiler, extra }
    }
}

/// Returns the absolute path of a file or directory in a form that CMake and
/// Ninja can use. On Windows, `canonicalize` returns a path such as `\\?\C:\src`,
/// or `\\?\UNC\server\share` for a network share, and Ninja can't use the
/// question mark.
fn cmake_path(path: &Path) -> String {
    let path = path
        .canonicalize()
        .unwrap_or_else(|error| panic!("can't resolve {}: {error}", path.display()))
        .display()
        .to_string();
    if let Some(share) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{share}");
    }
    path.strip_prefix(r"\\?\").unwrap_or(&path).to_string()
}

/// Configures and builds the Sleigh library and the Sleigh compiler.
fn build_sleigh(
    sleigh_src: &Path,
    ghidra_src: &Path,
    build_dir: &Path,
    build_type: &str,
    flags: &CxxFlags,
) {
    let mut cxx_flags = flags.extra.clone();
    let target = |name: &str| env::var(name).unwrap_or_default();
    if target("CARGO_CFG_TARGET_OS") == "windows" && target("CARGO_CFG_TARGET_ENV") == "gnu" {
        let header = cmake_path(Path::new("cpp/mingw.hh")).replace('\\', "/");
        cxx_flags.push(format!("-include \"{header}\""));
    }
    let mut configure = Command::new("cmake");
    configure
        .arg("-S")
        .arg(sleigh_src)
        .arg("-B")
        .arg(build_dir)
        .arg(format!("-DCMAKE_BUILD_TYPE={build_type}"))
        .arg(format!("-DCMAKE_CXX_COMPILER={}", flags.compiler.display()))
        .arg(format!("-DCMAKE_CXX_FLAGS={}", cxx_flags.join(" ")))
        .arg("-DCMAKE_POSITION_INDEPENDENT_CODE=ON")
        // Never download anything. Use the vendored Ghidra sources, which
        // already have the lifting-bits/sleigh patches applied.
        .arg("-DFETCHCONTENT_FULLY_DISCONNECTED=ON")
        .arg(format!(
            "-DFETCHCONTENT_SOURCE_DIR_GHIDRASOURCE={}",
            cmake_path(ghidra_src)
        ))
        // Build only the library and the specification compiler.
        .arg("-Dsleigh_BUILD_TOOLS=ON")
        .arg("-Dsleigh_BUILD_SPECCOMPILER=ON")
        .arg("-Dsleigh_BUILD_DECOMPILER=OFF")
        .arg("-Dsleigh_BUILD_GHIDRA=OFF")
        .arg("-Dsleigh_BUILD_SLEIGHSPECS=OFF")
        .arg("-Dsleigh_BUILD_SUPPORT=OFF")
        .arg("-Dsleigh_BUILD_EXTRATOOLS=OFF")
        .arg("-DCMAKE_SKIP_INSTALL_RULES=ON");
    if Command::new("ninja").arg("--version").output().is_ok() {
        configure.arg("-G").arg("Ninja");
    }
    // Use the zlib that libz-sys built, so that the C++ code and the Rust
    // code link against the same copy.
    if let (Ok(include), Ok(root)) = (env::var("DEP_Z_INCLUDE"), env::var("DEP_Z_ROOT")) {
        let library = Path::new(&root).join("lib").join("libz.a");
        if library.exists() {
            configure.arg(format!("-DZLIB_INCLUDE_DIR={include}"));
            configure.arg(format!("-DZLIB_LIBRARY={}", library.display()));
        }
    }
    run(&mut configure, "configure the Sleigh build");

    let jobs = env::var("NUM_JOBS").unwrap_or_else(|_| "1".into());
    let mut build = Command::new("cmake");
    build
        .arg("--build")
        .arg(build_dir)
        .arg("--config")
        .arg(build_type)
        .arg("--parallel")
        .arg(jobs)
        .arg("--target")
        .arg("sleigh_sla")
        .arg("sleigh_sleigh");
    run(&mut build, "build the Sleigh library");
}

/// A language to embed, with the facts that the generated table needs.
struct Language {
    id: String,
    processor: String,
    description: String,
    sla_path: PathBuf,
    program_counter: String,
    context: Vec<(String, u32)>,
    max_instruction_length: u8,
}

/// Compiles the specifications of every embedded language.
fn compile_specs(ghidra_src: &Path, build_dir: &Path, out_dir: &Path) -> Vec<Language> {
    let compiler = find_sleigh_compiler(build_dir);
    let specs_dir = out_dir.join("specs");
    fs::create_dir_all(&specs_dir).expect("create specs directory");

    let mut compiled: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut languages = Vec::new();
    for &(processor, id, max_instruction_length) in LANGUAGES {
        let lang_dir = ghidra_src
            .join("Ghidra/Processors")
            .join(processor)
            .join("data/languages");
        let def = find_language_def(&lang_dir, id);

        let sla_path = compiled
            .entry(def.slafile.clone())
            .or_insert_with(|| {
                let slaspec = lang_dir.join(def.slafile.replace(".sla", ".slaspec"));
                let output = specs_dir.join(&def.slafile);
                let mut command = Command::new(&compiler);
                command.arg(&slaspec).arg(&output);
                run(&mut command, &format!("compile {}", slaspec.display()));
                output
            })
            .clone();

        let pspec = read_pspec(&lang_dir.join(&def.processorspec));
        languages.push(Language {
            id: id.to_string(),
            processor: processor.to_string(),
            description: def.description,
            sla_path,
            program_counter: pspec.program_counter,
            context: pspec.context,
            max_instruction_length,
        });
    }
    languages
}

fn find_sleigh_compiler(build_dir: &Path) -> PathBuf {
    let dir = build_dir.join("tools/spec-compiler");
    for name in ["sleigh", "sleigh_dbg", "sleigh.exe", "sleigh_dbg.exe"] {
        let path = dir.join(name);
        if path.exists() {
            return path;
        }
    }
    panic!("the Sleigh compiler is missing from {}", dir.display());
}

/// The attributes of one `<language>` element in an `.ldefs` file.
struct LanguageDef {
    slafile: String,
    processorspec: String,
    description: String,
}

fn find_language_def(lang_dir: &Path, id: &str) -> LanguageDef {
    for entry in fs::read_dir(lang_dir).expect("read languages directory") {
        let path = entry.expect("directory entry").path();
        if path.extension().is_none_or(|ext| ext != "ldefs") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read .ldefs file");
        let doc = roxmltree::Document::parse(&text).expect("parse .ldefs file");
        for node in doc.descendants().filter(|n| n.has_tag_name("language")) {
            if node.attribute("id") != Some(id) {
                continue;
            }
            let description = node
                .children()
                .find(|n| n.has_tag_name("description"))
                .and_then(|n| n.text())
                .unwrap_or_default()
                .trim()
                .to_string();
            return LanguageDef {
                slafile: node.attribute("slafile").expect("slafile").to_string(),
                processorspec: node
                    .attribute("processorspec")
                    .expect("processorspec")
                    .to_string(),
                description,
            };
        }
    }
    panic!("language {id} isn't defined in {}", lang_dir.display());
}

/// The parts of a `.pspec` file that lifting needs.
struct ProcessorSpec {
    program_counter: String,
    context: Vec<(String, u32)>,
}

/// Reads the program counter and the default context values.
///
/// Context values that a `.pspec` file sets for the whole default space
/// become context defaults. Values for address ranges aren't supported.
fn read_pspec(path: &Path) -> ProcessorSpec {
    let text = fs::read_to_string(path).expect("read .pspec file");
    let doc = roxmltree::Document::parse(&text).expect("parse .pspec file");
    let program_counter = doc
        .descendants()
        .find(|n| n.has_tag_name("programcounter"))
        .and_then(|n| n.attribute("register"))
        .expect("programcounter")
        .to_string();
    let mut context = Vec::new();
    for set in doc.descendants().filter(|n| n.has_tag_name("context_set")) {
        if set.attribute("first").is_some() || set.attribute("last").is_some() {
            panic!("{}: context ranges aren't supported", path.display());
        }
        for value in set.children().filter(|n| n.has_tag_name("set")) {
            let name = value.attribute("name").expect("context name").to_string();
            let raw = value.attribute("val").expect("context value");
            let parsed = match raw.strip_prefix("0x") {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => raw.parse(),
            }
            .expect("context value");
            context.push((name, parsed));
        }
    }
    ProcessorSpec {
        program_counter,
        context,
    }
}

/// Writes `languages.rs`, which embeds the compiled specifications.
fn write_language_table(languages: &[Language], out_dir: &Path) {
    let mut code = String::from("// Generated by build.rs. Don't edit.\n\n");
    code.push_str("pub(crate) static LANGUAGES: &[LanguageDef] = &[\n");
    for language in languages {
        let mut context = String::new();
        for (name, value) in &language.context {
            write!(context, "({name:?}, {value}), ").unwrap();
        }
        writeln!(
            code,
            "    LanguageDef {{\n        id: {:?},\n        processor: {:?},\n        \
             description: {:?},\n        sla: include_bytes!({:?}),\n        \
             program_counter: {:?},\n        context: &[{}],\n        \
             max_instruction_length: {},\n    }},",
            language.id,
            language.processor,
            language.description,
            language.sla_path.display().to_string(),
            language.program_counter,
            context.trim_end_matches([',', ' ']),
            language.max_instruction_length,
        )
        .unwrap();
    }
    code.push_str("];\n");
    fs::write(out_dir.join("languages.rs"), code).expect("write languages.rs");
}

/// Compiles the shim and the code that `cxx` generates for the bridge.
fn compile_shim(build_dir: &Path, flags: &CxxFlags) {
    let include = build_dir.join("include");
    let mut build = cxx_build::bridge("src/ffi.rs");
    build
        .file("cpp/shim.cc")
        .std("c++17")
        .compiler(&flags.compiler)
        // Treat the Ghidra headers as system headers, so that warnings in
        // them don't hide warnings in the shim.
        .flag(format!("-isystem{}", include.display()))
        .flag_if_supported("-Wno-unused-parameter");
    // Ghidra's headers include zlib.h: use the zlib that libz-sys built, as
    // the Sleigh build does. MinGW has no system copy.
    if let Ok(include) = env::var("DEP_Z_INCLUDE") {
        build.include(include);
    }
    for flag in &flags.extra {
        build.flag(flag);
    }
    build.compile("capibara_sleigh_shim");
}

fn run(command: &mut Command, what: &str) {
    let status = command
        .status()
        .unwrap_or_else(|err| panic!("failed to {what}: {err}"));
    if !status.success() {
        panic!("failed to {what}: {command:?} exited with {status}");
    }
}
