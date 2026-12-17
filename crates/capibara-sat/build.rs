//! Builds the vendored CaDiCaL library and the C++ shim.
//!
//! CaDiCaL's own build runs a configure script that generates `build.hpp`.
//! Capibara compiles the sources directly instead, with `NBUILD` defined so
//! that the version file doesn't need `build.hpp`, as CaDiCaL's BUILD.md
//! describes. The build never downloads anything.
//!
//! Environment variables:
//!
//! - `CAPIBARA_SAT_CXXFLAGS` adds flags to every C++ compilation.
//! - `CXX` and `CC` select the compilers, as for any `cc` crate build.

use std::env;
use std::fs;
use std::path::PathBuf;

/// The sources of CaDiCaL's command-line programs, not of the library.
const PROGRAMS: &[&str] = &["cadical.cpp", "mobical.cpp"];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let source = manifest_dir.join("../../third_party/cadical/src");
    if !source.join("cadical.hpp").exists() {
        panic!(
            "missing vendored source {}. Run scripts/vendor-cadical.sh to restore third_party/cadical.",
            source.display()
        );
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=cpp");
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-env-changed=CAPIBARA_SAT_CXXFLAGS");
    let extra: Vec<String> = env::var("CAPIBARA_SAT_CXXFLAGS")
        .map(|flags| flags.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    let mut cpp_files = Vec::new();
    let mut c_files = Vec::new();
    for entry in fs::read_dir(&source).expect("read the CaDiCaL sources") {
        let path = entry.expect("read a directory entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("cpp") if !PROGRAMS.contains(&name) => cpp_files.push(path),
            Some("c") => c_files.push(path),
            _ => {}
        }
    }
    // The order of files doesn't change the library, but keep it stable.
    cpp_files.sort();
    c_files.sort();

    let mut library = cc::Build::new();
    library
        .cpp(true)
        .std("c++11")
        .opt_level(3)
        .define("NDEBUG", None)
        .define("NBUILD", None)
        .define("QUIET", None)
        .warnings(false)
        .files(&cpp_files);
    // MinGW's C library has no getc_unlocked or putc_unlocked.
    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows") {
        library.define("NUNLOCKED", None);
    }
    for flag in &extra {
        library.flag(flag);
    }
    library.compile("cadical");

    if !c_files.is_empty() {
        let mut c_library = cc::Build::new();
        c_library
            .std("c99")
            .opt_level(3)
            .define("NDEBUG", None)
            .define("NBUILD", None)
            .define("QUIET", None)
            .warnings(false)
            .files(&c_files);
        c_library.compile("cadical_c");
    }

    let mut shim = cxx_build::bridge("src/ffi.rs");
    shim.file("cpp/shim.cc")
        .std("c++17")
        .opt_level(2)
        .flag(format!("-isystem{}", source.display()))
        .flag_if_supported("-Wno-unused-parameter");
    for flag in &extra {
        shim.flag(flag);
    }
    shim.compile("capibara_sat_shim");
}
