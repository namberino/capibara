#!/usr/bin/env bash
#
# Builds the test corpus in testdata/bin from the sources in testdata/src.
#
# The built files aren't in the repository. Tests assert exact addresses in
# them, which other compiler versions change, so tests that need them skip
# when they are missing, as in continuous integration, and keep the files
# that the tests were written for once you have them. Rebuild them only when
# a source changes, and expect tests that depend on exact instruction counts
# to need updates.
#
# Needs gcc, g++, clang, llvm-dlltool, llvm-objcopy, python3, and rust-lld, which
# ships with the Rust toolchain. Override the tool paths with the CC_GCC,
# CXX_GCC, CLANG, LLVM_DLLTOOL, LLVM_OBJCOPY, and RUST_LLD environment
# variables.

set -euo pipefail

root="$(git rev-parse --show-toplevel)"
src="${root}/testdata/src"
out="${root}/testdata/bin"

cc_gcc="${CC_GCC:-gcc}"
cxx_gcc="${CXX_GCC:-g++}"
clang="${CLANG:-clang}"
llvm_bin="$("${clang}" -print-prog-name=llvm-objcopy | xargs dirname)"
dlltool="${LLVM_DLLTOOL:-${llvm_bin}/llvm-dlltool}"
objcopy="${LLVM_OBJCOPY:-${llvm_bin}/llvm-objcopy}"
rust_lld="${RUST_LLD:-$(find "$(rustc --print sysroot)" -name rust-lld -type f | head -n 1)}"

for tool in "${cc_gcc}" "${cxx_gcc}" "${clang}" "${dlltool}" "${objcopy}" "${rust_lld}"; do
  if ! command -v "${tool}" > /dev/null; then
    echo "Missing tool: ${tool}" >&2
    exit 1
  fi
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${out}"

# Runs clang. The processor that it builds 32-bit code for by default
# differs between systems, and on some it has no SSE, which features.c
# uses, so this names the processor. Tuning stays generic, as without a
# named processor, so the built files don't change.
compile() {
  case " $* " in
    *" -m32 "* | *" --target=i686-"*) "${clang}" -march=pentium4 -mtune=generic "$@" ;;
    *) "${clang}" "$@" ;;
  esac
}

# Flags for code that runs without a C library.
freestanding=(-ffreestanding -fno-stack-protector -fno-builtin -nostdlib)

echo "Building ELF files."
"${cc_gcc}" -O2 "${freestanding[@]}" -static -o "${out}/features-elf-x86_64" \
  "${src}/features.c"
"${cc_gcc}" -O0 "${freestanding[@]}" -static -o "${out}/features-elf-x86_64-O0" \
  "${src}/features.c"
compile -m32 -O2 "${freestanding[@]}" -static -fno-pic \
  -o "${out}/features-elf-i386" "${src}/features.c"
"${objcopy}" --strip-sections "${out}/features-elf-x86_64" \
  "${out}/features-elf-x86_64-nosections"
"${cc_gcc}" -O2 -o "${out}/hello-elf-x86_64" "${src}/hello.c"
"${cxx_gcc}" -O2 -o "${out}/unwind-elf-x86_64" "${src}/unwind.cc"
"${objcopy}" --strip-all "${out}/unwind-elf-x86_64" \
  "${out}/unwind-elf-x86_64-stripped"
"${cc_gcc}" -O2 -shared -fPIC "${freestanding[@]}" \
  -o "${out}/library-elf-x86_64.so" "${src}/library.c"
compile -m32 -O2 -shared -fPIC -fasynchronous-unwind-tables \
  "${freestanding[@]}" -o "${out}/library-elf-i386.so" "${src}/library.c"
"${objcopy}" --strip-sections "${out}/library-elf-x86_64.so" \
  "${out}/library-elf-x86_64-nosections.so"
# LLVM's linker leaves relocated slots zero in the file, unlike the GNU
# linker. rust-lld acts as ld.lld when it runs under that name.
ln -s "${rust_lld}" "${work}/ld.lld"
"${clang}" --ld-path="${work}/ld.lld" -O2 -shared -fPIC "${freestanding[@]}" \
  -o "${out}/library-elf-x86_64-lld.so" "${src}/library.c"

# The obfuscated Linux program finds the C library's functions with dlsym,
# so it links with the C library.
"${cc_gcc}" -O2 -o "${out}/obfuscated-elf-x86_64" "${src}/obfuscated-linux.c"

"${cc_gcc}" -O2 "${freestanding[@]}" -static -o "${out}/verdicts-elf-x86_64" \
  "${src}/verdicts.c"

# The program for the branch metrics is built without optimization, so that
# the compiler doesn't fold the branches that the analyses must decide.
"${clang}" -O0 "${freestanding[@]}" -static -fno-pic \
  -o "${out}/opaque-elf-x86_64" "${src}/opaque.c"
compile -m32 -O2 "${freestanding[@]}" -static -fno-pic \
  -o "${out}/verdicts-elf-i386" "${src}/verdicts.c"

# ARM64 programs, and a library with the packed relocations and the tags
# that Android's tools use.
arm64() {
  "${clang}" --target=aarch64-linux-gnu --ld-path="${work}/ld.lld" \
    "${freestanding[@]}" "$@"
}
arm64 -O2 -static -fno-pic -o "${out}/features-elf-aarch64" "${src}/aarch64.c"
arm64 -O2 -DLIBRARY -shared -fPIC -Wl,-z,max-page-size=16384 \
  -Wl,--pack-dyn-relocs=relr,--use-android-relr-tags \
  -o "${out}/library-elf-aarch64.so" "${src}/aarch64.c"
arm64 -O0 -static -fno-pic -o "${out}/opaque-elf-aarch64" "${src}/opaque.c"
arm64 -O2 -static -fno-pic -o "${out}/verdicts-elf-aarch64" "${src}/verdicts.c"

echo "Building PE files."
cat > "${work}/kernel32.def" <<'EOF'
LIBRARY kernel32.dll
EXPORTS
  ExitProcess@4
  GetProcAddress@8
  GetTickCount@0
  LoadLibraryA@4
  VirtualAlloc@16
EOF
"${dlltool}" -m i386 -k -d "${work}/kernel32.def" -l "${work}/kernel32-x86.lib"
sed 's/@[0-9]*$//' "${work}/kernel32.def" > "${work}/kernel32-x64.def"
"${dlltool}" -m i386:x86-64 -d "${work}/kernel32-x64.def" \
  -l "${work}/kernel32-x64.lib"

build_pe() {
  local target="$1" machine="$2" library="$3" output="$4"
  compile --target="${target}" -O2 "${freestanding[@]}" \
    -c -o "${work}/features-${machine}.obj" "${src}/features.c"
  # /Brepro replaces the time stamp with a hash, so that builds repeat.
  "${rust_lld}" -flavor link /entry:start /subsystem:console /nodefaultlib \
    /Brepro /machine:"${machine}" /out:"${output}" \
    "${work}/features-${machine}.obj" "${library}"
}
build_pe x86_64-pc-windows-msvc x64 "${work}/kernel32-x64.lib" \
  "${out}/features-pe-x86_64.exe"
build_pe i686-pc-windows-msvc x86 "${work}/kernel32-x86.lib" \
  "${out}/features-pe-i386.exe"

# The program that hides a constant behind an MBA expression keeps its
# symbols too.
compile --target=x86_64-pc-windows-msvc -O2 "${freestanding[@]}" \
  -c -o "${work}/mba-x64.obj" "${src}/mba.c"
"${rust_lld}" -flavor link /entry:start /subsystem:console /nodefaultlib \
  /Brepro /debug:symtab /machine:x64 /out:"${out}/mba-pe-x86_64.exe" \
  "${work}/mba-x64.obj" "${work}/kernel32-x64.lib"

# The verdicts programs keep a COFF symbol table, so that tests can find
# their functions by name.
build_verdicts() {
  local target="$1" machine="$2" library="$3" output="$4"
  compile --target="${target}" -O2 "${freestanding[@]}" \
    -c -o "${work}/verdicts-${machine}.obj" "${src}/verdicts.c"
  "${rust_lld}" -flavor link /entry:start /subsystem:console /nodefaultlib \
    /Brepro /debug:symtab /machine:"${machine}" /out:"${output}" \
    "${work}/verdicts-${machine}.obj" "${library}"
}
build_verdicts x86_64-pc-windows-msvc x64 "${work}/kernel32-x64.lib" \
  "${out}/verdicts-pe-x86_64.exe"
build_verdicts i686-pc-windows-msvc x86 "${work}/kernel32-x86.lib" \
  "${out}/verdicts-pe-i386.exe"

# The data flow programs import more of kernel32.dll.
cat > "${work}/dataflow-kernel32.def" <<'EOF2'
LIBRARY kernel32.dll
EXPORTS
  CloseHandle@4
  CreateFileA@28
  ExitProcess@4
  GetModuleHandleA@4
  GetProcAddress@8
  GetStdHandle@4
  LoadLibraryA@4
  ReadFile@20
  VirtualAlloc@16
  WriteFile@20
EOF2
"${dlltool}" -m i386 -k -d "${work}/dataflow-kernel32.def" \
  -l "${work}/dataflow-kernel32-x86.lib"
sed 's/@[0-9]*$//' "${work}/dataflow-kernel32.def" \
  > "${work}/dataflow-kernel32-x64.def"
"${dlltool}" -m i386:x86-64 -d "${work}/dataflow-kernel32-x64.def" \
  -l "${work}/dataflow-kernel32-x64.lib"

build_dataflow() {
  local target="$1" machine="$2" optimization="$3" output="$4"
  compile --target="${target}" "${optimization}" "${freestanding[@]}" \
    -c -o "${work}/dataflow-${machine}.obj" "${src}/dataflow.c"
  "${rust_lld}" -flavor link /entry:start /subsystem:console /nodefaultlib \
    /Brepro /debug:symtab /machine:"${machine}" /out:"${output}" \
    "${work}/dataflow-${machine}.obj" "${work}/dataflow-kernel32-${machine}.lib"
}
build_dataflow x86_64-pc-windows-msvc x64 -O2 "${out}/dataflow-pe-x86_64.exe"
build_dataflow x86_64-pc-windows-msvc x64 -O0 "${out}/dataflow-pe-x86_64-O0.exe"
build_dataflow i686-pc-windows-msvc x86 -O2 "${out}/dataflow-pe-i386.exe"

# The obfuscated programs import only what they need to find the rest.
cat > "${work}/obfuscated-kernel32.def" <<'EOF2'
LIBRARY kernel32.dll
EXPORTS
  ExitProcess@4
  GetModuleHandleA@4
  GetProcAddress@8
EOF2
"${dlltool}" -m i386 -k -d "${work}/obfuscated-kernel32.def" \
  -l "${work}/obfuscated-kernel32-x86.lib"
sed 's/@[0-9]*$//' "${work}/obfuscated-kernel32.def" \
  > "${work}/obfuscated-kernel32-x64.def"
"${dlltool}" -m i386:x86-64 -d "${work}/obfuscated-kernel32-x64.def" \
  -l "${work}/obfuscated-kernel32-x64.lib"

build_obfuscated() {
  local target="$1" machine="$2" output="$3"
  compile --target="${target}" -O2 "${freestanding[@]}" \
    -c -o "${work}/obfuscated-${machine}.obj" "${src}/obfuscated.c"
  "${rust_lld}" -flavor link /entry:start /subsystem:console /nodefaultlib \
    /Brepro /debug:symtab /machine:"${machine}" /out:"${output}" \
    "${work}/obfuscated-${machine}.obj" \
    "${work}/obfuscated-kernel32-${machine}.lib"
}
build_obfuscated x86_64-pc-windows-msvc x64 "${out}/obfuscated-pe-x86_64.exe"
build_obfuscated i686-pc-windows-msvc x86 "${out}/obfuscated-pe-i386.exe"

# The shellcode is the code section of an object file, without headers.
build_shellcode() {
  local target="$1" output="$2"
  shift 2
  compile --target="${target}" -O2 "$@" -fno-vectorize -fno-slp-vectorize \
    "${freestanding[@]}" -fno-asynchronous-unwind-tables \
    -c -o "${work}/shellcode.obj" "${src}/shellcode.c"
  python3 - "${work}/shellcode.obj" "${output}" <<'EOF2'
import struct
import sys

data = open(sys.argv[1], "rb").read()
sections, = struct.unpack_from("<H", data, 2)
optional, = struct.unpack_from("<H", data, 16)
for index in range(sections):
    header = 20 + optional + 40 * index
    size, pointer = struct.unpack_from("<II", data, header + 16)
    if data[header:header + 8].rstrip(b"\0") == b".text":
        open(sys.argv[2], "wb").write(data[pointer:pointer + size])
EOF2
}
build_shellcode x86_64-pc-windows-msvc "${out}/shellcode-x86_64.bin"
# Without SSE, so that no constants end up outside the code section.
build_shellcode i686-pc-windows-msvc "${out}/shellcode-i386.bin" -mno-sse

# The library imports GetTickCount from kernel32.dll and MessageBeep from
# user32.dll, which it loads on first use.
cat > "${work}/library-kernel32.def" <<'EOF'
LIBRARY kernel32.dll
EXPORTS
  GetTickCount@0
EOF
cat > "${work}/library-user32.def" <<'EOF'
LIBRARY user32.dll
EXPORTS
  MessageBeep@4
EOF
cat > "${work}/library.def" <<'EOF'
LIBRARY library.dll
EXPORTS
  add
  counter DATA
  hidden @7 NONAME
  ticks
  beep
  tick_count = kernel32.GetTickCount
EOF

build_library() {
  local target="$1" machine="$2" dlltool_machine="$3" output="$4"
  local kill_at=()
  for library in kernel32 user32; do
    if [[ "${machine}" == x86 ]]; then
      cp "${work}/library-${library}.def" "${work}/${library}-${machine}.def"
      kill_at=(-k)
    else
      sed 's/@[0-9]*$//' "${work}/library-${library}.def" \
        > "${work}/${library}-${machine}.def"
    fi
    "${dlltool}" -m "${dlltool_machine}" "${kill_at[@]}" \
      -d "${work}/${library}-${machine}.def" \
      -l "${work}/library-${library}-${machine}.lib"
  done
  compile --target="${target}" -O2 "${freestanding[@]}" \
    -c -o "${work}/library-${machine}.obj" "${src}/library.c"
  # /debug:symtab keeps a COFF symbol table, as MinGW toolchains do.
  "${rust_lld}" -flavor link /dll /entry:DllMain /nodefaultlib /Brepro \
    /machine:"${machine}" /def:"${work}/library.def" \
    /delayload:user32.dll /debug:symtab /out:"${output}" \
    /implib:"${work}/library-${machine}.lib" \
    "${work}/library-${machine}.obj" "${work}/library-kernel32-${machine}.lib" \
    "${work}/library-user32-${machine}.lib"
}
build_library x86_64-pc-windows-msvc x64 i386:x86-64 \
  "${out}/library-pe-x86_64.dll"
build_library i686-pc-windows-msvc x86 i386 "${out}/library-pe-i386.dll"

echo "Built:"
ls -l "${out}"
