#!/usr/bin/env python3
"""Generates Capibara's function prototypes and ARM64 system call numbers.

Usage: scripts/generate-prototypes.py <win32json> <musl>

<win32json> is a checkout of https://github.com/marlersoft/win32json, the
JSON form of Microsoft's Win32 metadata, and <musl> is a checkout of the musl
C library, https://git.musl-libc.org/git/musl. Both are under the MIT
license. The script writes data/platform/prototypes-windows.txt,
data/platform/prototypes-linux.txt, and
data/platform/syscalls-linux-aarch64.txt, and copies the two licenses next
to them.

Each prototype is one line of tab-separated fields: the library, the
function name, the architectures (all, x86, or x86_64), the calling
convention (stdcall or cdecl), the return type, and the parameters. The
parameters are a type and a name separated by a space, joined by ", ", and
a final "..." marks a variadic function. The types are void, i8, u8, i16,
u16, i32, u32, i64, u64, isize, usize, f32, f64, ptr, cstr and wstr for
strings that the function reads, and structN for a structure of N bytes
passed by value.
"""

import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "data", "platform")

# Native types of the Win32 metadata.
NATIVE = {
    "Void": "void",
    "Byte": "u8",
    "SByte": "i8",
    "Boolean": "u8",
    "Int16": "i16",
    "UInt16": "u16",
    "Char": "u16",
    "Int32": "i32",
    "UInt32": "u32",
    "Int64": "i64",
    "UInt64": "u64",
    "IntPtr": "isize",
    "UIntPtr": "usize",
    "Single": "f32",
    "Double": "f64",
    "Guid": "struct16",
}

SIZES = {
    "u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4, "f32": 4,
    "u64": 8, "i64": 8, "f64": 8,
}

# Variadic functions, which the metadata lists without their variable
# arguments. They use the cdecl convention.
WINDOWS_VARIADIC = {
    "wsprintfA", "wsprintfW", "wnsprintfA", "wnsprintfW",
    "ShellMessageBoxA", "ShellMessageBoxW", "ber_printf", "ber_scanf",
}

# Libraries whose exports use the cdecl convention instead of stdcall.
WINDOWS_CDECL_LIBRARIES = {"icu.dll", "icuuc.dll", "icuin.dll"}

STRING_TYPEDEFS = {"PSTR": "cstr", "PCSTR": "cstr", "PWSTR": "wstr", "PCWSTR": "wstr", "BSTR": "wstr"}


def git_commit(path):
    return subprocess.run(
        ["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()


class Windows:
    def __init__(self, api):
        self.types = {}
        self.functions = []
        for name in sorted(os.listdir(api)):
            namespace = name[: -len(".json")]
            with open(os.path.join(api, name), encoding="utf-8-sig") as file:
                data = json.load(file)
            for definition in data["Types"]:
                self.types.setdefault((namespace, definition["Name"]), []).append(definition)
            self.functions.extend(data["Functions"])

    def definition(self, reference, arch):
        candidates = self.types.get((reference["Api"], reference["Name"]), [])
        for candidate in candidates:
            arches = candidate.get("Architectures") or []
            if not arches or arch in arches:
                return candidate
        return candidates[0] if candidates else None

    def layout(self, definition, arch):
        """Returns the size and alignment of a structure or union."""
        size, align = 0, 1
        pack = definition.get("PackingSize") or 0
        for field in definition.get("Fields", []):
            field_size, field_align = self.size(field["Type"], arch)
            if field_size is None:
                return None, None
            if pack:
                field_align = min(field_align, pack)
            align = max(align, field_align)
            if definition["Kind"] == "Union":
                size = max(size, field_size)
            else:
                size = (size + field_align - 1) // field_align * field_align + field_size
        size = (size + align - 1) // align * align
        return size, align

    def size(self, kind, arch):
        """Returns the size and alignment of a type, or None."""
        pointer = 4 if arch == "X86" else 8
        token = self.token(kind, arch)
        if token in SIZES:
            return SIZES[token], SIZES[token]
        if token in ("isize", "usize", "ptr", "cstr", "wstr"):
            return pointer, pointer
        if kind["Kind"] == "Array":
            count = (kind.get("Shape") or {}).get("Size", 1)
            size, align = self.size(kind["Child"], arch)
            return (None, None) if size is None else (size * count, align)
        if kind["Kind"] == "ApiRef":
            definition = self.definition(kind, arch)
            if definition and definition["Kind"] in ("Struct", "Union"):
                return self.layout(definition, arch)
        if kind["Kind"] == "Native" and kind["Name"] == "Guid":
            return 16, 4
        return None, None

    def token(self, kind, arch):
        """Returns the type token of a type, or None if it's unknown."""
        if kind["Kind"] == "Native":
            return NATIVE.get(kind["Name"])
        if kind["Kind"] in ("PointerTo", "LPArray", "MissingClrType"):
            return "ptr"
        if kind["Kind"] == "ApiRef":
            if kind["Name"] in STRING_TYPEDEFS:
                return STRING_TYPEDEFS[kind["Name"]]
            if kind.get("TargetKind") in ("Com", "FunctionPointer"):
                return "ptr"
            definition = self.definition(kind, arch)
            if definition is None:
                return None
            if definition["Kind"] == "NativeTypedef":
                return self.token(definition["Def"], arch)
            if definition["Kind"] == "Enum":
                return NATIVE.get(definition.get("IntegerBase") or "Int32")
            if definition["Kind"] in ("Com", "FunctionPointer"):
                return "ptr"
            if definition["Kind"] in ("Struct", "Union", "ComClassID"):
                size, _ = self.layout(definition, arch) if definition["Kind"] != "ComClassID" else (16, 4)
                return None if size is None else f"struct{size}"
        return None

    def parameter(self, parameter, arch):
        token = self.token(parameter["Type"], arch)
        if token in ("cstr", "wstr") and "Out" in parameter["Attrs"]:
            token = "ptr"
        return token

    def lines(self):
        lines = set()
        skipped = 0
        for function in self.functions:
            arches = function["Architectures"]
            if not arches:
                tags = [("all", "X86")]
            else:
                tags = []
                if "X86" in arches and "X64" in arches:
                    tags.append(("all", "X86"))
                elif "X86" in arches:
                    tags.append(("x86", "X86"))
                elif "X64" in arches:
                    tags.append(("x86_64", "X64"))
            library = function["DllImport"].lower()
            name = function["Name"]
            for tag, arch in tags:
                returns = self.token(function["ReturnType"], arch)
                parameters = [(self.parameter(p, arch), p["Name"]) for p in function["Params"]]
                if returns is None or any(token is None for token, _ in parameters):
                    skipped += 1
                    continue
                cdecl = name in WINDOWS_VARIADIC or library in WINDOWS_CDECL_LIBRARIES
                fields = [f"{token} {pname}" for token, pname in parameters]
                if name in WINDOWS_VARIADIC:
                    fields.append("...")
                lines.add("\t".join([
                    library, name, tag, "cdecl" if cdecl else "stdcall", returns, ", ".join(fields)
                ]))
        return sorted(lines, key=lambda line: (line.split("\t")[1], line)), skipped


# Types of the C library. Pointer-sized types follow the architecture.
C_TYPES = {
    "void": "void", "char": "i8", "signed char": "i8", "unsigned char": "u8",
    "short": "i16", "short int": "i16", "unsigned short": "u16", "unsigned short int": "u16",
    "int": "i32", "signed": "i32", "signed int": "i32", "unsigned": "u32", "unsigned int": "u32",
    "long": "isize", "long int": "isize", "unsigned long": "usize", "unsigned long int": "usize",
    "long long": "i64", "long long int": "i64", "unsigned long long": "u64",
    "unsigned long long int": "u64", "float": "f32", "double": "f64", "_Bool": "u8",
    "size_t": "usize", "ssize_t": "isize", "off_t": "i64", "pid_t": "i32", "uid_t": "u32",
    "gid_t": "u32", "mode_t": "u32", "time_t": "i64", "suseconds_t": "i64",
    "useconds_t": "u32", "socklen_t": "u32", "sa_family_t": "u16", "in_addr_t": "u32",
    "in_port_t": "u16", "clock_t": "isize", "clockid_t": "i32", "dev_t": "u64",
    "ino_t": "u64", "nlink_t": "usize", "blksize_t": "isize", "blkcnt_t": "i64",
    "fsblkcnt_t": "u64", "fsfilcnt_t": "u64", "id_t": "u32", "key_t": "i32", "wchar_t": "i32",
    "wint_t": "u32", "wctype_t": "usize", "wctrans_t": "ptr", "intmax_t": "i64",
    "uintmax_t": "u64", "int8_t": "i8", "uint8_t": "u8", "int16_t": "i16", "uint16_t": "u16",
    "int32_t": "i32", "uint32_t": "u32", "int64_t": "i64", "uint64_t": "u64",
    "intptr_t": "isize", "uintptr_t": "usize", "ptrdiff_t": "isize", "pthread_t": "usize",
    "pthread_key_t": "u32", "sig_atomic_t": "i32", "rlim_t": "u64", "timer_t": "ptr",
    "locale_t": "ptr", "nl_item": "i32", "iconv_t": "ptr", "va_list": "ptr",
    "__isoc_va_list": "ptr", "mqd_t": "i32", "cc_t": "u8", "speed_t": "u32", "tcflag_t": "u32",
    "regoff_t": "isize", "nfds_t": "usize", "sem_t": None, "eventfd_t": "u64",
    "struct in_addr": "struct4", "div_t": "struct8", "imaxdiv_t": "struct16",
    "lldiv_t": "struct16", "cpu_set_t": None, "max_align_t": None,
}

QUALIFIERS = r"\b(const|volatile|restrict|__restrict|_Noreturn|extern|static|inline|__inline)\b"


def c_token(text):
    """Returns the type token of a C parameter or return type, or None."""
    text = text.strip()
    if "(" in text or "[" in text:
        return "ptr"
    if "*" in text:
        base = re.sub(QUALIFIERS, " ", text.split("*")[0]).split()
        if text.count("*") == 1 and re.search(r"\bconst\b", text.split("*")[0]):
            if base == ["char"]:
                return "cstr"
            if base == ["wchar_t"]:
                return "wstr"
        return "ptr"
    words = re.sub(QUALIFIERS, " ", text).split()
    if not words:
        return None
    # Drop a parameter name.
    for count in range(len(words), 0, -1):
        candidate = " ".join(words[:count])
        if candidate in C_TYPES:
            return C_TYPES[candidate]
    return None


def split_parameters(text):
    parts, depth, current = [], 0, ""
    for character in text:
        if character == "," and depth == 0:
            parts.append(current)
            current = ""
            continue
        depth += character == "("
        depth -= character == ")"
        current += character
    if current.strip():
        parts.append(current)
    return [part.strip() for part in parts]


def strip_blocks(text):
    """Removes the contents of braces: structure bodies and inline functions."""
    out, depth = [], 0
    for character in text:
        if character == "{":
            depth += 1
            continue
        if character == "}":
            depth -= 1
            if depth == 0:
                out.append(";")
            continue
        if depth == 0:
            out.append(character)
    return "".join(out)


def linux_lines(musl):
    lines = {}
    skipped = 0
    include = os.path.join(musl, "include")
    for directory, _, names in os.walk(include):
        for name in sorted(names):
            if not name.endswith(".h"):
                continue
            with open(os.path.join(directory, name), encoding="utf-8") as file:
                text = file.read()
            text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
            text = re.sub(r"//[^\n]*", " ", text)
            # Drop preprocessor lines, joining continued lines first, and the
            # lines that only C++ compilers see, such as extern "C" {.
            text = re.sub(r"\\\n", " ", text)
            kept, depth, skipping = [], 0, None
            for line in text.split("\n"):
                directive = line.strip()
                if directive.startswith("#if"):
                    depth += 1
                    if skipping is None and "__cplusplus" in directive:
                        skipping = depth
                elif directive.startswith("#endif"):
                    if skipping == depth:
                        skipping = None
                    depth -= 1
                elif directive.startswith("#else") and skipping == depth:
                    skipping = None
                elif not directive.startswith("#") and skipping is None:
                    kept.append(line)
            text = "\n".join(kept)
            text = strip_blocks(text)
            for statement in text.split(";"):
                statement = " ".join(statement.split())
                if not statement or statement.startswith("typedef") or "(" not in statement:
                    continue
                statement = re.sub(r"\b__attribute__\s*\(\(.*?\)\)", "", statement)
                # Functions that return function pointers, such as
                # void (*signal(int, void (*)(int)))(int).
                pointer = re.fullmatch(r"(.+?)\(\s*\*\s*([A-Za-z_]\w*)\s*\((.*)\)\s*\)\s*\(.*\)", statement)
                match = pointer or re.fullmatch(r"(.+?)\b([A-Za-z_]\w*)\s*\((.*)\)", statement)
                if not match or (not pointer and "(" in match.group(1)) or match.group(2).startswith("__"):
                    skipped += 1
                    continue
                returns = "ptr" if pointer else c_token(match.group(1))
                parameters = split_parameters(match.group(3))
                if parameters in ([], ["void"]):
                    parameters = []
                tokens = []
                for parameter in parameters:
                    if parameter == "...":
                        tokens.append("...")
                    else:
                        tokens.append(c_token(parameter))
                if returns is None or any(token is None for token in tokens):
                    skipped += 1
                    continue
                fields = [token if token == "..." else f"{token} p{index}" for index, token in enumerate(tokens)]
                name = match.group(2)
                lines[name] = "\t".join(["libc", name, "all", "cdecl", returns, ", ".join(fields)])
    return [lines[name] for name in sorted(lines)], skipped


HEADER_WINDOWS = """# Function prototypes of Windows libraries, generated by
# scripts/generate-prototypes.py from Microsoft's Win32 metadata in the
# JSON form of marlersoft/win32json, commit {commit}. The metadata is under
# the MIT license; see LICENSE-win32metadata.txt.
#
# Fields, separated by tabs: library, name, architectures, calling
# convention, return type, and parameters. The script describes the types.
"""

HEADER_LINUX = """# Function prototypes of the C library on Linux, generated by
# scripts/generate-prototypes.py from the headers of the musl C library,
# commit {commit}. musl is under the MIT license; see LICENSE-musl.txt.
# Parameters are named by position, because musl's headers don't name them.
#
# Fields, separated by tabs: library, name, architectures, calling
# convention, return type, and parameters. The script describes the types.
"""


HEADER_SYSCALLS = """# Linux system call numbers for ARM64, generated by
# scripts/generate-prototypes.py from the headers of the musl C library,
# commit {commit}. musl is under the MIT license; see LICENSE-musl.txt.
#
# Fields: number and name.
"""


def syscall_lines(musl):
    path = os.path.join(musl, "arch", "aarch64", "bits", "syscall.h.in")
    with open(path, encoding="utf-8") as file:
        found = re.findall(r"^#define\s+__NR_(\w+)\s+(\d+)\s*$", file.read(), re.M)
    return [f"{number} {name}" for name, number in sorted(found, key=lambda item: int(item[1]))]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    win32json, musl = sys.argv[1], sys.argv[2]
    windows, skipped = Windows(os.path.join(win32json, "api")).lines()
    with open(os.path.join(OUT, "prototypes-windows.txt"), "w", encoding="ascii", newline="\n") as file:
        file.write(HEADER_WINDOWS.format(commit=git_commit(win32json)))
        file.write("\n".join(windows) + "\n")
    print(f"Windows: {len(windows)} prototypes, {skipped} skipped")
    shutil.copyfile(os.path.join(win32json, "LICENSE"), os.path.join(OUT, "LICENSE-win32metadata.txt"))
    linux, skipped = linux_lines(musl)
    with open(os.path.join(OUT, "prototypes-linux.txt"), "w", encoding="ascii", newline="\n") as file:
        file.write(HEADER_LINUX.format(commit=git_commit(musl)))
        file.write("\n".join(linux) + "\n")
    print(f"Linux: {len(linux)} prototypes, {skipped} declarations skipped")
    syscalls = syscall_lines(musl)
    with open(os.path.join(OUT, "syscalls-linux-aarch64.txt"), "w", encoding="ascii", newline="\n") as file:
        file.write(HEADER_SYSCALLS.format(commit=git_commit(musl)))
        file.write("\n".join(syscalls) + "\n")
    print(f"ARM64: {len(syscalls)} system calls")
    shutil.copyfile(os.path.join(musl, "COPYRIGHT"), os.path.join(OUT, "LICENSE-musl.txt"))


if __name__ == "__main__":
    main()
