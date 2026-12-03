"""Inspect the pinned guest ELF and embedded deployment compiler without executing them."""

import argparse
import hashlib
import json
import re
import struct
import sys

from bind_replay import read_regular


ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
WASM_SHA256 = "72eb8cf885a7bb95882e0c0e0f39877587268aabad37a7e41893285b20c3aa2c"
WASM_BYTES = 5_023_639
WASM_HEADER = b"\0asm\x01\0\0\0"
MAX_COMPILER_CANDIDATES = 32
PATH_MARKERS = {label: b"/" + name + b"/" for label, name in (
    ("home", b"Users"), ("volume", b"Volumes"), ("workspace_remap", b"build"), ("cargo_remap", b"cargo"),
)}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def elf_section_records(image):
    ident, _, machine, _, _, _, offset, _, _, _, _, stride, count, names_index = ELF_HEADER.unpack_from(image)
    if ident[:7] != b"\x7fELF\x02\x01\x01" or machine != 243:
        raise ValueError("Expected a little-endian RISC-V ELF64 guest")
    if stride != SECTION_HEADER.size or not 0 < names_index < count or offset + stride * count > len(image):
        raise ValueError("Invalid ELF section table")
    rows = [SECTION_HEADER.unpack_from(image, offset + stride * i) for i in range(count)]

    def contents(row):
        start, size = row[4:6]
        if start + size > len(image):
            raise ValueError("ELF section exceeds the file")
        return image[start:start + size]

    names = contents(rows[names_index])
    sections = {}
    for row in rows[1:]:
        start = row[0]
        end = names.find(b"\0", start)
        if end <= start:
            raise ValueError("Expected an ELF section name")
        name = names[start:end].decode("ascii")
        if name in sections:
            raise ValueError("Repeated ELF section name")
        if row[1] != 8:  # SHT_NOBITS has no bytes in the file.
            sections[name] = (row[3], contents(row))
    return sections


def elf_sections(image):
    return {name: data for name, (_, data) in elf_section_records(image).items()}


def recover_compiler(rodata):
    search_end = len(rodata) - WASM_BYTES + len(WASM_HEADER)
    if search_end < len(WASM_HEADER):
        raise ValueError("Read-only data is shorter than the pinned compiler")
    if rodata.count(WASM_HEADER, 0, search_end) > MAX_COMPILER_CANDIDATES:
        raise ValueError("Too many possible embedded compiler offsets")
    start = rodata.find(WASM_HEADER, 0, search_end)
    while start != -1:
        candidate = rodata[start:start + WASM_BYTES]
        if digest(candidate) == WASM_SHA256:
            if rodata.count(candidate) != 1:
                raise ValueError("Expected one exact embedded deployment compiler")
            return candidate
        start = rodata.find(WASM_HEADER, start + 1, search_end)
    raise ValueError("No pinned deployment compiler found in read-only data")


def describe_guest_image(elf, compiler):
    if len(compiler) != WASM_BYTES or digest(compiler) != WASM_SHA256 or not compiler.startswith(b"\0asm"):
        raise ValueError("The deployment compiler does not match the pinned WASM input")
    sections = elf_sections(elf)
    if sections[".rodata"].count(compiler) != 1:
        raise ValueError("Expected one exact embedded deployment compiler in read-only data")

    markers = {label: {"elf": elf.count(value), "embedded_wasm": compiler.count(value)}
               for label, value in PATH_MARKERS.items()}
    return {
        "status": "EMBEDDED_COMPILER_MATCH",
        "elf": {"bytes": len(elf), "sha256": digest(elf)},
        "compiler": {"section": ".rodata", "matches": 1, "bytes": len(compiler), "sha256": digest(compiler)},
        "file_backed_sections": {name: {"bytes": len(data), "sha256": digest(data)}
                                 for name, data in sections.items()},
        "path_marker_counts": markers,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf")
    parser.add_argument("elf_sha256")
    parser.add_argument("compiler_wasm", nargs="?")
    parser.add_argument("--emit-embedded-compiler", action="store_true",
                        help="stream the verified embedded WASM on stdout and the receipt on stderr")
    args = parser.parse_args()
    if (args.compiler_wasm is None) != args.emit_embedded_compiler:
        parser.error("supply either a compiler WASM path or --emit-embedded-compiler")
    try:
        elf = read_regular(args.elf, 16 << 20)
        if re.fullmatch("[0-9a-f]{64}", args.elf_sha256) is None or digest(elf) != args.elf_sha256:
            raise ValueError("The ELF differs from the supplied digest")
        if args.emit_embedded_compiler:
            compiler = recover_compiler(elf_sections(elf)[".rodata"])
        else:
            compiler = read_regular(args.compiler_wasm, WASM_BYTES, exact=True)
        report = describe_guest_image(elf, compiler)
        if args.emit_embedded_compiler:
            sys.stdout.buffer.write(compiler)
            sys.stdout.buffer.flush()
    except (KeyError, OSError, UnicodeError, ValueError, struct.error):
        print("Guest ELF inspection failed", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True), file=sys.stderr if args.emit_embedded_compiler else sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
