"""Compare address immediates in two pinned RISC-V guest ELFs."""

import argparse
from collections import Counter
import json
import re
import struct
import sys

from bind_replay import read_regular
from inspect_guest_elf import ELF_HEADER, digest, elf_section_records


SYMBOL = struct.Struct("<IBBHQQ")
MAX_ELF_BYTES = 16 << 20
MAX_PRODUCER_DISTANCE = 12
AUIPC = 0x17
CONTROL_FLOW = {0x63, 0x67, 0x6F}
NO_DESTINATION_REGISTER = {0x0F, 0x23}


def opcode(word):
    return word & 0x7F


def destination_register(word):
    return (word >> 7) & 31


def source_register(word):
    return (word >> 15) & 31


def supports_low_immediate(word):
    op = opcode(word)
    return op == 0x03 or (op in (0x13, 0x67) and (word >> 12) & 7 == 0)


def sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def target(producer, consumer, pc):
    address = pc + sign_extend(producer & 0xFFFFF000, 32) + sign_extend(consumer >> 20, 12)
    return address & ~1 if opcode(consumer) == 0x67 else address


def instruction_words(code):
    if len(code) % 4:
        raise ValueError("Expected aligned 32-bit instructions")
    words = [value for (value,) in struct.iter_unpack("<I", code)]
    if any((word & 3) != 3 or (word & 31) == 31 for word in words):
        raise ValueError("Expected only 32-bit instruction encodings")
    return words


def paired_producer(before, after, index):
    register = source_register(before[index])
    if register == 0:
        return None
    for prior in range(index - 1, max(-1, index - MAX_PRODUCER_DISTANCE - 1), -1):
        left, right = before[prior], after[prior]
        op = opcode(left)
        if op != opcode(right) or op in CONTROL_FLOW or op == 0x73:
            return None
        if op == AUIPC and destination_register(left) == destination_register(right) == register:
            return prior
        if op not in NO_DESTINATION_REGISTER and register in (
                destination_register(left), destination_register(right)):
            return None
    return None


def containing_section(sections, address):
    for name in (".rodata", ".text", ".data"):
        start, data = sections[name]
        if start <= address < start + len(data):
            return name, address - start
    return "outside_compared_sections", None


def function_extents(sections):
    start, text = sections[".text"]
    return Counter((address - start, size) for _, info, _, _, address, size in
                   SYMBOL.iter_unpack(sections[".symtab"][1])
                   if (info & 15) == 2 and size and start <= address <= start + len(text) - size)


def compare_code(archived, rebuilt):
    if any(ELF_HEADER.unpack_from(image)[7] for image in (archived, rebuilt)):
        raise ValueError("Expected guest ELF flags for uncompressed instructions")
    before, after = (elf_section_records(image) for image in (archived, rebuilt))
    before_base, before_text = before[".text"]
    after_base, after_text = after[".text"]
    if len(before_text) != len(after_text):
        raise ValueError("Expected equal-length executable sections")
    left, right = instruction_words(before_text), instruction_words(after_text)
    changed = {index for index, (a, b) in enumerate(zip(left, right)) if a != b}
    high_differences = set()
    covered_high_differences = set()
    matched_low_differences = 0
    equal_rodata_windows = 0
    distances = Counter()
    target_sections = Counter()
    for index in sorted(changed):
        a, b = left[index], right[index]
        if opcode(a) == AUIPC and (a & 4095) == (b & 4095):
            high_differences.add(index)
            continue
        if not supports_low_immediate(a) or (a & 0xFFFFF) != (b & 0xFFFFF):
            continue
        producer = paired_producer(left, right, index)
        if producer is None or (left[producer] & 4095) != (right[producer] & 4095):
            continue
        p = target(left[producer], a, before_base + producer * 4)
        q = target(right[producer], b, after_base + producer * 4)
        section_p, offset_p = containing_section(before, p)
        section_q, offset_q = containing_section(after, q)
        target_sections[f"{section_p}/{section_q}"] += 1
        distances[index - producer] += 1
        matched_low_differences += 1
        if producer in changed:
            covered_high_differences.add(producer)
        if section_p == section_q == ".rodata":
            window = before[".rodata"][1][offset_p:offset_p + 32]
            if len(window) == 32 and window == after[".rodata"][1][offset_q:offset_q + 32]:
                equal_rodata_windows += 1

    extents_before, extents_after = map(function_extents, (before, after))
    return {
        "text_bytes": len(before_text),
        "changed_text_bytes": sum(a != b for a, b in zip(before_text, after_text)),
        "changed_instruction_words": len(changed),
        "changed_auipc_high_immediates": len(high_differences),
        "changed_auipc_high_immediates_with_matched_consumer": len(covered_high_differences),
        "changed_low_immediates_with_matched_producer": matched_low_differences,
        "unclassified_changed_instruction_words": len(changed) - matched_low_differences - len(covered_high_differences),
        "producer_distances_in_instructions": dict(sorted(distances.items())),
        "paired_target_sections": dict(sorted(target_sections.items())),
        "equal_32_byte_windows_at_paired_rodata_targets": equal_rodata_windows,
        "function_extents": {
            "archived": sum(extents_before.values()),
            "rebuilt": sum(extents_after.values()),
            "equal_address_offsets_and_sizes_including_aliases": extents_before == extents_after,
        },
    }


# Restrict scanning to the pinned guest's Rust v0 function symbols and named crates.
GUEST_CRATES = (
    "zeno_settlement_claim", "zeno_phase1_wasm", "zeno_sp1_wasm_guest",
    "sp1_zkvm", "sha2", "wasmi", "core", "alloc",
)
CRATE_MARKERS = re.compile(
    rb"Cs([0-9A-Za-z]*)_(" + b"|".join(
        str(len(name)).encode() + name.encode() for name in GUEST_CRATES
    ) + rb")"
)
CRATE_MARKER_NAMES = {str(len(name)).encode() + name.encode(): name for name in GUEST_CRATES}


def crate_marker_counts(symbols):
    values = {name: Counter() for name in GUEST_CRATES}
    for symbol in symbols:
        if not symbol.startswith(b"_R"):
            continue
        for match in CRATE_MARKERS.finditer(symbol):
            values[CRATE_MARKER_NAMES[match[2]]][match[1]] += 1
    return values


def text_function_names(sections):
    base, code = sections[".text"]
    names = sections[".strtab"][1]
    for index, info, _, _, address, size in SYMBOL.iter_unpack(sections[".symtab"][1]):
        if (info & 15) != 2 or not size or not base <= address <= base + len(code) - size:
            continue
        end = names.find(b"\0", index)
        if end < 0:
            raise ValueError("Unterminated function symbol name")
        yield names[index:end]


def compare_crate_ids(archived, rebuilt):
    before, after = (crate_marker_counts(text_function_names(elf_section_records(image))) for image in (archived, rebuilt))
    return {
        name: {
            "archived_mentions": sum(before[name].values()),
            "rebuilt_mentions": sum(after[name].values()),
            "archived_distinct_disambiguators": len(before[name]),
            "rebuilt_distinct_disambiguators": len(after[name]),
            "disambiguators_match": set(before[name]) == set(after[name]) if before[name] and after[name] else None,
        }
        for name in GUEST_CRATES
    }


ARCHIVED_LOCAL_CRATE_IDS = {
    "zeno_phase1_wasm": "9ce10f18b54d8c4e",
    "zeno_settlement_claim": "323fc84d25ce8a0d",
    "zeno_sp1_wasm_guest": "50afc62a065ae490",
}
CGU_FILE_NAME = re.compile(rb"([a-z_][a-z0-9_]*)\.([0-9a-f]{16})-cgu\.[0-9]+")
RUST_V0_BASE62 = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def crate_disambiguator(disambiguator):
    # Rust v0 adds one for a present disambiguator and one for a nonempty base-62 integer.
    if len(disambiguator) > 11:
        raise ValueError("Rust crate disambiguator exceeds 64 bits")
    value = 0
    for digit in disambiguator:
        value = value * 62 + RUST_V0_BASE62.index(digit)
    value += 2 if disambiguator else 1
    if value >= 1 << 64:
        raise ValueError("Rust crate disambiguator exceeds 64 bits")
    return f"{value:016x}"


def archival_crate_identity(image):
    expected = ARCHIVED_LOCAL_CRATE_IDS
    from_cgu = {name: set() for name in expected}
    from_functions = {name: set() for name in expected}
    matches = None
    try:
        sections = elf_section_records(image)
        counts = crate_marker_counts(text_function_names(sections))
        for name in expected:
            from_functions[name].update(crate_disambiguator(value) for value in counts[name])
        names = sections[".strtab"][1]
        for offset, info, _, _, _, _ in SYMBOL.iter_unpack(sections[".symtab"][1]):
            if info & 15 != 4:  # STT_FILE
                continue
            end = names.index(b"\0", offset)
            entry = CGU_FILE_NAME.fullmatch(names[offset:end])
            if entry and (name := entry[1].decode()) in expected:
                from_cgu[name].add(entry[2].decode())
        if all(len(from_cgu[name]) == 1 and from_cgu[name] == from_functions[name] for name in expected):
            matches = all(from_cgu[name] == {value} for name, value in expected.items())
    except (KeyError, ValueError, struct.error):
        # Preserve the original build receipt if the ELF has no usable symbol tables.
        pass
    return {
        "expected": dict(expected),
        "from_codegen_units": {name: sorted(values) for name, values in from_cgu.items()},
        "from_rust_v0_functions": {name: sorted(values) for name, values in from_functions.items()},
        "matches_archived": matches,
    }


def checked_elf(path, expected):
    data = read_regular(path, MAX_ELF_BYTES)
    if re.fullmatch("[0-9a-f]{64}", expected) is None or digest(data) != expected:
        raise ValueError("The ELF differs from the supplied digest")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("archived_elf", "archived_sha256", "rebuilt_elf", "rebuilt_sha256"):
        parser.add_argument(argument)
    parser.add_argument("--crate-ids", action="store_true", help="compare Rust v0 crate disambiguators")
    args = parser.parse_args()
    try:
        archived = checked_elf(args.archived_elf, args.archived_sha256)
        rebuilt = checked_elf(args.rebuilt_elf, args.rebuilt_sha256)
        compare = compare_crate_ids if args.crate_ids else compare_code
        report = compare(archived, rebuilt)
    except (KeyError, OSError, UnicodeError, ValueError, struct.error):
        print("Guest instruction comparison failed", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
