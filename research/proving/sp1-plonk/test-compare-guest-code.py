"""Check bounded RISC-V address-pair classification."""

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
import json
import struct
import sys
from unittest import TestCase
from unittest.mock import patch

from compare_guest_code import (
    SYMBOL, archival_crate_identity, compare_code, crate_marker_counts, instruction_words, paired_producer, target,
)
import inspect_guest_elf
from inspect_guest_elf import ELF_HEADER


def encoded_words(*words):
    return struct.pack("<" + "I" * len(words), *words)


class GuestCodeComparisonTests(TestCase):
    def test_identifies_paired_immediates_and_matching_read_only_data(self):
        payload = bytes(range(48))
        header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01", 2, 243, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0)
        before = {
            ".text": (0x3000, encoded_words(0xFFFFF517, 0x80050513, 0x00008067)),
            ".rodata": (0x1800, payload), ".data": (0x3040, b"\0"), ".symtab": (0, b""),
        }
        after = {
            ".text": (0x4000, encoded_words(0xFFFFE517, 0x90050513, 0x00008067)),
            ".rodata": (0x1900, payload), ".data": (0x4040, b"\0"), ".symtab": (0, b""),
        }
        with patch("compare_guest_code.elf_section_records", side_effect=[before, after]):
            result = compare_code(header, header)
        self.assertEqual(result["changed_instruction_words"], 2)
        self.assertEqual(result["changed_low_immediates_with_matched_producer"], 1)
        self.assertEqual(result["changed_auipc_high_immediates_with_matched_consumer"], 1)
        self.assertEqual(result["paired_target_sections"], {".rodata/.rodata": 1})
        self.assertEqual(result["equal_32_byte_windows_at_paired_rodata_targets"], 1)
        self.assertEqual(result["unclassified_changed_instruction_words"], 0)

    def test_stops_at_a_register_overwrite(self):
        words = [0x00000517, 0x00000513, 0x02050513]
        self.assertIsNone(paired_producer(words, words, 2))

    def test_stops_at_a_branch(self):
        words = [0x00000517, 0x00050263, 0x02050513]
        self.assertIsNone(paired_producer(words, words, 2))

    def test_clears_low_address_bit_for_jalr(self):
        self.assertEqual(target(0x00000517, 0x003500E7, 0x1000), 0x1002)

    def test_rejects_non_32_bit_instruction_encoding(self):
        with self.assertRaises(ValueError):
            instruction_words(b"\x01\x00\x01\x00")

    def test_matches_named_rust_v0_crate_roots_only(self):
        labels = [b"_RNvCs1_21zeno_settlement_claim7example", b"_RNvCs2_4core7example",
                  b"_RNvCs1_21zeno_settlement_claim6second", b"_ZN4core7exampleE",
                  b"Cs3_4core", b"_RNvCs4_5other7example"]
        observed = crate_marker_counts(labels)
        self.assertEqual(observed["zeno_settlement_claim"], {b"1": 2})
        self.assertEqual(observed["core"], {b"2": 1})
        self.assertEqual(observed["sha2"], {})

    def test_crate_identity_requires_agreement_from_both_symbol_sources(self):
        strings = (
            b"zeno_settlement_claim.0000000000000003-cgu.0\0"
            b"_RNvCs1_21zeno_settlement_claim7example\0"
        )
        file = SYMBOL.pack(0, 4, 0, 0, 0, 0)
        function = SYMBOL.pack(strings.index(b"_R"), 2, 0, 1, 0x1000, 4)
        sections = {".strtab": (0, strings), ".symtab": (0, file + function), ".text": (0x1000, bytes(4))}
        with patch("compare_guest_code.elf_section_records", return_value=sections), patch.dict(
            "compare_guest_code.ARCHIVED_LOCAL_CRATE_IDS",
            {"zeno_settlement_claim": "0000000000000003"}, clear=True,
        ):
            result = archival_crate_identity(b"")
            self.assertIs(result["matches_archived"], True)
            sections[".symtab"] = (0, function)
            self.assertIsNone(archival_crate_identity(b"")["matches_archived"])


class EmbeddedCompilerCaptureTests(TestCase):
    wasm = b"\0asm\x01\0\0\0compiler"
    other = b"\0asm\x01\0\0\0different"
    carrier = b"fixture ELF"
    args = ["inspect_guest_elf.py", "guest.elf", inspect_guest_elf.digest(carrier)]

    def setUp(self):
        pins = patch.multiple(inspect_guest_elf, WASM_BYTES=len(self.wasm),
                              WASM_SHA256=inspect_guest_elf.digest(self.wasm))
        pins.start()
        self.addCleanup(pins.stop)

    def test_recovers_pinned_wasm_after_another_wasm_header(self):
        self.assertEqual(inspect_guest_elf.recover_compiler(self.other + self.wasm), self.wasm)

    def test_rejects_a_missing_or_repeated_compiler(self):
        for section in (self.other, self.wasm + self.wasm):
            with self.subTest(section=section):
                with self.assertRaises(ValueError):
                    inspect_guest_elf.recover_compiler(section)

    def test_bounds_candidate_hashing(self):
        with patch.object(inspect_guest_elf, "digest") as hash_candidate, \
                patch.object(inspect_guest_elf, "MAX_COMPILER_CANDIDATES", 1):
            with self.assertRaises(ValueError):
                inspect_guest_elf.recover_compiler(self.other + self.wasm)
        hash_candidate.assert_not_called()

    def run_inspector(self, arguments, sha256=None):
        raw = BytesIO()
        out = TextIOWrapper(raw, encoding="utf-8", write_through=True)
        err = StringIO()
        args = self.args.copy()
        if sha256 is not None:
            args[2] = sha256
        with redirect_stdout(out), redirect_stderr(err), patch.object(sys, "argv", args + arguments), \
                patch.object(inspect_guest_elf, "read_regular", side_effect=[self.carrier, self.wasm]), \
                patch.object(inspect_guest_elf, "elf_sections", return_value={".rodata": self.other + self.wasm}):
            status = inspect_guest_elf.main()
        return status, raw.getvalue(), err.getvalue()

    def test_preserves_the_existing_inspection_output(self):
        status, stdout, stderr = self.run_inspector(["compiler.wasm"])
        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["compiler"]["bytes"], len(self.wasm))

    def test_writes_only_verified_bytes_in_capture_mode(self):
        status, stdout, stderr = self.run_inspector(["--emit-embedded-compiler"])
        self.assertEqual((status, stdout), (0, self.wasm))
        self.assertEqual(json.loads(stderr)["compiler"]["sha256"], inspect_guest_elf.digest(self.wasm))

    def test_digest_mismatch_produces_no_binary(self):
        status, stdout, stderr = self.run_inspector(["--emit-embedded-compiler"], sha256="0" * 64)
        self.assertEqual((status, stdout), (1, b""))
        self.assertIn("inspection failed", stderr)
