"""Exercise handoff byte checks with non-proof transport fixtures."""

import tempfile
from pathlib import Path
from unittest import TestCase

from check_compressed_handoff import check_compressed_handoff
from proof_run import (
    LINUX_REBUILD_INPUT_PINS,
    LINUX_REBUILD_PROFILE,
    LINUX_REBUILD_PROGRAM_KEY,
    MAX_COMPRESSED_BYTES,
    _bytes_pin,
    _compressed_receipt_bytes,
    guest_elf_pin,
)


class CompressedHandoffIntakeTests(TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.bundle = Path(scratch.name) / "transport.bin"
        self.receipt = Path(scratch.name) / "handoff.txt"
        payload = b"handoff transport fixture"
        self.bundle.write_bytes(payload)
        inputs = {"elf": guest_elf_pin(LINUX_REBUILD_PROFILE), **LINUX_REBUILD_INPUT_PINS}
        self.bundle_pin = _bytes_pin(payload)
        self.receipt_bytes = _compressed_receipt_bytes(
            LINUX_REBUILD_PROFILE, LINUX_REBUILD_PROGRAM_KEY, inputs, self.bundle_pin,
        )
        self.receipt.write_bytes(self.receipt_bytes)
        self.receipt_pin = _bytes_pin(self.receipt_bytes)

    def test_binds_the_transport_bytes_to_the_fixture_without_claiming_a_verified_proof(self):
        result = check_compressed_handoff(self.bundle, self.receipt, self.receipt_pin["sha256"])
        self.assertEqual(result["bundle"], self.bundle_pin)
        self.assertEqual(result["receipt"], self.receipt_pin)
        self.assertEqual(result["inputs"]["witness"], LINUX_REBUILD_INPUT_PINS["witness"])
        self.assertEqual(result["proof_verification"], "NOT_RUN")

    def test_refuses_an_unrelated_producer_digest(self):
        with self.assertRaisesRegex(ValueError, "does not bind"):
            check_compressed_handoff(self.bundle, self.receipt, "0" * 64)

    def test_refuses_an_unexpected_receipt_file_even_with_the_expected_producer_digest(self):
        self.receipt.write_bytes(b"unrelated transport receipt")
        with self.assertRaisesRegex(ValueError, "received receipt differs"):
            check_compressed_handoff(self.bundle, self.receipt, self.receipt_pin["sha256"])

    def test_refuses_a_bundle_larger_than_the_transport_limit(self):
        with self.bundle.open("r+b") as stream:
            stream.truncate(MAX_COMPRESSED_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "64 MiB limit"):
            check_compressed_handoff(self.bundle, self.receipt, self.receipt_pin["sha256"])
