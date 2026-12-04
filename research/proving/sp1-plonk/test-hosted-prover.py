import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import hosted_prover as hosted
from hosted_fixture import fixture_archive_pins
import proof_run
import prover_build


class HostedIntakeTests(unittest.TestCase):
    def test_authenticates_the_reviewed_build_on_linux_arm64(self):
        evidence = hosted.reviewed_evidence()
        receipt = hosted.build_record(evidence)
        hosted.verify_build_record(receipt, receipt["binary"], target={"GOOS": "linux", "GOARCH": "arm64"})
        self.assertEqual(receipt["hosted"]["run_id"], 47190877307)
        self.assertEqual(receipt["hosted"]["run_attempt"], 1)

    def test_authenticates_the_reviewed_linux_rebuild_producer(self):
        profile = "linux-rebuild"
        evidence = hosted.reviewed_evidence(profile)
        record = hosted.build_record(evidence, guest_profile=profile)
        target = {"GOOS": "linux", "GOARCH": "arm64"}
        hosted.verify_build_record(record, record["binary"], target=target, guest_profile=profile)
        self.assertEqual(record["example_sha256"], prover_build.example_sha256())
        with self.assertRaisesRegex(ValueError, "does not support the selected guest profile"):
            hosted.verify_build_record(record, record["binary"], target=target, guest_profile="archived")

    def test_binds_linux_rebuild_receipts_to_the_native_host_architecture(self):
        profile = "linux-rebuild"
        evidence = hosted.reviewed_evidence(profile, host_arch="amd64")
        record = hosted.build_record(evidence, guest_profile=profile, host_arch="amd64")
        amd64 = {"GOOS": "linux", "GOARCH": "amd64"}
        arm64 = {"GOOS": "linux", "GOARCH": "arm64"}
        hosted.verify_build_record(record, record["binary"], target=amd64, guest_profile=profile)
        self.assertEqual(record["hosted"]["run_id"], 47237077256)
        with self.assertRaisesRegex(ValueError, "differs from the reviewed run"):
            hosted.verify_build_record(record, record["binary"], target=arm64, guest_profile=profile)
        with self.assertRaisesRegex(ValueError, "differs from the selected architecture"):
            hosted.build_record(evidence, guest_profile=profile)
        with self.assertRaisesRegex(ValueError, "does not support the selected guest profile"):
            hosted.reviewed_evidence("archived", host_arch="amd64")

    def test_refuses_a_historical_producer_for_linux_rebuild(self):
        receipt = hosted.build_record(hosted.reviewed_evidence())
        with self.assertRaisesRegex(ValueError, "does not support the selected guest profile"):
            hosted.verify_build_record(
                receipt, receipt["binary"], target={"GOOS": "linux", "GOARCH": "arm64"},
                guest_profile="linux-rebuild",
            )

    def test_refuses_a_different_provenance(self):
        receipt = hosted.build_record(hosted.reviewed_evidence())
        receipt["hosted"]["run_attempt"] = 2
        with self.assertRaisesRegex(ValueError, "differs from the reviewed run"):
            hosted.verify_build_record(receipt, receipt["binary"], target={"GOOS": "linux", "GOARCH": "arm64"})

    def test_refuses_to_treat_linux_as_a_darwin_executable(self):
        receipt = hosted.build_record(hosted.reviewed_evidence())
        with self.assertRaisesRegex(ValueError, "pinned native release build"):
            hosted.verify_build_record(receipt, receipt["binary"], target={"GOOS": "darwin", "GOARCH": "arm64"})

    def test_build_log_requires_one_record_with_the_matching_origin(self):
        record = hosted.build_record(hosted.reviewed_evidence())
        hosted_line = (hosted.RECEIPT_PREFIX + json.dumps(record) + "\n").encode()
        self.assertEqual(proof_run.build_metadata_from_log("prover", hosted_line), record)
        mislabeled = (prover_build.RECEIPT_PREFIX + json.dumps(record) + "\n").encode()
        with self.assertRaisesRegex(ValueError, "origin"):
            proof_run.build_metadata_from_log("prover", mislabeled)
        with self.assertRaisesRegex(ValueError, "one completed build record"):
            proof_run.build_metadata_from_log("prover", hosted_line + mislabeled)

    def test_pins_the_transferred_checkpoint_inputs(self):
        archive, members = fixture_archive_pins()
        self.assertEqual(archive["artifact_id"], 15789194517)
        self.assertEqual(members["candidate.elf"], proof_run.guest_elf_pin("linux-rebuild"))
        for kind, pin in proof_run.LINUX_REBUILD_INPUT_PINS.items():
            self.assertEqual(members[f"linux.{kind}"], pin)
        self.assertEqual(members["program.key"]["bytes"], 64)

    def test_capture_requires_owned_storage(self):
        with patch.dict(os.environ, {"SPV_TASK_SCRATCH": ""}):
            with self.assertRaisesRegex(ValueError, "owned storage"):
                hosted.capture(Path("archive.zip"))


if __name__ == "__main__":
    unittest.main()
