"""Check the checkpoint runner process guard with ordinary subprocesses."""

import json
import os
from pathlib import Path
import sys
import tempfile
from unittest import TestCase
from unittest.mock import patch

from proof_run import LOG_BYTES, _bytes_pin
from run_linux_checkpoint import STAGING_RESERVE, VERIFY_OUTPUT, check_receiver_report, execute, run_native


class CheckpointRunControlTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def run_script(self, script, timeout=10):
        with patch("run_linux_checkpoint.DISK_FLOOR", 0):
            return run_native([sys.executable, "-c", script], self.work, os.environ.copy(),
                              timeout, STAGING_RESERVE, {})

    def test_retains_complete_command_logs(self):
        result = self.run_script("import sys; print('completed'); print('diagnostic', file=sys.stderr)")
        self.assertTrue(result["output_complete"])
        self.assertEqual(result["actual_exit"], 0)
        self.assertEqual((self.work / "native.stdout").read_bytes(), b"completed\n")
        self.assertEqual((self.work / "native.stderr").read_bytes(), b"diagnostic\n")

    def test_limits_the_bytes_retained_for_each_log(self):
        result = self.run_script(f"import sys; sys.stdout.buffer.write(b'x' * {LOG_BYTES + 1})")
        self.assertFalse(result["output_complete"])
        self.assertEqual(result["stop_reason"], "log_limit")
        self.assertEqual((self.work / "native.stdout").stat().st_size, LOG_BYTES)

    def test_records_a_timeout_without_claiming_completion(self):
        result = self.run_script("import time; time.sleep(4)", timeout=0.3)
        self.assertFalse(result["output_complete"])
        self.assertEqual(result["stop_reason"], "timeout")
        self.assertNotEqual(result["actual_exit"], 0)



class CheckpointReceiverWiringTests(TestCase):
    def run_receiver_control(self, announcement):
        received = {
            "bundle": {"bytes": 7, "sha256": "a" * 64},
            "receipt": {"bytes": 8, "sha256": "b" * 64},
            "inputs": {"witness": {"sha256": "c" * 64}},
        }
        fixture = {"directory": "checkpoint-inputs", "producer": {"name": "producer"},
                   "fixture": {"program_vkey": "d" * 64}}
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory).resolve()
            handoff = (scratch / "received-bundle", scratch / "received-receipt", "b" * 64)

            def native(command, work, environment, timeout, reserve, outputs):
                inputs = scratch / "checkpoint-inputs"
                self.assertEqual(command, [inputs / "producer", "--verify-compressed", inputs / "candidate.elf",
                                           "c" * 64, inputs / "linux.public", "d" * 64, *handoff])
                self.assertEqual(environment["SP1_CIRCUIT_MODE"], "release")
                self.assertFalse(outputs)
                (work / "native.stdout").write_bytes(announcement)
                return {"actual_exit": 0, "output_complete": True}

            with patch("run_linux_checkpoint.sys.platform", "linux"), \
                    patch("run_linux_checkpoint.DISK_FLOOR", 0), \
                    patch("run_linux_checkpoint.STAGING_RESERVE", 0), \
                    patch("run_linux_checkpoint.check_compressed_handoff", return_value=received) as preflight, \
                    patch("run_linux_checkpoint.stage_runner_inputs", return_value=fixture) as stage, \
                    patch("run_linux_checkpoint.run_native", side_effect=native):
                result = execute("verify-compressed", Path("fixture.zip"), Path("producer.zip"),
                                 scratch, 10, handoff=handoff)
            stage.assert_called_once_with(Path("fixture.zip"), Path("producer.zip"), scratch, omit_witness=True)
            preflight.assert_called_once_with(*handoff)
            return result

    def test_records_the_mocked_native_confirmation_and_the_received_pins(self):
        report = self.run_receiver_control(VERIFY_OUTPUT)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["independent_proof_verification"], "PASS")
        self.assertEqual(report["receipt"]["sha256"], "b" * 64)

    def test_does_not_accept_process_exit_without_the_expected_confirmation(self):
        report = self.run_receiver_control(b"completed\n")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["independent_proof_verification"], "NOT_ESTABLISHED")



class WrapReceiverReportTests(TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "receiver-report.json"
        self.handoff = {"bundle": _bytes_pin(b"bundle transport fixture"), "receipt": _bytes_pin(b"receipt fixture")}
        self.report = {
            "mode": "verify-compressed", "status": "verified", "independent_proof_verification": "PASS",
            **self.handoff, "command": {"actual_exit": 0, "output_complete": True, "stdout": _bytes_pin(VERIFY_OUTPUT)},
        }

    def write_report(self):
        raw = json.dumps(self.report).encode()
        self.path.write_bytes(raw)
        return _bytes_pin(raw)["sha256"]

    def test_records_the_digest_of_a_matching_receiver_report(self):
        digest = self.write_report()
        self.assertEqual(check_receiver_report(self.path, digest, self.handoff)["sha256"], digest)

    def test_rejects_a_report_for_a_different_transport(self):
        self.report["bundle"] = _bytes_pin(b"other transport fixture")
        digest = self.write_report()
        with self.assertRaisesRegex(ValueError, "does not confirm independent verification"):
            check_receiver_report(self.path, digest, self.handoff)

    def test_rejects_a_transport_only_report(self):
        self.report["independent_proof_verification"] = "NOT_RUN"
        digest = self.write_report()
        with self.assertRaisesRegex(ValueError, "does not confirm independent verification"):
            check_receiver_report(self.path, digest, self.handoff)
