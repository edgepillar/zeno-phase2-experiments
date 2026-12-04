"""Check the checkpoint runner process guard with ordinary subprocesses."""

import os
from pathlib import Path
import sys
import tempfile
from unittest import TestCase
from unittest.mock import patch

from proof_run import LOG_BYTES
from run_linux_checkpoint import STAGING_RESERVE, run_native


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
