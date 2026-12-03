from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import circuit_stage as stage
import circuit_transfer as transfer


class CircuitTransferTests(unittest.TestCase):
    def setUp(self):
        self.size = transfer.RELEASE_ARCHIVE["bytes"]
        self.archive = {"bytes": self.size, "sha256": "a" * 64, "crc64nvme": transfer.RELEASE_ARCHIVE["crc64nvme"]}
        self.metadata = json.dumps(self.archive).encode()
        self.command = {
            "state": "COMPLETE", "actual_exit": 0, "output_complete": True,
            "stdout": {"bytes": self.size, "sha256": self.archive["sha256"]},
            "stderr": {"bytes": len(self.metadata), "sha256": hashlib.sha256(self.metadata).hexdigest()},
        }
        self.store = MagicMock()
        self.store.root = Path("checked-store")
        self.store.policy = SimpleNamespace(
            min_free_bytes=10 << 30, store_quota_bytes=16 << 30, max_objects=512, max_tasks=4096,
        )
        self.store.locked.side_effect = nullcontext
        self.store._tasks.return_value = []
        self.store._objects.return_value = {}
        self.store._capacity.return_value = []
        self.store.object.side_effect = self.object_file
        self.task = MagicMock()
        self.task.directory = Path("transport-task")
        self.task._resource_fds = []
        self.task.run.side_effect = self.run_transfer
        self.store.task.return_value = nullcontext(self.task)
        self.lock = MagicMock(return_value=nullcontext(SimpleNamespace(fd=9)))

    def object_file(self, digest, size):
        if digest == self.command["stderr"]["sha256"]:
            self.assertEqual(size, len(self.metadata))
            return SimpleNamespace(read_bytes=lambda: self.metadata)
        self.assertEqual((digest, size), (self.archive["sha256"], self.size))
        return Path("protected-archive")

    def run_transfer(self, argv, **options):
        self.assertEqual(self.task._resource_fds, [9])
        self.assertEqual(argv[-2:], [str(transfer.TRANSFER), "--transfer"])
        self.assertEqual(options["stdout_limit"], self.size)
        self.assertEqual(options["expected_stdout_bytes"], self.size)
        return self.command

    def cold_run(self):
        with patch.object(transfer.subprocess, "check_output", return_value="v26.5.0\n") as metadata:
            result = transfer.retain_circuit_archive(
                self.store, __file__, artifact_lock=self.lock, read_record=MagicMock(),
            )
        metadata.assert_called_once()
        return result

    def test_retains_a_complete_transfer_for_the_staging_task(self):
        result = self.cold_run()
        allocation = self.size + transfer.MIB
        self.assertEqual(result["outcome"], "VERIFIED_CAS_RETAINED")
        self.assertEqual(result["task_id"], self.task.directory.name)
        self.assertEqual(result["archive"], self.archive)
        self.assertEqual(result["command"], self.command)
        self.store.task.assert_called_once_with(transfer.PROJECT, expected_bytes=allocation, quota_bytes=allocation)
        self.assertEqual([entry.args[0] for entry in self.task.record.call_args_list], ["archive-source.json", "archive-result.json"])
        self.assertEqual(self.task._resource_fds, [])

    def test_reuses_verified_streams_and_preserves_original_task_outcome(self):
        directory = MagicMock()
        directory.__truediv__.return_value.exists.return_value = False
        directory.__truediv__.return_value.is_symlink.return_value = False
        self.store._tasks.return_value = [(directory, {
            "state": "CLOSED", "outcome": "FAILURE", "id": "original-task", "created_at": 1,
            "project": transfer.PROJECT, "commands": ["command-" + "1" * 32],
        })]
        records = MagicMock(side_effect=[{"archive": transfer.RELEASE_ARCHIVE}, self.command])
        result = transfer.retain_circuit_archive(self.store, "retained-only", artifact_lock=self.lock, read_record=records)
        self.assertEqual(result["outcome"], "VERIFIED_CAS_REUSED")
        self.assertEqual(result["original_task_outcome"], "FAILURE")
        self.assertEqual(result["task_id"], "original-task")
        self.assertEqual(result["archive"], self.archive)
        self.assertNotIn("command", result)
        self.store._capacity.assert_not_called()
        self.store.task.assert_not_called()

    def test_pending_task_requires_reconciliation_before_transport(self):
        self.store._tasks.return_value = [(MagicMock(), {"state": "OPEN", "project": transfer.PROJECT})]
        with self.assertRaisesRegex(ValueError, "needs reconciliation"):
            transfer.retain_circuit_archive(self.store, "unused", artifact_lock=self.lock, read_record=MagicMock())
        self.store.task.assert_not_called()

    def test_insufficient_protected_capacity_stops_before_transport(self):
        self.store.policy.store_quota_bytes = self.size
        with self.assertRaisesRegex(ValueError, "Protected object capacity"):
            transfer.retain_circuit_archive(self.store, "unused", artifact_lock=self.lock, read_record=MagicMock())
        self.store.task.assert_not_called()

    def test_full_task_ledger_stops_before_runtime_probe_or_task_open(self):
        self.store.policy.max_tasks = 1
        self.store._capacity.return_value = [(Path("existing-task"), {"state": "CLOSED"})]
        with patch.object(transfer.subprocess, "check_output") as probe:
            with self.assertRaisesRegex(ValueError, "Task record limit"):
                transfer.retain_circuit_archive(
                    self.store, __file__, artifact_lock=self.lock, read_record=MagicMock(),
                )
        self.store._capacity.assert_called_once_with(self.size + transfer.MIB)
        probe.assert_not_called()
        self.store.task.assert_not_called()

    def test_capture_must_match_the_independently_checked_stream(self):
        self.command["stdout"]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "checksums differ"):
            self.cold_run()
        self.assertEqual([entry.args[0] for entry in self.task.record.call_args_list], ["archive-source.json"])
        self.assertEqual(self.task._resource_fds, [])

    def file_check(self, *, reported_sha=None, exit_code=0):
        archive = MagicMock()
        archive.__str__.return_value = "retained-archive"
        self.task.store = self.store
        self.task.scratch = Path("managed-scratch")
        report = json.dumps({**self.archive, "source": "LOCAL_FILE",
                             "sha256": reported_sha or self.archive["sha256"]}).encode()
        report_pin = {"bytes": len(report), "sha256": hashlib.sha256(report).hexdigest()}
        command = {**self.command, "actual_exit": exit_code, "stdout": report_pin}
        self.task.run.side_effect = None
        self.task.run.return_value = command
        self.store.object.side_effect = lambda digest, size: (
            SimpleNamespace(read_bytes=lambda: report) if (digest, size) == (report_pin["sha256"], len(report))
            else archive if (digest, size) == (self.archive["sha256"], self.size)
            else self.fail("Unexpected retained object lookup")
        )
        return archive

    def owner_records(self, state="CLOSED"):
        return MagicMock(side_effect=[
            {"created_by": "2" * 32}, {"state": state, "object_refs": [self.archive["sha256"]]},
        ])

    def test_checks_and_stages_a_retained_file_inside_the_proof_task(self):
        archive = self.file_check()
        result = transfer.verify_retained_circuit_archive(
            self.task, __file__, self.archive["sha256"], read_record=self.owner_records(),
        )
        self.assertEqual(result["outcome"], "VERIFIED_CAS_FILE")
        self.assertEqual(result["archive"], self.archive)
        args, options = self.task.run.call_args
        self.assertEqual(args[0][-2:], ["--verify-file", "retained-archive"])
        self.assertLessEqual(options["stdout_limit"], 1024)
        self.store.task.assert_not_called()

        with patch.object(stage, "unpack_verified_archive", return_value={}) as unpack:
            self.assertEqual(stage.stage_release_circuits(self.task, result, 4096),
                             self.task.scratch / "sp1-circuits/plonk")
            unpack.assert_called_once()
            self.assertEqual(unpack.call_args.args[:2], (archive, self.archive))
            self.assertEqual(unpack.call_args.args[-1], 4096)
        receipt = self.task.record.call_args.args[1]
        self.assertEqual(receipt["file_verification_task_id"], self.task.directory.name)
        self.assertNotIn("transport_task_id", receipt)
        self.task.write.assert_called_once_with("sp1-circuits/plonk/v6.1.0/.complete", b"", disposable=True)
        with self.assertRaisesRegex(ValueError, "current proof task"):
            stage.stage_release_circuits(self.task, {**result, "task_id": "other-task"}, 4096)

    def test_refuses_a_file_check_with_mismatched_or_incomplete_evidence(self):
        self.file_check(reported_sha="b" * 64)
        with self.assertRaisesRegex(ValueError, "differs from the retained archive"):
            transfer.verify_retained_circuit_archive(
                self.task, __file__, self.archive["sha256"], read_record=self.owner_records(),
            )
        self.file_check(exit_code=1)
        with self.assertRaisesRegex(ValueError, "did not complete"):
            transfer.verify_retained_circuit_archive(
                self.task, __file__, self.archive["sha256"], read_record=self.owner_records(),
            )
        self.task.record.assert_not_called()

    def test_retained_archive_owner_must_be_reconciled_before_running_the_check(self):
        self.file_check()
        for state, scratch_present in [("OPEN", False), ("CLOSED", True)]:
            with self.subTest(state=state), patch.object(Path, "exists", return_value=scratch_present):
                with self.assertRaisesRegex(ValueError, "needs reconciliation"):
                    transfer.verify_retained_circuit_archive(
                        self.task, __file__, self.archive["sha256"], read_record=self.owner_records(state),
                    )
        self.store.object.assert_not_called()
        self.task.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
