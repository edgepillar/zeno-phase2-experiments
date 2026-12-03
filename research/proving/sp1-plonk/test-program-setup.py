from contextlib import nullcontext, redirect_stdout
import hashlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import program_setup as setup
from proof_run import ELF as ARCHIVED_ELF


def pin(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def archive_bytes(*members):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name, data in members:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, BytesIO(data))
    return output.getvalue()


def receipt(data, exit_code=0):
    return {"state": "COMPLETE", "actual_exit": exit_code, "output_complete": True, "stdout": pin(data)}


class ProgramSetupTests(unittest.TestCase):
    def test_selects_the_host_asset(self):
        for system, machine, expected in (
            ("Linux", "x86_64", "linux_amd64"), ("Linux", "aarch64", "linux_arm64"),
            ("Darwin", "arm64", "darwin_arm64"),
        ):
            asset = setup.release_asset(system, machine)
            self.assertEqual(asset["platform"], expected)
            self.assertTrue(asset["url"].endswith(f"_{expected}.tar.gz"))
            self.assertEqual(len(asset["sha256"]), 64)
        with self.assertRaisesRegex(ValueError, "No pinned SP1 CLI"):
            setup.release_asset("Linux", "riscv64")

    def test_extracts_exactly_the_pinned_cli_member(self):
        self.assertEqual(setup.decode_cli_archive(BytesIO(archive_bytes(("cargo-prove", b"fixture")))), b"fixture")
        extra = archive_bytes(("cargo-prove", b"fixture"), ("extra", b"other"))
        with self.assertRaisesRegex(ValueError, "Unexpected SP1 CLI archive contents"):
            setup.decode_cli_archive(BytesIO(extra))

    def test_requires_complete_output_and_one_canonical_key(self):
        key = f"{setup.SCALAR_MODULUS - 1:064x}"
        stdout = f"Verification Key Hash:\n0x{key}\n".encode()
        self.assertEqual(setup.setup_from_stdout(receipt(stdout), stdout)["programVKey"], key)
        with self.assertRaisesRegex(ValueError, "captured output is incomplete"):
            setup.setup_from_stdout(receipt(stdout, 1), stdout)
        invalid = f"Verification Key Hash:\n0x{setup.SCALAR_MODULUS:064x}\n".encode()
        with self.assertRaisesRegex(ValueError, "one canonical program key"):
            setup.setup_from_stdout(receipt(invalid), invalid)

    def test_runner_receipt_preserves_binding_and_omits_local_execution_details(self):
        from proof_run import setup_program_key

        stdout = b"Verification Key Hash:\n0x" + b"0" * 63 + b"9\n"
        command = {**receipt(stdout), "argv": ["/private/work/cargo-prove"], "workdir": "/private/work"}
        asset = setup.release_asset("Linux", "aarch64")
        result = {
            "elf": ARCHIVED_ELF.copy(), "platform": asset["platform"], "release_asset": asset,
            "setup_engine": "light", "executable": pin(b"cli"),
            "status": "COMPLETE", "command": command, "setup": setup.setup_from_stdout(command, stdout),
            "release_transport": {"local_record": "/private/transfer.json"},
        }

        handoff = setup.runner_setup_receipt(result, stdout)
        self.assertEqual(handoff["record_type"], "SP1_SETUP_HANDOFF_V1")
        self.assertEqual(handoff["command"], receipt(stdout))
        self.assertNotIn("/private/", str(handoff))
        self.assertEqual(setup_program_key(handoff), "0" * 63 + "9")
        self.assertEqual(setup.runner_setup_receipt(handoff, stdout), handoff)

        for changes, raw, message in (
            ({"status": "UNKNOWN"}, stdout, "completed light"),
            ({"command": receipt(stdout, 1)}, stdout, "incomplete"),
            ({"command": {**receipt(stdout), "actual_exit": False}}, stdout, "integer exit status"),
            ({"elf": {**ARCHIVED_ELF, "sha256": "ab" * 32}}, stdout, "pinned guest"),
            ({"release_asset": setup.release_asset("Linux", "amd64")}, stdout, "pinned release asset"),
            ({"executable": {"bytes": 3, "sha256": "/private/cli"}}, stdout, "executable fingerprint"),
            ({"setup": {**result["setup"], "programVKey": "0" * 63 + "8"}}, stdout, "differs from the captured"),
            ({}, stdout[:-2] + b"8\n", "incomplete"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                setup.runner_setup_receipt({**result, **changes}, raw)

    def test_portable_capture_checks_linux_inputs_before_emitting_existing_receipt(self):
        from proof_run import setup_program_key

        binary = b"portable CLI fixture"
        archive = archive_bytes(("cargo-prove", binary))
        stdout = setup.SETUP_KEY_PREFIX + b"0" * 63 + b"9\n"
        capture = {
            "setup_engine": "light", "elf": ARCHIVED_ELF.copy(), "executable": pin(binary),
            "command": {**receipt(stdout), "workdir": "/private/work"},
        }
        platform_name, asset_id, _, _ = setup.RELEASE_ASSETS["Linux", "amd64"]
        archive_pin = pin(archive)
        asset_entry = (platform_name, asset_id, archive_pin["bytes"], archive_pin["sha256"])
        with (
            patch.dict(setup.RELEASE_ASSETS, {("Linux", "amd64"): asset_entry}),
            patch.object(setup, "checked_file") as verify_guest,
            patch.object(setup, "read_regular", return_value=archive) as read_archive,
        ):
            handoff = setup.receipt_from_runner_capture("amd64", "cli.tgz", "guest.elf", capture, stdout)
            verify_guest.assert_called_once_with("guest.elf", ARCHIVED_ELF)
            read_archive.assert_called_once_with("cli.tgz", len(archive), exact=True)
            self.assertEqual(handoff["release_asset"], setup.release_asset("Linux", "amd64"))
            self.assertEqual(handoff["executable"], pin(binary))
            self.assertEqual(handoff["command"], receipt(stdout))
            self.assertEqual(setup_program_key(handoff), "0" * 63 + "9")
            self.assertEqual(setup.runner_setup_receipt(handoff, stdout), handoff)

            for changes, output, message in (
                ({"setup_engine": "mock"}, stdout, "light setup capture"),
                ({"elf": pin(b"other guest")}, stdout, "pinned guest"),
                ({"executable": pin(b"other CLI")}, stdout, "executable differs"),
                ({"command": receipt(stdout, 1)}, stdout, "incomplete"),
                ({"command": {**receipt(stdout), "actual_exit": False}}, stdout, "integer exit status"),
                ({}, stdout[:-2] + b"8\n", "incomplete"),
            ):
                with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                    setup.receipt_from_runner_capture("amd64", "cli.tgz", "guest.elf", {**capture, **changes}, output)

            read_archive.return_value = archive[:-1] + bytes([archive[-1] ^ 1])
            with self.assertRaisesRegex(ValueError, "archive differs"):
                setup.receipt_from_runner_capture("amd64", "cli.tgz", "guest.elf", capture, stdout)
            with self.assertRaisesRegex(ValueError, "No pinned SP1 CLI"):
                setup.receipt_from_runner_capture("riscv64", "cli.tgz", "guest.elf", capture, stdout)

    def test_receiver_checks_the_cli_in_the_selected_release_archive(self):
        binary = b"receiver CLI fixture"
        archive = archive_bytes(("cargo-prove", binary))
        stdout = setup.SETUP_KEY_PREFIX + b"0" * 63 + b"9\n"
        command = receipt(stdout)
        platform_name, asset_id, _, _ = setup.RELEASE_ASSETS["Linux", "arm64"]
        archive_pin = pin(archive)
        asset_entry = (platform_name, asset_id, archive_pin["bytes"], archive_pin["sha256"])
        with (patch.dict(setup.RELEASE_ASSETS, {("Linux", "arm64"): asset_entry}),
              patch.object(setup, "read_regular", return_value=archive) as read):
            asset = setup.release_asset("Linux", "arm64")
            runner = {
                "elf": ARCHIVED_ELF, "platform": asset["platform"], "release_asset": asset,
                "setup_engine": "light", "executable": pin(binary), "status": "COMPLETE",
                "command": command, "setup": setup.setup_from_stdout(command, stdout),
                "checked_cli_archive": {"bytes": 1, "sha256": "11" * 32},
            }
            unchecked = setup.runner_setup_receipt(runner, stdout)
            self.assertNotIn("checked_cli_archive", unchecked)
            read.assert_not_called()
            checked = setup.runner_setup_receipt(runner, stdout, cli_archive="local-release.tgz")
            self.assertEqual(checked, {**unchecked, "checked_cli_archive": archive_pin})
            read.assert_called_once_with("local-release.tgz", len(archive), exact=True)
            with self.assertRaisesRegex(ValueError, "executable differs from the pinned CLI archive"):
                setup.runner_setup_receipt({**runner, "executable": pin(b"other CLI")}, stdout, cli_archive="local-release.tgz")
            read.return_value = archive[:-1] + bytes([archive[-1] ^ 1])
            with self.assertRaisesRegex(ValueError, "archive differs from the pinned release"):
                setup.runner_setup_receipt(runner, stdout, cli_archive="local-release.tgz")

    def test_capture_receipt_cli_bounds_supervisor_record_and_stdout(self):
        args = ["program_setup.py", "--capture-receipt", "arm64", "cli.tgz", "guest.elf", "capture.json", "setup.out"]
        stdout = b"fixture stdout"
        output = StringIO()
        with (
            patch.object(setup.sys, "argv", args),
            patch.object(setup, "read_regular", side_effect=[b'{"setup_engine":"light"}', stdout]) as read_input,
            patch.object(setup, "receipt_from_runner_capture", return_value={"status": "COMPLETE"}) as export,
            redirect_stdout(output),
        ):
            setup.main()
        self.assertEqual([call.args for call in read_input.call_args_list], [
            ("capture.json", setup.MAX_SETUP_RECEIPT_BYTES), ("setup.out", setup.SETUP_LOG_BYTES),
        ])
        export.assert_called_once_with(
            "arm64", "cli.tgz", "guest.elf", {"setup_engine": "light"}, stdout, guest_profile="archived",
        )
        self.assertEqual(json.loads(output.getvalue()), {"status": "COMPLETE"})

    def run_fixture(self, *, cached, transfer_exit=0):
        binary = b"portable CLI fixture"
        archive = archive_bytes(("cargo-prove", binary))
        asset = {**setup.release_asset("Linux", "aarch64"), **pin(archive)}
        stdout = ("Verification Key Hash:\n0x" + "0" * 63 + "9\n").encode()
        task = MagicMock()
        task._resource_fds = []
        task.scratch = Path("scratch")
        task.store.policy = SimpleNamespace(min_free_bytes=10 << 30)
        local = task.store.root.__truediv__.return_value.__truediv__.return_value
        local.exists.return_value = cached
        local.is_symlink.return_value = False
        task.store.locked.side_effect = nullcontext
        task.write.return_value.__str__.return_value = str(task.scratch / "cargo-prove")
        objects = {asset["sha256"]: archive, pin(stdout)["sha256"]: stdout}

        def object_file(digest, size):
            data = objects[digest]
            self.assertEqual(pin(data), {"sha256": digest, "bytes": size})
            return SimpleNamespace(open=lambda mode: BytesIO(data), read_bytes=lambda: data)

        task.store.object.side_effect = object_file
        steps = []

        def run(argv, **kwargs):
            steps.append((argv, kwargs))
            if argv[0] == "/usr/bin/curl":
                self.assertEqual(task._resource_fds, [9])
                return receipt(archive, transfer_exit)
            self.assertEqual(task._resource_fds, [])
            return receipt(stdout)

        task.run.side_effect = run
        lock = MagicMock(return_value=nullcontext(SimpleNamespace(fd=9)))
        elf = Path("input/guest.elf")
        with patch.object(setup, "release_asset", return_value=asset), \
                patch.object(setup, "checked_file", return_value=elf):
            if transfer_exit:
                with self.assertRaisesRegex(ValueError, "release transfer did not complete"):
                    setup.run_program_setup(task, elf, artifact_lock=lock)
                self.assertEqual(len(steps), 1)
                task.write.assert_not_called()
                return
            result = setup.run_program_setup(task, elf, artifact_lock=lock)

        lock.assert_called_once()
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(result["executable"], pin(binary))
        self.assertEqual(result["setup"]["programVKey"], "0" * 63 + "9")
        task.write.assert_called_once_with("cargo-prove", binary, disposable=True)
        task.write.return_value.chmod.assert_called_once_with(0o700)
        self.assertEqual([entry.args[0] for entry in task.record.call_args_list], ["setup-inputs.json", "setup-result.json"])
        argv, options = steps[-1]
        self.assertIn("SP1_PROVER=light", argv)
        self.assertEqual(argv[-4:], ["prove", "vkey", "--elf", "input/guest.elf"])
        self.assertEqual(options["stdout_limit"], setup.SETUP_LOG_BYTES)
        if cached:
            self.assertEqual(len(steps), 1)
            self.assertIsNone(result["release_transport"])
        else:
            self.assertEqual(len(steps), 2)
            argv, options = steps[0]
            self.assertEqual(argv[-1], asset["url"])
            self.assertEqual(options["expected_stdout_sha"], asset["sha256"])
            self.assertEqual(options["expected_stdout_bytes"], asset["bytes"])
            self.assertEqual(options["stdout_limit"], asset["bytes"])

    def test_linux_setup_captures_pinned_transport(self):
        self.run_fixture(cached=False)

    def test_cache_hit_preserves_transport_status(self):
        self.run_fixture(cached=True)

    def test_failed_transport_stops_before_installation(self):
        self.run_fixture(cached=False, transfer_exit=1)


if __name__ == "__main__":
    unittest.main()
