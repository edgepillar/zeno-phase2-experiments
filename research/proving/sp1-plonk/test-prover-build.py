from contextlib import redirect_stderr
import hashlib
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import prover_build as build


class MemoryExecutable(BytesIO):
    def fileno(self):
        return 7


class ProverBuildTests(unittest.TestCase):
    def setUp(self):
        self.sdk = Path("/fixture/sdk")
        self.binary = Path("/fixture/target/release/examples") / build.EXAMPLE
        self.artifact = {
            "reason": "compiler-artifact", "executable": str(self.binary),
            "target": {"name": build.EXAMPLE, "kind": ["example"], "src_path": str(self.sdk / build.OVERLAY)},
            "profile": {"opt_level": "3", "debug_assertions": False, "test": False},
            "features": ["native-gnark"],
        }

    def report(self, artifact, success=True):
        return (json.dumps(artifact) + "\n" + json.dumps({"reason": "build-finished", "success": success}) + "\n").encode()

    def test_requires_a_successful_native_release_example(self):
        build.checked_report(self.report(self.artifact), self.sdk, self.binary)
        with_default = {**self.artifact, "features": ["default", "native-gnark"]}
        build.checked_report(self.report(with_default), self.sdk, self.binary)
        with self.assertRaisesRegex(ValueError, "completed successful"):
            build.checked_report(self.report(self.artifact, success=False), self.sdk, self.binary)
        for artifact in (
            {**self.artifact, "features": ["cuda", "native-gnark"]},
            {**self.artifact, "profile": {**self.artifact["profile"], "debug_assertions": True}},
            {**self.artifact, "executable": str(self.binary.with_name("another-example"))},
        ):
            with self.subTest(artifact=artifact), self.assertRaisesRegex(ValueError, "pinned native-gnark release example"):
                build.checked_report(self.report(artifact), self.sdk, self.binary)

    def test_reads_native_targets_from_64_bit_executable_headers(self):
        for os_name, architecture, header in (
            ("linux", "amd64", b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\0"),
            ("linux", "arm64", b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\0"),
            ("darwin", "arm64", b"\xcf\xfa\xed\xfe\x0c\0\0\x01" + bytes(12)),
        ):
            with self.subTest(os=os_name, architecture=architecture):
                self.assertEqual(build.binary_target(header), {"GOOS": os_name, "GOARCH": architecture})
        with self.assertRaisesRegex(ValueError, "64-bit ELF or Mach-O"):
            build.binary_target(b"incomplete output")

    def test_source_locks_use_complete_sha256_digests(self):
        for name, digest in build.LOCK_PINS.items():
            with self.subTest(name=name):
                self.assertRegex(digest, r"\A[0-9a-f]{64}\Z")

    def test_record_binds_runtime_and_lock_pins_to_the_artifact(self):
        target = {"GOOS": "linux", "GOARCH": "arm64"}
        binary = {"bytes": 4096, "sha256": "ab" * 32}
        record = {
            "configuration": "native-gnark", "sdk_commit": build.SDK_COMMIT, "example_sha256": build.example_sha256(),
            "locks": build.LOCK_PINS, "target": target, "go_version": build.GO_VERSION,
            "rustc": {"host": "aarch64-unknown-linux-gnu", "release": "1.91.1"},
            "cargo_report": {"bytes": 100, "sha256": "cd" * 32}, "binary": binary,
        }
        with patch.object(build, "native_target", return_value=target):
            build.verify_build_record(record, binary)
            with self.assertRaisesRegex(ValueError, "pinned native release"):
                build.verify_build_record({**record, "locks": {}}, binary)
            with self.assertRaisesRegex(ValueError, "supported native target"):
                build.verify_build_record({**record, "rustc": {**record["rustc"], "host": "x86_64-unknown-linux-gnu"}}, binary)
        with patch.object(build, "native_target", return_value={"GOOS": "darwin", "GOARCH": "arm64"}):
            build.verify_build_record(record, binary, target=target)
            with self.assertRaisesRegex(ValueError, "pinned native release"):
                build.verify_build_record(record, binary)

    def test_captures_only_the_selected_binary_and_sanitized_metadata(self):
        report = self.report(self.artifact)
        binary = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\0" + b"fixture data"
        stdout, stderr = BytesIO(), StringIO()
        target = {"GOOS": "linux", "GOARCH": "arm64"}
        go = json.dumps({"GOVERSION": build.GO_VERSION, "GOHOSTOS": "linux", "GOHOSTARCH": "arm64"})
        rustc = "rustc 1.91.1\nhost: aarch64-unknown-linux-gnu\nrelease: 1.91.1\n"
        with patch.dict(os.environ, {"SPV_TASK_SCRATCH": "/fixture/task"}), \
                patch.object(Path, "resolve", autospec=True, side_effect=lambda path, **_: path), \
                patch.object(build, "check_sources") as source, \
                patch.object(build, "regular_input", side_effect=[BytesIO(report), MemoryExecutable(binary)]), \
                patch.object(build, "native_target", return_value=target), \
                patch.object(build.subprocess, "check_output", side_effect=[go, rustc]), \
                patch.object(build.os, "fstat", return_value=SimpleNamespace(st_size=len(binary), st_mtime_ns=123)), \
                patch.object(build.sys, "stdout", SimpleNamespace(buffer=stdout)), redirect_stderr(stderr):
            build.capture(self.sdk, self.binary.parents[2], "/fixture/report.json", "/fixture/rustc", "/fixture/go")
            receipt = json.loads(stderr.getvalue().removeprefix(build.RECEIPT_PREFIX))
            build.verify_build_record(receipt, {"bytes": len(binary), "sha256": hashlib.sha256(binary).hexdigest()})
        source.assert_called_once_with(self.sdk)
        self.assertEqual(stdout.getvalue(), binary)
        self.assertNotIn("/fixture/", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
