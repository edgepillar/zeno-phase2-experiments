import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import go_build as build


class GoBuildRecordTests(unittest.TestCase):
    def setUp(self):
        self.sources = build.source_pins(Path(__file__).parent)
        self.binary = {"bytes": 1234, "sha256": "01" * 32}
        self.record = {
            "modfile": "sp1.mod", "tag": build.PROOF_TAG, "sources": self.sources,
            "modules": build.PROFILES["sp1.mod"], "binary": self.binary,
            "build_info": {
                "Path": build.MODULE + ".test", "Main": {"Path": build.MODULE},
                "GoVersion": build.GO_VERSION,
                "Settings": [{"Key": key, "Value": value} for key, value in
                             {"CGO_ENABLED": "0", **build.native_target()}.items()],
            },
        }

    def test_reads_effective_modules_from_concatenated_json(self):
        upstream = {"Path": build.GNARK, "Version": "v0.14.0"}
        fork = {"Path": "github.com/p4u/gnark", "Version": "v0.0.0-20251217225531-cd7874155e26"}
        crypto = {"Path": build.CRYPTO, "Version": "v0.19.3-0.20251115174214-022ec58e8c19"}
        rows = [dict(upstream, Replace=fork), crypto]
        output = "\n".join(json.dumps(row, indent=2) for row in rows)
        self.assertEqual(build.resolved_modules(output), build.PROFILES["sp1.mod"])

    def test_build_record_links_modules_and_tag_to_binary_without_embedded_deps(self):
        build.verify_build_record(self.record, "sp1.mod", self.binary, self.sources)
        for changed in (
            {"modules": build.PROFILES["go.mod"]},
            {"binary": {**self.binary, "sha256": "ab" * 32}},
            {"sources": {**self.sources, "sp1.sum": "ab" * 32}},
            {"tag": ""},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "pinned sp1.mod"):
                build.verify_build_record({**self.record, **changed}, "sp1.mod", self.binary, self.sources)
        published = {"actual_exit": 0, "binary": self.binary, "native_proof_sha256": build.PUBLISHED_NATIVE_DIGEST}
        build.verify_build_record({**self.record, "published_proof": published}, "sp1.mod", self.binary, self.sources)
        for changed in ({"binary": {"bytes": 2, "sha256": "ab" * 32}}, {"actual_exit": False}):
            record = {**self.record, "published_proof": {**published, **changed}}
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "Published SP1 fixture receipt"):
                build.verify_build_record(record, "sp1.mod", self.binary, self.sources)

    def test_rejects_unexpected_cgo_setting(self):
        self.record["build_info"]["Settings"][0]["Value"] = "1"
        with self.assertRaisesRegex(ValueError, "test package"):
            build.verify_build_record(self.record, "sp1.mod", self.binary, self.sources)

    def test_rejects_a_different_embedded_build_tag(self):
        self.record["build_info"]["Settings"].append({"Key": "-tags", "Value": "other"})
        with self.assertRaisesRegex(ValueError, "test package"):
            build.verify_build_record(self.record, "sp1.mod", self.binary, self.sources)

    def test_maps_linux_host_architectures_to_native_go_targets(self):
        with patch.object(build.platform, "system", return_value="Linux"):
            for machine, architecture in (("aarch64", "arm64"), ("x86_64", "amd64")):
                with self.subTest(machine=machine), patch.object(build.platform, "machine", return_value=machine):
                    self.assertEqual(build.native_target(), {"GOOS": "linux", "GOARCH": architecture})

    def test_rejects_a_different_embedded_toolchain(self):
        self.record["build_info"]["GoVersion"] = "go1.25.13"
        with self.assertRaisesRegex(ValueError, "pinned toolchain or native target"):
            build.verify_build_record(self.record, "sp1.mod", self.binary, self.sources)

    def test_checks_the_toolchain_host_before_allocating_build_scratch(self):
        target = {"GOOS": "linux", "GOARCH": "arm64"}
        response = json.dumps({"GOVERSION": build.GO_VERSION, "GOHOSTOS": "linux", "GOHOSTARCH": "amd64"})
        with patch.dict(os.environ, {"SPV_TASK_SCRATCH": str(Path(__file__).resolve().parent)}), \
                patch.object(build, "native_target", return_value=target), \
                patch.object(build.subprocess, "check_output", return_value=response) as inspect, \
                patch.object(build.tempfile, "TemporaryDirectory") as scratch:
            with self.assertRaisesRegex(ValueError, "Go tool differs"):
                build.build(__file__, "sp1.mod")
        scratch.assert_not_called()
        inspect.assert_called_once()
        self.assertEqual(inspect.call_args.args[0][1:], ["env", "-json", "GOVERSION", "GOHOSTOS", "GOHOSTARCH"])
        self.assertEqual({key: inspect.call_args.kwargs["env"][key] for key in target}, target)

    def test_published_fixture_requires_the_named_test_and_native_proof_digest(self):
        module = Path(__file__).resolve().parent
        test_output = (
            b"=== RUN   TestPublishedProof\n"
            b"    verifier_test.go:105: verified five public inputs, 964 wrapped bytes and native SHA-256 "
            b"ac9dcdbb31f49b1c25720339961ea0ff70548cd3bb9753a482f95a87e4ae0849\n"
            b"--- PASS: TestPublishedProof (0.00s)\nPASS\n"
        )
        with patch.object(build.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=test_output)) as run, \
                patch.object(build.sys, "stderr"):
            report = build.check_published_proof(module / "verifier.test", module, {}, "fixture.json", "wrap-key.bin")
        args, options = run.call_args
        self.assertIn("-test.run=^TestPublishedProof$", args[0])
        self.assertEqual(options["env"]["SP1_PLONK_FIXTURE"], "fixture.json")
        self.assertEqual(options["env"]["SP1_PLONK_KEY"], "wrap-key.bin")
        self.assertEqual(report["actual_exit"], 0)
        self.assertEqual(report["stdout"], {"bytes": len(test_output), "sha256": hashlib.sha256(test_output).hexdigest()})

        for exit_code, output in [(0, b"PASS\n"), (1, test_output), (0, test_output.replace(b"ac9d", b"ffff"))]:
            with self.subTest(exit_code=exit_code), patch.object(
                build.subprocess, "run", return_value=SimpleNamespace(returncode=exit_code, stdout=output),
            ), patch.object(build.sys, "stderr"):
                with self.assertRaisesRegex(ValueError, "Published SP1 fixture check did not pass"):
                    build.check_published_proof(module / "verifier.test", module, {}, "fixture.json", "wrap-key.bin")
        timeout = build.subprocess.TimeoutExpired("verifier.test", 20, output=b"test started\n")
        with patch.object(build.subprocess, "run", side_effect=timeout), patch.object(build.sys, "stderr") as stderr:
            with self.assertRaisesRegex(ValueError, "Published SP1 fixture check timed out"):
                build.check_published_proof(module / "verifier.test", module, {}, "fixture.json", "wrap-key.bin")
            stderr.buffer.write.assert_called_once_with(b"test started\n")


if __name__ == "__main__":
    unittest.main()
