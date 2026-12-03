from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import verify_tail_handoff as handoff
import bind_replay
import check_contributed_tail
from circuit_stage import RELEASE_ARCHIVE, SDK_COMMIT
from go_build import GO_VERSION, PROFILES
from program_setup import SDK_TAG, release_asset
from prover_build import LOCK_PINS


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class TailHandoffTests(unittest.TestCase):
    def setUp(self):
        archives = {
            "amd64": "a21ae5633a269bcd7e90cf767e48225633795e99d831742cbf3397064fee7712",
            "arm64": "9bf234ea70ffec9347fdf6b22ce4add51717d3386a38a441e8c8743fceb5eaee",
        }
        self.manifest = {
            "circuit_archive": RELEASE_ARCHIVE.copy(),
            "go_configurations": deepcopy(PROFILES),
            "linux_targets": {
                arch: {
                    "go": {"archive": f"{GO_VERSION}.linux-{arch}.tar.gz", "sha256": sha256},
                    "sp1_setup_cli": release_asset("Linux", arch),
                }
                for arch, sha256 in archives.items()
            },
            "source_references": {
                "sp1": {
                    "repository": "succinctlabs/sp1", "revision": SDK_COMMIT,
                    "version": SDK_TAG, "locks": LOCK_PINS.copy(),
                },
            },
            "scope": "SYNTHETIC_TAIL_SP1_NATIVE_REPRODUCTION",
            "range": {"name": "shortened-tail", "start": "3", "end": "4", "batchId": "13"},
            "source_files": {
                "repository": "Zeno-L2/zeno-docs",
                "directory": "research/proving/sp1-plonk",
                "revision": "12" * 20,
                "files": {name: {"bytes": 1, "sha256": "34" * 32} for name in handoff.SOURCE_FILES},
            },
            "inputs": {name: {"bytes": size, "sha256": "56" * 32}
                       for name, size in handoff.INPUT_SIZES.items()},
        }
        self.manifest["inputs"]["guest.elf"] = handoff.ELF.copy()
        self.manifest["inputs"]["plonk_vk.bin"]["sha256"] = handoff.KEY_SHA256
        self.manifest["inputs"]["plonk_vk.bin"]["source"] = "https://example.invalid/fixture"
        for name, sha256 in handoff.DRAFT_SHA256["13"].items():
            self.manifest["inputs"][name]["sha256"] = sha256

    def read(self, **kwargs):
        raw = json.dumps(self.manifest).encode()
        return handoff.handoff_pins(raw, digest(raw), **kwargs)

    def test_contributed_check_binds_exact_draft_bytes_and_the_pinned_git_source(self):
        artifacts = {"witness": b"draft witness", "draft": b"draft public", "release_key": b"release key"}
        manifest = b"handoff manifest"
        revision = "12" * 20
        source_pins = self.manifest["source_files"]["files"]
        expected_pins = {
            name: {"bytes": len(data), "sha256": digest(data)}
            for name, data in zip(("shortened-tail.draft.witness", "shortened-tail.draft.public", "plonk_vk.bin"),
                                  artifacts.values())
        }
        with (patch.object(check_contributed_tail, "handoff_pins",
                           return_value=(revision, source_pins, expected_pins)) as read_pins,
              patch.object(check_contributed_tail, "check_git_source") as check_source):
            result, sources = check_contributed_tail.check_runner_handoff(
                manifest, digest(manifest), "checkout", "1", **artifacts,
            )
            read_pins.assert_called_once_with(manifest, digest(manifest), batch_id="1")
            check_source.assert_called_once_with("checkout", revision, source_pins, snapshot_revision=None)
            self.assertEqual(sources, source_pins)
            self.assertEqual(result, {"manifest_sha256": digest(manifest), "source_revision": revision,
                                      "source_files_checked": len(source_pins)})
            check_source.reset_mock()
            snapshot = "56" * 20
            mirrored, mirrored_sources = check_contributed_tail.check_runner_handoff(
                manifest, digest(manifest), "checkout", "1", **artifacts, snapshot_revision=snapshot,
            )
            check_source.assert_called_once_with("checkout", revision, source_pins, snapshot_revision=snapshot)
            self.assertEqual((mirrored, mirrored_sources), ({**result, "snapshot_revision": snapshot}, source_pins))
            check_source.reset_mock()
            for field, data in artifacts.items():
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "differs from its handoff pin"):
                    check_contributed_tail.check_runner_handoff(
                        manifest, digest(manifest), "checkout", "1", **{**artifacts, field: b"x" * len(data)},
                    )
            check_source.assert_not_called()

    def test_contributed_cli_carries_the_checked_handoff_source_to_go_reports(self):
        role_args = [
            argument
            for role in ("upstream", "sp1-fork")
            for argument in ("--go-report", role, "go-record", "go-build-log", "go-test-log")
        ]
        snapshot = "56" * 20
        argv = [
            "check_contributed_tail.py", "witness", "draft", "setup", "proof", "public", "key",
            "--proof-sha256", "proof-sha", "--public-sha256", "public-sha",
            "--runner-handoff", "manifest", "manifest-sha", "checkout",
            "--snapshot-revision", snapshot, "--batch-id", "1", *role_args,
        ]
        handoff_report = {"manifest_sha256": "manifest-sha", "source_revision": "12" * 20,
                          "source_files_checked": 19, "snapshot_revision": snapshot}
        sources = self.manifest["source_files"]["files"]
        with (patch.object(sys, "argv", argv),
              patch.object(check_contributed_tail, "read_regular", return_value=b"{}"),
              patch.object(check_contributed_tail, "check_runner_handoff", return_value=(handoff_report, sources)) as check_handoff,
              patch.object(check_contributed_tail, "check_contributed_fixture",
                           return_value={"proof_verification": "NOT_RUN"}),
              patch.object(check_contributed_tail, "check_runner_go_reports", return_value={}) as check_go,
              patch("builtins.print") as printed):
            check_contributed_tail.main()
        self.assertEqual(check_handoff.call_args.kwargs["snapshot_revision"], snapshot)
        self.assertEqual(check_go.call_args.kwargs["handoff_sources"], sources)
        self.assertEqual(json.loads(printed.call_args.args[0]), {
            "proof_verification": "NOT_RUN", "runner_handoff": handoff_report, "runner_go_reports": {},
        })

    def test_contributed_snapshot_requires_a_handoff_before_reading_files(self):
        argv = [
            "check_contributed_tail.py", "witness", "draft", "setup", "proof", "public", "key",
            "--proof-sha256", "proof-sha", "--public-sha256", "public-sha", "--snapshot-revision", "56" * 20,
        ]
        with (patch.object(sys, "argv", argv), patch.object(sys, "stderr", StringIO()) as errors,
              patch.object(check_contributed_tail, "read_regular") as read,
              self.assertRaises(SystemExit) as result):
            check_contributed_tail.main()
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--snapshot-revision requires --runner-handoff", errors.getvalue())
        read.assert_not_called()

    def failure_report(self, **updates):
        return {
            "schema": handoff.FAILURE_REPORT_SCHEMA, "manifest_sha256": digest(json.dumps(self.manifest).encode()),
            "architecture": "amd64", "completed_steps": ["toolchain_setup", "circuit_install", "program_setup"],
            "failed_step": "prove", "actual_exit": -9, "output_complete": False, **updates,
        }

    def test_preserves_an_interrupted_prover_exit_and_checks_its_partial_log(self):
        stderr = b"partial proving output\n"
        report = self.failure_report(stderr={"bytes": len(stderr), "sha256": digest(stderr)})
        raw = json.dumps(report).encode()
        result = handoff.check_runner_failure(raw, report["manifest_sha256"], stderr)
        self.assertEqual(result["status"], "RUNNER_REPORTED_FAILURE")
        self.assertEqual(result["last_completed_step"], "program_setup")
        self.assertEqual(result["actual_exit"], -9)
        self.assertFalse(result["output_complete"])
        self.assertEqual(result["stderr"], {"status": "CAPTURE_MATCH", "bytes": len(stderr), "sha256": digest(stderr)})
        self.assertEqual(result["proof_verification"], "NOT_RUN")
        self.assertNotIn("partial proving", json.dumps(result))
        self.assertEqual(handoff.check_runner_failure(raw, report["manifest_sha256"])["stderr"]["status"], "REPORTED_PIN")
        with self.assertRaisesRegex(ValueError, "stderr differs"):
            handoff.check_runner_failure(raw, report["manifest_sha256"], b"other capture")

    def test_preserves_an_unknown_exit_and_binds_both_captures_without_echoing_logs(self):
        stdout = b"partial proof progress\n"
        stdout_pin = {"bytes": len(stdout), "sha256": digest(stdout)}
        stderr_pin = {"bytes": 0, "sha256": digest(b"")}
        report = self.failure_report(actual_exit=None, output_complete=None, stdout=stdout_pin, stderr=stderr_pin)
        raw = json.dumps(report).encode()
        result = handoff.check_runner_failure(raw, report["manifest_sha256"], b"", stdout=stdout)
        self.assertEqual(result["status"], "RUNNER_REPORTED_UNKNOWN_EXIT")
        self.assertIsNone(result["actual_exit"])
        self.assertIsNone(result["output_complete"])
        self.assertEqual(result["stdout"], {"status": "CAPTURE_MATCH", **stdout_pin})
        self.assertEqual(result["stderr"], {"status": "CAPTURE_MATCH", **stderr_pin})
        self.assertEqual(result["proof_verification"], "NOT_RUN")
        self.assertNotIn(stdout.decode().strip(), json.dumps(result))
        with self.assertRaisesRegex(ValueError, "stdout differs"):
            handoff.check_runner_failure(raw, report["manifest_sha256"], stdout=b"different capture\n")
        with self.assertRaisesRegex(ValueError, "stdout differs"):
            handoff.check_runner_failure(json.dumps(self.failure_report()).encode(), report["manifest_sha256"], stdout=stdout)
        with self.assertRaisesRegex(ValueError, "stderr"):
            report["stderr"]["sha256"] = digest(b"not empty")
            handoff.check_runner_failure(json.dumps(report).encode(), report["manifest_sha256"])

    def test_empty_capture_reads_require_an_explicit_opt_in(self):
        class EmptyCapture(BytesIO):
            def fileno(self):
                return 17

        metadata = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1, st_size=0)
        with (patch.object(bind_replay.os, "open", return_value=17),
              patch.object(bind_replay.os, "fdopen", side_effect=lambda *_: EmptyCapture()) as opened,
              patch.object(bind_replay.os, "fstat", return_value=metadata)):
            with self.assertRaisesRegex(ValueError, "bounded regular"):
                bind_replay.read_regular("empty", handoff.LOG_BYTES)
            self.assertEqual(bind_replay.read_regular("empty", handoff.LOG_BYTES, allow_empty=True), b"")
        self.assertEqual(opened.call_count, 2)

    def test_accepts_either_independent_go_check_as_the_last_completed_step(self):
        prerequisites = ["circuit_install", "toolchain_setup", "program_setup", "prove"]
        for done, failed in (("go_upstream", "go_sp1_fork"), ("go_sp1_fork", "go_upstream")):
            report = self.failure_report(completed_steps=[*prerequisites, done], failed_step=failed, actual_exit=1)
            checked = handoff.check_runner_failure(json.dumps(report).encode(), report["manifest_sha256"])
            self.assertEqual(checked["last_completed_step"], done)
            self.assertEqual(checked["failed_step"], failed)
        report = self.failure_report(completed_steps=[], failed_step="toolchain_setup", output_complete=None)
        checked = handoff.check_runner_failure(json.dumps(report).encode(), report["manifest_sha256"])
        self.assertIsNone(checked["last_completed_step"])
        self.assertIsNone(checked["output_complete"])

    def test_preserves_each_benchmark_failure_after_its_own_go_verification(self):
        prereqs = ["toolchain_setup", "circuit_install", "program_setup", "prove"]
        stdout = b"partial benchmark output\n"
        pin = {"bytes": len(stdout), "sha256": digest(stdout)}
        for role, other in (("upstream", "sp1_fork"), ("sp1_fork", "upstream")):
            with self.subTest(role=role):
                failed = f"go_benchmark_{role}"
                other_benchmark = f"go_benchmark_{other}"
                report = self.failure_report(
                    completed_steps=[*prereqs, f"go_{role}", f"go_{other}", other_benchmark],
                    failed_step=failed, stdout=pin,
                )
                checked = handoff.check_runner_failure(
                    json.dumps(report).encode(), report["manifest_sha256"], stdout=stdout,
                )
                self.assertEqual(checked["failed_step"], failed)
                self.assertEqual(checked["last_completed_step"], other_benchmark)
                self.assertEqual(checked["stdout"], {"status": "CAPTURE_MATCH", **pin})
                self.assertEqual(checked["actual_exit"], -9)
                self.assertFalse(checked["output_complete"])
                self.assertEqual(checked["proof_verification"], "NOT_RUN")

                independent = {**report, "completed_steps": [*prereqs, f"go_{role}"]}
                checked = handoff.check_runner_failure(
                    json.dumps(independent).encode(), report["manifest_sha256"], stdout=stdout,
                )
                self.assertEqual(checked["last_completed_step"], f"go_{role}")

                missing_own_verification = {**report, "completed_steps": [*prereqs, f"go_{other}", other_benchmark]}
                with self.assertRaisesRegex(ValueError, "Failed step is inconsistent"):
                    handoff.check_runner_failure(
                        json.dumps(missing_own_verification).encode(), report["manifest_sha256"], stdout=stdout,
                    )

    def test_refuses_inconsistent_failure_receipts(self):
        expected = self.failure_report()["manifest_sha256"]
        for changes, reason in (
            ({"manifest_sha256": "00" * 32}, "pinned Linux handoff"),
            ({"architecture": "riscv64"}, "pinned Linux handoff"),
            ({"completed_steps": ["program_setup", "toolchain_setup", "circuit_install"]}, "order of completed"),
            ({"failed_step": "go_upstream"}, "inconsistent with the completed"),
            ({"actual_exit": 0}, "nonzero reported"),
            ({"actual_exit": True}, "nonzero reported"),
            ({"output_complete": "partial"}, "output completeness"),
            ({"private_path": "/private/runner"}, "report format"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, reason):
                handoff.check_runner_failure(json.dumps(self.failure_report(**changes)).encode(), expected)

    def test_cli_accepts_a_failure_without_prepared_inputs(self):
        manifest = json.dumps(self.manifest).encode()
        stdout = b"partial proof progress\n"
        failure = json.dumps(self.failure_report(stdout={"bytes": len(stdout), "sha256": digest(stdout)})).encode()
        output = StringIO()
        args = ["verify_tail_handoff.py", "manifest.json", digest(manifest), "source", "--git-source",
                "--runner-failure", "failure.json", "--failure-stdout", "run.stdout"]
        with (patch.object(sys, "argv", args),
              patch.object(handoff, "read_regular", side_effect=[manifest, failure, stdout]) as read,
              patch.object(handoff, "check_git_source") as source,
              patch.object(handoff, "check_retained_inputs") as inputs, redirect_stdout(output)):
            handoff.main()
        source.assert_called_once()
        inputs.assert_not_called()
        checked = json.loads(output.getvalue())
        self.assertEqual(checked["status"], "RUNNER_REPORTED_FAILURE")
        self.assertEqual(checked["manifest_sha256"], digest(manifest))
        self.assertEqual(checked["source_revision"], self.manifest["source_files"]["revision"])
        self.assertEqual(checked["stderr"], {"status": "NOT_PROVIDED"})
        self.assertEqual(checked["stdout"], {"status": "CAPTURE_MATCH", "bytes": len(stdout), "sha256": digest(stdout)})
        read.assert_called_with("run.stdout", handoff.LOG_BYTES, allow_empty=True)

    def test_describes_verified_sources_and_only_declared_artifact_pins(self):
        self.manifest["range"]["batchId"] = "1"
        for name, sha256 in handoff.DRAFT_SHA256["1"].items():
            self.manifest["inputs"][name]["sha256"] = sha256
        raw = json.dumps(self.manifest).encode()
        output = StringIO()
        args = ["verify_tail_handoff.py", "private-manifest.json", digest(raw), "private-source",
                "--git-source", "--batch-id", "1", "--describe"]
        revision, sources, inputs = self.read(batch_id="1")
        with (patch.object(sys, "argv", args),
              patch.object(handoff, "read_regular", return_value=raw) as read,
              patch.object(handoff, "check_git_source") as check_source,
              patch.object(handoff, "check_directory") as check_files,
              patch.object(handoff, "check_retained_inputs") as check_inputs, redirect_stdout(output)):
            handoff.main()
        read.assert_called_once_with("private-manifest.json", handoff.MAX_MANIFEST_BYTES)
        check_source.assert_called_once_with("private-source", revision, sources, snapshot_revision=None)
        check_files.assert_not_called()
        check_inputs.assert_not_called()
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "HANDOFF_SOURCE_MATCH")
        self.assertEqual(report["manifest"], {"bytes": len(raw), "sha256": digest(raw)})
        self.assertEqual(report["range"], {"name": "shortened-tail", "start": "3", "end": "4", "batchId": "1"})
        self.assertEqual(report["source"], {
            "repository": "Zeno-L2/zeno-docs", "revision": revision, "mode": "GIT_OBJECTS",
            "files": sources, "total_bytes": len(sources),
        })
        self.assertEqual(report["retained_inputs"], {
            "status": "DECLARED_PINS", "files": inputs, "total_bytes": sum(handoff.INPUT_SIZES.values()),
        })
        downloads = report["runner_downloads"]
        self.assertEqual(downloads["status"], "DECLARED_PINS")
        for arch, toolchains in downloads["linux_toolchains"].items():
            setup = release_asset("Linux", arch)
            self.assertEqual(toolchains, {
                f"{GO_VERSION}.linux-{arch}.tar.gz": handoff.GO_LINUX_ARCHIVES[arch],
                Path(setup["url"]).name: {"bytes": setup["bytes"], "sha256": setup["sha256"]},
            })
        self.assertEqual(set(downloads["linux_toolchains"]), {"amd64", "arm64"})
        self.assertEqual(downloads["circuit_archive"], {
            "name": "v6.1.0-plonk.tar.gz", **RELEASE_ARCHIVE,
        })
        self.assertEqual(report["proof_verification"], "NOT_RUN")
        self.assertNotIn("private-", output.getvalue())
        self.assertNotIn("example.invalid", output.getvalue())

    def test_description_verifies_supplied_inputs_and_one_linux_target(self):
        raw = json.dumps(self.manifest).encode()
        revision, sources, inputs = self.read()
        output = StringIO()
        stream = BytesIO()
        args = ["verify_tail_handoff.py", "private-manifest.json", digest(raw), "private-source", "--git-source",
                "--describe", "--retained-inputs", "private-elf", "private-key",
                "--linux-toolchains", "arm64", "private-toolchains"]
        archives = handoff.linux_toolchain_pins("arm64")
        with (patch.object(sys, "argv", args),
              patch.object(sys, "stdin", SimpleNamespace(buffer=stream)),
              patch.object(handoff, "read_regular", return_value=raw),
              patch.object(handoff, "check_git_source") as source,
              patch.object(handoff, "check_retained_inputs") as retained,
              patch.object(handoff, "check_linux_toolchains", return_value=archives) as toolchains,
              redirect_stdout(output)):
            handoff.main()
        source.assert_called_once_with("private-source", revision, sources, snapshot_revision=None)
        retained.assert_called_once_with("private-elf", "private-key", stream, inputs)
        toolchains.assert_called_once_with("private-toolchains", "arm64")
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "HANDOFF_FILES_MATCH")
        self.assertEqual(report["retained_inputs"], {
            "status": "VERIFIED", "mode": "RETAINED_FILES_AND_DRAFT_STREAM",
            "files": inputs, "total_bytes": sum(handoff.INPUT_SIZES.values()),
        })
        self.assertEqual(report["runner_downloads"]["status"], "PARTIALLY_VERIFIED")
        self.assertEqual(report["runner_downloads"]["verified_linux_toolchains"], {"architecture": "arm64", "archives": archives})
        self.assertEqual(set(report["runner_downloads"]["linux_toolchains"]), {"amd64", "arm64"})
        self.assertEqual(report["proof_verification"], "NOT_RUN")
        self.assertNotIn("private-", output.getvalue())

    def test_description_stops_when_a_supplied_artifact_differs(self):
        raw = json.dumps(self.manifest).encode()
        output = StringIO()
        args = ["verify_tail_handoff.py", "manifest.json", digest(raw), "source", "inputs",
                "--describe", "--linux-toolchains", "amd64", "toolchains"]
        with (patch.object(sys, "argv", args), patch.object(handoff, "read_regular", return_value=raw),
              patch.object(handoff, "check_directory") as files,
              patch.object(handoff, "check_linux_toolchains", side_effect=ValueError("Archive digest mismatch")),
              redirect_stdout(output), self.assertRaisesRegex(SystemExit, "Archive digest mismatch")):
            handoff.main()
        self.assertEqual([call.args[0] for call in files.call_args_list], ["source", "inputs"])
        self.assertEqual(output.getvalue(), "")

    def test_description_requires_matching_source(self):
        raw = json.dumps(self.manifest).encode()
        output = StringIO()
        args = ["verify_tail_handoff.py", "manifest.json", digest(raw), "source", "--describe"]
        with (patch.object(sys, "argv", args),
              patch.object(handoff, "read_regular", return_value=raw),
              patch.object(handoff, "check_directory", side_effect=ValueError("Source digest mismatch")),
              redirect_stdout(output), self.assertRaisesRegex(SystemExit, "Source digest mismatch")):
            handoff.main()
        self.assertEqual(output.getvalue(), "")

    def test_selects_pinned_inputs_and_sources_without_using_the_transport_reference(self):
        ref, sources, inputs = self.read()
        self.assertEqual(ref, "12" * 20)
        self.assertEqual(set(sources), handoff.SOURCE_FILES)
        self.assertEqual(inputs["plonk_vk.bin"], {"bytes": handoff.KEY_BYTES, "sha256": handoff.KEY_SHA256})

    def test_accepts_the_runner_source_fork_with_the_same_exact_pins(self):
        upstream = self.read()
        self.manifest["source_files"]["repository"] = "edgepillar/zeno-docs"
        self.assertEqual(self.read(), upstream)
        self.manifest["source_files"]["repository"] = "example/zeno-docs"
        with self.assertRaisesRegex(ValueError, "Invalid handoff source revision"):
            self.read()

    def test_reproduction_keeps_the_prior_source_pins_after_a_runner_repin(self):
        previous = deepcopy(self.manifest)
        self.manifest["source_files"]["revision"] = "ef" * 20
        roles = ("previous_handoff", "build_driver", "fixture_generator",
                 "elf_evidence", "draft_evidence", "native_seed_evidence")
        self.manifest["reproduction"] = {
            "companion_revision": "ab" * 20,
            "files": {role: {"path": role + ".json"} for role in roles},
        }

        def retained_payloads():
            return iter((json.dumps(previous).encode(), *([b"{}"] * 5)))

        with (patch.object(handoff, "checked_git_blobs", return_value=retained_payloads()),
              patch.object(handoff, "check_git_source",
                           side_effect=ValueError("prior source unavailable")) as check):
            with self.assertRaisesRegex(ValueError, "prior source unavailable"):
                handoff.recorded_reproduction(self.manifest, "checkout", {})
            check.assert_called_once_with("checkout", "12" * 20, previous["source_files"]["files"], snapshot_revision=None)

        previous["inputs"]["guest.elf"]["sha256"] = "90" * 32
        with (patch.object(handoff, "checked_git_blobs", return_value=retained_payloads()),
              patch.object(handoff, "check_git_source") as check):
            with self.assertRaisesRegex(ValueError, "differs from the runner input pins"):
                handoff.recorded_reproduction(self.manifest, "checkout", {})
            check.assert_not_called()

    def test_manifest_change_is_refused_even_if_it_is_valid_json(self):
        raw = json.dumps(self.manifest).encode()
        with self.assertRaisesRegex(ValueError, "supplied SHA-256"):
            handoff.handoff_pins(raw + b"\n", digest(raw))

    def test_requires_pinned_runner_configuration_even_with_matching_manifest_digest(self):
        valid = deepcopy(self.manifest)
        for path, message in (
            (("circuit_archive", "crc64nvme"), "pinned circuit archive"),
            (("go_configurations", "sp1.mod", "github.com/consensys/gnark"), "pinned Go configurations"),
            (("source_references", "sp1", "locks", "Cargo.lock"), "pinned SP1 sources"),
            (("linux_targets", "amd64", "go", "sha256"), "pinned Linux runner"),
            (("linux_targets", "arm64", "sp1_setup_cli", "sha256"), "pinned Linux runner"),
        ):
            with self.subTest(path=path):
                self.manifest = deepcopy(valid)
                section = self.manifest
                for field in path[:-1]:
                    section = section[field]
                section[path[-1]] = "changed"
                with self.assertRaisesRegex(ValueError, message):
                    self.read()

    def test_requires_each_file_and_rejects_paths_outside_the_directory(self):
        sources = self.manifest["source_files"]["files"]
        sources["../other"] = sources["proof_run.py"]
        with self.assertRaisesRegex(ValueError, "Invalid handoff file name"):
            self.read()
        del sources["../other"]
        del sources["proof_run.py"]
        with self.assertRaisesRegex(ValueError, "every required file"):
            self.read()

    def test_refuses_elf_or_key_changes_even_with_a_matching_manifest_digest(self):
        self.manifest["inputs"]["plonk_vk.bin"]["sha256"] = "ab" * 32
        with self.assertRaisesRegex(ValueError, "pinned guest, key or replay profile"):
            self.read()

    def test_checkpoint_manifest_requires_batch_1_pins_even_with_a_matching_digest(self):
        self.manifest["range"]["batchId"] = "1"
        with self.assertRaisesRegex(ValueError, "draft digest differs"):
            self.read(batch_id="1")
        for name, sha256 in handoff.DRAFT_SHA256["1"].items():
            self.manifest["inputs"][name]["sha256"] = sha256
        _, _, inputs = self.read(batch_id="1")
        self.assertEqual(inputs["shortened-tail.draft.public"]["sha256"],
                         handoff.DRAFT_SHA256["1"]["shortened-tail.draft.public"])
        with self.assertRaisesRegex(ValueError, "selected batch ID"):
            self.read()

    def test_directory_check_reads_bytes_and_refuses_same_size_substitution(self):
        path = Path(__file__).absolute()
        raw = path.read_bytes()
        pin = {"bytes": len(raw), "sha256": digest(raw)}
        handoff.check_directory(path.parent, {path.name: pin})
        with self.assertRaisesRegex(ValueError, "differs from its digest pin"):
            handoff.check_directory(path.parent, {path.name: {**pin, "sha256": digest(bytes(len(raw)))}})

    def test_linux_toolchains_verify_only_the_selected_architecture(self):
        for arch, go_bytes in [("amd64", 59_909_419), ("arm64", 57_360_344)]:
            with self.subTest(architecture=arch):
                setup = release_asset("Linux", arch)
                expected = {
                    f"{GO_VERSION}.linux-{arch}.tar.gz": {
                        "bytes": go_bytes, "sha256": self.manifest["linux_targets"][arch]["go"]["sha256"],
                    },
                    f"cargo_prove_{SDK_TAG}_linux_{arch}.tar.gz": {
                        "bytes": setup["bytes"], "sha256": setup["sha256"],
                    },
                }
                with patch.object(handoff, "check_directory") as check:
                    self.assertEqual(handoff.check_linux_toolchains(Path("."), arch), expected)
                check.assert_called_once_with(Path("."), expected)
        with patch.object(handoff, "check_directory") as check:
            with self.assertRaisesRegex(ValueError, "Unsupported Linux toolchain architecture"):
                handoff.check_linux_toolchains(Path("."), "riscv64")
        check.assert_not_called()

    def test_description_can_verify_one_retained_linux_toolchain_archive(self):
        raw = json.dumps(self.manifest).encode()
        name = f"{GO_VERSION}.linux-arm64.tar.gz"
        pin = handoff.GO_LINUX_ARCHIVES["arm64"]
        path = "private-objects/" + pin["sha256"]
        output = StringIO()
        args = ["verify_tail_handoff.py", "manifest.json", digest(raw), "source", "--describe",
                "--linux-toolchain-file", "arm64", name, path]
        with (patch.object(sys, "argv", args), patch.object(handoff, "read_regular", return_value=raw),
              patch.object(handoff, "check_directory"), patch.object(handoff, "checked_file") as check,
              redirect_stdout(output)):
            handoff.main()
        check.assert_called_once_with(path, pin)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "HANDOFF_SOURCE_MATCH")
        self.assertEqual(report["retained_inputs"]["status"], "DECLARED_PINS")
        downloads = report["runner_downloads"]
        self.assertEqual(downloads["status"], "PARTIALLY_VERIFIED")
        self.assertEqual(downloads["verified_linux_toolchains"], {"architecture": "arm64", "archives": {name: pin}})
        self.assertEqual(downloads["linux_toolchains"]["arm64"], handoff.linux_toolchain_pins("arm64"))
        self.assertNotIn(path, output.getvalue())

    def test_retained_toolchain_selection_refuses_duplicate_mixed_or_unlisted_archives(self):
        go_arm = f"{GO_VERSION}.linux-arm64.tar.gz"
        go_amd = f"{GO_VERSION}.linux-amd64.tar.gz"
        first = ("arm64", go_arm, "object-a")
        for other in (("arm64", go_arm, "object-b"), ("amd64", go_amd, "object-b"), ("arm64", go_amd, "object-b")):
            with (self.subTest(other=other), patch.object(handoff, "checked_file") as check,
                  self.assertRaisesRegex(ValueError, "distinct pinned archives for one Linux architecture")):
                handoff.check_linux_toolchain_files([first, other])
            check.assert_not_called()

    def test_cli_reports_verified_toolchain_pins_without_the_input_directory(self):
        raw = json.dumps(self.manifest).encode()
        output = StringIO()
        args = ["verify_tail_handoff.py", "manifest.json", digest(raw), "source", "inputs",
                "--linux-toolchains", "arm64", "local-toolchain-directory"]
        with patch.object(sys, "argv", args), patch.object(handoff, "read_regular", return_value=raw), \
                patch.object(handoff, "check_directory") as check, redirect_stdout(output):
            handoff.main()
        self.assertEqual(check.call_count, 3)
        directory, pins = check.call_args.args
        self.assertEqual(directory, "local-toolchain-directory")
        self.assertEqual(json.loads(output.getvalue())["linux_toolchains"], {"architecture": "arm64", "archives": pins})
        self.assertNotIn(directory, output.getvalue())

    def test_retained_inputs_match_both_draft_streams_and_reject_extra_bytes(self):
        _, _, pins = self.read()
        draft_names = ("shortened-tail.draft.witness", "shortened-tail.draft.public")
        witness, public = b"draft witness", b"draft public values"
        for name, data in zip(draft_names, (witness, public)):
            pins[name] = {"bytes": len(data), "sha256": digest(data)}
        stream = witness + public
        with patch.object(handoff, "checked_file") as check:
            handoff.check_retained_inputs("retained-elf", "retained-key", BytesIO(stream), pins)
        self.assertEqual([call.args for call in check.call_args_list], [
            ("retained-elf", pins["guest.elf"]), ("retained-key", pins["plonk_vk.bin"]),
        ])
        for raw, reason in [
            (stream + b"x", "Unexpected trailing bytes"),
            (stream[:-1], "shortened-tail.draft.public"),
            (b"x" + stream[1:], "shortened-tail.draft.witness"),
            (public + witness, "shortened-tail.draft.witness"),
        ]:
            with self.subTest(reason=reason), patch.object(handoff, "checked_file"), \
                    self.assertRaisesRegex(ValueError, reason):
                handoff.check_retained_inputs("retained-elf", "retained-key", BytesIO(raw), pins)

    def test_retained_input_error_reports_the_manifest_name(self):
        _, _, pins = self.read()
        with patch.object(handoff, "checked_file", side_effect=ValueError("private-name")), \
                self.assertRaisesRegex(ValueError, "^Retained input does not match its manifest pin: guest.elf$"):
            handoff.check_retained_inputs("retained-elf", "retained-key", BytesIO(), pins)

    def test_cli_accepts_retained_inputs_without_an_input_directory(self):
        raw = json.dumps(self.manifest).encode()
        output = StringIO()
        stream = BytesIO()
        args = ["verify_tail_handoff.py", "manifest.json", digest(raw), "source", "--git-source",
                "--retained-inputs", "retained-elf", "retained-key"]
        with patch.object(sys, "argv", args), patch.object(handoff, "read_regular", return_value=raw), \
                patch.object(handoff, "check_git_source") as source, patch.object(handoff, "check_retained_inputs") as inputs, \
                patch.object(sys, "stdin", SimpleNamespace(buffer=stream)), redirect_stdout(output):
            handoff.main()
        self.assertEqual(source.call_count, 1)
        self.assertEqual(inputs.call_args.args[:3], ("retained-elf", "retained-key", stream))
        checked = json.loads(output.getvalue())
        self.assertEqual(checked["status"], "HANDOFF_FILES_MATCH")
        self.assertEqual(checked["input_mode"], "RETAINED_FILES_AND_DRAFT_STREAM")
        self.assertNotIn("retained-elf", output.getvalue())
        self.assertNotIn("retained-key", output.getvalue())

    def test_emits_only_the_verified_bytes_of_a_listed_git_source_file(self):
        name = "proof_run.py"
        payload = b"pinned source"
        self.manifest["source_files"]["files"][name] = {"bytes": len(payload), "sha256": digest(payload)}
        raw = json.dumps(self.manifest).encode()
        path = f"{handoff.SOURCE_DIRECTORY}/{name}".encode()
        entry = b"100644 blob " + b"ab" * 20 + b"\t" + path + b"\x00"
        responses = [b"commit\n", entry, str(len(payload)).encode() + b"\n", payload]
        args = ["verify_tail_handoff.py", "manifest.json", digest(raw), "repository", "--emit-source", name]
        with patch.object(sys, "argv", args), patch.object(handoff, "read_regular", return_value=raw), \
                patch.object(handoff, "git_read", side_effect=responses), \
                patch.object(sys, "stdout", SimpleNamespace(buffer=BytesIO())) as output:
            handoff.main()
        self.assertEqual(output.buffer.getvalue(), payload)

        args[-1] = "unlisted.py"
        with patch.object(sys, "argv", args), patch.object(handoff, "read_regular", return_value=raw), \
                patch.object(handoff, "git_read") as git, \
                patch.object(sys, "stdout", SimpleNamespace(buffer=BytesIO())) as output:
            with self.assertRaisesRegex(SystemExit, "not listed in the handoff manifest"):
                handoff.main()
        git.assert_not_called()
        self.assertEqual(output.buffer.getvalue(), b"")

    def test_git_source_check_uses_the_pinned_commit_and_checks_regular_blobs(self):
        revision = "12" * 20
        path = b"research/proving/sp1-plonk/proof_run.py"
        blob = b"ab" * 20
        raw = b"pinned source"
        pins = {"proof_run.py": {"bytes": len(raw), "sha256": digest(raw)}}
        entry = b"100644 blob " + blob + b"\t" + path + b"\x00"
        responses = [b"commit\n", entry, str(len(raw)).encode() + b"\n", raw]
        with patch.object(handoff, "git_read", side_effect=responses) as git:
            handoff.check_git_source(Path("."), revision, pins)
        git.assert_any_call(Path("."), "ls-tree", "--full-tree", "-z", revision, "--", path.decode())
        git.assert_any_call(Path("."), "cat-file", "blob", blob.decode())

        for changed, message in [
            ([b"commit\n", b"120000" + entry[6:]], "regular source file"),
            ([*responses[:3], b"x" + raw[1:]], "differs from its digest pin"),
            ([b"commit\n", entry, b"2048\n"], "differs from its size pin"),
        ]:
            with self.subTest(message=message), patch.object(handoff, "git_read", side_effect=changed):
                with self.assertRaisesRegex(ValueError, message):
                    handoff.check_git_source(Path("."), revision, pins)

    def test_git_source_snapshot_uses_the_historical_path_and_original_digest(self):
        historical, snapshot, blob = ("1" * 40, "2" * 40, "3" * 40)
        payload = b"retained source"
        pins = {"sample.py": {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}}
        path = f"{handoff.SNAPSHOT_DIRECTORY}/{historical}/{handoff.SOURCE_DIRECTORY}/sample.py"
        files = f"100644 blob {blob}\t{path}\0".encode()
        responses = [b"commit\n", files, str(len(payload)).encode(), payload]
        with patch.object(handoff, "git_read", side_effect=responses) as read:
            self.assertEqual(list(handoff.checked_git_blobs(
                "checkout", historical, pins, snapshot_revision=snapshot,
            )), [payload])
        self.assertEqual(read.call_args_list[0].args, ("checkout", "cat-file", "-t", snapshot))
        self.assertEqual(read.call_args_list[1].args[-3:], (snapshot, "--", path))
        with patch.object(handoff, "git_read", side_effect=[*responses[:-1], b"x" * len(payload)]):
            with self.assertRaisesRegex(ValueError, "differs from its digest pin"):
                list(handoff.checked_git_blobs("checkout", historical, pins, snapshot_revision=snapshot))



if __name__ == "__main__":
    unittest.main()
