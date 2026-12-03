import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bind_replay
import check_contributed_tail
import go_build
import program_setup
import proof_run
import prover_build


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def pin(data):
    return {"bytes": len(data), "sha256": sha256(data)}


def runner_go_capture(result, role, profile, source_dir):
    binary = pin(role.encode())
    build_info = {
        "Path": go_build.MODULE + ".test", "Main": {"Path": go_build.MODULE}, "GoVersion": go_build.GO_VERSION,
        "Settings": [{"Key": key, "Value": value} for key, value in {
            "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64",
        }.items()],
    }
    meta = {
        "modfile": profile, "tag": go_build.PROOF_TAG, "sources": go_build.source_pins(source_dir),
        "modules": go_build.PROFILES[profile], "build_info": build_info, "binary": binary,
        "builder_sha256": sha256((source_dir / "go_build.py").read_bytes()),
    }
    build_stderr = (go_build.RECEIPT_PREFIX + json.dumps(meta) + "\n").encode()
    public, proof = result["public_values"]["sha256"], result["proof"]["sha256"]
    test_stdout = (
        f"    prepared_proof_test.go:80: verified prepared version 2 batch proof with claim SHA-256 {public} "
        f"and proof SHA-256 {proof} using verifier SHA-256 {binary['sha256']}\n"
        "--- PASS: TestPreparedValidityProof (0.01s)\nPASS\n"
    ).encode()
    completed = {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "workdir": "/private/run"}
    return {
        "build": {**completed, "stdout": binary, "stderr": pin(build_stderr)},
        "verification": {**completed, "stdout": pin(test_stdout)},
    }, build_stderr, test_stdout


class ContributedGoReportTests(unittest.TestCase):
    def test_checks_both_linux_reports_against_the_same_proof_and_claim(self):
        source_dir = Path(__file__).resolve().parent
        result = {
            "runner_setup": {"platform": "linux_amd64"}, "proof": pin(b"proof"), "public_values": pin(b"claim"),
            "proof_verification": "NOT_RUN",
        }
        reports = {role: runner_go_capture(result, role, profile, source_dir)
                   for role, profile in proof_run.GO_CONFIGURATIONS.items()}

        with patch.object(go_build, "native_target", return_value={"GOOS": "darwin", "GOARCH": "arm64"}):
            checked = check_contributed_tail.check_runner_go_reports(result, reports, source_dir)
        self.assertEqual(set(checked), set(reports))
        for role, (capture, _, _) in reports.items():
            self.assertEqual(checked[role]["binary"], capture["build"]["stdout"])
            self.assertEqual(checked[role]["verification_stdout"], capture["verification"]["stdout"])
        self.assertNotIn("/private/", str(checked))
        self.assertEqual(result["proof_verification"], "NOT_RUN")
        for role, capture in reports.items():
            with self.subTest(partial_role=role):
                self.assertEqual(check_contributed_tail.check_runner_go_reports(
                    result, {role: capture}, source_dir, allow_partial=True,
                ), {role: checked[role]})

        capture, build_stderr, test_stdout = reports["upstream"]
        changed = test_stdout.replace(b"--- PASS:", b"--- SKIP:")
        bad_test = {**capture, "verification": {**capture["verification"], "stdout": pin(changed)}}
        bad_exit = {**capture, "verification": {**capture["verification"], "actual_exit": False}}
        for changes, candidate, message in (
            ({"runner_setup": {"platform": "linux_arm64"}}, reports, "pinned toolchain"),
            ({"proof": pin(b"other proof")}, reports, "does not confirm"),
            ({}, {"sp1-fork": reports["sp1-fork"]}, "both Go configurations"),
            ({}, {**reports, "upstream": (capture, build_stderr, test_stdout + b"\n")}, "captured output"),
            ({}, {**reports, "upstream": (bad_exit, build_stderr, test_stdout)}, "Go command status"),
            ({}, {**reports, "upstream": (bad_test, build_stderr, changed)}, "does not confirm"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                check_contributed_tail.check_runner_go_reports({**result, **changes}, candidate, source_dir)

        handoff_sources = {
            name: pin((source_dir / name).read_bytes()) for name in (*go_build.SOURCES, "go_build.py")
        }
        handoff_sources["go_build.py"] = pin(b"original builder")
        handoff_sources["verifier.go"] = pin(b"original verifier")
        original_reports = {}
        for role, (capture, build_stderr, test_stdout) in reports.items():
            record = json.loads(build_stderr.decode().removeprefix(go_build.RECEIPT_PREFIX))
            record["builder_sha256"] = handoff_sources["go_build.py"]["sha256"]
            record["sources"]["verifier.go"] = handoff_sources["verifier.go"]["sha256"]
            build_stderr = (go_build.RECEIPT_PREFIX + json.dumps(record) + "\n").encode()
            capture = {**capture, "build": {**capture["build"], "stderr": pin(build_stderr)}}
            original_reports[role] = capture, build_stderr, test_stdout
        self.assertEqual(set(check_contributed_tail.check_runner_go_reports(
            result, original_reports, source_dir, handoff_sources=handoff_sources,
        )), set(reports))
        with self.assertRaisesRegex(ValueError, "pinned go.mod build"):
            check_contributed_tail.check_runner_go_reports(result, reports, source_dir, handoff_sources=handoff_sources)


class ContributedRunnerProverTests(unittest.TestCase):
    def setUp(self):
        self.result = {
            "runner_setup": {"platform": "linux_arm64"},
            "scope": "SYNTHETIC_CHECKPOINT_POLICY", "range": {"name": "shortened-tail", "batchId": "1"},
            "program_vkey": "12" * 32, "prepared_input_pins": {"elf": proof_run.ELF, "witness": pin(b"bound witness"),
                                                               "public": pin(b"claim"), "digest": pin(b"digest")},
            "proof": pin(b"proof"), "public_values": pin(b"claim"), "proof_verification": "NOT_RUN",
        }
        self.circuit = {"archive": pin(b"checked circuit archive")}
        binary = pin(b"prover executable")
        self.build = {
            "configuration": "native-gnark", "sdk_commit": prover_build.SDK_COMMIT,
            "example_sha256": prover_build.example_sha256(), "locks": prover_build.LOCK_PINS,
            "target": {"GOOS": "linux", "GOARCH": "arm64"}, "go_version": go_build.GO_VERSION,
            "rustc": {"release": "1.91.1", "host": "aarch64-unknown-linux-gnu"}, "binary": binary,
            "cargo_report": pin(b"cargo report"),
        }
        self.stderr = (prover_build.RECEIPT_PREFIX + json.dumps(self.build) + "\n").encode()
        self.stdout = (f"verified shortened batch proof with claim SHA-256 {sha256(b'claim')} "
                       f"and proof SHA-256 {sha256(b'proof')}\n").encode()
        self.producer = {
            "batch": "shortened-tail", "scope": self.result["scope"], "program_vkey": self.result["program_vkey"],
            "inputs": self.result["prepared_input_pins"], "archive": self.circuit["archive"],
            "producer_binary": binary, "producer_build_metadata": pin(self.stderr),
            "producer": {"state": "COMPLETE", "actual_exit": 0, "output_complete": True,
                         "stdout": pin(self.stdout), "workdir": "/private/scratch"},
            "proof": self.result["proof"], "public_values": self.result["public_values"],
        }

    def checked(self, producer=None, *, stdout=None, stderr=None, result=None):
        return check_contributed_tail.check_runner_producer(
            self.result if result is None else result,
            self.circuit,
            json.dumps(self.producer if producer is None else producer).encode(),
            self.stderr if stderr is None else stderr,
            self.stdout if stdout is None else stdout,
        )

    def test_opens_matching_prover_captures_without_claiming_local_verification(self):
        checked = self.checked()
        self.assertEqual(checked["status"], "RUNNER_REPORTED")
        self.assertEqual(checked["target"], self.build["target"])
        self.assertEqual(checked["binary"], self.build["binary"])
        self.assertEqual(checked["stdout"], pin(self.stdout))
        self.assertNotIn("/private/", json.dumps(checked))
        self.assertEqual(self.result["proof_verification"], "NOT_RUN")

    def test_matches_a_prover_capture_to_the_example_from_the_original_handoff(self):
        original = pin(b"original SP1 example")
        build = {**self.build, "example_sha256": original["sha256"]}
        stderr = (prover_build.RECEIPT_PREFIX + json.dumps(build) + "\n").encode()
        producer = {**self.producer, "producer_build_metadata": pin(stderr)}
        with self.assertRaisesRegex(ValueError, "pinned native release"):
            self.checked(producer, stderr=stderr)
        checked = check_contributed_tail.check_runner_producer(
            self.result, self.circuit, json.dumps(producer).encode(), stderr, self.stdout,
            handoff_sources={"zeno_shortened_batch.rs": original},
        )
        self.assertEqual(checked["status"], "RUNNER_REPORTED")
        self.assertEqual(checked["binary"], build["binary"])

    def test_rejects_unmatched_input_scope_build_target_and_command_capture(self):
        for key, value, reason in (
            ("inputs", {}, "independently prepared fixture"),
            ("program_vkey", "34" * 32, "independently prepared fixture"),
            ("proof", pin(b"different proof"), "independently prepared fixture"),
            ("archive", pin(b"different archive"), "circuit archive differs"),
            ("producer_build_metadata", pin(b"another executable"), "build metadata differs"),
            ("producer", {**self.producer["producer"], "actual_exit": False}, "command status"),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, reason):
                self.checked({**self.producer, key: value})
        with self.assertRaisesRegex(ValueError, "pinned native release"):
            self.checked(result={**self.result, "runner_setup": {"platform": "linux_amd64"}})
        stdout = b"generic PASS\n"
        with self.assertRaisesRegex(ValueError, "does not confirm"):
            self.checked({**self.producer, "producer": {**self.producer["producer"], "stdout": pin(stdout)}}, stdout=stdout)

    def test_cli_selects_prepared_pins_when_checking_the_producer_capture(self):
        raw = json.dumps(self.producer).encode()
        streams = {"setup": b"{}", "circuit": b"{}", "record": raw, "build": self.stderr, "stdout": self.stdout}
        argv = ["check_contributed_tail.py", "witness", "draft", "setup", "proof", "public", "key",
                "--proof-sha256", self.result["proof"]["sha256"], "--public-sha256", self.result["public_values"]["sha256"],
                "--runner-circuit-install", "circuit", "--runner-prover", "record", "build", "stdout"]
        with (patch("sys.argv", argv),
              patch.object(check_contributed_tail, "read_regular", side_effect=lambda name, *_, **__: streams.get(name, b"")),
              patch.object(check_contributed_tail, "check_contributed_fixture", return_value=dict(self.result)) as prepare,
              patch.object(check_contributed_tail, "check_runner_circuit_install", return_value=self.circuit),
              patch("builtins.print") as printed):
            check_contributed_tail.main()
        self.assertTrue(prepare.call_args.kwargs["include_prepared_pins"])
        result = json.loads(printed.call_args.args[0])
        self.assertEqual(result["runner_prover"]["record"], pin(raw))
        self.assertEqual(result["proof_verification"], "NOT_RUN")


class ContributedRunnerResourcesTests(unittest.TestCase):
    def setUp(self):
        release = check_contributed_tail.RELEASE_ARCHIVE
        self.circuit = {
            "status": "RELEASE_INSTALL_MATCH", "release": release,
            "archive": {**pin(b"reported archive"), "bytes": release["bytes"]},
            "decoded_tar_limit": 65536,
            "members": {
                "plonk_circuit.bin": pin(b"circuit"),
                "plonk_pk.bin": pin(b"proving key"),
                "plonk_vk.bin": {"bytes": check_contributed_tail.KEY_BYTES, "sha256": check_contributed_tail.KEY_SHA256},
            },
        }
        self.circuit_raw = json.dumps(self.circuit).encode()
        self.result = {
            "runner_setup": {"platform": "linux_arm64", "stdout": pin(b"setup")},
            "guest_elf_sha256": sha256(b"guest"),
            "program_vkey": "0x" + sha256(b"program"),
            "proof": pin(b"proof"), "public_values": pin(b"claim"), "proof_verification": "NOT_RUN",
            "runner_go_reports": {role: {"verification_stdout": pin(role.encode())} for role in proof_run.GO_CONFIGURATIONS},
        }
        self.resources = {
            "schema": check_contributed_tail.RUNNER_RESOURCE_SCHEMA,
            "bindings": {
                "platform": "linux_arm64", "setup_stdout_sha256": sha256(b"setup"),
                "circuit_archive_sha256": self.circuit["archive"]["sha256"],
                "circuit_install_report_sha256": sha256(self.circuit_raw),
                "guest_elf_sha256": sha256(b"guest"), "program_vkey": self.result["program_vkey"],
                "proof_sha256": sha256(b"proof"), "public_values_sha256": sha256(b"claim"),
                "go_verification_stdout_sha256": {role: sha256(role.encode()) for role in proof_run.GO_CONFIGURATIONS},
            },
            "measurements": {"elapsed_ms": 123, "peak_memory_bytes": 456, "memory_metric": "max_process_rss",
                             "peak_disk_bytes": 789, "disk_metric": "workdir_allocated"},
        }

    def test_resource_receipt_matches_the_supplied_setup_circuit_and_proof_captures(self):
        circuit = check_contributed_tail.check_runner_circuit_install(self.circuit_raw)
        raw = json.dumps(self.resources).encode()
        self.assertEqual(check_contributed_tail.check_runner_resources(self.result, circuit, raw), {
            "status": "RUNNER_REPORTED", "measurements": self.resources["measurements"], "report": pin(raw),
        })
        for field in self.resources["bindings"]:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "checked run bindings"):
                changed = {**self.resources, "bindings": {**self.resources["bindings"], field: "different"}}
                check_contributed_tail.check_runner_resources(self.result, circuit, json.dumps(changed).encode())
        with self.assertRaisesRegex(ValueError, "both Go verification reports"):
            check_contributed_tail.check_runner_resources({**self.result, "runner_go_reports": {}}, circuit, raw)

    def test_v2_resource_receipt_requires_the_exact_checked_prover_record(self):
        circuit = check_contributed_tail.check_runner_circuit_install(self.circuit_raw)
        producer = {"record": pin(b"original producer record"), "stdout": pin(b"matching stdout")}
        result = {**self.result, "runner_prover": producer}
        producer_digest = producer["record"]["sha256"]
        report = {
            **self.resources, "schema": check_contributed_tail.RUNNER_PRODUCER_RESOURCE_SCHEMA,
            "bindings": {**self.resources["bindings"], "prover_record_sha256": producer_digest},
        }
        raw = json.dumps(report).encode()
        checked = check_contributed_tail.check_runner_resources(result, circuit, raw)
        self.assertEqual(checked["prover_record_sha256"], producer_digest)
        self.assertEqual(checked["report"], pin(raw))
        with self.assertRaisesRegex(ValueError, "require checked SP1 prover captures"):
            check_contributed_tail.check_runner_resources(self.result, circuit, raw)
        other_run = {**result, "runner_prover": {**producer, "record": pin(b"other producer record")}}
        with self.assertRaisesRegex(ValueError, "checked run bindings"):
            check_contributed_tail.check_runner_resources(other_run, circuit, raw)
        with self.assertRaisesRegex(ValueError, "checked run bindings"):
            missing_pin = json.dumps({**report, "bindings": self.resources["bindings"]}).encode()
            check_contributed_tail.check_runner_resources(result, circuit, missing_pin)

    def test_rejects_noncanonical_or_out_of_range_metrics(self):
        circuit = check_contributed_tail.check_runner_circuit_install(self.circuit_raw)
        for field, value in (("elapsed_ms", True), ("peak_memory_bytes", -1), ("peak_disk_bytes", 1 << 64),
                             ("memory_metric", "unknown"), ("disk_metric", "unknown")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "resource measurements"):
                changed = {**self.resources, "measurements": {**self.resources["measurements"], field: value}}
                check_contributed_tail.check_runner_resources(self.result, circuit, json.dumps(changed).encode())

    def test_rejects_circuit_install_report_with_wrong_archive_or_key(self):
        for changed, message in (
            ({"archive": {**self.circuit["archive"], "bytes": 1}}, "archive size"),
            ({"members": {"plonk_vk.bin": pin(b"key")}}, "every reported PLONK circuit file"),
            ({"members": {**self.circuit["members"], "plonk_vk.bin": pin(b"key")}}, "verification key"),
            ({"decoded_tar_limit": 0}, "decode limit"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                check_contributed_tail.check_runner_circuit_install(json.dumps({**self.circuit, **changed}).encode())

    def test_cli_links_metrics_to_producer_record_and_leaves_proof_verification_pending(self):
        args = ["check_contributed_tail.py", "witness", "draft", "setup", "proof", "public", "key",
                "--proof-sha256", self.result["proof"]["sha256"], "--public-sha256", self.result["public_values"]["sha256"],
                "--setup-stdout", "setup-log", "--runner-circuit-install", "circuit", "--runner-resources", "resources",
                "--runner-prover", "producer-record", "producer-build", "producer-log"]
        producer_record = b'{"producer": "record"}'
        producer_pin = pin(producer_record)
        report = {
            **self.resources, "schema": check_contributed_tail.RUNNER_PRODUCER_RESOURCE_SCHEMA,
            "bindings": {**self.resources["bindings"], "prover_record_sha256": producer_pin["sha256"]},
        }
        streams = {
            "setup": b"{}", "circuit": self.circuit_raw, "resources": json.dumps(report).encode(),
            "producer-record": producer_record,
        }
        for role in proof_run.GO_CONFIGURATIONS:
            args += ["--go-report", role, role, role + "-build", role + "-test"]
            streams[role] = b"{}"
        inputs = {key: value for key, value in self.result.items() if key != "runner_go_reports"}
        with (patch("sys.argv", args),
              patch.object(check_contributed_tail, "read_regular", side_effect=lambda path, *_, **__: streams.get(path, b"")),
              patch.object(check_contributed_tail, "check_contributed_fixture", return_value=inputs),
              patch.object(check_contributed_tail, "check_runner_go_reports", return_value=self.result["runner_go_reports"]),
              patch.object(check_contributed_tail, "check_runner_producer", return_value={"record": producer_pin}),
              patch("builtins.print") as printed):
            check_contributed_tail.main()
        result = json.loads(printed.call_args.args[0])
        self.assertEqual(result["runner_resources"]["report"], pin(streams["resources"]))
        self.assertEqual(result["runner_resources"]["prover_record_sha256"], producer_pin["sha256"])
        self.assertEqual(result["proof_verification"], "NOT_RUN")


class ContributedGoBenchmarkTests(unittest.TestCase):
    name = b"BenchmarkVerifyPreparedValidityProof"
    flags = [
        "-test.run=^$", "-test.bench=^BenchmarkVerifyPreparedValidityProof$",
        "-test.benchmem", "-test.benchtime=200ms", "-test.count=5", "-test.cpu=1", "-test.v",
    ]

    def setUp(self):
        self.result = {"public_values": pin(b"prepared claim"), "proof": pin(b"prepared proof"),
                       "proof_verification": "NOT_RUN"}
        self.result["runner_go_reports"] = {
            role: {"modfile": modfile, "binary": pin(role.encode()), "go_version": go_build.GO_VERSION,
                   "target": {"GOOS": "linux", "GOARCH": "amd64"}}
            for role, modfile in proof_run.GO_CONFIGURATIONS.items()
        }
        self.logs = {role: self.make_log(role) for role in proof_run.GO_CONFIGURATIONS}

    def make_log(self, role):
        claim, proof = self.result["public_values"]["sha256"], self.result["proof"]["sha256"]
        binary = self.result["runner_go_reports"][role]["binary"]["sha256"]
        marker = (f"    prepared_proof_test.go:122: benchmarking prepared version 2 batch proof with claim SHA-256 {claim} "
                  f"and proof SHA-256 {proof} using verifier SHA-256 {binary}\n").encode()
        header = f"goos: linux\ngoarch: amd64\npkg: {go_build.MODULE}\ncpu: test processor\n".encode()
        log = [header + self.name + b"\n"]
        for ns in (1130000, 1100000, 1120000, 1110000, 1140000):
            log.append(self.name + f"\t210\t{ns} ns/op\t8000 B/op\t911 allocs/op\n".encode())
            log.append(b"--- BENCH: " + self.name + b"\n" + marker)
        return b"".join(log) + b"PASS\n"

    def check_reports(self, *, logs=None, records=None, result=None, allow_partial=False):
        logs = self.logs if logs is None else logs
        if records is None:
            records = {
                role: {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": pin(output),
                       "flags": self.flags, "workdir": "/private/run"}
                for role, output in logs.items()
            }
        return check_contributed_tail.check_runner_go_benchmarks(
            self.result if result is None else result, records, logs, allow_partial=allow_partial,
        )

    def test_reports_matching_measurements_for_each_verified_binary(self):
        checked = self.check_reports()
        self.assertEqual(set(checked), set(self.logs))
        for role, report in checked.items():
            self.assertEqual(report["benchmark_stdout"], pin(self.logs[role]))
            self.assertEqual(report["median_ns_per_op"], "1120000")
            self.assertEqual(report["min_ns_per_op"], "1100000")
            self.assertEqual(report["max_ns_per_op"], "1140000")
            self.assertEqual(report["median_bytes_per_op"], 8000)
            self.assertEqual(report["median_allocations_per_op"], 911)
            self.assertEqual(report["cpu_model_sha256"], sha256(b"test processor"))
            self.assertEqual(len(report["samples"]), 5)
            self.assertEqual(report["binary"], self.result["runner_go_reports"][role]["binary"])
        self.assertNotIn("/private/", str(checked))
        self.assertEqual(self.result["proof_verification"], "NOT_RUN")

    def test_rejects_samples_with_a_different_statement_binary_or_platform(self):
        log = self.logs["upstream"]
        for output, message in (
            (self.logs["sp1-fork"], "benchmark fingerprint"),
            (log.replace(self.result["proof"]["sha256"].encode(), b"0" * 64, 1), "benchmark fingerprint"),
            (log.replace(b"goarch: amd64", b"goarch: arm64"), "benchmark platform"),
            (log.replace(go_build.MODULE.encode(), b"example.com/other"), "benchmark package"),
            (log.replace(self.name + b"\t", self.name + b"-2\t", 1), "benchmark sample"),
            (log.replace(b"1130000 ns/op", b"1" * 20 + b" ns/op", 1), "benchmark sample"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.check_reports(logs={**self.logs, "upstream": output})

    def test_reports_cpu_model_comparability_without_disclosing_the_label(self):
        log = self.logs["upstream"]
        for cpu_line, expected in (
            (b"cpu: test processor\n", "MATCH"),
            (b"cpu: different processor\n", "DIFFERENT"),
            (b"", "NOT_REPORTED"),
        ):
            with self.subTest(expected=expected):
                checked = self.check_reports(logs={
                    **self.logs, "upstream": log.replace(b"cpu: test processor\n", cpu_line),
                })
                self.assertEqual(check_contributed_tail.reported_benchmark_cpu_models(checked), expected)
                self.assertNotIn("processor", str(checked))
        for invalid in (b"cpu: one\ncpu: two\n", b"cpu: \n"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "benchmark CPU model"):
                self.check_reports(logs={**self.logs, "upstream": log.replace(b"cpu: test processor\n", invalid)})

    def test_requires_complete_input_and_a_fingerprint_for_all_five_samples(self):
        log = self.logs["upstream"]
        for output, message in (
            (log.replace(b"benchmarking prepared", b"unrelated message", 1), "benchmark fingerprint"),
            (log.rsplit(b"PASS\n", 1)[0], "benchmark did not pass"),
            (b"\n".join(log.splitlines()[:-4]) + b"\nPASS\n", "five benchmark samples"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.check_reports(logs={**self.logs, "upstream": output})

    def test_requires_the_matching_go_benchmark_output_header(self):
        log = self.logs["upstream"]
        header = b"--- BENCH: " + self.name + b"\n"
        for replacement in (b"", b"--- BENCH: BenchmarkAnotherWorkload\n"):
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, "benchmark output header"):
                output = log.replace(header, replacement, 1)
                self.check_reports(logs={**self.logs, "upstream": output})

    def test_rejects_unverified_profiles_changed_flags_and_unmatched_output(self):
        with self.assertRaisesRegex(ValueError, "checked Go verification"):
            self.check_reports(result={**self.result, "runner_go_reports": {}})
        records = {
            role: {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": pin(output),
                   "flags": self.flags}
            for role, output in self.logs.items()
        }
        with self.assertRaisesRegex(ValueError, "benchmark flags"):
            self.check_reports(records={**records, "upstream": {**records["upstream"], "flags": self.flags[:-1]}})
        with self.assertRaisesRegex(ValueError, "captured output"):
            self.check_reports(records=records, logs={**self.logs, "upstream": self.logs["upstream"] + b"\n"})

    def test_cli_accepts_the_matching_benchmark_records_and_stdout(self):
        args = ["check_contributed_tail.py", "witness", "draft", "setup", "proof", "public", "key",
                "--proof-sha256", self.result["proof"]["sha256"], "--public-sha256", self.result["public_values"]["sha256"]]
        streams = {"setup": b"{}"}
        for role, output in self.logs.items():
            args += ["--go-report", role, role, role + "-build", role + "-test"]
            args += ["--go-benchmark-stdout", role, role + "-bench"]
            streams[role] = json.dumps({
                "benchmark": {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": pin(output),
                              "flags": list(reversed(self.flags))},
            }).encode()
            streams[role + "-bench"] = output
        with (patch("sys.argv", args),
              patch.object(check_contributed_tail, "read_regular", side_effect=lambda path, *_, **__: streams.get(path, b"")),
              patch.object(check_contributed_tail, "check_contributed_fixture", return_value=dict(self.result)),
              patch.object(check_contributed_tail, "check_runner_go_reports", return_value=self.result["runner_go_reports"]),
              patch("builtins.print") as printed):
            check_contributed_tail.main()
        result = json.loads(printed.call_args.args[0])
        self.assertEqual(result["runner_go_benchmarks"]["upstream"]["median_ns_per_op"], "1120000")
        self.assertEqual(result["runner_go_benchmark_cpu_models"], "MATCH")
        self.assertEqual(result["proof_verification"], "NOT_RUN")

    def test_cli_keeps_one_checked_configuration_without_claiming_a_comparison(self):
        for role, other in (("upstream", "sp1-fork"), ("sp1-fork", "upstream")):
            with self.subTest(role=role):
                log = self.logs[role]
                argv = [
                    "check_contributed_tail.py", "witness", "draft", "setup", "proof", "public", "key",
                    "--proof-sha256", self.result["proof"]["sha256"],
                    "--public-sha256", self.result["public_values"]["sha256"],
                    "--go-report", role, "go-record", "go-build", "go-test", "--go-benchmark-stdout", role, "go-bench",
                ]
                fixture = {key: value for key, value in self.result.items() if key != "runner_go_reports"}
                fixture["runner_setup"] = {"platform": "linux_amd64"}
                capture, build_stderr, test_stdout = runner_go_capture(
                    fixture, role, proof_run.GO_CONFIGURATIONS[role], Path(__file__).resolve().parent,
                )
                capture["benchmark"] = {"state": "COMPLETE", "actual_exit": 0, "output_complete": True,
                                        "stdout": pin(log), "flags": self.flags}
                captures = {"setup": b"{}", "go-bench": log, "go-record": json.dumps(capture).encode(),
                            "go-build": build_stderr, "go-test": test_stdout}
                with (patch("sys.argv", argv),
                      patch.object(check_contributed_tail, "read_regular",
                                   side_effect=lambda path, *_, **__: captures.get(path, b"")),
                      patch.object(check_contributed_tail, "check_contributed_fixture",
                                   side_effect=lambda *_, **__: dict(fixture)),
                      patch("builtins.print") as printed):
                    with self.assertRaisesRegex(SystemExit, "both Go configurations"):
                        check_contributed_tail.main()
                    argv.append("--partial-go-results")
                    check_contributed_tail.main()
                    argv.extend(["--go-benchmark-stdout", role, "go-bench"])
                    with self.assertRaisesRegex(SystemExit, "Repeated Go configuration in benchmark reports"):
                        check_contributed_tail.main()
                result = json.loads(printed.call_args.args[0])
                self.assertEqual(set(result["runner_go_benchmarks"]), {role})
                self.assertEqual(len(result["runner_go_benchmarks"][role]["samples"]), 5)
                self.assertEqual(result["runner_go_results"], {
                    "verification_reports_missing": [other], "benchmark_reports_missing": [other],
                })
                self.assertNotIn("runner_go_benchmark_cpu_models", result)
                self.assertEqual(result["proof_verification"], "NOT_RUN")
                self.assertEqual(result["runner_go_reports"][role]["verification_stdout"], pin(test_stdout))
                with self.assertRaisesRegex(ValueError, "checked Go verification"):
                    self.check_reports(logs={other: self.logs[other]},
                                       result=result, allow_partial=True)

    def test_cli_checks_separate_command_records_with_the_original_logs(self):
        fixture = {key: value for key, value in self.result.items() if key != "runner_go_reports"}
        fixture["runner_setup"] = {"platform": "linux_amd64"}
        argv = [
            "check_contributed_tail.py", "witness", "draft", "setup", "proof", "public", "key",
            "--proof-sha256", fixture["proof"]["sha256"], "--public-sha256", fixture["public_values"]["sha256"],
        ]
        streams = {"setup": b"{}"}
        for role, profile in proof_run.GO_CONFIGURATIONS.items():
            capture, build_stderr, test_stdout = runner_go_capture(fixture, role, profile, Path(__file__).resolve().parent)
            benchmark = self.logs[role]
            command = {"state": "COMPLETE", "actual_exit": 0, "output_complete": True,
                       "flags": self.flags, "stdout": pin(benchmark), "workdir": "/private/example"}
            streams.update({
                f"{role}-build-receipt": json.dumps(capture["build"]).encode(), f"{role}-build-log": build_stderr,
                f"{role}-test-receipt": json.dumps(capture["verification"]).encode(), f"{role}-test-log": test_stdout,
                f"{role}-bench-receipt": json.dumps(command).encode(), f"{role}-bench-log": benchmark,
            })
            argv += ["--go-command-records", role, f"{role}-build-receipt", f"{role}-build-log",
                     f"{role}-test-receipt", f"{role}-test-log",
                     "--go-benchmark-command", role, f"{role}-bench-receipt", f"{role}-bench-log"]
        with (patch("sys.argv", argv),
              patch.object(check_contributed_tail, "read_regular", side_effect=lambda name, *_, **__: streams.get(name, b"")),
              patch.object(check_contributed_tail, "check_contributed_fixture", side_effect=lambda *_, **__: dict(fixture)),
              patch("builtins.print") as printed):
            check_contributed_tail.main()
            output = json.loads(printed.call_args.args[0])
            self.assertEqual(output["runner_go_benchmarks"], self.check_reports())
            self.assertEqual(output["runner_go_benchmark_cpu_models"], "MATCH")
            self.assertTrue(all(report["reported_exit"] == 0 for report in output["runner_go_reports"].values()))
            self.assertNotIn("/private/", str(output))
            streams["sp1-fork-bench-log"] += b"\n"
            with self.assertRaisesRegex(SystemExit, "captured output"):
                check_contributed_tail.main()
            argv.extend(["--go-report", "upstream", "unused", "unused", "unused"])
            with self.assertRaisesRegex(SystemExit, "Repeated Go configuration in runner reports"):
                check_contributed_tail.main()


class BindTailTests(unittest.TestCase):
    def setUp(self):
        self.key = "00" * 31 + "09"
        self.setup = {
            "status": "COMPLETE",
            "command": {
                "state": "COMPLETE", "actual_exit": 0, "output_complete": True,
                "stdout": self.setup_output_pin(self.key),
            },
            "setup": {"elfSha256": proof_run.ELF["sha256"], "programVKey": self.key},
        }
        self.drafts = {"witness": b"w" * 3144, "public": b"p" * 636}
        fixture = {**proof_run.REPLAY_FIXTURES["shortened-tail"]}
        for name, data in self.drafts.items():
            offset = proof_run.BINDING_OFFSETS[name]
            fixture[name] = sha256(data[:offset] + data[offset + 72:])
        fixtures = patch.dict(proof_run.REPLAY_FIXTURES, {"shortened-tail": fixture})
        fixtures.start()
        self.addCleanup(fixtures.stop)

    @staticmethod
    def setup_output_pin(key):
        data = f"Verification Key Hash:\n0x{key}\n".encode("ascii")
        return {"bytes": len(data), "sha256": sha256(data)}

    def test_rebinds_only_the_policy_and_matches_managed_preflight(self):
        manifest, files = bind_replay.bind_tail(self.setup, **self.drafts)
        key, fixture, pins = proof_run.prepared_input_pins(self.setup, manifest, "shortened-tail")
        self.assertEqual(key, self.key)
        binding = bytes.fromhex(key + proof_run.FIXTURE_REGISTRY_ID) + proof_run.FIXTURE_EPOCH.to_bytes(8, "big")
        for name, data in self.drafts.items():
            before, after = proof_run.fixture_parts(files[name], name, "shortened-tail", fixture, binding)
            offset = proof_run.BINDING_OFFSETS[name]
            self.assertEqual(before, data[:offset])
            self.assertEqual(after, data[offset + 72:])
        digest = bytearray(hashlib.sha256(files["public"]).digest())
        digest[0] &= 0x1F
        self.assertEqual(files["digest"], bytes(digest))
        self.assertEqual(pins, {name: {"bytes": len(data), "sha256": sha256(data)} for name, data in files.items()})

    def test_requires_the_retained_tail_and_a_completed_setup(self):
        cases = [
            (self.setup, {**self.drafts, "witness": b"x" + self.drafts["witness"][1:]}, "retained shortened-tail"),
            (self.setup, {**self.drafts, "public": self.drafts["public"][:-1]}, "input size differs"),
            ({**self.setup, "command": {}}, self.drafts, "completed SP1 program setup"),
            ({**self.setup, "setup": {**self.setup["setup"], "elfSha256": "00" * 32}},
             self.drafts, "same authorized program"),
        ]
        for setup, drafts, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                bind_replay.bind_tail(setup, **drafts)

    def test_stream_cli_emits_the_same_manifest_and_bound_artifacts_as_the_file_cli(self):
        manifest, files = bind_replay.bind_tail(self.setup, **self.drafts)
        setup = json.dumps(self.setup).encode()
        stream = self.drafts["witness"] + self.drafts["public"]
        file_contents = {**self.drafts, "setup": setup}
        for args in (["--draft-stream", "setup"], ["witness", "public", "setup"]):
            for name, expected in files.items():
                with self.subTest(args=args, artifact=name):
                    output = SimpleNamespace(buffer=BytesIO())
                    argv = ["bind_replay.py", *args, name]
                    with patch("sys.argv", argv), patch("sys.stdin", SimpleNamespace(buffer=BytesIO(stream))), \
                            patch("sys.stdout", output), \
                            patch.object(bind_replay, "read_regular", side_effect=lambda name, *a, **kw: file_contents[name]):
                        bind_replay.main()
                    self.assertEqual(output.buffer.getvalue(), expected)
            argv = ["bind_replay.py", *args, "manifest"]
            with patch("sys.argv", argv), patch("sys.stdin", SimpleNamespace(buffer=BytesIO(stream))), \
                    patch.object(bind_replay, "read_regular", side_effect=lambda name, *a, **kw: file_contents[name]), \
                    patch("builtins.print") as printed:
                bind_replay.main()
            self.assertEqual(json.loads(printed.call_args.args[0]), manifest)

    def test_bad_stream_is_rejected_before_emitting_any_bound_bytes(self):
        stream = self.drafts["witness"] + self.drafts["public"]
        cases = [
            (stream[:100], "draft.witness"),
            (stream[:-1], "draft.public"),
            (stream + b"x", "Unexpected trailing bytes"),
            (b"x" + stream[1:], "retained shortened-tail"),
        ]
        for raw, message in cases:
            with self.subTest(message=message):
                output = SimpleNamespace(buffer=BytesIO())
                argv = ["bind_replay.py", "--draft-stream", "setup", "witness"]
                with patch("sys.argv", argv), patch("sys.stdin", SimpleNamespace(buffer=BytesIO(raw))), \
                        patch("sys.stdout", output), patch.object(bind_replay, "read_regular", return_value=json.dumps(self.setup).encode()), \
                        self.assertRaisesRegex(ValueError, message):
                    bind_replay.main()
                self.assertEqual(output.buffer.getvalue(), b"")

    def test_contributed_precheck_matches_claim_and_wrapper_without_verifying_the_proof(self):
        release_key = b"k" * proof_run.KEY_BYTES
        root = b"r" * 32
        registry = hashlib.sha3_256(b"zeno:validity-verifier:v1\x00\x01" + root + release_key).hexdigest()
        proof = bytes.fromhex(sha256(release_key)[:8]) + bytes(32) + root + bytes(proof_run.WRAPPED_PROOF_BYTES - 68)
        with patch.object(bind_replay, "FIXTURE_REGISTRY_ID", registry), \
                patch.object(proof_run, "KEY_SHA256", sha256(release_key)):
            _, files = bind_replay.bind_tail(self.setup, **self.drafts)

            def check(public, wrapped=proof, proof_sha256=None, key=release_key):
                return check_contributed_tail.check_contributed_tail(
                    self.setup, self.drafts["witness"], self.drafts["public"], public, wrapped, key,
                    proof_sha256=sha256(wrapped) if proof_sha256 is None else proof_sha256,
                    public_sha256=sha256(public), batch_id="13",
                )

            report = check(files["public"])
            self.assertEqual(report["status"], "CONTRIBUTED_INPUTS_MATCH")
            self.assertEqual(report["proof_verification"], "NOT_RUN")
            self.assertEqual(report["public_values_digest"], files["digest"].hex())
            self.assertEqual(report["range"], {"name": "shortened-tail", "start": "3", "end": "4"})
            self.assertNotIn("prepared_input_pins", report)
            prepared = check_contributed_tail.check_contributed_fixture(
                self.setup, self.drafts["witness"], self.drafts["public"], files["public"], proof, release_key,
                proof_sha256=sha256(proof), public_sha256=sha256(files["public"]),
                scope=bind_replay.TAIL_SCOPES["13"], batch=bind_replay.BATCH, include_prepared_pins=True,
            )
            expected_pins = {"elf": proof_run.ELF, **{name: pin(data) for name, data in files.items()}}
            self.assertEqual(prepared["prepared_input_pins"], expected_pins)

            stdout = proof_run.SETUP_KEY_PREFIX + self.key.encode("ascii") + b"\n"
            archive_pin = pin(b"receiver CLI archive fixture")
            executable = pin(b"receiver CLI fixture")
            checked_setup = {
                **self.setup, "platform": "linux_arm64", "release_asset": archive_pin,
                "executable": executable, "checked_cli_archive": archive_pin,
            }
            capture_files = {
                **self.drafts, "setup-receipt": json.dumps(self.setup).encode(), "proof": proof,
                "prover-public": files["public"], "release-key": release_key, "setup-stdout": stdout,
            }
            args = ["check_contributed_tail.py", "witness", "public", "setup-receipt", "proof", "prover-public", "release-key",
                    "--batch-id", "13", "--proof-sha256", sha256(proof), "--public-sha256", sha256(files["public"]),
                    "--setup-stdout", "setup-stdout", "--setup-cli-archive", "private-exact-release.tgz"]
            with (patch("sys.argv", args), patch.object(check_contributed_tail, "read_regular",
                    side_effect=lambda name, *a, **kw: capture_files[name]),
                  patch.object(check_contributed_tail, "runner_setup_receipt", return_value=checked_setup) as check_setup,
                  patch("builtins.print") as printed):
                check_contributed_tail.main()
            check_setup.assert_called_once_with(self.setup, stdout, cli_archive="private-exact-release.tgz")
            archive_checked = json.loads(printed.call_args.args[0])
            self.assertEqual(archive_checked["runner_setup"]["checked_cli_archive"], archive_pin)
            self.assertEqual(archive_checked["runner_setup"]["executable"], executable)
            self.assertEqual(archive_checked["proof_verification"], "NOT_RUN")
            self.assertNotIn("private-", printed.call_args.args[0])

            for args, message in [
                ({"public": b"x" + files["public"][1:]}, "independently prepared claim"),
                ({"proof_sha256": "00" * 32}, "reported SHA-256"),
                ({"key": b"x" + release_key[1:]}, "release verification key"),
                ({"wrapped": proof[:-1]}, "proof header"),
                ({"wrapped": proof[:35] + b"\x01" + proof[36:]}, "proof header"),
                ({"wrapped": proof[:36] + b"x" + proof[37:]}, "recursion root or proof nonce"),
                ({"wrapped": proof[:68] + proof_run.SCALAR_MODULUS.to_bytes(32, "big") + proof[100:]},
                 "recursion root or proof nonce"),
            ]:
                with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                    check(**{"public": files["public"], **args})

    def test_emits_checkpoint_scope_and_requires_its_own_draft(self):
        checkpoint_drafts = {"witness": b"W" * 3144, "public": b"P" * 636}
        fixture = {**proof_run.CHECKPOINT_REPLAY_FIXTURES["shortened-tail"]}
        for name, data in checkpoint_drafts.items():
            offset = proof_run.BINDING_OFFSETS[name]
            fixture[name] = sha256(data[:offset] + data[offset + 72:])
        with patch.dict(proof_run.CHECKPOINT_REPLAY_FIXTURES, {"shortened-tail": fixture}):
            manifest, _ = bind_replay.bind_tail(self.setup, **checkpoint_drafts, batch_id="1")
            _, selected, _ = proof_run.prepared_input_pins(self.setup, manifest, "shortened-tail")
            self.assertEqual(selected, fixture)
            self.assertEqual(manifest["scope"], "SYNTHETIC_CHECKPOINT_POLICY")
            self.assertEqual(manifest["ranges"], [{"name": "shortened-tail", "start": "3", "end": "4", "batchId": "1"}])
            with self.assertRaisesRegex(ValueError, "retained shortened-tail"):
                bind_replay.bind_tail(self.setup, **self.drafts, batch_id="1")
            with self.assertRaisesRegex(ValueError, "retained shortened-tail"):
                bind_replay.bind_tail(self.setup, **checkpoint_drafts, batch_id="13")

    def test_checks_the_byte_bounded_head_against_its_own_prepared_claim(self):
        release_key = b"k" * proof_run.KEY_BYTES
        root = b"r" * 32
        registry = hashlib.sha3_256(b"zeno:validity-verifier:v1\x00\x01" + root + release_key).hexdigest()
        proof = bytes.fromhex(sha256(release_key)[:8]) + bytes(32) + root + bytes(proof_run.WRAPPED_PROOF_BYTES - 68)
        drafts = {"witness": b"h" * 6660, "public": b"H" * 636}
        fixture = {**proof_run.CHECKPOINT_REPLAY_FIXTURES["byte-bounded-head"]}
        for name, data in drafts.items():
            offset = proof_run.BINDING_OFFSETS[name]
            fixture[name] = sha256(data[:offset] + data[offset + 72:])
        with patch.dict(proof_run.CHECKPOINT_REPLAY_FIXTURES, {"byte-bounded-head": fixture}), \
                patch.object(bind_replay, "FIXTURE_REGISTRY_ID", registry), \
                patch.object(proof_run, "KEY_SHA256", sha256(release_key)):
            selected = {"scope": "SYNTHETIC_CHECKPOINT_POLICY", "batch": "byte-bounded-head"}
            _, files = bind_replay.bind_fixture(self.setup, **drafts, **selected)
            report = check_contributed_tail.check_contributed_fixture(
                self.setup, drafts["witness"], drafts["public"], files["public"], proof, release_key,
                proof_sha256=sha256(proof), public_sha256=sha256(files["public"]), **selected,
            )
            self.assertEqual(report["range"], {"name": "byte-bounded-head", "start": "0", "end": "2", "batchId": "0"})
            self.assertEqual(report["proof_verification"], "NOT_RUN")
            self.assertEqual(report["public_values_digest"], files["digest"].hex())
            paths = {
                "witness": drafts["witness"], "draft": drafts["public"], "setup": json.dumps(self.setup).encode(),
                "proof": proof, "public": files["public"], "release-key": release_key,
            }
            argv = [
                "check_contributed_tail.py", *paths, "--proof-sha256", sha256(proof),
                "--public-sha256", sha256(files["public"]), "--checkpoint-batch", "byte-bounded-head",
            ]

            def read(path, limit, *, exact=False):
                data = paths[path]
                self.assertLessEqual(len(data), limit)
                if exact:
                    self.assertEqual(len(data), limit)
                return data

            with patch("sys.argv", argv), patch.object(check_contributed_tail, "read_regular", side_effect=read), \
                    patch("builtins.print") as printed:
                check_contributed_tail.main()
            self.assertEqual(json.loads(printed.call_args.args[0]), report)

            release = program_setup.release_asset("Linux", "arm64")
            paths["setup-stdout"] = proof_run.SETUP_KEY_PREFIX + self.key.encode("ascii") + b"\n"
            paths["setup"] = json.dumps({
                **self.setup, "record_type": program_setup.RUNNER_RECEIPT, "elf": proof_run.ELF,
                "setup_engine": "light", "release_asset": release, "platform": release["platform"],
                "executable": {"bytes": 123, "sha256": "ab" * 32},
            }).encode()
            runner_argv = [*argv, "--setup-stdout", "setup-stdout"]
            with patch("sys.argv", runner_argv), patch.object(check_contributed_tail, "read_regular", side_effect=read), \
                    patch("builtins.print") as printed:
                check_contributed_tail.main()
            result = json.loads(printed.call_args.args[0])
            self.assertEqual(result, {**report, "runner_setup": {
                "platform": "linux_arm64", "cli_release_sha256": release["sha256"],
                "stdout": self.setup["command"]["stdout"],
            }})
            go_args = []
            for role in proof_run.GO_CONFIGURATIONS:
                record, build_log, test_log = (f"{role}-{kind}" for kind in ("record", "build", "test"))
                paths[record], paths[build_log], paths[test_log] = b"{}", b"fixture build", b"fixture test"
                go_args += ["--go-report", role, record, build_log, test_log]
            with (
                patch("sys.argv", runner_argv + go_args),
                patch.object(check_contributed_tail, "read_regular", side_effect=read),
                patch.object(check_contributed_tail, "check_runner_go_reports", return_value={"fixture": True}) as go_check,
                patch("builtins.print") as printed,
            ):
                check_contributed_tail.main()
            self.assertEqual(go_check.call_args.args[1], {
                role: ({}, b"fixture build", b"fixture test") for role in proof_run.GO_CONFIGURATIONS
            })
            self.assertEqual(json.loads(printed.call_args.args[0]), {**result, "runner_go_reports": {"fixture": True}})
            paths["setup-stdout"] = paths["setup-stdout"][:-2] + b"8\n"
            with patch("sys.argv", runner_argv), patch.object(check_contributed_tail, "read_regular", side_effect=read), \
                    patch("builtins.print") as printed:
                with self.assertRaisesRegex(SystemExit, "captured output is incomplete"):
                    check_contributed_tail.main()
                printed.assert_not_called()
            _, tail = bind_replay.bind_tail(self.setup, **self.drafts)
            with self.assertRaisesRegex(ValueError, "independently prepared claim"):
                check_contributed_tail.check_contributed_fixture(
                    self.setup, drafts["witness"], drafts["public"], tail["public"], proof, release_key,
                    proof_sha256=sha256(proof), public_sha256=sha256(tail["public"]), **selected,
                )

    def test_requires_setup_key_to_match_the_completed_command_output(self):
        capture = self.setup["command"]["stdout"]
        cases = (self.setup_output_pin("00" * 31 + "08"), {**capture, "bytes": capture["bytes"] - 1}, None)
        for stdout in cases:
            with self.subTest(stdout=stdout):
                self.setup["command"]["stdout"] = stdout
                with self.assertRaisesRegex(ValueError, "captured SP1 setup output"):
                    bind_replay.bind_tail(self.setup, **self.drafts)

    def test_reads_only_bounded_regular_input_files(self):
        fixture = Path(__file__)
        data = fixture.read_bytes()
        self.assertEqual(bind_replay.read_regular(fixture, len(data), exact=True), data)
        with self.assertRaisesRegex(ValueError, "input size differs"):
            bind_replay.read_regular(fixture, len(data) + 1, exact=True)
        with self.assertRaisesRegex(ValueError, "bounded regular input file"):
            bind_replay.read_regular(os.devnull, 1)


    def test_relocatable_checkpoint_binds_only_under_its_selected_guest_profile(self):
        checkpoint = {**proof_run.CHECKPOINT_REPLAY_FIXTURES["shortened-tail"]}
        for name, data in self.drafts.items():
            offset = proof_run.BINDING_OFFSETS[name]
            checkpoint[name] = sha256(data[:offset] + data[offset + 72:])
        elf = proof_run.GUEST_ELF_PROFILES["relocatable"]
        setup = {**self.setup, "setup": {**self.setup["setup"], "elfSha256": elf["sha256"]}}
        with patch.dict(proof_run.CHECKPOINT_REPLAY_FIXTURES, {"shortened-tail": checkpoint}):
            manifest, files = bind_replay.bind_tail(setup, **self.drafts, batch_id="1", guest_profile="relocatable")
            key, selected, pins = proof_run.prepared_input_pins(setup, manifest, "shortened-tail",
                                                              guest_profile="relocatable")
            self.assertEqual(key, self.key)
            self.assertEqual(selected, checkpoint)
            self.assertEqual(manifest["guestElfSha256"], elf["sha256"])
            self.assertEqual(pins, {name: pin(data) for name, data in files.items()})
            with self.assertRaisesRegex(ValueError, "same authorized program"):
                proof_run.prepared_input_pins(setup, manifest, "shortened-tail")
            with self.assertRaisesRegex(ValueError, "same authorized program"):
                bind_replay.bind_tail(self.setup, **self.drafts, batch_id="1", guest_profile="relocatable")
            with self.assertRaisesRegex(ValueError, "uses checkpoint-tail batch 1"):
                bind_replay.bind_tail(setup, **self.drafts, guest_profile="relocatable")

    def test_setup_stdout_receipt_keeps_the_selected_elf_pin(self):
        stdout = proof_run.SETUP_KEY_PREFIX + self.key.encode("ascii") + b"\n"
        elf = proof_run.GUEST_ELF_PROFILES["relocatable"]
        setup = program_setup.setup_from_stdout(self.setup["command"], stdout, guest_profile="relocatable")
        record = {
            **self.setup, "setup": setup, "elf": elf, "platform": "darwin_arm64",
            "release_asset": program_setup.release_asset("Darwin", "arm64"),
            "setup_engine": "light", "executable": pin(b"synthetic cli"),
        }
        checked = program_setup.runner_setup_receipt(record, stdout, guest_profile="relocatable")
        self.assertEqual(checked["setup"], {"elfSha256": elf["sha256"], "programVKey": self.key})
        with self.assertRaisesRegex(ValueError, "differs from the pinned guest"):
            program_setup.runner_setup_receipt(record, stdout)


if __name__ == "__main__":
    unittest.main()
