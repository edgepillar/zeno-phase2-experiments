import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from benchmark_proof import benchmark_verified_proof
import bind_replay
import check_contributed_tail
import proof_run
import go_build
import prover_build


def pin(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def claim_fixture(flow_count):
    data = bytearray(540 + 96 * flow_count)
    tag = b"zeno:settlement-claim:v1\0"
    data[:len(tag)] = tag
    data[69:75] = bytes.fromhex("000200010001")
    data[536:540] = flow_count.to_bytes(4, "big")
    return bytes(data)


class RetainedFile:
    def __init__(self, path, data):
        self.path = path
        self.data = data
        self.mode = None

    def __str__(self):
        return str(self.path)

    def read_bytes(self):
        return self.data

    def chmod(self, mode):
        self.mode = mode


class FixtureTask:
    scratch = Path("proof-task")

    def __init__(self, public, proof, objects=None, fail_fork=False):
        self.public, self.proof = public, proof
        self.objects = {} if objects is None else objects
        self.fail_fork = fail_fork
        self.store = self
        self.files, self.records, self.commands, self.events = {}, {}, [], []
        self.materialized = {}

    def write(self, name, raw):
        path = self.scratch / name
        self.files[path] = raw
        return path

    def object(self, digest, size):
        data = self.objects[digest]
        assert pin(data) == {"sha256": digest, "bytes": size}
        return RetainedFile(Path("objects") / digest, data)

    def materialize(self, digest, name, *, method):
        alias = RetainedFile(Path(name), self.objects[digest])
        self.materialized[name] = {"file": alias, "method": method}
        return alias

    def record(self, name, value):
        assert name not in self.records
        self.records[name] = value
        self.events.append(name)

    def preserve(self, path, digest, size):
        data = self.files.pop(path)
        result = pin(data)
        assert result == {"sha256": digest, "bytes": size}
        self.objects[digest] = data
        self.events.append(path.name)
        return result

    def run(self, argv, *, timeout, stdout_limit):
        self.commands.append(argv)
        claim_sha, proof_sha = pin(self.public)["sha256"], pin(self.proof)["sha256"]
        refs = f"claim SHA-256 {claim_sha} and proof SHA-256 {proof_sha}"
        if "--compressed" in argv:
            bundle, handoff = self.compression_outputs
            self.files[Path(argv[-2])] = bundle
            self.files[Path(argv[-1])] = handoff
            stdout = f"verified compressed handoff receipt SHA-256 {pin(handoff)['sha256']}\n"
            self.events.append("compression")
        elif "--verify-compressed" in argv:
            stdout = "verified compressed checkpoint proof\n"
            self.events.append("compression-verification")
        elif "--check-inputs" in argv:
            assert "ZENO_GUEST_PROFILE=relocatable" in argv
            stdout = "prepared fixture inputs match guest profile relocatable\n"
            self.events.append("producer-preflight")
        elif "bin/prover" in argv:
            self.files[Path(argv[-2])] = self.proof
            self.files[Path(argv[-1])] = self.public
            stdout = f"verified shortened batch proof with {refs}\n"
            self.events.append("producer")
        else:
            assert "-test.run=^TestPreparedValidityProof$" in argv
            assert f"SP1_PLONK_PROVER_PUBLIC=objects/{claim_sha}" in argv
            assert f"SP1_PLONK_WRAPPED_PROOF=objects/{proof_sha}" in argv
            assert proof_sha in self.objects and claim_sha in self.objects
            mode = "sp1-fork" if "bin/sp1-fork" in argv else "upstream"
            self.events.append(mode)
            binary_digest = pin(mode.encode())["sha256"]
            stdout = (f"    prepared_proof_test.go:74: verified prepared version 2 batch proof with {refs}"
                      f" using verifier SHA-256 {binary_digest}\n")
            if mode == "sp1-fork" and self.fail_fork:
                stdout = "Test output without a matching proof receipt\n"
        raw = stdout.encode()
        receipt = pin(raw)
        self.objects[receipt["sha256"]] = raw
        return {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": receipt}


class ProofRunTests(unittest.TestCase):
    def setUp(self):
        self.memory = {
            "host_memory_bytes": 96 << 30, "cgroup_limit_bytes": None,
            "effective_memory_bytes": 96 << 30, "minimum_memory_bytes": 64 << 30,
        }
        admission = patch.object(proof_run, "require_producer_memory", return_value=self.memory)
        admission.start()
        self.addCleanup(admission.stop)
        modulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617
        self.key = f"{modulus - 1:064x}"
        self.release_key = b"retained fixture verification key"
        root = b"r" * 32
        registry = hashlib.sha3_256(b"zeno:validity-verifier:v1\x00\x01" + root + self.release_key).hexdigest()
        registry_pin = patch.object(proof_run, "FIXTURE_REGISTRY_ID", registry)
        registry_pin.start()
        self.addCleanup(registry_pin.stop)
        binding = bytes.fromhex(self.key + proof_run.FIXTURE_REGISTRY_ID) + proof_run.FIXTURE_EPOCH.to_bytes(8, "big")
        witness_offset, public_offset = (proof_run.BINDING_OFFSETS[name] for name in ("witness", "public"))
        witness_core = bytes(8_208 - len(binding))
        public_template = bytearray(claim_fixture(1))
        public_template[183:191] = (3).to_bytes(8, "big")
        public_core = public_template[:public_offset] + public_template[public_offset + len(binding):]
        witness = witness_core[:witness_offset] + binding + witness_core[witness_offset:]
        self.public = bytes(public_core[:public_offset] + binding + public_core[public_offset:])
        fixtures = patch.dict(proof_run.REPLAY_FIXTURES, {
            "shortened-head": {
                "start": "0", "end": "3", "witness_bytes": len(witness),
                "witness": pin(witness_core)["sha256"], "public": pin(public_core)["sha256"],
            },
        })
        fixtures.start()
        self.addCleanup(fixtures.stop)
        masked = bytearray(hashlib.sha256(self.public).digest())
        masked[0] &= 0x1F
        self.values = {"witness": witness, "public": self.public, "digest": bytes(masked)}
        self.elf_bytes = b"retained Zeno fixture ELF"
        elf_pin = patch.object(proof_run, "ELF", pin(self.elf_bytes))
        elf_pin.start()
        self.addCleanup(elf_pin.stop)
        self.pins = {name: pin(data) for name, data in self.values.items()}
        self.files = {name: RetainedFile(Path("input") / name, data) for name, data in self.values.items()}
        self.files["elf"] = Path("input/guest.elf")
        self.manifest = {
            "scope": "SYNTHETIC_FIXTURE_POLICY",
            "guestElfSha256": proof_run.ELF["sha256"], "programVKey": self.key,
            "registryId": proof_run.FIXTURE_REGISTRY_ID,
            "ranges": [{"name": "shortened-head", "start": "0", "end": "3"}],
            "artifacts": {f"shortened-head.{name}": meta for name, meta in self.pins.items()},
        }
        self.setup = {
            "status": "COMPLETE",
            "command": {
                "state": "COMPLETE", "actual_exit": 0, "output_complete": True,
                "stdout": pin(f"Verification Key Hash:\n0x{self.key}\n".encode("ascii")),
            },
            "setup": {"elfSha256": proof_run.ELF["sha256"], "programVKey": self.key},
        }
        configurations = {"prover": "native-gnark", **proof_run.GO_CONFIGURATIONS}
        self.binaries = {
            mode: {"path": Path("bin") / mode, "file": pin(mode.encode()), "configuration": profile}
            for mode, profile in configurations.items()
        }
        self.build_logs = {}
        self.add_prover_build_record()
        for mode, profile in proof_run.GO_CONFIGURATIONS.items():
            self.add_build_record(mode, go_build.PROFILES[profile])
        selector = bytes.fromhex(pin(self.release_key)["sha256"][:8])
        self.proof = selector + bytes(32) + root + bytes(proof_run.WRAPPED_PROOF_BYTES - 68)
        self.transfer = {"archive": pin(b"circuit fixture")}

    def add_prover_build_record(self):
        binary = self.binaries["prover"]
        target = go_build.native_target()
        architecture = "aarch64" if target["GOARCH"] == "arm64" else "x86_64"
        suffix = "-apple-darwin" if target["GOOS"] == "darwin" else "-unknown-linux-gnu"
        record = {
            "configuration": "native-gnark", "sdk_commit": prover_build.SDK_COMMIT,
            "example_sha256": prover_build.example_sha256(), "locks": prover_build.LOCK_PINS,
            "target": target, "rustc": {"host": architecture + suffix, "release": "1.91.1"},
            "go_version": go_build.GO_VERSION, "cargo_report": pin(b"cargo build report"), "binary": binary["file"],
        }
        self.retain_build_record(binary, prover_build.RECEIPT_PREFIX, record)

    def add_build_record(self, mode, modules, *, target=None, published_log=None):
        binary = self.binaries[mode]
        settings = {"CGO_ENABLED": "0", **(go_build.native_target() if target is None else target)}
        record = {
            "modfile": binary["configuration"], "tag": go_build.PROOF_TAG, "modules": modules,
            "sources": go_build.source_pins(Path(__file__).parent), "binary": binary["file"],
            "build_info": {
                "Path": go_build.MODULE + ".test", "Main": {"Path": go_build.MODULE},
                "GoVersion": go_build.GO_VERSION,
                "Settings": [{"Key": key, "Value": value} for key, value in settings.items()],
            },
        }
        if published_log is not None:
            record["published_proof"] = {
                "actual_exit": 0, "binary": binary["file"], "stdout": pin(published_log),
                "native_proof_sha256": go_build.PUBLISHED_NATIVE_DIGEST,
            }
        preceding_log = b"/private/runner/compiler: completed build\n" + published_log if published_log is not None else b""
        self.retain_build_record(binary, go_build.RECEIPT_PREFIX, record, preceding_log=preceding_log)

    def retain_build_record(self, binary, prefix, record, *, preceding_log=b""):
        encoded = preceding_log + (prefix + json.dumps(record) + "\n").encode()
        stream = pin(encoded)
        self.build_logs[stream["sha256"]] = encoded
        binary["build"] = {
            "state": "COMPLETE", "actual_exit": 0, "output_complete": True,
            "stdout": binary["file"], "stderr": stream,
        }

    def fixture_file(self, path, expected):
        if isinstance(path, RetainedFile):
            self.assertEqual(pin(path.read_bytes()), expected)
        return path

    def run_fixture(self, task):
        task.objects.update(self.build_logs)
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "stage_release_circuits", return_value=Path("circuits")), \
                patch.object(proof_run, "fingerprint", side_effect=lambda path, size: pin(task.files[path])):
            return proof_run.run_prepared_proof(
                task, transfer=self.transfer, setup_receipt=self.setup, manifest=self.manifest,
                batch="shortened-head", inputs=self.files, binaries=self.binaries,
                decoded_limit=64 << 10, prove_timeout=120,
            )

    def captures_for(self, task):
        task.objects.update(self.build_logs)
        for data in [self.elf_bytes, *self.values.values(), *(role.encode() for role in self.binaries)]:
            task.objects[pin(data)["sha256"]] = data
        return {role: binary["build"] for role, binary in self.binaries.items()}

    def contributed_for(self, task):
        captures = {}
        for name, data in [("proof", task.proof), ("public", task.public)]:
            artifact = pin(data)
            task.objects[artifact["sha256"]] = data
            captures[name] = {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": artifact}
        return captures

    def preflight_for(self):
        wrap_key = pin(self.release_key)
        with (patch.object(bind_replay, "FIXTURE_REGISTRY_ID", proof_run.FIXTURE_REGISTRY_ID),
              patch.multiple(proof_run, KEY_SHA256=wrap_key["sha256"], KEY_BYTES=wrap_key["bytes"])):
            return check_contributed_tail.check_contributed_fixture(
                self.setup, self.values["witness"], self.public, self.public, self.proof, self.release_key,
                proof_sha256=pin(self.proof)["sha256"], public_sha256=pin(self.public)["sha256"],
                scope=self.manifest["scope"], batch="shortened-head",
            )

    def capture_preflight(self, task, report):
        raw = json.dumps(report).encode()
        receipt = pin(raw)
        task.objects[receipt["sha256"]] = raw
        return {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": receipt}

    def verify_contributed_fixture(self, task, received, prior_go=None):
        captures = {mode: capture for mode, capture in self.captures_for(task).items()
                    if mode in proof_run.GO_CONFIGURATIONS}
        key_pin = pin(self.release_key)
        task.objects[key_pin["sha256"]] = self.release_key
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "KEY_SHA256", key_pin["sha256"]), patch.object(proof_run, "KEY_BYTES", key_pin["bytes"]):
            return proof_run.verify_contributed_proof(
                task, received=received, setup_receipt=self.setup, manifest=self.manifest, batch="shortened-head",
                captures=captures, method="copy", prior_go=prior_go,
            )

    def compress_fixture(self):
        task = FixtureTask(self.public, self.proof)
        bundle = b"completed synthetic compression output"
        bundle_pin = pin(bundle)
        task.compression_outputs = bundle, (
            f"zeno-sp1-compressed-v1\n"
            f"sdk_commit={prover_build.SDK_COMMIT}\ncircuit=v6.1.0\nprofile=archived\n"
            f"elf_sha256={pin(self.elf_bytes)['sha256']}\nwitness_sha256={self.pins['witness']['sha256']}\n"
            f"public_sha256={self.pins['public']['sha256']}\nprogram_key={self.key}\n"
            f"bundle_bytes={bundle_pin['bytes']}\nbundle_sha256={bundle_pin['sha256']}\n"
        ).encode("ascii")
        captures = self.captures_for(task)
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "_fingerprint_compressed_output", side_effect=lambda path: pin(task.files[path])), \
                patch.object(proof_run, "fingerprint", side_effect=lambda path, size: pin(task.files[path])):
            result = proof_run.run_captured_compression(
                task, setup_receipt=self.setup, manifest=self.manifest, batch="shortened-head",
                captures=captures, method="copy", prove_timeout=120,
            )
        return task, result

    def test_retains_the_compressed_bundle_and_its_canonical_receipt(self):
        task, result = self.compress_fixture()
        bundle, receipt = task.compression_outputs
        self.assertEqual(result["bundle"], pin(bundle))
        self.assertEqual(result["receipt"], pin(receipt))
        self.assertEqual(result["inputs"]["witness"], self.pins["witness"])
        self.assertEqual(task.object(pin(bundle)["sha256"], len(bundle)).read_bytes(), bundle)
        self.assertEqual(task.object(pin(receipt)["sha256"], len(receipt)).read_bytes(), receipt)
        self.assertEqual(len(task.commands), 1)
        self.assertIn("--compressed", task.commands[0])
        self.assertEqual(set(task.materialized), {"bin/prover"})
        self.assertTrue(any(value.endswith(self.pins["witness"]["sha256"]) for value in task.commands[0]))
        self.assertEqual(task.records["compressed-producer-output.json"], result)

    def verify_compressed_fixture(self, task, handoff):
        capture = self.binaries["prover"]["build"]
        build_log = self.build_logs[capture["stderr"]["sha256"]]
        objects = (self.elf_bytes, self.values["public"], self.values["digest"], b"prover", build_log)
        task.objects.update((pin(data)["sha256"], data) for data in objects)
        captures = {"prover": capture}
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "require_producer_memory") as measure_memory, \
                patch.object(proof_run, "stage_release_circuits") as stage:
            result = proof_run.verify_captured_compression(
                task, compressed_record=handoff, setup_receipt=self.setup, manifest=self.manifest,
                batch="shortened-head", captures=captures, method="copy", verify_timeout=120,
            )
        measure_memory.assert_not_called()
        stage.assert_not_called()
        return result

    def test_verifies_a_transfer_in_a_separate_task(self):
        sender, handoff = self.compress_fixture()
        received = {handoff[name]["sha256"]: sender.objects[handoff[name]["sha256"]]
                    for name in ("bundle", "receipt")}
        receiver = FixtureTask(self.public, self.proof, objects=received)
        result = self.verify_compressed_fixture(receiver, handoff)
        self.assertEqual(result, receiver.records["compressed-transfer-verification.json"])
        self.assertEqual(result["inputs"], handoff["inputs"])
        self.assertEqual(result["bundle"], handoff["bundle"])
        self.assertEqual(result["receipt"], handoff["receipt"])
        self.assertEqual(result["receiver_binary"], self.binaries["prover"]["file"])
        self.assertEqual(set(receiver.materialized), {"bin/prover"})
        self.assertEqual(len(receiver.commands), 1)
        self.assertIn("--verify-compressed", receiver.commands[0])
        self.assertIn(self.pins["witness"]["sha256"], receiver.commands[0])
        self.assertNotIn(self.pins["witness"]["sha256"], receiver.objects)
        self.assertEqual(receiver.files, {})

    def test_does_not_record_confirmation_for_an_interrupted_transfer_verification(self):
        sender, handoff = self.compress_fixture()
        received = {handoff[name]["sha256"]: sender.objects[handoff[name]["sha256"]]
                    for name in ("bundle", "receipt")}
        receiver = FixtureTask(self.public, self.proof, objects=received)
        with patch.object(receiver, "run", return_value={
            "state": "COMPLETE", "actual_exit": None, "output_complete": False,
            "stdout": pin(b"verified compressed checkpoint proof\n"),
        }) as run:
            with self.assertRaisesRegex(ValueError, "did not confirm"):
                self.verify_compressed_fixture(receiver, handoff)
        run.assert_called_once()
        self.assertNotIn("compressed-transfer-verification.json", receiver.records)

    def wrap_compressed_fixture(self, task, handoff):
        captures = self.captures_for(task)
        task.objects.pop(self.pins["witness"]["sha256"])
        def stage(*args):
            self.assertEqual(task.events.count("compression-verification"), 1)
            self.assertEqual(task.commands[-1][-1], handoff["receipt"]["sha256"])
            task.events.append("circuit-stage")
            return Path("circuits")
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "stage_release_circuits", side_effect=stage), \
                patch.object(proof_run, "fingerprint", side_effect=lambda path, size: pin(task.files[path])):
            return proof_run.run_captured_proof(
                task, transfer=self.transfer, setup_receipt=self.setup, manifest=self.manifest,
                batch="shortened-head", captures=captures, method="copy", decoded_limit=64 << 10,
                prove_timeout=120, compressed_record=handoff,
            )

    def test_verifies_transferred_compression_before_staging_and_wraps_without_the_witness(self):
        sender, handoff = self.compress_fixture()
        transferred = {handoff[name]["sha256"]: sender.objects[handoff[name]["sha256"]]
                       for name in ("bundle", "receipt")}
        receiver = FixtureTask(self.public, self.proof, objects=transferred)
        result = self.wrap_compressed_fixture(receiver, handoff)
        self.assertEqual(result["compressed_handoff"]["bundle"], handoff["bundle"])
        self.assertIn("--verify-compressed", receiver.commands[0])
        self.assertIn("--wrap-compressed", receiver.commands[1])
        self.assertEqual(receiver.commands[0][-6], self.pins["witness"]["sha256"])
        self.assertNotIn(f"objects/{self.pins['witness']['sha256']}", receiver.commands[0])
        self.assertEqual(set(result["go"]), set(proof_run.GO_CONFIGURATIONS))
        self.assertLess(receiver.events.index("compression-verification"), receiver.events.index("circuit-stage"))

    def partial_compressed_wrap(self):
        sender, handoff = self.compress_fixture()
        transferred = {handoff[name]["sha256"]: sender.objects[handoff[name]["sha256"]]
                       for name in ("bundle", "receipt")}
        receiver = FixtureTask(self.public, self.proof, objects=transferred, fail_fork=True)
        with self.assertRaisesRegex(RuntimeError, "Both Go configurations"):
            self.wrap_compressed_fixture(receiver, handoff)
        producer = receiver.records["plonk-producer-output.json"]
        go = {mode: receiver.records[f"plonk-go-{mode}.json"] for mode in proof_run.GO_CONFIGURATIONS}
        unused = {handoff["bundle"]["sha256"], handoff["receipt"]["sha256"], self.pins["witness"]["sha256"]}
        retained = {digest: data for digest, data in receiver.objects.items() if digest not in unused}
        return FixtureTask(self.public, self.proof, objects=retained), producer, go

    def resume_compressed_wrap(self, task, producer, go):
        captures = {mode: self.binaries[mode]["build"] for mode in proof_run.GO_CONFIGURATIONS}
        key_pin = pin(self.release_key)
        task.objects[key_pin["sha256"]] = self.release_key
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.multiple(proof_run, KEY_SHA256=key_pin["sha256"], KEY_BYTES=key_pin["bytes"]):
            return proof_run.verify_captured_proof(
                task, producer_record=producer, setup_receipt=self.setup, manifest=self.manifest,
                batch="shortened-head", captures=captures, method="copy", prior_go=go,
            )

    def test_resumes_only_pending_go_check_after_the_compressed_wrap(self):
        task, producer, go = self.partial_compressed_wrap()
        result = self.resume_compressed_wrap(task, producer, go)
        self.assertEqual(list(task.materialized), ["bin/sp1-fork"])
        self.assertEqual(len(task.commands), 1)
        self.assertIn("bin/sp1-fork", task.commands[0])
        self.assertTrue(result["go"]["upstream"]["reused"])
        self.assertEqual(result["proof"], producer["proof"])

    def test_summary_preserves_the_compressed_transfer_after_go_resume(self):
        task, producer, go = self.partial_compressed_wrap()
        result = self.resume_compressed_wrap(task, producer, go)
        handoff = result["compressed_handoff"]
        receiver = handoff["receiver_verification"]
        receiver["argv"] = ["/private/runner/prover", "--verify-compressed"]
        summary = proof_run.summarize_proof_verification(task, result)
        self.assertEqual(summary["compressed_handoff"], {
            "bundle": handoff["bundle"], "receipt": handoff["receipt"],
            "receiver_verification": {"actual_exit": 0, "stdout": receiver["stdout"]},
        })
        self.assertNotIn(handoff["bundle"]["sha256"], task.objects)
        self.assertNotIn(handoff["receipt"]["sha256"], task.objects)
        self.assertNotIn(self.pins["witness"]["sha256"], task.objects)
        self.assertNotIn("/private/", json.dumps(summary))
        self.assertEqual(len(task.commands), 1)

    def test_summary_requires_a_completed_and_retained_compression_check(self):
        task, producer, go = self.partial_compressed_wrap()
        result = self.resume_compressed_wrap(task, producer, go)
        handoff = result["compressed_handoff"]
        receiver = handoff["receiver_verification"]
        for invalid in ({"output_complete": False}, {"actual_exit": False}):
            with self.subTest(receipt=invalid), patch.dict(receiver, invalid):
                with self.assertRaisesRegex(ValueError, "lacks completed receiver verification"):
                    proof_run.summarize_proof_verification(task, result)
        sha = receiver["stdout"]["sha256"]
        task.objects.pop(sha)
        with self.assertRaises(KeyError):
            proof_run.summarize_proof_verification(task, result)

    def test_resume_requires_the_retained_receiver_confirmation(self):
        task, producer, go = self.partial_compressed_wrap()
        producer["compressed_handoff"]["receiver_verification"] = {"state": "INTERRUPTED"}
        with self.assertRaisesRegex(ValueError, "lacks completed receiver verification"):
            self.resume_compressed_wrap(task, producer, go)
        self.assertFalse(task.commands)

    def test_refuses_to_stage_circuits_without_receiver_verification(self):
        sender, handoff = self.compress_fixture()
        received = {
            handoff[name]["sha256"]: sender.objects[handoff[name]["sha256"]]
            for name in ("bundle", "receipt")
        }
        receiver = FixtureTask(self.public, self.proof, objects=received)
        with patch.object(receiver, "run", return_value={
            "state": "COMPLETE", "actual_exit": 0, "output_complete": True,
            "stdout": pin(b"Verification status unavailable"),
        }) as run:
            with self.assertRaisesRegex(ValueError, "did not confirm"):
                self.wrap_compressed_fixture(receiver, handoff)
        run.assert_called_once()
        self.assertIn("--verify-compressed", run.call_args.args[0])
        self.assertNotIn("circuit-stage", receiver.events)

    def test_rejects_a_different_compression_fixture_before_starting_a_command(self):
        _, handoff = self.compress_fixture()
        receiver = FixtureTask(self.public, self.proof)
        with self.assertRaisesRegex(ValueError, "selected prepared fixture"):
            self.wrap_compressed_fixture(receiver, {**handoff, "batch": "shortened-tail"})
        self.assertFalse(receiver.commands)

    def test_verifies_contributed_artifacts_with_both_local_go_captures(self):
        task = FixtureTask(self.public, self.proof)
        received = self.contributed_for(task)
        result = self.verify_contributed_fixture(task, received)
        self.assertEqual(result["origin"], "CONTRIBUTED_ARTIFACTS")
        self.assertEqual(result["received"], received)
        self.assertEqual(result["proof"], pin(self.proof))
        self.assertEqual(list(task.materialized), ["bin/upstream", "bin/sp1-fork"])
        self.assertEqual(task.events[1:4], ["plonk-contributed-inputs.json", "upstream", "plonk-go-upstream.json"])
        self.assertTrue(all(entry["matched_proof_and_claim"] for entry in result["go"].values()))

    def test_benchmarks_the_two_locally_verified_executables(self):
        task = FixtureTask(self.public, self.proof)
        verification = self.verify_contributed_fixture(task, self.contributed_for(task))
        measure = FixtureTask(self.public, self.proof, task.objects)
        captures = {role: self.binaries[role]["build"] for role in proof_run.GO_CONFIGURATIONS}
        target = go_build.native_target()
        benchmark = check_contributed_tail.PREPARED_BENCHMARK.decode()
        claim_sha = verification["public_values"]["sha256"]
        proof_sha = verification["proof"]["sha256"]

        def run(argv, *, timeout, stdout_limit):
            role = next(role for role in captures if f"bin/{role}" in argv)
            self.assertEqual(argv[-7:], check_contributed_tail.PREPARED_BENCHMARK_FLAGS)
            self.assertIn(f"SP1_PLONK_PROVER_PUBLIC=objects/{claim_sha}", argv)
            self.assertIn(f"SP1_PLONK_WRAPPED_PROOF=objects/{proof_sha}", argv)
            self.assertEqual((timeout, stdout_limit), (120, proof_run.LOG_BYTES))
            header = f"goos: {target['GOOS']}\ngoarch: {target['GOARCH']}\npkg: {go_build.MODULE}\ncpu: Fixture CPU\n"
            binary_sha = captures[role]["stdout"]["sha256"]
            stdout = (header + "".join(
                f"{benchmark}\t200\t{ns} ns/op\t9000 B/op\t911 allocs/op\n"
                f"--- BENCH: {benchmark}\n"
                f"    prepared_proof_test.go:123: benchmarking prepared version 2 batch proof with claim SHA-256 {claim_sha} "
                f"and proof SHA-256 {proof_sha} using verifier SHA-256 {binary_sha}\n"
                for ns in (1_100_000, 1_120_000, 1_080_000, 1_110_000, 1_090_000)
            ) + "PASS\n").encode()
            stream = pin(stdout)
            measure.objects[stream["sha256"]] = stdout
            return {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": stream}

        with (patch.object(proof_run, "checked_file", side_effect=self.fixture_file),
              patch.multiple(proof_run, KEY_SHA256=pin(self.release_key)["sha256"], KEY_BYTES=len(self.release_key)),
              patch.object(measure, "run", side_effect=run)):
            result = benchmark_verified_proof(measure, verification, captures, method="clone")
        self.assertEqual(result["cpu_models"], "MATCH")
        self.assertEqual(result["verification"]["proof"], verification["proof"])
        self.assertNotIn("Fixture CPU", json.dumps(result))
        self.assertEqual(measure.records["plonk-proof-benchmarks.json"], result)
        for role, report in result["go"].items():
            self.assertEqual(report["median_ns_per_op"], "1100000")
            self.assertEqual(report["binary"], verification["go"][role]["binary"])
            self.assertEqual(report["stdout"], measure.records[f"plonk-go-benchmark-{role}.json"]["stdout"])
            self.assertEqual(len(report["samples"]), 5)

        upstream = measure.records["plonk-go-benchmark-upstream.json"]
        partial = {**measure.records["plonk-go-benchmark-sp1-fork.json"], "actual_exit": -9, "output_complete": False}
        resumed_task = FixtureTask(self.public, self.proof, task.objects)
        with (patch.object(proof_run, "checked_file", side_effect=self.fixture_file),
              patch.multiple(proof_run, KEY_SHA256=pin(self.release_key)["sha256"], KEY_BYTES=len(self.release_key)),
              patch.object(resumed_task, "run", side_effect=run) as resumed_run):
            resumed = benchmark_verified_proof(
                resumed_task, verification, captures, method="clone",
                prior_benchmarks={"upstream": upstream, "sp1-fork": partial},
            )
        resumed_run.assert_called_once()
        self.assertEqual(list(resumed_task.materialized), ["bin/sp1-fork"])
        self.assertEqual(resumed_task.records["plonk-go-benchmark-upstream.json"], upstream)
        self.assertEqual(resumed["go"]["upstream"]["samples"], result["go"]["upstream"]["samples"])
        self.assertTrue(resumed["go"]["upstream"]["reused"])
        self.assertFalse(resumed["go"]["sp1-fork"]["reused"])

        failed_upstream = {**upstream, "actual_exit": 1}
        successful_fork = measure.records["plonk-go-benchmark-sp1-fork.json"]
        partial_task = FixtureTask(self.public, self.proof, task.objects)
        with (patch.object(proof_run, "checked_file", side_effect=self.fixture_file),
              patch.multiple(proof_run, KEY_SHA256=pin(self.release_key)["sha256"], KEY_BYTES=len(self.release_key)),
              patch.object(partial_task, "run", side_effect=[failed_upstream, successful_fork]) as partial_run):
            with self.assertRaisesRegex(ValueError, "completed bounded Go benchmark for upstream"):
                benchmark_verified_proof(partial_task, verification, captures, method="clone")
        self.assertEqual(partial_run.call_count, 2)
        self.assertEqual(partial_task.records["plonk-go-benchmark-upstream.json"], failed_upstream)
        self.assertEqual(partial_task.records["plonk-go-benchmark-sp1-fork.json"], successful_fork)
        self.assertNotIn("plonk-proof-benchmarks.json", partial_task.records)

        retry_task = FixtureTask(self.public, self.proof, task.objects)
        with (patch.object(proof_run, "checked_file", side_effect=self.fixture_file),
              patch.multiple(proof_run, KEY_SHA256=pin(self.release_key)["sha256"], KEY_BYTES=len(self.release_key)),
              patch.object(retry_task, "run", side_effect=run) as retry_run):
            retry = benchmark_verified_proof(
                retry_task, verification, captures, method="clone",
                prior_benchmarks={"upstream": failed_upstream, "sp1-fork": successful_fork},
            )
        retry_run.assert_called_once()
        self.assertEqual(list(retry_task.materialized), ["bin/upstream"])
        self.assertFalse(retry["go"]["upstream"]["reused"])
        self.assertTrue(retry["go"]["sp1-fork"]["reused"])

        other_build = FixtureTask(self.public, self.proof, task.objects)
        with self.assertRaisesRegex(ValueError, "benchmark fingerprint differs"):
            benchmark_verified_proof(
                other_build, verification, captures, method="clone", prior_benchmarks={"sp1-fork": upstream},
            )
        self.assertFalse(other_build.materialized)

    def test_benchmark_preserves_partial_command_and_requires_both_verified_builds(self):
        task = FixtureTask(self.public, self.proof)
        verification = self.verify_contributed_fixture(task, self.contributed_for(task))
        measure = FixtureTask(self.public, self.proof, task.objects)
        captures = {role: self.binaries[role]["build"] for role in proof_run.GO_CONFIGURATIONS}
        with self.assertRaisesRegex(ValueError, "locally verified sp1-fork build"):
            benchmark_verified_proof(measure, verification, {**captures, "sp1-fork": captures["upstream"]}, method="copy")
        self.assertFalse(measure.materialized)
        incomplete = {"state": "COMPLETE", "actual_exit": -9, "output_complete": False, "stdout": pin(b"partial")}
        with (patch.object(proof_run, "checked_file", side_effect=self.fixture_file),
              patch.multiple(proof_run, KEY_SHA256=pin(self.release_key)["sha256"], KEY_BYTES=len(self.release_key)),
              patch.object(measure, "run", return_value=incomplete) as interrupted_run):
            with self.assertRaisesRegex(ValueError, "completed bounded Go benchmark"):
                benchmark_verified_proof(measure, verification, captures, method="copy")
        interrupted_run.assert_called_once()
        self.assertEqual(measure.records["plonk-go-benchmark-upstream.json"], {
            **incomplete, "flags": check_contributed_tail.PREPARED_BENCHMARK_FLAGS,
        })
        self.assertNotIn("plonk-go-benchmark-sp1-fork.json", measure.records)
        self.assertNotIn("plonk-proof-benchmarks.json", measure.records)

    def test_links_read_only_preflight_with_both_managed_go_verifications(self):
        task = FixtureTask(self.public, self.proof)
        report = self.preflight_for()
        preflight = self.capture_preflight(task, {**report, "runner_note": "/private/runner/log"})
        received = {**self.contributed_for(task), "preflight": preflight}
        result = self.verify_contributed_fixture(task, received)
        self.assertEqual(result["preflight"], preflight["stdout"])
        self.assertEqual(task.records["plonk-contributed-inputs.json"]["received"], received)
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file):
            summary = proof_run.summarize_proof_verification(task, result)
            stale = self.capture_preflight(task, {**report, "program_vkey": "00" * 32})
            with self.assertRaisesRegex(ValueError, "Contributed preflight differs"):
                proof_run.summarize_proof_verification(task, {**result, "preflight": stale["stdout"]})
        self.assertEqual(summary["preflight"], preflight["stdout"])
        self.assertNotIn("/private/", json.dumps(summary))
        self.assertEqual(len(task.commands), 2)

    def test_rejects_a_mixed_preflight_before_materializing_either_verifier(self):
        task = FixtureTask(self.public, self.proof)
        expected, received = self.preflight_for(), self.contributed_for(task)
        for changed in (
            {"proof": {**expected["proof"], "sha256": "00" * 32}},
            {"public_values": {**expected["public_values"], "sha256": "11" * 32}},
            {"range": {**expected["range"], "batchId": "1"}},
            {"program_vkey": "22" * 32},
            {"public_values_digest": "33" * 32},
        ):
            with self.subTest(field=tuple(changed)):
                preflight = self.capture_preflight(task, {**expected, **changed})
                with self.assertRaisesRegex(ValueError, "Contributed preflight differs"):
                    self.verify_contributed_fixture(task, {**received, "preflight": preflight})
        preflight = self.capture_preflight(task, expected)
        with self.assertRaisesRegex(ValueError, "completed capture"):
            incomplete = {**preflight, "output_complete": False}
            self.verify_contributed_fixture(task, {**received, "preflight": incomplete})
        with self.assertRaisesRegex(ValueError, "byte limit"):
            oversized = self.capture_preflight(task, {**expected, "note": " " * proof_run.MAX_PREFLIGHT_BYTES})
            self.verify_contributed_fixture(task, {**received, "preflight": oversized})
        self.assertEqual(task.commands, [])
        self.assertEqual(task.materialized, {})
        self.assertEqual(task.records, {})

    def test_encodes_the_retained_verified_pair_without_rerunning_checks(self):
        task = FixtureTask(self.public, self.proof)
        result = self.verify_contributed_fixture(task, self.contributed_for(task))
        data = proof_run.encode_verified_submission(task, result)
        self.assertEqual(len(task.commands), 2)
        self.assertEqual(data[:4].hex(), "3741ed77")
        self.assertEqual(len(data), 1764)
        self.assertEqual(data[100:736], self.public)
        self.assertEqual(data[772:1736], self.proof)

    def test_rechecks_retained_submission_bytes_against_the_receipt(self):
        task = FixtureTask(self.public, self.proof)
        result = self.run_fixture(task)
        original_object = task.object
        proof_sha = result["proof"]["sha256"]

        def read_object(digest, size):
            if digest == proof_sha:
                return RetainedFile(Path("same-size-proof"), bytes([1]) + self.proof[1:])
            return original_object(digest, size)

        with patch.object(task, "object", side_effect=read_object):
            with self.assertRaisesRegex(ValueError, "verified proof or claim digest"):
                proof_run.encode_verified_submission(task, result)

    def test_binds_settlement_inputs_and_acceptance_to_the_locally_verified_checkpoint_tail(self):
        claim = bytearray(self.public)
        claim[75:83] = (1).to_bytes(8, "big")
        claim[175:183] = (3).to_bytes(8, "big")
        claim[183:191] = (4).to_bytes(8, "big")
        claim = bytes(claim)
        public, proof = pin(claim), pin(self.proof)
        fixture = {**proof_run.CHECKPOINT_REPLAY_FIXTURES["shortened-tail"],
                   "public": pin(claim[:103] + claim[175:])["sha256"]}
        task = FixtureTask(claim, self.proof, {**self.build_logs, public["sha256"]: claim, proof["sha256"]: self.proof})
        release_key = b"Synthetic wrap key for receipt tests"
        wrap = pin(release_key)
        task.objects[wrap["sha256"]] = release_key
        evidence = {
            "batch": "shortened-tail", "scope": "SYNTHETIC_CHECKPOINT_POLICY", "program_vkey": self.key,
            "origin": "CONTRIBUTED_ARTIFACTS", "inputs": {"elf": proof_run.ELF, "public": public},
            "public_values": public, "proof": proof,
        }
        result = proof_run.run_go_checks(task, evidence, self.files, self.binaries,
                                         {role: binary["path"] for role, binary in self.binaries.items()}, Path("wrap-key"))
        acceptance, gated = proof_run.SETTLEMENT_TAIL_TEST, proof_run.SETTLEMENT_GATED_RECEIVE_TEST
        node_test_sha256 = "12" * 32
        message = (
            f"    settlement_sp1_tail_test.go:141: accepted checkpoint [3,4) with claim SHA-256 "
            f"{public['sha256']} and proof SHA-256 {proof['sha256']} using node test SHA-256 {node_test_sha256}\n"
        )
        events = [
            {"Action": "output", "Test": acceptance, "Output": message},
            {"Action": "pass", "Test": acceptance},
            {"Action": "pass", "Test": gated},
            {"Action": "pass"},
        ]

        def retain_json_output(records, *, indent=None):
            raw = b"\n".join(json.dumps(record, indent=indent).encode() for record in records) + b"\n"
            output = pin(raw)
            task.objects[output["sha256"]] = raw
            return {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": output,
                    "argv": ["/private/runner/go"]}

        def retain_test_events(events):
            return retain_json_output({"Package": proof_run.SETTLEMENT_PACKAGE, **event} for event in events)

        command = retain_test_events(events)
        gnark = {"Path": go_build.GNARK, "Version": "v0.14.0", "Dir": "/private/cache/gnark"}
        crypto = {"Path": go_build.CRYPTO, "Version": "v0.19.0", "Dir": "/private/cache/gnark-crypto"}
        listing = retain_json_output([gnark, crypto], indent=2)
        with patch.dict(proof_run.CHECKPOINT_REPLAY_FIXTURES, {"shortened-tail": fixture}), \
                patch.multiple(proof_run, KEY_SHA256=wrap["sha256"], KEY_BYTES=wrap["bytes"]), \
                patch.object(proof_run, "checked_file", side_effect=self.fixture_file):
            env = proof_run.checkpoint_tail_settlement_environment(task, result)
            report = proof_run.summarize_checkpoint_tail_settlement(task, result, command)
            handoff = {"bundle": pin(b"compressed proof"), "receipt": pin(b"compressed receipt"),
                       "receiver_verification": {"actual_exit": 0, "stdout": pin(b"receiver output")}}
            selection = {**proof_run.summarize_proof_verification(task, result), "compressed_handoff": handoff}
            with patch.object(proof_run, "summarize_proof_verification", return_value=selection):
                split = proof_run.summarize_checkpoint_tail_settlement(task, result, command)
            self.assertEqual(split["compressed_handoff"], handoff)
            self.assertNotIn("compressed_handoff", report)
            with_modules = proof_run.summarize_checkpoint_tail_settlement(task, result, command, modules_command=listing)
            legacy_message = message.replace(f" using node test SHA-256 {node_test_sha256}", "")
            legacy = retain_test_events([{**events[0], "Output": legacy_message}, *events[1:]])
            legacy_report = proof_run.summarize_checkpoint_tail_settlement(task, result, legacy)
            self.assertNotIn("node_test_sha256", legacy_report["settlement_rehearsal"])
            repeated = retain_test_events(events[:-1] * 5 + events[-1:])
            repeated_report = proof_run.summarize_checkpoint_tail_settlement(task, result, repeated, test_runs=5)
            self.assertEqual(repeated_report["settlement_rehearsal"]["node_test_sha256"], node_test_sha256)
            with self.assertRaisesRegex(ValueError, "must pass on every expected run"):
                proof_run.summarize_checkpoint_tail_settlement(task, result, command, test_runs=5)
            mixed = {**events[0], "Output": message.replace(node_test_sha256, "99" * 32)}
            different_binary = retain_test_events(events[:-1] * 4 + [mixed, *events[1:]])
            with self.assertRaisesRegex(ValueError, "did not accept the verified claim and proof"):
                proof_run.summarize_checkpoint_tail_settlement(task, result, different_binary, test_runs=5)
            with self.assertRaisesRegex(ValueError, "checkpoint-bound shortened tail"):
                proof_run.checkpoint_tail_settlement_environment(task, {**result, "scope": "SYNTHETIC_FIXTURE_POLICY"})
            with self.assertRaisesRegex(ValueError, "verification for sp1-fork"):
                proof_run.checkpoint_tail_settlement_environment(task, {**result, "go": {"upstream": result["go"]["upstream"]}})
            cases = [
                ("truncated capture", {**command, "output_complete": False}, "completed Settlement rehearsal"),
                ("failed command", {**command, "actual_exit": 1}, "completed Settlement rehearsal"),
                ("skipped guard", retain_test_events([*events[:2], {"Action": "skip", "Test": gated}, events[3]]),
                 "must pass"),
                ("missing package pass", retain_test_events(events[:-1]), "must pass"),
                ("different proof", retain_test_events([{
                    **events[0], "Output": message.replace(proof["sha256"], "0" * 64),
                }, *events[1:]]), "did not accept the verified claim and proof"),
                ("duplicate acceptance", retain_test_events([events[0], *events]),
                 "did not accept the verified claim and proof"),
                ("acceptance logged by another test", retain_test_events([{**events[0], "Test": gated}, *events[1:]]),
                 "did not accept the verified claim and proof"),
            ]
            for label, failed, reason in cases:
                with self.subTest(case=label), self.assertRaisesRegex(ValueError, reason):
                    proof_run.summarize_checkpoint_tail_settlement(task, result, failed)
            for rejected, reason in (
                ({**listing, "output_complete": False}, "completed Settlement module listing"),
                (retain_json_output([gnark, {"Path": go_build.CRYPTO}]), "Invalid Settlement module listing"),
                (retain_json_output([gnark, gnark, crypto]), "Invalid Settlement module listing"),
                (retain_json_output([gnark]), "pinned upstream Go configuration"),
                (retain_json_output([gnark, {**crypto, "Version": "v0.19.3"}]), "pinned upstream Go configuration"),
                (retain_json_output([gnark, {**crypto, "Replace": {"Path": "/private/cache", "Version": ""}}]),
                 "pinned upstream Go configuration"),
            ):
                with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                    proof_run.summarize_checkpoint_tail_settlement(task, result, command, modules_command=rejected)
        self.assertEqual(env, {
            "SP1_PLONK_PROGRAM_KEY": self.key,
            "SP1_PLONK_EXPECTED_PUBLIC": f"objects/{public['sha256']}",
            "SP1_PLONK_EXPECTED_PUBLIC_SHA256": public["sha256"],
            "SP1_PLONK_WRAPPED_PROOF": f"objects/{proof['sha256']}",
            "SP1_PLONK_WRAPPED_PROOF_SHA256": proof["sha256"],
            "SP1_PLONK_KEY": f"objects/{wrap['sha256']}",
        })
        self.assertEqual(report["batch_id"], "1")
        self.assertEqual(report["range"], {"start": "3", "end": "4"})
        self.assertEqual((report["public_values"], report["proof"], report["wrap_key"]), (public, proof, wrap))
        self.assertEqual(report["settlement_rehearsal"], {
            "package": proof_run.SETTLEMENT_PACKAGE, "actual_exit": 0, "stdout": command["stdout"],
            "tests": {acceptance: "PASS", gated: "PASS"},
            "node_test_sha256": node_test_sha256,
        })
        self.assertEqual(with_modules["settlement_rehearsal"], {
            **report["settlement_rehearsal"], "modules": go_build.PROFILES["go.mod"], "module_stdout": listing["stdout"],
        })
        self.assertNotIn("/private/", json.dumps(with_modules))
        self.assertNotIn("/private/", json.dumps(report))
        self.assertEqual(len(task.commands), 2)

    def test_requires_matching_completed_receipts_from_both_go_configurations(self):
        task = FixtureTask(self.public, self.proof)
        result = self.run_fixture(task)
        upstream, fork = (result["go"][name] for name in ("upstream", "sp1-fork"))
        early_exit = {**fork["command"], "actual_exit": 1}
        capped_out = {**fork["command"], "stdout": {"bytes": proof_run.LOG_BYTES + 1}}
        cases = [
            {**result, "go": {"upstream": upstream}},
            {**result, "go": {"upstream": upstream, "sp1-fork": upstream}},
            {**result, "go": {"upstream": upstream, "sp1-fork": {**fork, "command": early_exit}}},
            {**result, "go": {"upstream": upstream, "sp1-fork": {**fork, "command": capped_out}}},
            {**result, "proof": pin(b"\xff" * len(self.proof))},
        ]
        for invalid in cases:
            with self.subTest(verification=invalid), self.assertRaisesRegex(ValueError, "Missing matching"):
                proof_run.encode_verified_submission(task, invalid)

    def test_does_not_attribute_the_same_go_run_to_the_other_build(self):
        task = FixtureTask(self.public, self.proof)
        result = self.run_fixture(task)
        upstream, fork = (result["go"][name] for name in ("upstream", "sp1-fork"))
        misplaced = {**fork, "command": upstream["command"]}
        self.assertFalse(proof_run.reusable_go_result(
            task, misplaced, fork["configuration"], fork["binary"],
            result["public_values"]["sha256"], result["proof"]["sha256"],
        ))
        result["go"]["sp1-fork"] = misplaced
        with self.assertRaisesRegex(ValueError, "Missing matching prepared proof verification for sp1-fork"):
            proof_run.encode_verified_submission(task, result)
        result["go"]["sp1-fork"] = {**misplaced, "binary": upstream["binary"]}
        with self.assertRaisesRegex(ValueError, "pinned sp1.mod build"):
            proof_run.encode_verified_submission(task, result)

    def test_summarizes_verified_runs_with_only_public_build_fields_and_hashes(self):
        for contributed in (False, True):
            with self.subTest(contributed=contributed):
                task = FixtureTask(self.public, self.proof)
                if contributed:
                    result = self.verify_contributed_fixture(task, self.contributed_for(task))
                else:
                    result = self.run_fixture(task)
                    result["producer"]["argv"] = ["/private/runner/prover"]
                result["go"]["upstream"]["command"]["argv"] = ["/private/runner/go-verifier"]
                report = proof_run.summarize_proof_verification(task, result)
                self.assertEqual(report["range"], {"start": "0", "end": "3"})
                self.assertEqual(report["program_vkey"], self.key)
                self.assertEqual(report["public_values"], pin(self.public))
                self.assertEqual(report["proof"], pin(self.proof))
                self.assertEqual(report["origin"], "CONTRIBUTED_ARTIFACTS" if contributed else "LOCAL_PRODUCER")
                self.assertEqual(set(report["go"]), set(proof_run.GO_CONFIGURATIONS))
                for mode, verifier in report["go"].items():
                    self.assertEqual(verifier["modfile"], proof_run.GO_CONFIGURATIONS[mode])
                    self.assertEqual(verifier["actual_exit"], 0)
                self.assertNotIn("/private/", json.dumps(report))
                if contributed:
                    self.assertNotIn("producer", report)
                    self.assertNotIn("circuit_archive", report)
                else:
                    self.assertEqual(report["circuit_archive"], self.transfer["archive"])
                    self.assertEqual(report["producer"]["sdk_commit"], prover_build.SDK_COMMIT)

    def test_summary_refuses_a_receipt_from_the_wrong_go_build_or_batch(self):
        task = FixtureTask(self.public, self.proof)
        result = self.run_fixture(task)
        with self.assertRaisesRegex(ValueError, "claim range or batch ID"):
            proof_run.summarize_proof_verification(task, {**result, "batch": "shortened-tail"})
        result["go"]["sp1-fork"]["build_metadata"] = result["go"]["upstream"]["build_metadata"]
        with self.assertRaisesRegex(ValueError, "pinned sp1.mod build"):
            proof_run.summarize_proof_verification(task, result)

    def test_summary_binds_published_fixture_results_to_retained_build_logs(self):
        log = (b"=== RUN   TestPublishedProof\n    verifier_test.go:105: " + go_build.PUBLISHED_TEST_LOG
               + b"\n--- PASS: TestPublishedProof (0.00s)\nPASS\n")
        for mode, configuration in proof_run.GO_CONFIGURATIONS.items():
            self.add_build_record(mode, go_build.PROFILES[configuration], published_log=log)
        task = FixtureTask(self.public, self.proof)
        result = self.run_fixture(task)
        summary = proof_run.summarize_proof_verification(task, result)
        evidence = {"actual_exit": 0, "native_proof_sha256": go_build.PUBLISHED_NATIVE_DIGEST, "stdout": pin(log)}
        for mode, verifier in summary["go"].items():
            self.assertTrue(verifier["verified"])
            self.assertEqual(verifier["published_proof"], evidence)
        self.assertNotIn("/private/", json.dumps(summary))

        build = result["go"]["upstream"]["build_metadata"]
        raw = task.objects[build["sha256"]]
        for altered in (raw.replace(log, b"", 1), raw.replace(b"=== RUN   ", b"=== OTHER ", 1)):
            with self.subTest(altered_bytes=len(altered)):
                changed = pin(altered)
                task.objects[changed["sha256"]] = altered
                result["go"]["upstream"]["build_metadata"] = changed
                with self.assertRaisesRegex(ValueError, "published SP1 fixture stdout"):
                    proof_run.summarize_proof_verification(task, result)
        self.add_build_record("upstream", go_build.PROFILES["go.mod"], published_log=b"PASS\n")
        task.objects.update(self.build_logs)
        result["go"]["upstream"]["build_metadata"] = self.binaries["upstream"]["build"]["stderr"]
        with self.assertRaisesRegex(ValueError, "published SP1 fixture stdout"):
            proof_run.summarize_proof_verification(task, result)

    def test_packs_canonical_offsets_and_padding_for_each_asset_flow_width(self):
        for count in range(17):
            with self.subTest(count=count):
                claim = claim_fixture(count)
                data = proof_run._pack_submit_validity_batch(claim, self.proof)
                self.assertEqual(len(data), 1668 + 96 * count)
                self.assertEqual(int.from_bytes(data[4:36], "big"), 64)
                self.assertEqual(int.from_bytes(data[36:68], "big"), 100 + len(claim))
                self.assertEqual(int.from_bytes(data[68:100], "big"), len(claim))
                claim_end = 100 + len(claim)
                self.assertEqual(data[100:claim_end], claim)
                self.assertEqual(data[claim_end:claim_end + 4], bytes(4))
                proof_start = claim_end + 36
                self.assertEqual(int.from_bytes(data[claim_end + 4:proof_start], "big"), len(self.proof))
                self.assertEqual(data[proof_start:proof_start + len(self.proof)], self.proof)
                self.assertEqual(data[-28:], bytes(28))

    def test_refuses_noncanonical_claim_and_proof_sizes(self):
        cases = [
            (self.public + b"\0", self.proof, "asset-flow length"),
            (claim_fixture(17), self.proof, "version 2 claim"),
            (self.public, self.proof[:-1], "964-byte wrapped proof"),
        ]
        for claim, proof, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                proof_run._pack_submit_validity_batch(claim, proof)

    def test_refuses_incomplete_or_mismatched_handoffs_before_materializing(self):
        task = FixtureTask(self.public, self.proof)
        received = self.contributed_for(task)
        public, proof = received["public"], received["proof"]
        cases = [
            ({**received, "proof": {**proof, "output_complete": False}}, "Completed captures"),
            ({**received, "proof": {**proof, "stdout": pin(b"short")}}, "964-byte SP1 proof"),
            ({**received, "public": {**public, "stdout": pin(bytes(len(self.public)))}}, "independently prepared claim"),
        ]
        for invalid, expected in cases:
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, expected):
                self.verify_contributed_fixture(task, invalid)
        self.assertEqual(task.commands, [])
        self.assertEqual(task.materialized, {})
        self.assertEqual(task.records, {})

    def test_refuses_invalid_contributed_wrapper_before_materializing(self):
        cases = (
            (bytes(proof_run.WRAPPED_PROOF_BYTES), "SP1 v6.1.0 proof header"),
            (self.proof[:35] + b"\x01" + self.proof[36:], "SP1 v6.1.0 proof header"),
            (self.proof[:36] + b"x" + self.proof[37:], "recursion root or proof nonce"),
            (self.proof[:68] + proof_run.SCALAR_MODULUS.to_bytes(32, "big") + self.proof[100:],
             "recursion root or proof nonce"),
        )
        for proof, error in cases:
            with self.subTest(error=error, proof=pin(proof)["sha256"]):
                task = FixtureTask(self.public, proof)
                with self.assertRaisesRegex(ValueError, error):
                    self.verify_contributed_fixture(task, self.contributed_for(task))
                self.assertEqual(task.commands, [])
                self.assertEqual(task.materialized, {})
                self.assertEqual(task.records, {})

    def test_resumes_contributed_proof_with_only_the_unfinished_local_check(self):
        task = FixtureTask(self.public, self.proof, fail_fork=True)
        received = self.contributed_for(task)
        with self.assertRaisesRegex(RuntimeError, "Both Go configurations"):
            self.verify_contributed_fixture(task, received)
        self.assertEqual(task.records["plonk-contributed-inputs.json"]["received"], received)
        prior = {mode: task.records[f"plonk-go-{mode}.json"] for mode in proof_run.GO_CONFIGURATIONS}
        resumed = FixtureTask(self.public, self.proof, objects=task.objects)
        result = self.verify_contributed_fixture(resumed, received, prior_go=prior)
        self.assertEqual(list(resumed.materialized), ["bin/sp1-fork"])
        self.assertEqual(len(resumed.commands), 1)
        self.assertTrue(result["go"]["upstream"]["reused"])
        self.assertFalse(result["go"]["sp1-fork"]["reused"])

    def test_captured_proof_uses_protected_inputs_and_resumes_only_the_unfinished_check(self):
        task = FixtureTask(self.public, self.proof, fail_fork=True)
        captures = self.captures_for(task)
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "stage_release_circuits", return_value=Path("circuits")), \
                patch.object(proof_run, "fingerprint", side_effect=lambda path, size: pin(task.files[path])):
            with self.assertRaisesRegex(RuntimeError, "Both Go configurations"):
                proof_run.run_captured_proof(
                    task, transfer=self.transfer, setup_receipt=self.setup, manifest=self.manifest,
                    batch="shortened-head", captures=captures, method="copy", decoded_limit=64 << 10, prove_timeout=120,
                )
        self.assertEqual(list(task.materialized), ["bin/prover", "bin/upstream", "bin/sp1-fork"])
        self.assertTrue(all(alias["method"] == "copy" and alias["file"].mode == 0o700 for alias in task.materialized.values()))
        self.assertIn(f"objects/{proof_run.ELF['sha256']}", task.commands[0])
        self.assertIn(f"objects/{self.pins['witness']['sha256']}", task.commands[0])

        resumed = FixtureTask(self.public, self.proof, objects=task.objects)
        key = b"retained fixture verification key"
        key_pin = pin(key)
        resumed.objects[key_pin["sha256"]] = key
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "KEY_SHA256", key_pin["sha256"]), patch.object(proof_run, "KEY_BYTES", key_pin["bytes"]):
            result = proof_run.verify_captured_proof(
                resumed, producer_record=task.records["plonk-producer-output.json"], setup_receipt=self.setup,
                manifest=self.manifest, batch="shortened-head", captures=captures, method="copy",
                prior_go={mode: task.records[f"plonk-go-{mode}.json"] for mode in proof_run.GO_CONFIGURATIONS},
            )
        self.assertEqual(list(resumed.materialized), ["bin/sp1-fork"])
        self.assertEqual(resumed.records["plonk-executable-materialization.json"]["reused_verifiers"], ["upstream"])
        self.assertEqual(len(resumed.commands), 1)
        self.assertIn("bin/sp1-fork", resumed.commands[0])
        self.assertTrue(result["go"]["upstream"]["reused"])
        self.assertEqual(result["proof"], pin(self.proof))

    def test_relocatable_producer_checks_inputs_before_circuit_staging_and_retains_its_pins(self):
        profile = "relocatable"
        elf = b"synthetic relocatable guest for runner unit tests"
        elf_pin = pin(elf)
        witness = self.values["witness"][:3144]
        public = bytearray(self.public)
        public[75:83] = (1).to_bytes(8, "big")
        public[175:183] = (3).to_bytes(8, "big")
        public[183:191] = (4).to_bytes(8, "big")
        public = bytes(public)
        digest = bytearray(hashlib.sha256(public).digest())
        digest[0] &= 0x1F
        values = {"witness": witness, "public": public, "digest": bytes(digest)}
        batch = "shortened-tail"
        fixture = {"start": "3", "end": "4", "batch_id": "1", "witness_bytes": len(witness)}
        for name, offset in proof_run.BINDING_OFFSETS.items():
            data = values[name]
            fixture[name] = pin(data[:offset] + data[offset + 72:])["sha256"]
        manifest = {
            **self.manifest,
            "scope": "SYNTHETIC_CHECKPOINT_POLICY",
            "guestElfSha256": elf_pin["sha256"],
            "ranges": [proof_run.fixture_range(batch, fixture)],
            "artifacts": {f"{batch}.{name}": pin(data) for name, data in values.items()},
        }
        setup = {**self.setup, "setup": {**self.setup["setup"], "elfSha256": elf_pin["sha256"]}}
        task = FixtureTask(public, self.proof)
        captures = self.captures_for(task)
        for data in (elf, *values.values()):
            task.objects[pin(data)["sha256"]] = data
        key_pin = pin(self.release_key)
        task.objects[key_pin["sha256"]] = self.release_key

        def staged(*args):
            self.assertIn("producer-input-preflight.json", task.records)
            return Path("circuits")

        common = {"setup_receipt": setup, "manifest": manifest, "batch": batch, "captures": captures, "method": "copy"}
        with patch.dict(proof_run.GUEST_ELF_PROFILES, {profile: elf_pin}), \
                patch.dict(proof_run.CHECKPOINT_REPLAY_FIXTURES, {batch: fixture}), \
                patch.object(proof_run, "checked_file", side_effect=self.fixture_file), \
                patch.object(proof_run, "stage_release_circuits", side_effect=staged) as staging, \
                patch.object(proof_run, "fingerprint", side_effect=lambda path, size: pin(task.files[path])), \
                patch.object(proof_run, "KEY_SHA256", key_pin["sha256"]), \
                patch.object(proof_run, "KEY_BYTES", key_pin["bytes"]):
            with self.assertRaisesRegex(ValueError, "same authorized program"):
                proof_run.run_captured_proof(task, transfer=self.transfer, decoded_limit=64 << 10,
                                             prove_timeout=120, **common)
            self.assertEqual(task.commands, [])
            result = proof_run.run_captured_proof(task, transfer=self.transfer, decoded_limit=64 << 10,
                                                  prove_timeout=120, guest_profile=profile, **common)
            self.assertEqual(result["inputs"]["elf"], elf_pin)
            self.assertEqual(task.events[:4], [
                "plonk-executable-materialization.json", "producer-memory.json",
                "producer-preflight", "producer-input-preflight.json",
            ])
            self.assertIn("--check-inputs", task.commands[0])
            self.assertIn(f"objects/{elf_pin['sha256']}", task.commands[0])
            self.assertIn("ZENO_GUEST_PROFILE=relocatable", task.commands[1])
            staging.assert_called_once()
            retained = task.records["plonk-producer-output.json"]
            resumed = FixtureTask(public, self.proof, objects=task.objects)
            recovered = proof_run.verify_captured_proof(resumed, producer_record=retained, guest_profile=profile,
                                                        **common)
            self.assertEqual(recovered["inputs"], result["inputs"])
            self.assertEqual(len(resumed.commands), 2)
            summary = proof_run.summarize_proof_verification(resumed, recovered, guest_profile=profile)
            self.assertEqual(summary["guest_elf"], elf_pin)

            with self.assertRaisesRegex(ValueError, "program key for the pinned ELF"):
                proof_run.checkpoint_tail_settlement_environment(resumed, recovered)
            env = proof_run.checkpoint_tail_settlement_environment(resumed, recovered, guest_profile=profile)
            self.assertEqual(env["SP1_PLONK_PROGRAM_KEY"], self.key)
            self.assertEqual(env["SP1_PLONK_EXPECTED_PUBLIC_SHA256"], pin(public)["sha256"])
            self.assertEqual(env["SP1_PLONK_WRAPPED_PROOF_SHA256"], pin(self.proof)["sha256"])
            self.assertEqual(env["SP1_PLONK_KEY"], f"objects/{key_pin['sha256']}")

    def test_refuses_unconfirmed_relocatable_preflight_before_staging(self):
        complete = {"state": "COMPLETE", "actual_exit": 0, "output_complete": True, "stdout": pin(b"other output")}
        task = FixtureTask(self.public, self.proof)
        with patch.object(proof_run, "require_producer_memory"), \
                patch.object(proof_run, "check_prepared_inputs", return_value=(self.key, self.files, self.pins)), \
                patch.object(proof_run, "check_executables", return_value={"prover": Path("bin/prover")}), \
                patch.object(task, "run", return_value=complete) as run, \
                patch.object(proof_run, "stage_release_circuits") as staging:
            with self.assertRaisesRegex(ValueError, "did not confirm"):
                proof_run.run_prepared_proof(task, transfer=self.transfer, setup_receipt=self.setup,
                                              manifest=self.manifest, batch="shortened-tail", inputs=self.files,
                                              binaries=self.binaries, decoded_limit=64 << 10, prove_timeout=120,
                                              guest_profile="relocatable")
            run.assert_called_once()
            staging.assert_not_called()
        self.assertEqual(task.files, {})

    def test_checks_all_capture_bounds_before_materializing_an_executable(self):
        task = FixtureTask(self.public, self.proof)
        captures = self.captures_for(task)
        captures["sp1-fork"] = {**captures["sp1-fork"], "stdout": {"bytes": proof_run.MAX_GO_BYTES + 1, "sha256": "11" * 32}}
        with self.assertRaisesRegex(ValueError, "bounded executable capture is required for sp1-fork"):
            proof_run.materialize_captures(task, captures, proof_run.PROOF_CONFIGURATIONS, "copy")
        self.assertEqual(task.materialized, {})

    def test_retains_producer_outputs_before_both_go_checks(self):
        task = FixtureTask(self.public, self.proof)
        result = self.run_fixture(task)
        self.assertEqual(set(result["go"]), set(proof_run.GO_CONFIGURATIONS))
        self.assertTrue(all(entry["matched_proof_and_claim"] for entry in result["go"].values()))
        self.assertEqual(task.records["producer-memory.json"], self.memory)
        self.assertEqual(task.events[:7], [
            "producer-memory.json", "producer", "plonk-producer-output.json", "wrapped-proof.bin", "prover-public.bin",
            "upstream", "plonk-go-upstream.json",
        ])
        self.assertEqual(task.events[-1], "plonk-proof-verification.json")

    def test_replays_go_from_retained_outputs_after_a_missing_confirmation(self):
        failed = FixtureTask(self.public, self.proof, fail_fork=True)
        with self.assertRaisesRegex(RuntimeError, "Both Go configurations"):
            self.run_fixture(failed)
        self.assertIn("plonk-go-sp1-fork.json", failed.records)
        self.assertNotIn("plonk-proof-verification.json", failed.records)

        resumed = FixtureTask(self.public, self.proof, objects=failed.objects)
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file):
            result = proof_run.verify_retained_proof(
                resumed, producer_record=failed.records["plonk-producer-output.json"],
                setup_receipt=self.setup, manifest=self.manifest, batch="shortened-head",
                inputs=self.files, binaries=self.binaries, release_key=Path("release/plonk_vk.bin"),
                prior_go={mode: failed.records[f"plonk-go-{mode}.json"] for mode in proof_run.GO_CONFIGURATIONS},
            )
        self.assertEqual(len(resumed.commands), 1)
        self.assertTrue(result["go"]["upstream"]["reused"])
        self.assertFalse(result["go"]["sp1-fork"]["reused"])
        self.assertEqual(result["proof"], pin(self.proof))

    def test_requires_the_prepared_claim_digest_and_complete_setup(self):
        bad = dict(self.values)
        bad["digest"] = bytes(32)
        self.files["digest"] = RetainedFile(Path("input/digest"), bad["digest"])
        self.manifest["artifacts"]["shortened-head.digest"] = pin(bad["digest"])
        with patch.object(proof_run, "checked_file", side_effect=self.fixture_file):
            with self.assertRaisesRegex(ValueError, "authorized statement"):
                proof_run.check_prepared_inputs(self.setup, self.manifest, "shortened-head", self.files)
            self.setup["command"]["output_complete"] = False
            with self.assertRaisesRegex(ValueError, "completed SP1 program setup"):
                proof_run.check_prepared_inputs(self.setup, self.manifest, "shortened-head", self.files)

    def test_checks_regular_file_size_and_digest(self):
        source = Path(__file__)
        expected = pin(source.read_bytes())
        self.assertEqual(proof_run.checked_file(source, expected), source)
        with self.assertRaisesRegex(ValueError, "identity or size"):
            proof_run.checked_file(source, {**expected, "bytes": expected["bytes"] - 1})

    def test_checks_the_retained_fixture_even_with_a_matching_manifest_digest(self):
        task = FixtureTask(self.public, self.proof)
        witness = b"\x01" + self.values["witness"][1:]
        self.files["witness"] = RetainedFile(Path("input/witness"), witness)
        self.manifest["artifacts"]["shortened-head.witness"] = pin(witness)
        with self.assertRaisesRegex(ValueError, "differs from the retained shortened-head fixture"):
            self.run_fixture(task)
        self.assertEqual(task.commands, [])

    def test_runs_checkpoint_fixture_under_its_own_scope(self):
        self.manifest["scope"] = "SYNTHETIC_CHECKPOINT_POLICY"
        self.manifest["ranges"][0]["batchId"] = "0"
        fixture = {**proof_run.REPLAY_FIXTURES["shortened-head"], "batch_id": "0"}
        with patch.dict(proof_run.CHECKPOINT_REPLAY_FIXTURES, {"shortened-head": fixture}):
            task = FixtureTask(self.public, self.proof)
            result = self.run_fixture(task)
            self.assertEqual(result["scope"], self.manifest["scope"])
            self.assertEqual(set(result["go"]), set(proof_run.GO_CONFIGURATIONS))
            self.manifest["ranges"][0]["batchId"] = "12"
            task = FixtureTask(self.public, self.proof)
            with self.assertRaisesRegex(ValueError, "manifest does not cover the selected batch"):
                self.run_fixture(task)
            self.assertEqual(task.commands, [])

    def test_byte_bounded_checkpoint_requires_its_exact_range_and_size(self):
        batch = "byte-bounded-head"
        self.manifest["scope"] = "SYNTHETIC_CHECKPOINT_POLICY"
        self.manifest["ranges"] = [{"name": batch, "start": "0", "end": "2", "batchId": "0"}]
        self.manifest["artifacts"] = {
            f"{batch}.{name}": {**pin, "bytes": 6_660 if name == "witness" else pin["bytes"]}
            for name, pin in self.pins.items()
        }
        _, fixture, pins = proof_run.prepared_input_pins(self.setup, self.manifest, batch)
        self.assertEqual(fixture["end"], "2")
        self.assertEqual(pins["witness"]["bytes"], 6_660)
        self.manifest["ranges"][0]["end"] = "3"
        with self.assertRaisesRegex(ValueError, "does not cover"):
            proof_run.prepared_input_pins(self.setup, self.manifest, batch)
        self.manifest["ranges"][0]["end"] = "2"
        self.manifest["artifacts"][f"{batch}.witness"]["bytes"] += 1
        with self.assertRaisesRegex(ValueError, "fixture sizes differ"):
            proof_run.prepared_input_pins(self.setup, self.manifest, batch)

    def test_uses_checkpoint_content_pins_even_with_matching_manifest_hashes(self):
        self.manifest["scope"] = "SYNTHETIC_CHECKPOINT_POLICY"
        self.manifest["ranges"][0]["batchId"] = "0"
        task = FixtureTask(self.public, self.proof)
        with self.assertRaisesRegex(ValueError, "differs from the retained shortened-head fixture"):
            self.run_fixture(task)
        self.assertEqual(task.commands, [])

    def test_requires_the_selected_epoch_in_the_prepared_witness(self):
        task = FixtureTask(self.public, self.proof)
        witness = self.values["witness"]
        offset = proof_run.BINDING_OFFSETS["witness"] + 64
        older = witness[:offset] + (proof_run.FIXTURE_EPOCH - 1).to_bytes(8, "big") + witness[offset + 8:]
        self.files["witness"] = RetainedFile(Path("input/witness"), older)
        self.manifest["artifacts"]["shortened-head.witness"] = pin(older)
        with self.assertRaisesRegex(ValueError, "differs from the selected program, registry or epoch"):
            self.run_fixture(task)
        self.assertEqual(task.commands, [])

    def test_checks_resolved_go_modules_before_starting_the_prover(self):
        task = FixtureTask(self.public, self.proof)
        self.add_build_record("sp1-fork", go_build.PROFILES["go.mod"])
        with self.assertRaisesRegex(ValueError, "pinned sp1.mod build"):
            self.run_fixture(task)
        self.assertEqual(task.commands, [])

    def test_checks_both_go_targets_before_starting_the_prover(self):
        task = FixtureTask(self.public, self.proof)
        arm64 = {"GOOS": "linux", "GOARCH": "arm64"}
        amd64 = {"GOOS": "linux", "GOARCH": "amd64"}
        self.add_build_record("upstream", go_build.PROFILES["go.mod"], target=arm64)
        self.add_build_record("sp1-fork", go_build.PROFILES["sp1.mod"], target=amd64)
        with patch.object(go_build, "native_target", return_value=arm64), \
                patch.object(prover_build, "native_target", return_value=arm64), \
                self.assertRaisesRegex(ValueError, "pinned toolchain or native target"):
            self.add_prover_build_record()
            self.run_fixture(task)
        self.assertEqual(task.commands, [])

    def test_requires_a_completed_build_capture_for_the_prover(self):
        task = FixtureTask(self.public, self.proof)
        del self.binaries["prover"]["build"]
        with self.assertRaisesRegex(ValueError, "Build capture differs from the prover executable"):
            self.run_fixture(task)
        self.assertEqual(task.commands, [])


if __name__ == "__main__":
    unittest.main()
