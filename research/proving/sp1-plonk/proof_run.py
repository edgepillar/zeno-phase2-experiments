"""Run one prepared version 2 batch through the managed SP1 and Go path."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat

from circuit_stage import CIRCUIT_VERSION, KEY_BYTES, KEY_SHA256, SDK_COMMIT, stage_release_circuits
from go_build import (
    MAX_BINARY_BYTES as MAX_GO_BYTES, PROFILES, RECEIPT_PREFIX as GO_BUILD_PREFIX, published_proof_confirmed,
    resolved_modules, source_pins,
)
from go_build import verify_build_record as verify_go_build
from hosted_prover import RECEIPT_PREFIX as HOSTED_BUILD_PREFIX, verify_build_record as verify_hosted_prover
from prover_build import MAX_BINARY_BYTES as MAX_PROVER_BYTES, RECEIPT_PREFIX as PROVER_BUILD_PREFIX
from prover_build import verify_build_record as verify_prover_build
from runner_memory import require_producer_memory


ELF = {
    "bytes": 8_516_112,
    "sha256": "9391cba7cb5d0778c6997bfc0160f96869a8b76b58afb55677321de75d1bc6bc",
}
LINUX_REBUILD_PROFILE = "linux-rebuild"
LINUX_REBUILD_PROGRAM_KEY = "00328e6c6e2ee28f00c0d738dea997989698495545ea906cd27d3f192e7bd1e6"
LINUX_REBUILD_INPUT_PINS = {
    "witness": {
        "bytes": 3_144,
        "sha256": "6a95676b545d3c3c631119d0aa73c98f96fd31b002b41a6fdb28023bb9121a8d",
    },
    "public": {
        "bytes": 636,
        "sha256": "ff7ac5df342e19bb5fb0211c41d0b9e82c174c7707a7d48e7d0708f683b0df4e",
    },
    "digest": {
        "bytes": 32,
        "sha256": "5de42e5ed70f3e1589748ba5442e858be84556c017be00179cb3fd55c55c72a9",
    },
}
CHECKPOINT_ONLY_GUEST_PROFILES = {"relocatable", LINUX_REBUILD_PROFILE}
GUEST_ELF_PROFILES = {
    LINUX_REBUILD_PROFILE: {
        "bytes": 8_517_544,
        "sha256": "1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5",
    },
    "archived": ELF,
    "relocatable": {
        "bytes": 8_515_584,
        "sha256": "270b6470afbe45f9b734ff047fa23b07465ddb521365f03616c6522a374f3ac0",
    },
}
REPLAY_FIXTURES = {
    "shortened-head": {
        "start": "0", "end": "3", "witness_bytes": 8_208,
        "witness": "0b657f47bbbbcd9b564c9fe7f5eda721847880f148c245ed3f21d1ef3d7fa062",
        "public": "bd034de0323e0d106a44347b659aa6cb1bc0defb22e07ee0882e8cf1ef134725",
    },
    "shortened-tail": {
        "start": "3", "end": "4", "witness_bytes": 3_144,
        "witness": "416fcfe11f965630ec8d5e7a994b5f34d8b0e26a34989fea52d04befeff5552d",
        "public": "2ac5104e6e5e6b29c9007dee44e5328625f4b37957dddb4dabd48cead9a6ab89",
    },
}
CHECKPOINT_REPLAY_FIXTURES = {
    "byte-bounded-head": {
        "start": "0", "end": "2", "batch_id": "0", "witness_bytes": 6_660,
        "witness": "200c97ee521daadf1db0f5ff39e232d91951df0f9a292fb6e4087daf306e36d0",
        "public": "73ff4fd10455e3a242956de97603da64d92c990b8ad3a66f74175be230c6a078",
    },
    "shortened-head": {
        "start": "0", "end": "3", "batch_id": "0", "witness_bytes": 8_208,
        "witness": "2b5ceebf2ae71812a68bc47bdcb44c12ff4448022c74efdaf4c7c2c3c2a842db",
        "public": "b92ebe7e250408f1b890fb873393f61eda9d4228d955a5bb025f4f15814e3ed7",
    },
    "shortened-tail": {
        "start": "3", "end": "4", "batch_id": "1", "witness_bytes": 3_144,
        "witness": "57a778584a2035c813ec760adbc9f1df09cfbff8b4fe47d8f2cdde26a6cc1793",
        "public": "c715fd1950a712954998049e8063a26988ed797bedd3b27225eafe744d1c9cee",
    },
}
FIXTURES_BY_SCOPE = {
    "SYNTHETIC_FIXTURE_POLICY": REPLAY_FIXTURES,
    "SYNTHETIC_CHECKPOINT_POLICY": CHECKPOINT_REPLAY_FIXTURES,
}
FIXTURE_REGISTRY_ID = "b1a07fecfb131d38e9179b2141199197217074975aba34d1a822c3a9352085f0"
FIXTURE_EPOCH = 4
FIXTURE_CLAIM_BYTES = 636
CLAIM_HEADER_BYTES = 540
ASSET_FLOW_BYTES = 96
MAX_ASSET_FLOWS = 16
MAX_CLAIM_BYTES = CLAIM_HEADER_BYTES + ASSET_FLOW_BYTES * MAX_ASSET_FLOWS
# The program, registry and epoch fields form a contiguous block in each version 2 encoding.
BINDING_OFFSETS = {"witness": len(b"zeno:admitted-batch-witness:v2\0") + 60, "public": 103}
GO_CONFIGURATIONS = {"upstream": "go.mod", "sp1-fork": "sp1.mod"}
PROVER_CONFIGURATIONS = {"prover": "native-gnark"}
PROOF_CONFIGURATIONS = {**PROVER_CONFIGURATIONS, **GO_CONFIGURATIONS}
SCALAR_MODULUS = 0x30644e72_e131a029_b85045b6_8181585d_2833e848_79b97091_43e1f593_f0000001
SETUP_KEY_PREFIX = b"Verification Key Hash:\n0x"
LOG_BYTES = 1 << 20
MAX_PREFLIGHT_BYTES = 32 << 10
MAX_COMPRESSED_BYTES = 64 << 20
MAX_COMPRESSED_RECEIPT_BYTES = 1024
MAX_SETTLEMENT_MODULE_BYTES = 16 << 10
WRAPPED_PROOF_BYTES = 964
SETTLEMENT_PACKAGE = "github.com/zenon-network/go-zenon/vm/embedded/implementation"
SETTLEMENT_TAIL_TEST = "TestSP1CheckpointTailSettlementAcceptance"
SETTLEMENT_GATED_RECEIVE_TEST = "TestValidityBatchReceiveRequiresQualifiedBackend"


def check_wrapped_fixture_proof(proof, release_key, registry_id):
    """Check the pinned SP1 envelope before invoking a cryptographic verifier."""
    if len(release_key) != KEY_BYTES or hashlib.sha256(release_key).hexdigest() != KEY_SHA256:
        raise ValueError("Unexpected SP1 v6.1.0 release verification key")
    if len(proof) != WRAPPED_PROOF_BYTES or proof[:4] != bytes.fromhex(KEY_SHA256[:8]) or any(proof[4:36]):
        raise ValueError("Unexpected SP1 v6.1.0 proof header")
    registry = hashlib.sha3_256(b"zeno:validity-verifier:v1\x00\x01" + proof[36:68] + release_key)
    if registry.hexdigest() != registry_id or int.from_bytes(proof[68:100], "big") >= SCALAR_MODULUS:
        raise ValueError("Unexpected SP1 recursion root or proof nonce")


def complete(receipt):
    return (receipt.get("state") == "COMPLETE"
            and receipt.get("actual_exit") == 0
            and receipt.get("output_complete") is True)


def fingerprint(path, size):
    digest = hashlib.sha256()
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(handle, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != size:
            raise ValueError(f"Unexpected file identity or size for {path.name}")
        remaining = size
        while remaining:
            block = source.read(min(remaining, LOG_BYTES))
            if not block:
                raise ValueError(f"Truncated file {path.name}")
            remaining -= len(block)
            digest.update(block)
        if source.read(1):
            raise ValueError(f"File grew during verification: {path.name}")
    return {"bytes": size, "sha256": digest.hexdigest()}


def checked_file(path, pin):
    path = Path(path)
    if type(pin["bytes"]) is not int or pin["bytes"] <= 0:
        raise ValueError("A positive file size is required")
    if fingerprint(path, pin["bytes"]) != pin:
        raise ValueError(f"File differs from its digest pin: {path.name}")
    return path


def guest_elf_pin(profile):
    return ELF if profile == "archived" else GUEST_ELF_PROFILES[profile]


def check_guest_program_key(profile, key):
    if profile == LINUX_REBUILD_PROFILE and key != LINUX_REBUILD_PROGRAM_KEY:
        raise ValueError("Program key differs from the pinned Linux guest")


def setup_program_key(setup_receipt, *, guest_profile="archived"):
    elf_pin = guest_elf_pin(guest_profile)
    command = setup_receipt.get("command", {})
    if setup_receipt.get("status") != "COMPLETE" or not complete(command):
        raise ValueError("A completed SP1 program setup is required")
    setup = setup_receipt.get("setup", {})
    key = setup.get("programVKey")
    if (setup.get("elfSha256") != elf_pin["sha256"] or not isinstance(key, str) or re.fullmatch("[0-9a-f]{64}", key) is None
            or not 0 < int(key, 16) < SCALAR_MODULUS):
        raise ValueError("Prepared claim and setup must use the same authorized program")
    stdout = SETUP_KEY_PREFIX + key.encode("ascii") + b"\n"
    if command.get("stdout") != {"bytes": len(stdout), "sha256": hashlib.sha256(stdout).hexdigest()}:
        raise ValueError("Program key differs from the captured SP1 setup output")
    check_guest_program_key(guest_profile, key)
    return key


def fixture_range(batch, fixture):
    interval = {"name": batch, "start": fixture["start"], "end": fixture["end"]}
    if "batch_id" in fixture:
        interval["batchId"] = fixture["batch_id"]
    return interval


def prepared_input_pins(setup_receipt, manifest, batch, *, guest_profile="archived"):
    key = setup_program_key(setup_receipt, guest_profile=guest_profile)
    if manifest["guestElfSha256"] != guest_elf_pin(guest_profile)["sha256"] or key != manifest["programVKey"]:
        raise ValueError("Prepared claim and setup must use the same authorized program")
    if (guest_profile in CHECKPOINT_ONLY_GUEST_PROFILES
            and (manifest["scope"], batch) != ("SYNTHETIC_CHECKPOINT_POLICY", "shortened-tail")):
        raise ValueError(f"The {guest_profile} producer uses the batch-1 checkpoint tail")
    fixture = FIXTURES_BY_SCOPE.get(manifest["scope"], {}).get(batch)
    if fixture is None:
        raise ValueError("Expected a prepared version 2 fixture")
    if fixture_range(batch, fixture) not in manifest["ranges"]:
        raise ValueError("Prepared manifest does not cover the selected batch")
    if manifest.get("registryId") != FIXTURE_REGISTRY_ID:
        raise ValueError("Prepared registry differs from the selected version 2 fixture")

    pins = {name: manifest["artifacts"][f"{batch}.{name}"] for name in ("witness", "public", "digest")}
    if (pins["public"]["bytes"] != FIXTURE_CLAIM_BYTES or pins["digest"]["bytes"] != 32
            or pins["witness"]["bytes"] != fixture["witness_bytes"]):
        raise ValueError("Prepared fixture sizes differ from the version 2 profile")
    if guest_profile == LINUX_REBUILD_PROFILE and pins != LINUX_REBUILD_INPUT_PINS:
        raise ValueError("Prepared inputs differ from the pinned Linux checkpoint")
    return key, fixture, pins


def fixture_parts(data, name, batch, fixture, expected_binding=None):
    offset = BINDING_OFFSETS[name]
    end = offset + 72
    before, after = data[:offset], data[end:]
    if expected_binding is not None and data[offset:end] != expected_binding:
        raise ValueError(f"Prepared {name} differs from the selected program, registry or epoch")
    if hashlib.sha256(before + after).hexdigest() != fixture[name]:
        raise ValueError(f"Prepared {name} differs from the retained {batch} fixture")
    return before, after


def check_prepared_inputs(setup_receipt, manifest, batch, inputs, *,
                          guest_profile="archived", include_witness=True):
    key, fixture, pins = prepared_input_pins(setup_receipt, manifest, batch, guest_profile=guest_profile)
    files = {name: checked_file(inputs[name], pin) for name, pin in pins.items()
             if name != "witness" or include_witness}
    files["elf"] = checked_file(inputs["elf"], guest_elf_pin(guest_profile))
    prepared = {name: files[name].read_bytes() for name in BINDING_OFFSETS if name in files}
    binding = bytes.fromhex(key + FIXTURE_REGISTRY_ID) + FIXTURE_EPOCH.to_bytes(8, "big")
    for name, data in prepared.items():
        fixture_parts(data, name, batch, fixture, binding)

    masked = bytearray(hashlib.sha256(prepared["public"]).digest())
    masked[0] &= 0x1F
    if files["digest"].read_bytes() != masked:
        raise ValueError("Prepared bytes differ from the authorized statement")
    return key, files, pins


def reports_verified(task, command, label, public_sha, proof_sha, *, verifier_sha=None):
    if not complete(command):
        return False
    stream = command["stdout"]
    if not 0 < stream["bytes"] <= LOG_BYTES:
        return False
    stdout = task.store.object(stream["sha256"], stream["bytes"]).read_bytes()
    return proof_stdout_matches(stdout, label, public_sha, proof_sha, verifier_sha=verifier_sha)


def proof_stdout_matches(stdout, label, public_sha, proof_sha, *, verifier_sha=None):
    lines = [line.strip().split(": ", 1)[-1] for line in stdout.decode("utf-8").splitlines()]
    expected_line = f"verified {label} with claim SHA-256 {public_sha} and proof SHA-256 {proof_sha}"
    if verifier_sha is not None:
        expected_line += f" using verifier SHA-256 {verifier_sha}"
    return lines.count(expected_line) == 1


def _read_build_metadata(task, role, stream):
    if not 0 < stream["bytes"] <= LOG_BYTES:
        raise ValueError(f"Unexpected build metadata size for {role}")
    data = task.store.object(stream["sha256"], stream["bytes"]).read_bytes()
    return build_metadata_from_log(role, data)


def build_metadata_from_log(role, data):
    accepted = (GO_BUILD_PREFIX,) if role in GO_CONFIGURATIONS else (PROVER_BUILD_PREFIX, HOSTED_BUILD_PREFIX)
    lines = data.splitlines(keepends=True)
    positions = [(index, prefix.encode("ascii")) for index, line in enumerate(lines)
                 for prefix in accepted if line.startswith(prefix.encode("ascii"))]
    if len(positions) != 1:
        raise ValueError(f"Expected one completed build record for {role}")
    index, prefix = positions[0]
    record = json.loads(lines[index][len(prefix):])
    if role == "prover" and (prefix == HOSTED_BUILD_PREFIX.encode("ascii")) != ("hosted" in record):
        raise ValueError("Producer build metadata differs from its declared origin")
    if role in GO_CONFIGURATIONS and record.get("published_proof") is not None:
        pin = _report_pin(record["published_proof"]["stdout"])
        # The builder writes the fixture output immediately before its receipt.
        stdout = b"".join(lines[:index])[-pin["bytes"]:]
        if (len(stdout) != pin["bytes"] or hashlib.sha256(stdout).hexdigest() != pin["sha256"]
                or not published_proof_confirmed(stdout)):
            raise ValueError(f"Missing or mismatched published SP1 fixture stdout for {role}")
    return record


def check_executables(task, binaries, expected_configurations, *, guest_profile="archived"):
    executions = {}
    sources = source_pins(Path(__file__).resolve().parent)
    for role, configuration in expected_configurations.items():
        binary = binaries[role]
        if binary["configuration"] != configuration:
            raise ValueError(f"Executable receipt has the wrong configuration for {role}")
        build = binary.get("build")
        if build is None or not complete(build) or build["stdout"] != binary["file"]:
            raise ValueError(f"Build capture differs from the {role} executable")
        record = _read_build_metadata(task, role, build["stderr"])
        if role in GO_CONFIGURATIONS:
            verify_go_build(record, configuration, binary["file"], sources)
        elif "hosted" in record:
            verify_hosted_prover(record, binary["file"], guest_profile=guest_profile)
        else:
            verify_prover_build(record, binary["file"])
        executions[role] = checked_file(binary["path"], binary["file"])
    return executions


def _producer_environment(task, guest_profile):
    return ["/usr/bin/env", "-i", f"SPV_TASK_SCRATCH={task.scratch}", f"TMPDIR={task.scratch}",
            f"ZENO_GUEST_PROFILE={guest_profile}", "SP1_CIRCUIT_MODE=release", "RUST_LOG=off"]


def _compressed_receipt_bytes(guest_profile, key, inputs, bundle):
    return (
        f"zeno-sp1-compressed-v1\nsdk_commit={SDK_COMMIT}\ncircuit={CIRCUIT_VERSION}\n"
        f"profile={guest_profile}\nelf_sha256={inputs['elf']['sha256']}\n"
        f"witness_sha256={inputs['witness']['sha256']}\n"
        f"public_sha256={inputs['public']['sha256']}\nprogram_key={key}\n"
        f"bundle_bytes={bundle['bytes']}\nbundle_sha256={bundle['sha256']}\n"
    ).encode("ascii")


def _bytes_pin(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _compressed_announcement(receipt):
    return _bytes_pin(f"verified compressed handoff receipt SHA-256 {receipt['sha256']}\n".encode("ascii"))


def _fingerprint_compressed_output(path):
    size = path.lstat().st_size
    if not 0 < size <= MAX_COMPRESSED_BYTES:
        raise ValueError("Compressed SP1 bundle size is outside the managed limit")
    return fingerprint(path, size)


def _compressed_pins(record, guest_profile, key, inputs):
    if not isinstance(record, dict):
        raise ValueError("Expected a compressed handoff record")
    try:
        bundle = _report_pin(record["bundle"])
        receipt = _report_pin(record["receipt"])
    except (KeyError, TypeError) as error:
        raise ValueError("Compressed handoff is missing a valid bundle or receipt pin") from error
    if bundle["bytes"] > MAX_COMPRESSED_BYTES or receipt["bytes"] > MAX_COMPRESSED_RECEIPT_BYTES:
        raise ValueError("Compressed handoff exceeds the managed limits")
    expected = _compressed_receipt_bytes(guest_profile, key, inputs, bundle)
    if receipt != _bytes_pin(expected):
        raise ValueError("Compressed handoff receipt differs from the selected bundle and fixture")
    return bundle, receipt, expected


def _confirmed_compression_verification(receipt):
    return (isinstance(receipt, dict) and type(receipt.get("actual_exit")) is int and complete(receipt)
            and receipt.get("stdout") == _bytes_pin(b"verified compressed checkpoint proof\n"))


def _retained_compressed_handoff(record, guest_profile, key, inputs):
    bundle, receipt, _ = _compressed_pins(record, guest_profile, key, inputs)
    receiver = record.get("receiver_verification")
    if not _confirmed_compression_verification(receiver):
        raise ValueError("Retained compressed handoff lacks completed receiver verification")
    return {
        "bundle": bundle, "receipt": receipt,
        "receiver_verification": {"actual_exit": receiver["actual_exit"], "stdout": receiver["stdout"]},
    }


def _check_compressed_record(task, record, *, batch, scope, guest_profile, key, files, pins):
    inputs = {"elf": guest_elf_pin(guest_profile), **pins}
    if (not isinstance(record, dict) or record.get("profile") != guest_profile
            or record.get("batch") != batch or record.get("scope") != scope
            or record.get("inputs") != inputs or record.get("program_vkey") != key):
        raise ValueError("Compressed handoff differs from the selected prepared fixture")
    bundle, receipt, expected = _compressed_pins(record, guest_profile, key, inputs)
    producer = record.get("producer", {})
    if (not isinstance(producer, dict) or not complete(producer)
            or producer.get("stdout") != _compressed_announcement(receipt)):
        raise ValueError("Compressed handoff receipt differs from the completed compression run")
    bundle_path = task.store.object(bundle["sha256"], bundle["bytes"])
    receipt_path = task.store.object(receipt["sha256"], receipt["bytes"])
    if receipt_path.read_bytes() != expected:
        raise ValueError("Retained compressed handoff receipt differs from its expected bytes")
    return [str(files["elf"]), pins["witness"]["sha256"], str(files["public"]), key,
            str(bundle_path), str(receipt_path), receipt["sha256"]]


def _verify_compressed_proof(task, env, prover, arguments, timeout):
    command = task.run([*env, prover, "--verify-compressed", *arguments],
                       timeout=timeout, stdout_limit=LOG_BYTES)
    if not _confirmed_compression_verification(command):
        raise ValueError("Native verifier did not confirm the transferred compressed proof")
    return command


def run_captured_compression(task, *, setup_receipt, manifest, batch, captures, method,
                             prove_timeout, guest_profile="archived"):
    """Prove and retain a compressed bundle. Keep the prepared witness on this runner."""
    task.record("compression-memory.json", require_producer_memory(compressed=True))
    inputs = prepared_objects(task, setup_receipt, manifest, batch, guest_profile=guest_profile)
    key, files, pins = check_prepared_inputs(setup_receipt, manifest, batch, inputs, guest_profile=guest_profile)
    binaries = materialize_captures(task, captures, PROVER_CONFIGURATIONS, method)
    prover = check_executables(task, binaries, PROVER_CONFIGURATIONS, guest_profile=guest_profile)["prover"]
    bundle_path = task.write("compressed-proof.bin", b"")
    receipt_path = task.write("compressed-receipt.txt", b"")
    command = task.run([
        *_producer_environment(task, guest_profile), str(prover), "--compressed",
        str(files["elf"]), str(files["witness"]), str(files["public"]), key, str(bundle_path), str(receipt_path),
    ], timeout=prove_timeout, stdout_limit=LOG_BYTES)
    if not complete(command):
        raise RuntimeError("SP1 compression did not complete successfully")
    bundle = _fingerprint_compressed_output(bundle_path)
    input_pins = {"elf": guest_elf_pin(guest_profile), **pins}
    expected = _compressed_receipt_bytes(guest_profile, key, input_pins, bundle)
    receipt = fingerprint(receipt_path, len(expected))
    if receipt != _bytes_pin(expected) or command.get("stdout") != _compressed_announcement(receipt):
        raise ValueError("Compression output does not confirm the captured bundle and prepared fixture")
    for path, expected_pin in ((bundle_path, bundle), (receipt_path, receipt)):
        if task.preserve(path, expected_pin["sha256"], expected_pin["bytes"]) != expected_pin:
            raise ValueError("Managed compressed output differs from its captured bytes")
    evidence = {
        "profile": guest_profile, "batch": batch, "scope": manifest["scope"],
        "inputs": input_pins, "program_vkey": key,
        "producer_binary": binaries["prover"]["file"],
        "producer_build_metadata": binaries["prover"]["build"]["stderr"],
        "producer": command, "bundle": bundle, "receipt": receipt,
    }
    task.record("compressed-producer-output.json", evidence)
    return evidence


def verify_captured_compression(task, *, compressed_record, setup_receipt, manifest, batch,
                                captures, method, verify_timeout, guest_profile="archived"):
    """Independently verify a transferred compressed proof and retain its binding."""
    inputs = prepared_objects(task, setup_receipt, manifest, batch,
                              guest_profile=guest_profile, include_witness=False)
    key, files, pins = check_prepared_inputs(
        setup_receipt, manifest, batch, inputs, guest_profile=guest_profile, include_witness=False,
    )
    scope = manifest["scope"]
    arguments = _check_compressed_record(
        task, compressed_record, batch=batch, scope=scope, guest_profile=guest_profile,
        key=key, files=files, pins=pins,
    )
    binaries = materialize_captures(task, captures, PROVER_CONFIGURATIONS, method)
    prover = str(check_executables(task, binaries, PROVER_CONFIGURATIONS, guest_profile=guest_profile)["prover"])
    command = _verify_compressed_proof(task, _producer_environment(task, guest_profile),
                                       prover, arguments, verify_timeout)
    evidence = {
        "profile": guest_profile, "batch": batch, "scope": scope,
        "inputs": {"elf": guest_elf_pin(guest_profile), **pins}, "program_vkey": key,
        "bundle": compressed_record["bundle"], "receipt": compressed_record["receipt"],
        "receiver_binary": binaries["prover"]["file"],
        "receiver_build_metadata": binaries["prover"]["build"]["stderr"],
        "command": command,
    }
    task.record("compressed-transfer-verification.json", evidence)
    return evidence


def run_prepared_proof(task, *, transfer, setup_receipt, manifest, batch, inputs,
                       binaries, decoded_limit, prove_timeout, guest_profile="archived", compressed_record=None):
    """Run the prepared proof and Go checks, optionally wrapping a verified handoff."""
    memory = require_producer_memory()
    task.record("producer-memory.json", memory)
    include_witness = compressed_record is None
    key, files, pins = check_prepared_inputs(
        setup_receipt, manifest, batch, inputs, guest_profile=guest_profile, include_witness=include_witness,
    )
    elf_pin = guest_elf_pin(guest_profile)
    executions = check_executables(task, binaries, PROOF_CONFIGURATIONS, guest_profile=guest_profile)
    env = _producer_environment(task, guest_profile)
    prover = str(executions["prover"])
    if include_witness:
        arguments = [str(files["elf"]), str(files["witness"]), str(files["public"]), key]
        if guest_profile in CHECKPOINT_ONLY_GUEST_PROFILES:
            message = f"prepared fixture inputs match guest profile {guest_profile}\n".encode("ascii")
            preflight = task.run([*env, prover, "--check-inputs", *arguments], timeout=30, stdout_limit=4096)
            if not complete(preflight) or preflight.get("stdout") != _bytes_pin(message):
                raise ValueError(f"Native producer did not confirm the pinned {guest_profile} inputs")
            task.record("producer-input-preflight.json", preflight)
    else:
        arguments = _check_compressed_record(
            task, compressed_record, batch=batch, scope=manifest["scope"], guest_profile=guest_profile,
            key=key, files=files, pins=pins,
        )
        verification = _verify_compressed_proof(task, env, prover, arguments, prove_timeout)
        task.record("compressed-receiver-verification.json", verification)
        arguments = ["--wrap-compressed", *arguments]

    circuits = stage_release_circuits(task, transfer, decoded_limit)
    proof_path = task.write("wrapped-proof.bin", b"")
    public_path = task.write("prover-public.bin", b"")
    producer = task.run([
        *env, f"SP1_PLONK_CIRCUIT_PATH={circuits}", prover, *arguments, str(proof_path), str(public_path),
    ], timeout=prove_timeout, stdout_limit=LOG_BYTES)
    if not complete(producer):
        raise RuntimeError("SP1 producer did not complete successfully")
    proof = fingerprint(proof_path, WRAPPED_PROOF_BYTES)
    public = fingerprint(public_path, pins["public"]["bytes"])
    if public != pins["public"]:
        raise ValueError("Prover public values differ from the prepared bytes")
    proof_sha = proof["sha256"]
    public_sha = public["sha256"]
    if not reports_verified(task, producer, "shortened batch proof", public_sha, proof_sha):
        raise ValueError("Producer output does not confirm the captured proof and claim")

    evidence = {
        "batch": batch, "scope": manifest["scope"], "program_vkey": key,
        "inputs": {"elf": elf_pin, **pins},
        "archive": transfer["archive"],
        "producer_binary": binaries["prover"]["file"],
        "producer_build_metadata": binaries["prover"]["build"]["stderr"],
        "producer": producer,
        "proof": proof, "public_values": public,
    }
    if compressed_record is not None:
        evidence["compressed_handoff"] = {
            "bundle": compressed_record["bundle"], "receipt": compressed_record["receipt"],
            "receiver_verification": verification,
        }
    task.record("plonk-producer-output.json", evidence)
    proof_object = task.preserve(proof_path, proof_sha, proof["bytes"])
    public_object = task.preserve(public_path, public_sha, public["bytes"])
    if proof_object != proof or public_object != public:
        raise ValueError("Managed proof objects differ from the producer record")
    return run_go_checks(task, evidence, files, binaries, executions, circuits / CIRCUIT_VERSION / "plonk_vk.bin")


def verify_retained_proof(task, *, producer_record, setup_receipt, manifest, batch,
                          inputs, binaries, release_key, prior_go=None, guest_profile="archived"):
    """Replay the Go checks from the retained producer outputs."""
    key, files, pins = check_prepared_inputs(
        setup_receipt, manifest, batch, inputs, guest_profile=guest_profile,
        include_witness="compressed_handoff" not in producer_record,
    )
    if (producer_record["batch"] != batch or producer_record["scope"] != manifest["scope"]
            or producer_record["inputs"] != {"elf": guest_elf_pin(guest_profile), **pins}
            or producer_record["program_vkey"] != key
            or producer_record["public_values"] != pins["public"]
            or producer_record["proof"]["bytes"] != WRAPPED_PROOF_BYTES):
        raise ValueError("Retained producer output differs from the selected prepared batch")
    if "compressed_handoff" in producer_record:
        _retained_compressed_handoff(
            producer_record["compressed_handoff"], guest_profile, key, {"elf": guest_elf_pin(guest_profile), **pins},
        )
    proof_sha = producer_record["proof"]["sha256"]
    public_sha = producer_record["public_values"]["sha256"]
    if not reports_verified(task, producer_record["producer"], "shortened batch proof", public_sha, proof_sha):
        raise ValueError("Producer receipt does not confirm the retained proof and claim")
    executions = check_executables(task, binaries, GO_CONFIGURATIONS)
    release_key = checked_file(release_key, {"bytes": KEY_BYTES, "sha256": KEY_SHA256})
    return run_go_checks(task, producer_record, files, binaries, executions, release_key, prior_go=prior_go)


def prepared_objects(task, setup_receipt, manifest, batch, *, guest_profile="archived", include_witness=True):
    _, _, pins = prepared_input_pins(setup_receipt, manifest, batch, guest_profile=guest_profile)
    inputs = {"elf": guest_elf_pin(guest_profile), **pins}
    return {name: task.store.object(pin["sha256"], pin["bytes"]) for name, pin in inputs.items()
            if name != "witness" or include_witness}


def materialize_captures(task, captures, configurations, method, reused=()):
    if method not in ("clone", "copy"):
        raise ValueError("Choose an independent clone or an explicit portable copy for executables")
    builds = {}
    for role, configuration in configurations.items():
        capture = captures.get(role, {})
        pin = capture.get("stdout", {})
        size, digest = pin.get("bytes"), pin.get("sha256")
        limit = MAX_PROVER_BYTES if role == "prover" else MAX_GO_BYTES
        if (not complete(capture) or type(size) is not int or not 0 < size <= limit
                or not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
            raise ValueError(f"A completed bounded executable capture is required for {role}")
        path = task.store.object(digest, size)
        builds[role] = {"configuration": configuration, "file": pin, "build": capture, "path": path}

    aliases = {}
    for role, binary in builds.items():
        if role in reused:
            continue
        path = task.materialize(binary["file"]["sha256"], f"bin/{role}", method=method)
        path.chmod(0o700)
        binary["path"] = path
        aliases[role] = binary["file"]
    task.record("plonk-executable-materialization.json", {
        "method": method, "executables": aliases, "reused_verifiers": sorted(reused),
    })
    return builds


def run_captured_proof(task, *, transfer, setup_receipt, manifest, batch, captures,
                       method, decoded_limit, prove_timeout, guest_profile="archived", compressed_record=None):
    """Stage the proof producer and Go verifiers for a one-job or split proof run."""
    inputs = prepared_objects(
        task, setup_receipt, manifest, batch, guest_profile=guest_profile,
        include_witness=compressed_record is None,
    )
    binaries = materialize_captures(task, captures, PROOF_CONFIGURATIONS, method)
    return run_prepared_proof(
        task, transfer=transfer, setup_receipt=setup_receipt, manifest=manifest, batch=batch,
        inputs=inputs, binaries=binaries, decoded_limit=decoded_limit, prove_timeout=prove_timeout,
        guest_profile=guest_profile, compressed_record=compressed_record,
    )


def verify_captured_proof(task, *, producer_record, setup_receipt, manifest, batch, captures,
                          method, prior_go=None, guest_profile="archived"):
    """Resume from retained producer outputs using the Go build captures."""
    inputs = prepared_objects(
        task, setup_receipt, manifest, batch, guest_profile=guest_profile,
        include_witness="compressed_handoff" not in producer_record,
    )
    release_key = task.store.object(KEY_SHA256, KEY_BYTES)
    binaries = materialize_go_captures(task, captures, method, producer_record["proof"],
                                       producer_record["public_values"], prior_go)
    return verify_retained_proof(
        task, producer_record=producer_record, setup_receipt=setup_receipt, manifest=manifest,
        batch=batch, inputs=inputs, binaries=binaries, release_key=release_key, prior_go=prior_go,
        guest_profile=guest_profile,
    )


def check_contributed_preflight(task, pin, evidence):
    """Match a retained read-only check to the prepared fixture and proof captures."""
    if pin["bytes"] > MAX_PREFLIGHT_BYTES:
        raise ValueError("Contributed preflight receipt exceeds its byte limit")
    raw = checked_file(task.store.object(pin["sha256"], pin["bytes"]), pin).read_bytes()
    if len(raw) != pin["bytes"] or hashlib.sha256(raw).hexdigest() != pin["sha256"]:
        raise ValueError("Retained preflight differs from the captured receipt digest")

    receipt = json.loads(raw)
    scope, batch = evidence["scope"], evidence["batch"]
    fixture = FIXTURES_BY_SCOPE[scope][batch]
    digest = bytearray.fromhex(evidence["public_values"]["sha256"])
    digest[0] &= 0x1F
    expected = {
        "status": "CONTRIBUTED_INPUTS_MATCH", "proof_verification": "NOT_RUN",
        "scope": scope, "range": fixture_range(batch, fixture), "registry_id": FIXTURE_REGISTRY_ID,
        "guest_elf_sha256": ELF["sha256"], "program_vkey": evidence["program_vkey"],
        "proof": evidence["proof"], "public_values": evidence["public_values"],
        "public_values_digest": digest.hex(),
    }
    if not isinstance(receipt, dict) or any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError("Contributed preflight differs from the prepared fixture or captured artifacts")


def verify_contributed_proof(task, *, received, setup_receipt, manifest, batch, captures,
                             method, prior_go=None):
    """Verify contributed artifacts against locally prepared inputs and Go build captures."""
    proof_capture, public_capture = received.get("proof", {}), received.get("public", {})
    if not complete(proof_capture) or not complete(public_capture):
        raise ValueError("Completed captures of the contributed proof and public values are required")
    proof, public = proof_capture.get("stdout", {}), public_capture.get("stdout", {})
    digest = proof.get("sha256")
    size = proof.get("bytes")
    if (type(size) is not int or size != WRAPPED_PROOF_BYTES
            or not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None):
        raise ValueError("Expected the contributed 964-byte SP1 proof")

    inputs = prepared_objects(task, setup_receipt, manifest, batch)
    key, files, pins = check_prepared_inputs(setup_receipt, manifest, batch, inputs)
    if public != pins["public"]:
        raise ValueError("Contributed public values differ from the independently prepared claim")
    proof_file = checked_file(task.store.object(digest, size), proof)
    release_key = checked_file(task.store.object(KEY_SHA256, KEY_BYTES), {"bytes": KEY_BYTES, "sha256": KEY_SHA256})
    check_wrapped_fixture_proof(proof_file.read_bytes(), release_key.read_bytes(), manifest["registryId"])
    evidence = {
        "batch": batch, "scope": manifest["scope"], "program_vkey": key,
        "origin": "CONTRIBUTED_ARTIFACTS", "inputs": {"elf": ELF, **pins},
        "received": {"proof": proof_capture, "public": public_capture},
        "proof": proof, "public_values": public,
    }
    if "preflight" in received:
        receipt = received["preflight"]
        if not isinstance(receipt, dict) or type(receipt.get("actual_exit")) is not int or not complete(receipt):
            raise ValueError("A completed capture of the contributed preflight receipt is required")
        pin = _report_pin(receipt["stdout"])
        check_contributed_preflight(task, pin, evidence)
        evidence["preflight"] = pin
        evidence["received"]["preflight"] = receipt
    binaries = materialize_go_captures(task, captures, method, proof, public, prior_go)
    executions = check_executables(task, binaries, GO_CONFIGURATIONS)
    task.record("plonk-contributed-inputs.json", evidence)
    return run_go_checks(task, evidence, files, binaries, executions, release_key, prior_go=prior_go)


def materialize_go_captures(task, captures, method, proof, public, prior_go):
    reused = {
        mode for mode, configuration in GO_CONFIGURATIONS.items()
        if reusable_go_result(task, (prior_go or {}).get(mode, {}), configuration,
                              captures.get(mode, {}).get("stdout"), public["sha256"], proof["sha256"])
    }
    return materialize_captures(task, captures, GO_CONFIGURATIONS, method, reused=reused)


def reusable_go_result(task, prior, configuration, binary, public_sha, proof_sha):
    command = prior.get("command")
    return (binary is not None and prior.get("configuration") == configuration and prior.get("binary") == binary
            and isinstance(command, dict)
            and reports_verified(task, command, "prepared version 2 batch proof", public_sha, proof_sha,
                                 verifier_sha=binary["sha256"]))


def prepared_go_environment(task, evidence, files, release_key):
    proof = evidence["proof"]
    public = evidence["public_values"]
    key = evidence["program_vkey"]
    return [
        "/usr/bin/env", "-i", f"SPV_TASK_SCRATCH={task.scratch}", f"TMPDIR={task.scratch}",
        f"SP1_PLONK_CLAIM_BYTES={public['bytes']}",
        f"SP1_PLONK_EXPECTED_PUBLIC={files['public']}", f"SP1_PLONK_EXPECTED_DIGEST={files['digest']}",
        f"SP1_PLONK_PROGRAM_KEY={key}",
        f"SP1_PLONK_PROVER_PUBLIC={task.store.object(public['sha256'], public['bytes'])}",
        f"SP1_PLONK_WRAPPED_PROOF={task.store.object(proof['sha256'], proof['bytes'])}",
        f"SP1_PLONK_KEY={release_key}",
    ]


def run_go_checks(task, evidence, files, binaries, executions, release_key, *, prior_go=None):
    proof_sha = evidence["proof"]["sha256"]
    public_sha = evidence["public_values"]["sha256"]
    verify_env = prepared_go_environment(task, evidence, files, release_key)
    verifiers = {}
    for mode, configuration in GO_CONFIGURATIONS.items():
        prior = (prior_go or {}).get(mode, {})
        binary = binaries[mode]["file"]
        reused = reusable_go_result(task, prior, configuration, binary, public_sha, proof_sha)
        if reused:
            command, verified = prior["command"], True
        else:
            command = task.run([
                *verify_env, str(executions[mode]), "-test.v", "-test.run=^TestPreparedValidityProof$",
                "-test.count=1",
            ], timeout=120, stdout_limit=LOG_BYTES)
            verified = reports_verified(task, command, "prepared version 2 batch proof", public_sha, proof_sha,
                                        verifier_sha=binary["sha256"])
        verifiers[mode] = {
            "command": command, "matched_proof_and_claim": verified,
            "configuration": configuration, "binary": binary,
            "build_metadata": binaries[mode]["build"]["stderr"], "reused": reused,
        }
        task.record(f"plonk-go-{mode}.json", verifiers[mode])
    if not all(entry["matched_proof_and_claim"] for entry in verifiers.values()):
        raise RuntimeError("Both Go configurations must verify the retained proof")
    result = {**evidence, "go": verifiers}
    task.record("plonk-proof-verification.json", result)
    return result


def _pack_submit_validity_batch(claim, proof):
    """Encode the candidate ABI for the prepared version 2 profile."""
    if (not CLAIM_HEADER_BYTES <= len(claim) <= MAX_CLAIM_BYTES
            or not claim.startswith(b"zeno:settlement-claim:v1\0")
            or claim[69:75] != b"\x00\x02\x00\x01\x00\x01" or claim[495] != 0):
        raise ValueError("Expected a prepared version 2 claim with the qualified outbox and DA profile")
    flow_count = int.from_bytes(claim[536:540], "big")
    if flow_count > MAX_ASSET_FLOWS or len(claim) != CLAIM_HEADER_BYTES + ASSET_FLOW_BYTES * flow_count:
        raise ValueError("Expected the canonical asset-flow length")
    if len(proof) != WRAPPED_PROOF_BYTES:
        raise ValueError("Expected the 964-byte wrapped proof")

    def word(value):
        return value.to_bytes(32, "big")

    def dynamic(data):
        return word(len(data)) + data + bytes(-len(data) % 32)

    selector = hashlib.sha3_256(b"SubmitValidityBatch(bytes,bytes)").digest()[:4]
    claim_tail = dynamic(claim)
    return selector + word(64) + word(64 + len(claim_tail)) + claim_tail + dynamic(proof)


def _verified_submission_objects(task, verification):
    public, proof = verification["public_values"], verification["proof"]
    if (public != verification["inputs"]["public"]
            or not CLAIM_HEADER_BYTES <= public["bytes"] <= MAX_CLAIM_BYTES):
        raise ValueError("Expected the independently prepared claim")
    if proof["bytes"] != WRAPPED_PROOF_BYTES:
        raise ValueError("Expected the 964-byte wrapped proof")

    source_digests = source_pins(Path(__file__).resolve().parent)
    go_builds = {}
    for mode, configuration in GO_CONFIGURATIONS.items():
        entry = verification.get("go", {}).get(mode, {})
        if (entry.get("matched_proof_and_claim") is not True
                or not reusable_go_result(task, entry, configuration, entry.get("binary"),
                                          public["sha256"], proof["sha256"])):
            raise ValueError(f"Missing matching prepared proof verification for {mode}")
        binary = _report_pin(entry["binary"])
        build = _read_build_metadata(task, mode, entry["build_metadata"])
        verify_go_build(build, configuration, binary, source_digests)
        go_builds[mode] = build

    def read_object(pin):
        raw = task.store.object(pin["sha256"], pin["bytes"]).read_bytes()
        if len(raw) != pin["bytes"] or hashlib.sha256(raw).hexdigest() != pin["sha256"]:
            raise ValueError("Retained bytes differ from the verified proof or claim digest")
        return raw

    claim = read_object(public)
    wrapped = read_object(proof)
    if claim[103:135].hex() != verification["program_vkey"]:
        raise ValueError("Prepared claim differs from the verified program key")
    return claim, wrapped, go_builds


def encode_verified_submission(task, verification):
    """Prepare unsigned call data from a locally generated proof verification record."""
    claim, wrapped, _ = _verified_submission_objects(task, verification)
    return _pack_submit_validity_batch(claim, wrapped)


def _checkpoint_tail_settlement_inputs(task, verification, *, guest_profile):
    scope = "SYNTHETIC_CHECKPOINT_POLICY"
    batch = "shortened-tail"
    if (verification.get("scope"), verification.get("batch")) != (scope, batch):
        raise ValueError("Settlement rehearsal requires the checkpoint-bound shortened tail")
    report = summarize_proof_verification(task, verification, guest_profile=guest_profile)
    public, proof, wrap_key = (report[name] for name in ("public_values", "proof", "wrap_key"))
    claim_path = task.store.object(public["sha256"], public["bytes"])
    proof_path = task.store.object(proof["sha256"], proof["bytes"])
    key_path = checked_file(task.store.object(wrap_key["sha256"], wrap_key["bytes"]), wrap_key)
    key = report["program_vkey"]
    binding = bytes.fromhex(key + FIXTURE_REGISTRY_ID) + FIXTURE_EPOCH.to_bytes(8, "big")
    fixture_parts(claim_path.read_bytes(), "public", batch, CHECKPOINT_REPLAY_FIXTURES[batch], binding)
    return report, claim_path, proof_path, key_path


def checkpoint_tail_settlement_environment(task, verification, *, guest_profile="archived"):
    """Resolve the locally verified batch 1 artifacts for the selected guest."""
    report, claim_path, proof_path, key_path = _checkpoint_tail_settlement_inputs(
        task, verification, guest_profile=guest_profile,
    )
    return {
        "SP1_PLONK_PROGRAM_KEY": report["program_vkey"],
        "SP1_PLONK_EXPECTED_PUBLIC": str(claim_path),
        "SP1_PLONK_EXPECTED_PUBLIC_SHA256": report["public_values"]["sha256"],
        "SP1_PLONK_WRAPPED_PROOF": str(proof_path),
        "SP1_PLONK_WRAPPED_PROOF_SHA256": report["proof"]["sha256"],
        "SP1_PLONK_KEY": str(key_path),
    }


def read_settlement_stdout(task, command, *, limit, label):
    if type(command.get("actual_exit")) is not int or not complete(command):
        raise ValueError(f"A completed {label} command is required")
    stdout = _report_pin(command["stdout"])
    if stdout["bytes"] > limit:
        raise ValueError(f"{label} exceeds the output limit")
    raw = task.store.object(stdout["sha256"], stdout["bytes"]).read_bytes()
    if len(raw) != stdout["bytes"] or hashlib.sha256(raw).hexdigest() != stdout["sha256"]:
        raise ValueError(f"{label} output differs from its receipt")
    return stdout, raw


def settlement_test_events(raw):
    events = [json.loads(line) for line in raw.splitlines()]
    if any(not isinstance(event, dict) for event in events):
        raise ValueError("Expected Go test JSON events")
    return [event for event in events if event.get("Package") == SETTLEMENT_PACKAGE]


def summarize_checkpoint_tail_settlement(task, verification, command, *, modules_command=None, test_runs=1,
                                        guest_profile="archived"):
    """Check the local go test -json receipt for a verified checkpoint tail."""
    report, _, _, _ = _checkpoint_tail_settlement_inputs(task, verification, guest_profile=guest_profile)
    stdout, raw = read_settlement_stdout(task, command, limit=LOG_BYTES, label="Settlement rehearsal")

    package = settlement_test_events(raw)
    terminal_actions = ("pass", "fail", "skip")
    for test in (None, SETTLEMENT_TAIL_TEST, SETTLEMENT_GATED_RECEIVE_TEST):
        results = [event["Action"] for event in package
                   if event.get("Test") == test and event.get("Action") in terminal_actions]
        expected_runs = 1 if test is None else test_runs
        if results != ["pass"] * expected_runs:
            raise ValueError("Both Settlement rehearsal tests and their package must pass on every expected run")

    prefix = "accepted checkpoint [3,4) with claim SHA-256 "
    accepted = []
    for event in package:
        if event.get("Action") == "output" and event.get("Test") == SETTLEMENT_TAIL_TEST:
            message = event["Output"].strip().split(": ", 1)[-1]
            if message.startswith(prefix):
                accepted.append(message)
    expected = prefix + report["public_values"]["sha256"] + " and proof SHA-256 " + report["proof"]["sha256"]
    accepted_pattern = re.escape(expected) + r"(?: using node test SHA-256 ([0-9a-f]{64}))?"
    fingerprint = (
        re.fullmatch(accepted_pattern, accepted[0]) if len(accepted) == test_runs and len(set(accepted)) == 1 else None
    )
    if fingerprint is None:
        raise ValueError("Settlement rehearsal did not accept the verified claim and proof")
    binary_evidence = {"node_test_sha256": fingerprint[1]} if fingerprint[1] is not None else {}
    module_evidence = {}
    if modules_command is not None:
        module_stdout, module_raw = read_settlement_stdout(
            task, modules_command, limit=MAX_SETTLEMENT_MODULE_BYTES, label="Settlement module listing",
        )
        try:
            modules = resolved_modules(module_raw.decode("utf-8"))
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ValueError("Invalid Settlement module listing") from None
        if modules != PROFILES["go.mod"]:
            raise ValueError("Settlement modules differ from the pinned upstream Go configuration")
        module_evidence["modules"] = modules
        module_evidence["module_stdout"] = module_stdout
    rehearsal = {
        "scope": report["scope"], "batch_id": report["batch_id"], "range": report["range"],
        "program_vkey": report["program_vkey"], "public_values": report["public_values"],
        "proof": report["proof"], "wrap_key": report["wrap_key"],
        "settlement_rehearsal": {
            "package": SETTLEMENT_PACKAGE, "actual_exit": command["actual_exit"], "stdout": stdout,
            "tests": {SETTLEMENT_TAIL_TEST: "PASS", SETTLEMENT_GATED_RECEIVE_TEST: "PASS"},
            **binary_evidence,
            **module_evidence,
        },
    }
    if "compressed_handoff" in report:
        rehearsal["compressed_handoff"] = report["compressed_handoff"]
    return rehearsal


def _report_pin(pin):
    size, digest = pin["bytes"], pin["sha256"]
    if type(size) is not int or size <= 0 or not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None:
        raise ValueError("Expected a valid artifact size and SHA-256")
    return {"bytes": size, "sha256": digest}


def summarize_proof_verification(task, verification, *, guest_profile="archived"):
    """Select shareable evidence from a completed, locally generated verification record."""
    claim, _, go_builds = _verified_submission_objects(task, verification)
    batch, scope, key = verification["batch"], verification["scope"], verification["program_vkey"]
    fixture = FIXTURES_BY_SCOPE.get(scope, {}).get(batch)
    elf_pin = guest_elf_pin(guest_profile)
    if fixture is None or verification["inputs"]["elf"] != elf_pin or not 0 < int(key, 16) < SCALAR_MODULUS:
        raise ValueError("Expected a prepared fixture and program key for the pinned ELF")
    batch_id = str(int.from_bytes(claim[75:83], "big"))
    interval = {name: str(int.from_bytes(claim[offset:offset + 8], "big"))
                for name, offset in (("start", 175), ("end", 183))}
    if (interval != {name: fixture[name] for name in ("start", "end")}
            or ("batch_id" in fixture and fixture["batch_id"] != batch_id)):
        raise ValueError("Prepared claim range or batch ID differs from the verification record")
    report = {
        "scope": scope, "batch": batch, "batch_id": batch_id, "range": interval,
        "guest_elf": _report_pin(elf_pin), "program_vkey": key,
        "wrap_key": {"bytes": KEY_BYTES, "sha256": KEY_SHA256},
        "public_values": _report_pin(verification["public_values"]), "proof": _report_pin(verification["proof"]),
        "go": {},
    }
    for mode, build in go_builds.items():
        entry = verification["go"][mode]
        info = build["build_info"]
        target = {row["Key"]: row["Value"] for row in info["Settings"]}
        report["go"][mode] = {
            "modfile": build["modfile"], "go_version": info["GoVersion"],
            "os": target["GOOS"], "architecture": target["GOARCH"], "binary": build["binary"],
            "actual_exit": entry["command"]["actual_exit"], "verified": True,
        }
        published = build.get("published_proof")
        if published is not None:
            report["go"][mode]["published_proof"] = {
                "actual_exit": published["actual_exit"], "native_proof_sha256": published["native_proof_sha256"],
                "stdout": _report_pin(published["stdout"]),
            }
    if verification.get("origin") == "CONTRIBUTED_ARTIFACTS":
        report["origin"] = "CONTRIBUTED_ARTIFACTS"
        if "preflight" in verification:
            preflight = _report_pin(verification["preflight"])
            check_contributed_preflight(task, preflight, verification)
            report["preflight"] = preflight
        return report

    producer = verification["producer"]
    if not reports_verified(task, producer, "shortened batch proof",
                            report["public_values"]["sha256"], report["proof"]["sha256"]):
        raise ValueError("Producer receipt does not confirm the retained proof and claim")
    binary = _report_pin(verification["producer_binary"])
    build = _read_build_metadata(task, "prover", verification["producer_build_metadata"])
    verify_prover_build(build, binary)
    report["origin"] = "LOCAL_PRODUCER"
    if "compressed_handoff" in verification:
        handoff = _retained_compressed_handoff(
            verification["compressed_handoff"], guest_profile, key, verification["inputs"],
        )
        stdout = handoff["receiver_verification"]["stdout"]
        task.store.object(stdout["sha256"], stdout["bytes"])
        report["compressed_handoff"] = handoff
    report["circuit_archive"] = _report_pin(verification["archive"])
    report["producer"] = {
        "sdk_commit": build["sdk_commit"], "go_version": build["go_version"],
        "rust_version": build["rustc"]["release"], "os": build["target"]["GOOS"],
        "architecture": build["target"]["GOARCH"], "binary": binary, "actual_exit": producer["actual_exit"],
    }
    return report
