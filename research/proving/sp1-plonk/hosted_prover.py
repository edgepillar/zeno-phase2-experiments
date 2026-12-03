"""Intake for the reviewed Linux arm64 SP1 workspace build."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import zipfile

import prover_build

RECEIPT_PREFIX = "SP1_HOSTED_BUILD "
EVIDENCE_SHA256 = "b7c272b5e32672f646c6d861d51a3df9cb488ae60e9c1c02721717ef1a20d543"
EVIDENCE_FILE = Path(__file__).with_name("hosted-workspace-build-results.json")
MAX_RECEIPT_BYTES = 32 << 10


def reviewed_evidence():
    with prover_build.regular_input(EVIDENCE_FILE) as stream:
        raw = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(raw) > MAX_RECEIPT_BYTES or hashlib.sha256(raw).hexdigest() != EVIDENCE_SHA256:
        raise ValueError("Hosted evidence differs from the reviewed workspace build")
    return json.loads(raw)


def build_record(evidence):
    build = evidence["build"]
    return {
        "configuration": "native-gnark",
        "sdk_commit": build["sdk_revision"],
        "example_sha256": build["overlay_sha256"],
        "locks": prover_build.LOCK_PINS,
        "target": build["target"],
        "rustc": build["rustc"],
        "go_version": build["go_version"],
        "cargo_report": build["cargo"]["stdout"],
        "binary": build["example"],
        "hosted": {
            "repository": "edgepillar/zeno-docs",
            "run_id": evidence["run"]["id"],
            "run_attempt": evidence["run"]["run_attempt"],
            "workflow_head": evidence["run"]["head_sha"],
            "archive": evidence["archive"],
            "evidence_sha256": EVIDENCE_SHA256,
        },
    }


def verify_build_record(record, artifact, *, target=None, guest_profile="archived"):
    evidence = reviewed_evidence()
    if record != build_record(evidence):
        raise ValueError("Hosted producer receipt differs from the reviewed run and archive")
    if guest_profile not in {"archived", "relocatable"}:
        raise ValueError("Reviewed hosted producer does not support the selected guest profile")
    prover_build.verify_build_record(record, artifact, target=target,
                                     example_digest=evidence["build"]["overlay_sha256"])


def checked_stream(bundle, name, expected):
    if bundle.getinfo(name).file_size != expected["bytes"]:
        raise ValueError(f"Hosted archive member differs from its pinned size: {name}")
    data = bundle.read(name)
    if hashlib.sha256(data).hexdigest() != expected["sha256"]:
        raise ValueError(f"Hosted archive member differs from its pinned digest: {name}")
    return data


def capture(archive_path):
    if not os.environ.get("SPV_TASK_SCRATCH"):
        raise ValueError("Capture the hosted producer inside an owned storage task")
    evidence = reviewed_evidence()
    build = evidence["build"]
    record = build_record(evidence)
    artifact = record["binary"]
    # Intake may precede transfer to a matching native runner. The proof runner
    # verifies its own target against the same pinned build before execution.
    prover_build.verify_build_record(record, artifact, target=record["target"],
                                     example_digest=build["overlay_sha256"])
    archive = evidence["archive"]
    with prover_build.regular_input(archive_path) as stream:
        before = os.fstat(stream.fileno())
        if before.st_size != archive["bytes"]:
            raise ValueError("Hosted build archive differs from its pinned size")
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = stream.read(min(prover_build.MIB, remaining))
            if not chunk:
                raise ValueError("Hosted build archive ended before its pinned size")
            remaining -= len(chunk)
            digest.update(chunk)
        if digest.hexdigest() != archive["sha256"]:
            raise ValueError("Hosted build archive differs from its pinned digest")
        stream.seek(0)

        with zipfile.ZipFile(stream) as bundle:
            names = bundle.namelist()
            if len(names) != 4 or set(names) != {"receipt.json", "cargo.jsonl", "cargo.stderr", prover_build.EXAMPLE}:
                raise ValueError("Unexpected hosted workspace archive members")
            receipt_size = bundle.getinfo("receipt.json").file_size
            if not 0 < receipt_size <= MAX_RECEIPT_BYTES or json.loads(bundle.read("receipt.json")) != build:
                raise ValueError("Hosted workspace build metadata differs from the reviewed run")

            cargo = checked_stream(bundle, "cargo.jsonl", build["cargo"]["stdout"])
            checked_stream(bundle, "cargo.stderr", build["cargo"]["stderr"])
            example = prover_build.release_example_artifact(cargo)
            sdk = PurePosixPath(example["target"]["src_path"]).parents[3]
            if not sdk.is_absolute() or sdk.name != "sp1" or ".." in sdk.parts:
                raise ValueError("Hosted Cargo source path differs from the expected workspace")
            executable = sdk.parent / "target/release/examples" / prover_build.EXAMPLE
            prover_build.check_release_example(example, sdk, executable)
            if bundle.getinfo(prover_build.EXAMPLE).file_size != artifact["bytes"]:
                raise ValueError("Hosted ELF differs from its pinned size")

            with bundle.open(prover_build.EXAMPLE) as binary:
                header = binary.read(20)
                if prover_build.binary_target(header) != record["target"]:
                    raise ValueError("Hosted ELF differs from its pinned target")
                h = hashlib.sha256(header)
                emitted = len(header)
                sys.stdout.buffer.write(header)
                for chunk in iter(lambda: binary.read(prover_build.MIB), b""):
                    emitted += len(chunk)
                    if emitted > artifact["bytes"]:
                        raise ValueError("Hosted ELF exceeded its pinned size")
                    h.update(chunk)
                    sys.stdout.buffer.write(chunk)
            if {"bytes": emitted, "sha256": h.hexdigest()} != artifact:
                raise ValueError("Hosted ELF differs from the reviewed build fingerprint")
        after = os.fstat(stream.fileno())
        if after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
            raise ValueError("Hosted build archive changed during capture")
    sys.stdout.buffer.flush()
    print(RECEIPT_PREFIX + json.dumps(record, sort_keys=True), file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: hosted_prover.py PINNED_HOSTED_BUILD_ZIP")
    capture(sys.argv[1])
