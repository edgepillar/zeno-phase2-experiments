"""Intake for profile-pinned Linux arm64 SP1 workspace builds."""

import argparse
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
LINUX_REBUILD_EVIDENCE = Path(__file__).with_name("hosted-linux-rebuild-workspace-results.json")
LINUX_REBUILD_EVIDENCE_SHA256 = "062972f897de738777faa5ba56b93eaf362842399c4e8453e93d2fec1e04985b"
LINUX_AMD64_EVIDENCE = Path(__file__).with_name("hosted-linux-amd64-workspace-results.json")
LINUX_AMD64_EVIDENCE_SHA256 = "0a32a510168cc7ad3a98244ee7eec29184cbeeb918920ea8a3df8d2708f49a9c"
REVIEWED_BUILDS = {
    ("archived", "arm64"): (EVIDENCE_FILE, EVIDENCE_SHA256, "edgepillar/zeno-docs"),
    ("relocatable", "arm64"): (EVIDENCE_FILE, EVIDENCE_SHA256, "edgepillar/zeno-docs"),
    ("linux-rebuild", "arm64"): (LINUX_REBUILD_EVIDENCE, LINUX_REBUILD_EVIDENCE_SHA256,
                                "edgepillar/zeno-phase2-experiments"),
    ("linux-rebuild", "amd64"): (LINUX_AMD64_EVIDENCE, LINUX_AMD64_EVIDENCE_SHA256,
                                "edgepillar/zeno-phase2-experiments"),
}


def _reviewed_build(guest_profile, host_arch):
    try:
        return REVIEWED_BUILDS[guest_profile, host_arch]
    except KeyError as error:
        raise ValueError("Reviewed hosted producer does not support the selected guest profile and host architecture") from error


def reviewed_evidence(guest_profile="archived", *, host_arch="arm64"):
    path, digest, _ = _reviewed_build(guest_profile, host_arch)
    with prover_build.regular_input(path) as stream:
        raw = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(raw) > MAX_RECEIPT_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Hosted evidence differs from the reviewed workspace build")
    return json.loads(raw)


def build_record(evidence, *, guest_profile="archived", host_arch="arm64"):
    _, evidence_digest, repository = _reviewed_build(guest_profile, host_arch)
    build = evidence["build"]
    if build["target"] != {"GOOS": "linux", "GOARCH": host_arch}:
        raise ValueError("Hosted producer target differs from the selected architecture")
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
            "repository": repository,
            "run_id": evidence["run"]["id"],
            "run_attempt": evidence["run"]["run_attempt"],
            "workflow_head": evidence["run"]["head_sha"],
            "archive": evidence["archive"],
            "evidence_sha256": evidence_digest,
        },
    }


def verify_build_record(record, artifact, *, target=None, guest_profile="archived"):
    if target is None:
        target = prover_build.native_target()
    host_arch = target["GOARCH"] if target["GOOS"] == "linux" else "arm64"
    evidence = reviewed_evidence(guest_profile, host_arch=host_arch)
    expected = build_record(evidence, guest_profile=guest_profile, host_arch=host_arch)
    recorded_repo = record.get("hosted", {}).get("repository")
    if recorded_repo is not None and recorded_repo != expected["hosted"]["repository"]:
        raise ValueError("Reviewed hosted producer does not support the selected guest profile")
    if record != expected:
        raise ValueError("Hosted producer receipt differs from the reviewed run and archive")
    prover_build.verify_build_record(record, artifact, target=target,
                                     example_digest=evidence["build"]["overlay_sha256"])


def checked_stream(bundle, name, expected):
    if bundle.getinfo(name).file_size != expected["bytes"]:
        raise ValueError(f"Hosted archive member differs from its pinned size: {name}")
    data = bundle.read(name)
    if hashlib.sha256(data).hexdigest() != expected["sha256"]:
        raise ValueError(f"Hosted archive member differs from its pinned digest: {name}")
    return data


def verify_archive(archive_path, *, guest_profile="archived", host_arch="arm64", output=None):
    """Authenticate a reviewed archive and optionally stream its bounded executable."""
    evidence = reviewed_evidence(guest_profile, host_arch=host_arch)
    build = evidence["build"]
    record = build_record(evidence, guest_profile=guest_profile, host_arch=host_arch)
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
                if output is not None:
                    output.write(header)
                for chunk in iter(lambda: binary.read(prover_build.MIB), b""):
                    emitted += len(chunk)
                    if emitted > artifact["bytes"]:
                        raise ValueError("Hosted ELF exceeded its pinned size")
                    h.update(chunk)
                    if output is not None:
                        output.write(chunk)
            if {"bytes": emitted, "sha256": h.hexdigest()} != artifact:
                raise ValueError("Hosted ELF differs from the reviewed build fingerprint")
        after = os.fstat(stream.fileno())
        if after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
            raise ValueError("Hosted build archive changed during capture")
    return record


def capture(archive_path, *, guest_profile="archived", host_arch="arm64"):
    if not os.environ.get("SPV_TASK_SCRATCH"):
        raise ValueError("Capture the hosted producer inside an owned storage task")
    record = verify_archive(archive_path, guest_profile=guest_profile, host_arch=host_arch, output=sys.stdout.buffer)
    sys.stdout.buffer.flush()
    print(RECEIPT_PREFIX + json.dumps(record, sort_keys=True), file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--guest-profile", choices=sorted({profile for profile, _ in REVIEWED_BUILDS}),
                        default="archived")
    parser.add_argument("--host-arch", choices=("arm64", "amd64"), default="arm64")
    parser.add_argument("--check-archive", action="store_true",
                        help="verify the reviewed archive without streaming its executable")
    args = parser.parse_args()
    if args.check_archive:
        record = verify_archive(args.archive, guest_profile=args.guest_profile, host_arch=args.host_arch)
        print(json.dumps(record, sort_keys=True))
    else:
        capture(args.archive, guest_profile=args.guest_profile, host_arch=args.host_arch)
