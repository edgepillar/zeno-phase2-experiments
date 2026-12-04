"""Check the reviewed Linux checkpoint input archive without extracting it."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import zipfile

from hosted_prover import checked_stream, reviewed_evidence, verify_archive
from proof_run import (
    BINDING_OFFSETS,
    LINUX_REBUILD_INPUT_PINS,
    LINUX_REBUILD_PROFILE,
    LINUX_REBUILD_PROGRAM_KEY,
    guest_elf_pin,
)
from prover_build import EXAMPLE, native_target, regular_input


STAGED_DIRECTORY = "checkpoint-inputs"


def fixture_archive_pins():
    profile = LINUX_REBUILD_PROFILE
    evidence = reviewed_evidence(profile, host_arch="amd64")
    transfer = evidence["transferred_guest"]
    preflight = evidence["build"]["input_preflight"]
    elf = guest_elf_pin(profile)
    if (transfer["guest"]["elf"] != elf or preflight["elf"] != elf
            or preflight["profile"] != profile or preflight["pins"] != LINUX_REBUILD_INPUT_PINS
            or preflight["program_vkey"] != LINUX_REBUILD_PROGRAM_KEY or preflight["actual_exit"] != 0
            or not preflight["output_complete"]):
        raise ValueError("Hosted inputs differ from the reviewed Linux checkpoint")
    text_key = LINUX_REBUILD_PROGRAM_KEY.encode("ascii")
    return transfer["archive"], {
        "candidate.elf": elf,
        "linux.witness": LINUX_REBUILD_INPUT_PINS["witness"],
        "linux.public": LINUX_REBUILD_INPUT_PINS["public"],
        "linux.digest": LINUX_REBUILD_INPUT_PINS["digest"],
        "program.key": {"bytes": len(text_key), "sha256": hashlib.sha256(text_key).hexdigest()},
    }


def _checked_fixture(path):
    archive, pins = fixture_archive_pins()
    with regular_input(path) as stream:
        data = stream.read(archive["bytes"] + 1)
    if len(data) != archive["bytes"] or hashlib.sha256(data).hexdigest() != archive["sha256"]:
        raise ValueError("Linux checkpoint archive differs from its pinned size or SHA-256")
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        names = bundle.namelist()
        if len(names) != len(pins) or set(names) != set(pins):
            raise ValueError("Unexpected Linux checkpoint archive members")
        payloads = {name: checked_stream(bundle, name, pin) for name, pin in pins.items()}

    program = bytes.fromhex(payloads["program.key"].decode("ascii"))
    for kind in ("witness", "public"):
        offset = BINDING_OFFSETS[kind]
        if payloads[f"linux.{kind}"][offset:offset + len(program)] != program:
            raise ValueError(f"Unexpected program key in the Linux checkpoint {kind}")
    digest = bytearray(hashlib.sha256(payloads["linux.public"]).digest())
    digest[0] &= 0x1f
    if bytes(digest) != payloads["linux.digest"]:
        raise ValueError("Linux checkpoint public values differ from their masked digest")

    record = {"profile": LINUX_REBUILD_PROFILE, "archive": archive, "members": pins,
              "program_vkey": LINUX_REBUILD_PROGRAM_KEY}
    return record, payloads


def verify_fixture_archive(path):
    record, _ = _checked_fixture(path)
    return record


def stage_runner_inputs(fixture_path, producer_path, scratch, *, omit_witness=False):
    """Stage two verified archives in a fresh directory inside owned scratch."""
    if not scratch.is_absolute() or scratch.resolve(strict=True) != scratch or not scratch.is_dir():
        raise ValueError("Use a real, absolute owned scratch directory")
    target = native_target()
    if target["GOOS"] != "linux":
        raise ValueError("Checkpoint staging requires a Linux prover host")

    fixture, payloads = _checked_fixture(fixture_path)
    if omit_witness:
        payloads.pop("linux.witness")
    destination = scratch / STAGED_DIRECTORY
    destination.mkdir(mode=0o700)
    producer = destination / EXAMPLE
    with producer.open("xb") as stream:
        build = verify_archive(producer_path, guest_profile=LINUX_REBUILD_PROFILE,
                               host_arch=target["GOARCH"], output=stream)
    for name, payload in payloads.items():
        with (destination / name).open("xb") as stream:
            stream.write(payload)
    producer.chmod(0o700)
    return {
        "directory": STAGED_DIRECTORY, "target": target, "fixture": fixture,
        "producer": {"name": EXAMPLE, "archive": build["hosted"]["archive"], "binary": build["binary"]},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--stage-producer", type=Path, metavar="ARCHIVE",
                        help="stage the fixture and reviewed native producer in owned scratch")
    parser.add_argument("--omit-witness", action="store_true",
                        help="stage the receiver inputs without writing the witness")
    args = parser.parse_args()
    if args.omit_witness and args.stage_producer is None:
        parser.error("--omit-witness is only available with --stage-producer")
    if args.stage_producer is None:
        result = verify_fixture_archive(args.archive)
    else:
        scratch = os.environ.get("SPV_TASK_SCRATCH")
        if not scratch:
            parser.error("Checkpoint staging requires SPV_TASK_SCRATCH")
        try:
            result = stage_runner_inputs(args.archive, args.stage_producer, Path(scratch),
                                         omit_witness=args.omit_witness)
        except FileExistsError:
            parser.exit(1, "Checkpoint input staging already exists in this task\n")
        except OSError as error:
            parser.exit(1, f"Unable to stage checkpoint inputs (errno {error.errno})\n")
        except ValueError as error:
            parser.exit(1, f"{error}\n")
    print(json.dumps(result, sort_keys=True))
