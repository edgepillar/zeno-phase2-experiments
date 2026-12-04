"""Check the reviewed Linux checkpoint input archive without extracting it."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import zipfile

from hosted_prover import checked_stream, reviewed_evidence
from proof_run import (
    BINDING_OFFSETS,
    LINUX_REBUILD_INPUT_PINS,
    LINUX_REBUILD_PROFILE,
    LINUX_REBUILD_PROGRAM_KEY,
    guest_elf_pin,
)
from prover_build import regular_input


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


def verify_fixture_archive(path):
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

    return {"profile": LINUX_REBUILD_PROFILE, "archive": archive, "members": pins,
            "program_vkey": LINUX_REBUILD_PROGRAM_KEY}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    result = verify_fixture_archive(parser.parse_args().archive)
    print(json.dumps(result, sort_keys=True))
