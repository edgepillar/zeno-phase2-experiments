"""Bind the retained shortened-tail fixture using a completed Zeno setup receipt."""

import argparse
import hashlib
import json
import os
import stat
import sys

from proof_run import (
    CHECKPOINT_ONLY_GUEST_PROFILES, FIXTURE_CLAIM_BYTES, FIXTURE_EPOCH, FIXTURE_REGISTRY_ID,
    FIXTURES_BY_SCOPE, GUEST_ELF_PROFILES, LINUX_REBUILD_PROFILE, fixture_parts, fixture_range,
    guest_elf_pin, prepared_input_pins, setup_program_key,
)


BATCH = "shortened-tail"
TAIL_SCOPES = {"13": "SYNTHETIC_FIXTURE_POLICY", "1": "SYNTHETIC_CHECKPOINT_POLICY"}
MAX_SETUP_RECEIPT_BYTES = 64 << 10


def read_regular(path, limit, *, exact=False, allow_empty=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        minimum = 0 if allow_empty else 1
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not minimum <= info.st_size <= limit:
            raise ValueError("Expected a bounded regular input file")
        data = source.read(limit + 1)
    if len(data) != info.st_size or (exact and len(data) != limit):
        raise ValueError("Prepared replay input size differs")
    return data


def read_tail_draft_stream(stream, witness_bytes, public_bytes):
    witness = stream.read(witness_bytes)
    if len(witness) != witness_bytes:
        raise ValueError("Draft stream length differs for shortened-tail.draft.witness")
    public = stream.read(public_bytes)
    if len(public) != public_bytes:
        raise ValueError("Draft stream length differs for shortened-tail.draft.public")
    if stream.read(1):
        raise ValueError("Unexpected trailing bytes in the draft stream")
    return witness, public


def bind_fixture(setup_receipt, witness, public, *, scope, batch, guest_profile="archived"):
    key = setup_program_key(setup_receipt, guest_profile=guest_profile)
    fixture = FIXTURES_BY_SCOPE.get(scope, {}).get(batch)
    if fixture is None:
        raise ValueError("Expected a pinned version 2 fixture")
    if len(witness) != fixture["witness_bytes"] or len(public) != FIXTURE_CLAIM_BYTES:
        raise ValueError("Prepared replay input size differs")
    binding = bytes.fromhex(key + FIXTURE_REGISTRY_ID) + FIXTURE_EPOCH.to_bytes(8, "big")
    files = {}
    for name, data in (("witness", witness), ("public", public)):
        before, after = fixture_parts(data, name, batch, fixture)
        files[name] = before + binding + after
    digest = hashlib.sha256(files["public"]).digest()
    files["digest"] = bytes([digest[0] & 0x1F]) + digest[1:]
    manifest = {
        "scope": scope,
        "guestElfSha256": guest_elf_pin(guest_profile)["sha256"],
        "programVKey": key,
        "registryId": FIXTURE_REGISTRY_ID,
        "ranges": [fixture_range(batch, fixture)],
        "artifacts": {
            f"{batch}.{name}": {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in files.items()
        },
    }
    if guest_profile == LINUX_REBUILD_PROFILE:
        prepared_input_pins(setup_receipt, manifest, batch, guest_profile=guest_profile)
    return manifest, files


def bind_tail(setup_receipt, witness, public, *, batch_id="13", guest_profile="archived"):
    if batch_id not in TAIL_SCOPES:
        raise ValueError("Unsupported shortened-tail batch ID")
    if guest_profile in CHECKPOINT_ONLY_GUEST_PROFILES and batch_id != "1":
        raise ValueError(f"The {guest_profile} guest profile uses checkpoint-tail batch 1")
    return bind_fixture(setup_receipt, witness, public, scope=TAIL_SCOPES[batch_id], batch=BATCH,
                        guest_profile=guest_profile)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("witness", nargs="?")
    parser.add_argument("public", nargs="?")
    parser.add_argument("setup_receipt")
    parser.add_argument("artifact", choices=("manifest", "witness", "public", "digest"))
    parser.add_argument("--batch-id", choices=TAIL_SCOPES, default="13")
    parser.add_argument("--guest-profile", choices=GUEST_ELF_PROFILES, default="archived")
    parser.add_argument("--draft-stream", action="store_true", help="read the draft witness followed by the public values from stdin")
    args = parser.parse_args()
    if args.draft_stream:
        if args.witness is not None or args.public is not None:
            parser.error("--draft-stream does not take witness or public file arguments")
    elif args.witness is None or args.public is None:
        parser.error("Both witness and public files are required without --draft-stream")
    setup = json.loads(read_regular(args.setup_receipt, MAX_SETUP_RECEIPT_BYTES))
    fixture = FIXTURES_BY_SCOPE[TAIL_SCOPES[args.batch_id]][BATCH]
    if args.draft_stream:
        witness, public = read_tail_draft_stream(sys.stdin.buffer, fixture["witness_bytes"], FIXTURE_CLAIM_BYTES)
    else:
        witness = read_regular(args.witness, fixture["witness_bytes"], exact=True)
        public = read_regular(args.public, FIXTURE_CLAIM_BYTES, exact=True)
    manifest, files = bind_tail(setup, witness, public, batch_id=args.batch_id,
                                guest_profile=args.guest_profile)
    if args.artifact == "manifest":
        print(json.dumps(manifest))
    else:
        sys.stdout.buffer.write(files[args.artifact])


if __name__ == "__main__":
    main()
