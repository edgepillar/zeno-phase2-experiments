"""Check a synthetic Linux checkpoint handoff before native proof verification."""

import argparse
import json
from pathlib import Path
import re

from proof_run import (
    LINUX_REBUILD_INPUT_PINS,
    LINUX_REBUILD_PROFILE,
    LINUX_REBUILD_PROGRAM_KEY,
    _bytes_pin,
    _compressed_receipt_bytes,
    _fingerprint_compressed_output,
    checked_file,
    guest_elf_pin,
)


def check_compressed_handoff(bundle_path, receipt_path, receipt_sha256):
    if re.fullmatch(r"[0-9a-f]{64}", receipt_sha256) is None:
        raise ValueError("Expected a lowercase SHA-256 from the completed producer run")
    profile = LINUX_REBUILD_PROFILE
    key = LINUX_REBUILD_PROGRAM_KEY
    inputs = {"elf": guest_elf_pin(profile), **LINUX_REBUILD_INPUT_PINS}

    try:
        bundle = _fingerprint_compressed_output(bundle_path)
    except (OSError, ValueError):
        raise ValueError("Expected a complete regular compressed bundle within the 64 MiB limit") from None
    receipt = _bytes_pin(_compressed_receipt_bytes(profile, key, inputs, bundle))
    if receipt["sha256"] != receipt_sha256:
        raise ValueError("The reported receipt SHA-256 does not bind this bundle and pinned fixture")
    try:
        checked_file(receipt_path, receipt)
    except (OSError, ValueError):
        raise ValueError("The received receipt differs from the expected file") from None
    return {
        "profile": profile, "program_vkey": key, "inputs": inputs,
        "bundle": bundle, "receipt": receipt, "proof_verification": "NOT_RUN",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--receipt-sha256", required=True, help="SHA-256 from the completed compression run")
    args = parser.parse_args()
    try:
        result = check_compressed_handoff(args.bundle, args.receipt, args.receipt_sha256)
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, sort_keys=True))
