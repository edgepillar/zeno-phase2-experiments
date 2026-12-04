"""Stage and verify the public inputs for the four R7 SP1 proof fixtures."""

import argparse
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import stat


FILES = {
    "light_client.elf": (
        "helios/zeno-profile-elf/light_client", 16 << 20,
        "ed3463944c29ba10904a97e4eaffe682e90646d59e860b70cbb600595012403b",
    ),
    "execution_header.elf": (
        "helios/zeno-profile-elf/execution_header", 16 << 20,
        "32c277bcd26649310670c922b4a650c3faa4158b233f67411cbbcdf5785b4c00",
    ),
    "verifier.elf": (
        "sp1-upstream/zeno-helios-inner-elf/plonk_verify", 398_824,
        "ef5883017de7e40edae77e4cb976647c2502c0f2dc9b9da643f119d796b390e1",
    ),
    "gloas_current.cbor": (
        "helios/script/tests/fixtures/gloas_current.cbor", 114_766,
        "eb94cee1512b488d759a3ed6a23a7a18e7903eb010ce73d0d1ac1bf90713417e",
    ),
    "gloas_transition.cbor": (
        "helios/script/tests/fixtures/gloas_transition.cbor", 170_810,
        "e620bde3689195d8e759e8c99ca37d9ac44950bb9a1177ffccdf22310b99e4bb",
    ),
    "helios-frames.txt": (
        "experiments/research/proving/sp1-plonk/v681-wrapper-replay/helios-frames.txt", 8 * 1024,
        "a2c00302283b2c1eb5e4dc5810da1a8c6f925e225557de9f97d70d2d09cded00",
    ),
}
MANIFEST = "manifest.json"
PINS = {
    "helios_release_commit": "0dd8749f1e6c2c2302cd92931f8af63a6330af08",
    "sp1_release_commit": "c84ada1ed5911f28c4d3c9d0ed2f9e6cd7edb824",
    "sp1_linux_amd64_image": "ghcr.io/succinctlabs/sp1@sha256:2ddd7c1d74be98be628e5e58f9b177a739eb3e7c0a6b8f7b97b358682cb4677b",
}


def regular_chunks(path, limit):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or not 0 < metadata.st_size <= limit:
        raise ValueError(f"Invalid file type or size for {path.name}")
    remaining = metadata.st_size
    with path.open("rb") as source:
        while remaining:
            block = source.read(min(remaining, 64 << 10))
            if not block:
                raise ValueError(f"File truncated while reading {path.name}")
            remaining -= len(block)
            yield block
        if source.read(1):
            raise ValueError(f"File grew while reading {path.name}")


def process(bundle, workspace=None):
    if workspace is None:
        if not stat.S_ISDIR(bundle.lstat().st_mode) or {item.name for item in bundle.iterdir()} != {*FILES, MANIFEST}:
            raise ValueError("Unexpected R7 input bundle entries")
    else:
        bundle.mkdir(mode=0o700)

    files = {}
    for name, (relative, limit, expected_digest) in FILES.items():
        source = bundle / name if workspace is None else workspace / relative
        target = nullcontext() if workspace is None else (bundle / name).open("xb")
        digest = hashlib.sha256()
        size = 0
        with target as output:
            for block in regular_chunks(source, limit):
                digest.update(block)
                size += len(block)
                if output is not None:
                    output.write(block)
        if digest.hexdigest() != expected_digest:
            raise ValueError(f"SHA-256 mismatch for {name}")
        files[name] = {"bytes": size, "sha256": digest.hexdigest()}

    manifest = json.dumps({"schema_version": 1, **PINS, "files": files}, sort_keys=True)
    body = (manifest + "\n").encode()
    path = bundle / MANIFEST
    if workspace is None:
        if b"".join(regular_chunks(path, 4096)) != body:
            raise ValueError("R7 bundle manifest differs from its pinned files")
    else:
        with path.open("xb") as output:
            output.write(body)
    print("R7_PROOF_INPUT_BUNDLE " + manifest, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--stage-from", type=Path, metavar="WORKSPACE")
    options = parser.parse_args()
    process(options.bundle, options.stage_from)


if __name__ == "__main__":
    main()
