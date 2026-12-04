"""Measure one-, two-, and three-input checkpoints in the Linux executor."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil

from bind_replay import read_regular
from hosted_fixture import _checked_fixture
from proof_run import BINDING_OFFSETS, CHECKPOINT_REPLAY_FIXTURES, FIXTURE_CLAIM_BYTES, fixture_parts
from r5_checkpoint_host import SAMPLES, measure, summarize
from run_linux_checkpoint import DISK_FLOOR
from runner_memory import linux_cpu_capacity


CASES = {
    "shortened-tail": "--checkpoint-tail-draft",
    "byte-bounded-head": "--checkpoint-bounded-head-draft",
    "shortened-head": "--checkpoint-head-draft",
}


def sha256(payload):
    return hashlib.sha256(payload).hexdigest()


def execution_files(name, draft, archive):
    pin = CHECKPOINT_REPLAY_FIXTURES[name]
    witness_size = pin["witness_bytes"]
    parts = {"witness": draft[:witness_size], "public": draft[witness_size:]}
    binding = {}
    bound = {}
    for field, data in parts.items():
        offset = BINDING_OFFSETS[field]
        binding[field] = archive[f"linux.{field}"][offset:offset + 72]
        before, after = fixture_parts(data, field, name, pin)
        bound[field] = before + binding[field] + after
    if binding["witness"] != binding["public"]:
        raise ValueError("Checkpoint archive has different policy bindings")
    public = bound["public"]
    coordinates = [int.from_bytes(public[start:start + 8], "big") for start in (75, 175, 183)]
    if coordinates != [int(pin[key]) for key in ("batch_id", "start", "end")]:
        raise ValueError("Checkpoint claim describes a different range")
    digest = bytearray(hashlib.sha256(public).digest())
    digest[0] &= 0x1F
    bound["digest"] = bytes(digest)
    if name == "shortened-tail":
        if any(value != archive[f"linux.{field}"] for field, value in bound.items()):
            raise ValueError("Reconstructed tail differs from the reviewed archive")
    return bound


def checkpoint_outcome(stdout, public, digest):
    text = read_regular(stdout, 2048).decode("ascii")
    match = re.search(
        r"CHECKPOINT_TAIL_PASS profile=(?:linux-rebuild|linux-checkpoint-head) guest_exit=0 "
        r"clock_units=([0-9]+) public_bytes=636 public_sha256=([a-f0-9]{64}) masked_digest=([a-f0-9]{64})",
        text,
    )
    if (not match or int(match[1]) <= 0 or match[2] != sha256(public) or match[3] != digest.hex()
            or "test result: ok. 1 passed; 0 failed; 0 ignored;" not in text):
        raise ValueError("The checkpoint guest result is incomplete or differs from the assembled claim")
    return {"guest_clock_units": int(match[1]), "guest_exit": 0, "public_sha256": match[2]}


def sample_command(scratch, label, index, command, env, output_cap):
    directory = scratch / f"{index:02d}-{label}"
    directory.mkdir(mode=0o700)
    row = measure(directory, command, env)
    data = read_regular(directory / "native.stdout", output_cap)
    return directory, row, data


def release_sample(directory):
    for name in ("native.stdout", "native.stderr", "process-time"):
        (directory / name).unlink()
    directory.rmdir()


def checkpoint_case(name, mode, options, archive, elf, env):
    scratch = options.scratch / name
    scratch.mkdir(mode=0o700)
    pin = CHECKPOINT_REPLAY_FIXTURES[name]
    proving = Path(__file__).resolve().parent.parent
    generator = proving / "sp1-wasm/testdata/prepare-shortened-batch-replay.mjs"
    seeds = generator.parent / "checkpoint-tail-seeds"
    witness_command = [
        "node", "--import", str(options.client / "node_modules/tsx/dist/loader.mjs"), str(generator),
        str(options.client), str(options.sdk), str(options.gas), mode, "stream", "--seed-files",
        *(str(seeds / key) for key in ("batch-main.witness", "batch-main.public", "batch-resume.public")),
    ]
    cap = pin["witness_bytes"] + FIXTURE_CLAIM_BYTES
    work, first, draft = sample_command(scratch, "witness", 0, witness_command, env, cap)
    if len(draft) != cap:
        raise ValueError("Draft stream size differs from the pinned case")
    bound = execution_files(name, draft, archive)
    release_sample(work)
    environment = dict(env, ZENO_LINUX_CHECKPOINT_ELF=str(elf))
    for kind, payload in bound.items():
        path = scratch / kind
        with path.open("xb") as stream:
            stream.write(payload)
        environment[f"ZENO_LINUX_CHECKPOINT_{kind.upper()}"] = str(path)
    test = "tail" if name == "shortened-tail" else "head"
    executor = [str(options.executor), "--ignored", "--exact",
                f"tests::linux_checkpoint_{test}_commits_expected_public_values", "--nocapture", "--test-threads=1"]

    observations = {"witness": [first], "execution": []}
    for index in range(SAMPLES + 1):
        if index:
            work, row, following = sample_command(scratch, "witness", index, witness_command, env, cap)
            if following != draft:
                raise ValueError("Repeated replay changed the prepared checkpoint draft")
            observations["witness"].append(row)
            release_sample(work)

        work = scratch / f"{index:02d}-execution"
        work.mkdir(mode=0o700)
        row = measure(work, executor, environment)
        row.update(checkpoint_outcome(work / "native.stdout", bound["public"], bound["digest"]))
        observations["execution"].append(row)
        release_sample(work)

    if len({row["guest_clock_units"] for row in observations["execution"]}) != 1:
        raise ValueError("Checkpoint guest workload changed between runs")
    return {
        "case": name, "range": {key: int(pin[key]) for key in ("start", "end", "batch_id")},
        "files": {kind: {"bytes": len(value), "sha256": sha256(value)} for kind, value in bound.items()},
        "authorized_gas": int.from_bytes(bound["public"][528:536], "big"),
        "samples": {key: {"first": rows[0], "repeated": rows[1:], "summary": summarize(rows[1:])}
                    for key, rows in observations.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("scratch", "fixture", "executor", "client", "sdk", "gas"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    options = parser.parse_args()
    scratch = options.scratch
    if not scratch.is_absolute() or scratch.resolve(strict=True) != scratch or not scratch.is_dir():
        raise ValueError("Use the real owned hosted scratch directory")
    arch = platform.machine()
    if platform.system() != "Linux" or arch not in ("aarch64", "x86_64"):
        raise ValueError("Run this matrix on the pinned Linux runners")
    if shutil.disk_usage(scratch).free < DISK_FLOOR + (128 << 20):
        raise ValueError("Insufficient space for the bounded matrix")
    fixture, payloads = _checked_fixture(options.fixture)
    elf = scratch / "candidate.elf"
    with elf.open("xb") as output:
        output.write(payloads["candidate.elf"])

    runner = {"arch": arch, "system": platform.system(), "cpu": linux_cpu_capacity(),
              "fixture": fixture, "core_compress": "NOT_RUN", "plonk": "NOT_RUN"}
    print("R2_MATRIX_RUNNER " + json.dumps(runner, sort_keys=True), flush=True)
    for name, mode in CASES.items():
        row = checkpoint_case(name, mode, options, payloads, elf, os.environ.copy())
        print("R2_MATRIX_CASE " + json.dumps(row, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
