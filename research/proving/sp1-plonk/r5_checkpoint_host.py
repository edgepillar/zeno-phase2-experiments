"""Measure the pinned checkpoint's witness replay and guest execution on Linux."""

import argparse
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import statistics

from bind_replay import read_regular
from hosted_fixture import _checked_fixture
from proof_run import BINDING_OFFSETS, LINUX_REBUILD_INPUT_PINS
from run_linux_checkpoint import DISK_FLOOR, run_native
from runner_memory import linux_cpu_capacity


SAMPLES = 20
DRAFT_BYTES = 3780
CHECKPOINT_CLOCK_UNITS = 10_020_683


def measure(work, command, env):
    metrics = work / "process-time"
    metrics.touch(exist_ok=False)
    timed = ["/usr/bin/time", "--quiet", "-f", "%e %U %S %M %x", "-o", str(metrics), "--", *command]
    outcome = run_native(timed, work, env, timeout=45, reserve=64 << 20, outputs={metrics: 256})
    if not outcome["output_complete"]:
        print("R5_HOST_FAILED " + json.dumps(outcome, sort_keys=True), flush=True)
        raise ValueError("A timed checkpoint stage did not complete")
    fields = read_regular(metrics, 256).decode("ascii").split()
    if len(fields) != 5 or fields[-1] != "0":
        raise ValueError("GNU time did not record a successful child")
    elapsed, user, system, rss = fields[:-1]
    outcome.update(wall_seconds=float(elapsed), user_seconds=float(user), system_seconds=float(system),
                   peak_rss_kib=int(rss))
    return outcome


def check_witness(stdout, payloads):
    draft = read_regular(stdout, DRAFT_BYTES, exact=True)
    witness_size = LINUX_REBUILD_INPUT_PINS["witness"]["bytes"]
    for name, prepared in (("witness", draft[:witness_size]), ("public", draft[witness_size:])):
        offset = BINDING_OFFSETS[name]
        bound = payloads[f"linux.{name}"]
        if len(prepared) != len(bound) or prepared[:offset] != bound[:offset] or prepared[offset + 72:] != bound[offset + 72:]:
            raise ValueError(f"Reconstructed {name} differs from the checkpoint outside its binding")
    return {}


def check_execution(stdout, _):
    data = read_regular(stdout, 2048).decode("ascii")
    match = re.search(
        r"CHECKPOINT_TAIL_PASS profile=linux-rebuild guest_exit=0 clock_units=(\d+) "
        r"public_bytes=636 public_sha256=([a-f0-9]{64}) masked_digest=([a-f0-9]{64})",
        data,
    )
    if (not match or int(match[1]) != CHECKPOINT_CLOCK_UNITS
            or match[2] != LINUX_REBUILD_INPUT_PINS["public"]["sha256"]
            or not re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored;", data)):
        raise ValueError("The guest did not commit the verified checkpoint claim")
    return {"guest_clock_units": int(match[1]), "guest_exit": 0, "public_sha256": match[2]}


def summarize(samples):
    def stats(key):
        observations = sorted(row[key] for row in samples)
        return {
            "median": statistics.median(observations),
            "observed_p95": observations[math.ceil(0.95 * len(observations)) - 1],
            "max": observations[-1],
        }
    return {key: stats(key) for key in ("wall_seconds", "peak_rss_kib")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--executor", type=Path, required=True)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--gas", type=Path, required=True)
    options = parser.parse_args()
    work = options.scratch
    if not work.is_absolute() or work.resolve(strict=True) != work or not work.is_dir():
        raise ValueError("Use the real owned hosted scratch directory")
    if platform.system() != "Linux" or platform.machine() not in ("aarch64", "x86_64"):
        raise ValueError("Run this measurement on a pinned Linux runner")
    if shutil.disk_usage(work).free < DISK_FLOOR + (128 << 20):
        raise ValueError("Insufficient space for the bounded measurement")

    fixture, payloads = _checked_fixture(options.fixture)
    inputs = work / "verified-fixture"
    inputs.mkdir(mode=0o700)
    env = os.environ.copy()
    for member, field in (("candidate.elf", "ELF"), ("linux.witness", "WITNESS"),
                          ("linux.public", "PUBLIC"), ("linux.digest", "DIGEST")):
        path = inputs / member
        with path.open("xb") as output:
            output.write(payloads[member])
        env[f"ZENO_LINUX_CHECKPOINT_{field}"] = str(path)
    proving = Path(__file__).resolve().parent.parent
    generator = proving / "sp1-wasm/testdata/prepare-shortened-batch-replay.mjs"
    seeds = generator.parent / "checkpoint-tail-seeds"
    witness_command = [
        "node", "--import", str(options.client / "node_modules/tsx/dist/loader.mjs"), str(generator),
        str(options.client), str(options.sdk), str(options.gas), "--checkpoint-tail-draft", "stream",
        "--seed-files", *[str(seeds / name) for name in ("batch-main.witness", "batch-main.public", "batch-resume.public")],
    ]
    execute_command = [str(options.executor), "--ignored", "--exact",
                       "tests::linux_checkpoint_tail_commits_expected_public_values", "--nocapture", "--test-threads=1"]
    phases = {"witness_replay": (witness_command, check_witness), "guest_execution": (execute_command, check_execution)}
    observations = {phase: [] for phase in phases}
    for index in range(SAMPLES + 1):
        for phase, (command, check) in phases.items():
            sample = work / f"{phase}-{index:02d}"
            sample.mkdir(mode=0o700)
            row = measure(sample, command, env)
            row.update(check(sample / "native.stdout", payloads))
            observations[phase].append(row)
            for name in ("native.stdout", "native.stderr", "process-time"):
                (sample / name).unlink()
            sample.rmdir()

    report = {
        "runner": {"arch": platform.machine(), "system": platform.system(), "cpu": linux_cpu_capacity()},
        "profile": fixture["profile"],
        "fixture": fixture["members"], "fixture_archive": fixture["archive"],
        "batch": {"id": 1, "start": 3, "end": 4, "inputs": 1},
        "samples": {key: {"first": rows[0], "repeated": rows[1:], "summary": summarize(rows[1:])}
                    for key, rows in observations.items()},
        "timing": "GNU time wall and process max RSS with process startup, once dependency installation and build are complete.",
        "core_compress": "NOT_RUN", "plonk": "NOT_RUN", "live_da_and_inclusion": "NOT_RUN",
    }
    print("R5_HOST_MEASUREMENT " + json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
