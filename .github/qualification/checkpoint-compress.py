"""Run and independently check one synthetic SP1 checkpoint compression."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research/proving/sp1-plonk"))

from hosted_fixture import verify_fixture_archive
from hosted_prover import checked_stream, reviewed_evidence, verify_archive
from proof_run import (
    LINUX_REBUILD_INPUT_PINS,
    LINUX_REBUILD_PROFILE,
    MAX_COMPRESSED_BYTES,
    _compressed_announcement,
    _compressed_receipt_bytes,
    _fingerprint_compressed_output,
)
from runner_memory import require_linux_producer_memory

REPOSITORY = "edgepillar/zeno-phase2-experiments"
CHECKOUT = "80e084218772be276e998a9991be4b2fcb1e299c"
PROFILE = LINUX_REBUILD_PROFILE
DISK_FLOOR = 10 << 30
RESERVATION = 32 << 30
DIAGNOSTIC_CAP = 1 << 20
SAMPLE_INTERVAL = 30
# SP1 v6.10.0 executor opts and worker config. These tune the proving job
# while the circuit release and all checkpoint input pins stay fixed.
COMPRESSION_RESOURCES = {
    "MEMORY_LIMIT": str(8 << 30),
    "TRACE_CHUNK_SLOTS": "2",
    "MINIMAL_TRACE_CHUNK_THRESHOLD": str(1 << 23),
    "ELEMENT_THRESHOLD": str((1 << 27) + (1 << 26)),
    "HEIGHT_THRESHOLD": str(1 << 21),
    "SP1_WORKER_NUM_SPLICING_WORKERS": "1",
    "SP1_WORKER_NUM_CORE_WORKERS": "1",
    "SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS": "1",
    "SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS": "1",
    "SP1_WORKER_NUM_RECURSION_PROVER_WORKERS": "1",
}


def file_pin(path):
    with path.open("rb") as stream:
        return {"bytes": path.stat().st_size, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def check_checkout(scratch):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Expected a Linux amd64 proof runner")
    source = subprocess.check_output(
        ["git", "-C", ROOT, "rev-parse", "HEAD"], text=True, timeout=15
    ).strip()
    workflow_head = os.environ["GITHUB_SHA"]
    if source != workflow_head or not re.fullmatch("[0-9a-f]{40}", workflow_head):
        raise ValueError("The checkout differs from the workflow revision")
    changes = subprocess.check_output(
        ["git", "-C", ROOT, "diff", "--name-only", CHECKOUT, source], text=True, timeout=15
    ).splitlines()
    if sorted(changes) != [".github/qualification/checkpoint-compress.py",
                           ".github/workflows/sp1-checkpoint-compression-low-concurrency.yml"]:
        raise ValueError("Unexpected changes to the published checkpoint harness")
    free = shutil.disk_usage(scratch).free
    if free < DISK_FLOOR + RESERVATION:
        raise ValueError("The hosted proof job lacks the required free disk")
    return {"available_cpus": len(os.sched_getaffinity(0)), "initial_free_bytes": free,
            "disk_floor_bytes": DISK_FLOOR, "reserved_bytes": RESERVATION}


def download(work, name, pin, evidence):
    route = f"repos/{REPOSITORY}/actions/artifacts/{pin['artifact_id']}"
    raw = subprocess.check_output(["gh", "api", route], timeout=25)
    metadata = json.loads(raw)
    workflow_run = metadata["workflow_run"]
    if (metadata["expired"] or metadata["size_in_bytes"] != pin["bytes"]
            or metadata["digest"] != "sha256:" + pin["sha256"]
            or workflow_run["id"] != evidence["run"]["id"]
            or workflow_run["head_sha"] != evidence["run"]["head_sha"]):
        raise ValueError("The hosted transfer metadata differs from the reviewed artifact")

    path = work / name
    with path.open("xb") as file, subprocess.Popen(
        ["/usr/bin/timeout", "180s", "gh", "api", route + "/zip"],
        stdout=subprocess.PIPE,
    ) as transfer:
        try:
            remaining = pin["bytes"]
            digest = hashlib.sha256()
            while remaining:
                block = transfer.stdout.read(min(remaining, 1 << 20))
                if not block:
                    raise ValueError("Incomplete hosted artifact transport")
                file.write(block)
                digest.update(block)
                remaining -= len(block)
            if transfer.stdout.read(1) or transfer.wait(timeout=20) != 0:
                raise ValueError("Hosted artifact transport exceeded its pin or did not complete")
        finally:
            if transfer.poll() is None:
                transfer.kill()
        if digest.hexdigest() != pin["sha256"]:
            raise ValueError("Hosted artifact transport has a different SHA-256")
    return path


def stage(work, sender):
    evidence = reviewed_evidence(PROFILE, host_arch="amd64")
    guest = download(work, "fixture.zip", evidence["transferred_guest"]["archive"], evidence)
    guest_report = verify_fixture_archive(guest)
    names = ["candidate.elf", "linux.public"]
    if sender:
        names.append("linux.witness")
    with zipfile.ZipFile(guest) as source:
        for name in names:
            with (work / name).open("xb") as file:
                file.write(checked_stream(source, name, guest_report["members"][name]))
    binary_zip = download(work, "producer.zip", evidence["archive"], evidence)
    binary = work / "zeno_shortened_batch"
    with binary.open("xb") as output:
        record = verify_archive(binary_zip, guest_profile=PROFILE, host_arch="amd64", output=output)
    if file_pin(binary) != record["binary"]:
        raise ValueError("The staged producer differs from its reviewed build")
    binary.chmod(0o700)
    return guest_report, record, binary


def memory_sample():
    lines = Path("/proc/meminfo").read_text()
    available = re.search(r"^MemAvailable:\s+(\d+)\s+kB$", lines, re.M)
    cgroup = Path("/sys/fs/cgroup/memory.current")
    try:
        current = int(cgroup.read_text().strip())
    except (FileNotFoundError, PermissionError):
        current = None
    return {"host_memory_available_bytes": int(available.group(1)) * 1024 if available else None,
            "visible_cgroup_memory_bytes": current}


def native(work, binary, args, timeout, record):
    out, err, usage = (work / name for name in ("command.stdout", "command.stderr", "command.resources"))
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "RUST_LOG": "off", "SP1_CIRCUIT_MODE": "release",
           "SPV_TASK_SCRATCH": str(work), "TMPDIR": str(work), "ZENO_GUEST_PROFILE": PROFILE}
    if record["mode"] == "compress":
        env.update(COMPRESSION_RESOURCES)
        record["prover_options"] = COMPRESSION_RESOURCES
        print("SP1_COMPRESSION_OPTIONS " + json.dumps(COMPRESSION_RESOURCES, sort_keys=True), flush=True)
    start = time.monotonic()
    deadline = start + timeout
    initial_free = shutil.disk_usage(work).free
    peak_used = 0
    next_sample = start
    stop_reason = None
    with out.open("xb") as stdout, err.open("xb") as stderr, subprocess.Popen(
        ["/usr/bin/time", "-v", "-o", usage, "--", binary, *args], cwd=work, env=env,
        stdout=stdout, stderr=stderr, start_new_session=True,
    ) as proc:
        while proc.poll() is None:
            now = time.monotonic()
            free = shutil.disk_usage(work).free
            peak_used = max(peak_used, initial_free - free)
            if now >= next_sample:
                sample = {"mode": record["mode"], "elapsed_seconds": round(now - start, 3),
                          "free_disk_bytes": free, "peak_disk_allocation_bytes": peak_used,
                          **memory_sample()}
                print("SP1_COMPRESSION_SAMPLE " + json.dumps(sample, sort_keys=True), flush=True)
                next_sample = now + SAMPLE_INTERVAL
            if now >= deadline:
                stop_reason = "TIMEOUT"
            elif free < DISK_FLOOR:
                stop_reason = "DISK_FLOOR"
            elif peak_used > RESERVATION:
                stop_reason = "SCRATCH_RESERVATION"
            elif max(out.stat().st_size, err.stat().st_size) > DIAGNOSTIC_CAP:
                stop_reason = "DIAGNOSTIC_OUTPUT_CAP"
            if stop_reason:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                break
            time.sleep(0.5)
        actual = proc.wait(timeout=15)
    final_free = shutil.disk_usage(work).free
    peak_used = max(peak_used, initial_free - final_free)
    if final_free < DISK_FLOOR:
        stop_reason = stop_reason or "DISK_FLOOR"
    if peak_used > RESERVATION:
        stop_reason = stop_reason or "SCRATCH_RESERVATION"
    if max(out.stat().st_size, err.stat().st_size) > DIAGNOSTIC_CAP:
        stop_reason = stop_reason or "DIAGNOSTIC_OUTPUT_CAP"
    resources = usage.read_text(errors="replace") if usage.is_file() else ""
    peak = re.search(r"Maximum resident set size \(kbytes\): (\d+)", resources)
    terminated = re.search(r"Command terminated by signal (\d+)", resources)
    record["command"] = {
        "actual_exit": actual, "output_complete": stop_reason is None and actual == 0,
        "stop_reason": stop_reason, "signal": int(terminated.group(1)) if terminated else None,
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "peak_rss_kib": int(peak.group(1)) if peak else None, "peak_filesystem_allocation_bytes": peak_used,
        "stdout": file_pin(out), "stderr": file_pin(err),
    }
    if stop_reason or actual != 0:
        raise RuntimeError("The native command did not complete successfully")
    return out


def compressed_pins(inputs, program, location):
    bundle_path, receipt_path = (location / name for name in ("checkpoint-compressed.bin", "checkpoint-compressed.txt"))
    bundle = _fingerprint_compressed_output(bundle_path)
    expected = _compressed_receipt_bytes(PROFILE, program, inputs, bundle)
    with receipt_path.open("rb") as file:
        if file.read(len(expected) + 1) != expected:
            raise ValueError("The compressed receipt differs from its pinned fixture and output")
    return bundle_path, receipt_path, bundle, file_pin(receipt_path)


def main():
    mode = sys.argv[1]
    if mode not in {"compress", "receive"}:
        raise ValueError("Expected compress or receive")
    work = Path(tempfile.mkdtemp(prefix="sp1-checkpoint-capacity-", dir=os.environ["RUNNER_TEMP"]))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as env:
        env.write(f"result_dir={work}\n")
    report = {"scope": "Bounded synthetic checkpoint Core/Compress capacity trial",
              "status": "FAILED", "stage": "resource preflight", "mode": mode,
              "workflow_head": os.environ["GITHUB_SHA"], "run_id": int(os.environ["GITHUB_RUN_ID"]),
              "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]), "plonk_wrap": "NOT_RUN"}
    try:
        report["resources"] = check_checkout(work)
        if mode == "compress":
            report["resources"]["memory"] = require_linux_producer_memory(compressed=True)
        report["stage"] = "reviewed input staging"
        fixture, producer, binary = stage(work, mode == "compress")
        report["fixture_archive"] = fixture["archive"]
        report["producer_archive"] = producer["hosted"]["archive"]
        report["producer_binary"] = producer["binary"]
        program = fixture["program_vkey"]
        inputs = {"elf": fixture["members"]["candidate.elf"], **LINUX_REBUILD_INPUT_PINS}
        report["inputs"] = inputs
        report["program_vkey"] = program
        elf, public = work / "candidate.elf", work / "linux.public"

        if mode == "compress":
            report["stage"] = "Core/Compress"
            for name in ("checkpoint-compressed.bin", "checkpoint-compressed.txt"):
                (work / name).touch(mode=0o600, exist_ok=False)
            output = native(work, binary, ["--compressed", str(elf), str(work / "linux.witness"),
                str(public), program, str(work / "checkpoint-compressed.bin"),
                str(work / "checkpoint-compressed.txt")], 36 * 60, report)
            _, _, bundle, receipt = compressed_pins(inputs, program, work)
            if file_pin(output) != _compressed_announcement(receipt):
                raise ValueError("The native compression output did not confirm the exact receipt")
        else:
            report["stage"] = "independent compressed verification"
            received = Path(os.environ["SP1_COMPRESSED_TRANSFER"])
            bundle_path, receipt_path, bundle, receipt = compressed_pins(inputs, program, received)
            sender = json.loads((received / "compression-result.json").read_text())
            if (sender["status"] != "PASS" or sender["mode"] != "compress" or sender["run_id"] != report["run_id"]
                    or sender["attempt"] != report["attempt"] or sender["workflow_head"] != report["workflow_head"]
                    or sender["bundle"] != bundle or sender["receipt"] != receipt
                    or sender["inputs"] != inputs or sender["producer_binary"] != producer["binary"]
                    or sender["command"]["actual_exit"] != 0 or not sender["command"]["output_complete"]):
                raise ValueError("Compressed bundle does not match its sender record")
            output = native(work, binary, ["--verify-compressed", str(elf), inputs["witness"]["sha256"],
                str(public), program, str(bundle_path), str(receipt_path), receipt["sha256"]], 240, report)
            expected = b"verified compressed checkpoint proof\n"
            if output.read_bytes() != expected:
                raise ValueError("The receiver did not confirm the compressed checkpoint proof")
        report.update(status="PASS", stage="complete", bundle=bundle, receipt=receipt)
    except (OSError, ValueError, RuntimeError) as error:
        report["failure_type"] = type(error).__name__
        raise
    finally:
        report["resources_final_free_bytes"] = shutil.disk_usage(work).free
        (work / "compression-result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print("CHECKPOINT_COMPRESSION_RESULT " + json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
