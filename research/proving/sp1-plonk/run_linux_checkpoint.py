"""Run or verify the pinned synthetic Linux checkpoint in owned scratch."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time

from check_compressed_handoff import check_compressed_handoff
from hosted_fixture import stage_runner_inputs
from proof_run import (
    LINUX_REBUILD_PROFILE, LOG_BYTES, MAX_COMPRESSED_BYTES, MAX_COMPRESSED_RECEIPT_BYTES, fingerprint,
)
from runner_memory import linux_cpu_capacity, require_linux_producer_memory


DISK_FLOOR = 10 << 30
STAGING_RESERVE = 128 << 20
COMPRESSION_RESERVE = 32 << 30
BUNDLE_NAME = "checkpoint-compressed.bin"
RECEIPT_NAME = "checkpoint-compressed.txt"
CHECK_INPUTS_OUTPUT = b"prepared fixture inputs match guest profile linux-rebuild\n"
VERIFY_OUTPUT = b"verified compressed checkpoint proof\n"
RECEIPT_LINE = re.compile(rb"verified compressed handoff receipt SHA-256 ([0-9a-f]{64})\n")


def _stop_group(process):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def run_native(command, work, environment, timeout, reserve, outputs):
    """Retain bounded logs and stop this process group on timeout or disk refusal."""
    started = time.monotonic()
    start_free = shutil.disk_usage(work).free
    peak_growth = 0
    stop_reason = None
    streams = {name: work / name for name in ("native.stdout", "native.stderr")}
    with streams["native.stdout"].open("xb") as stdout, streams["native.stderr"].open("xb") as stderr, \
            selectors.DefaultSelector() as poller, subprocess.Popen(
                command, cwd=work, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            ) as process:
        poller.register(process.stdout, selectors.EVENT_READ, stdout)
        poller.register(process.stderr, selectors.EVENT_READ, stderr)
        try:
            while poller.get_map() or process.poll() is None:
                free = shutil.disk_usage(work).free
                peak_growth = max(peak_growth, start_free - free)
                if free < DISK_FLOOR or peak_growth > reserve:
                    stop_reason = "disk_limit"
                    break
                if any(path.stat().st_size > limit for path, limit in outputs.items()):
                    stop_reason = "proof_output_limit"
                    break
                remaining = timeout - (time.monotonic() - started)
                if remaining <= 0:
                    stop_reason = "timeout"
                    break
                for event, _ in poller.select(min(0.25, remaining)):
                    data = os.read(event.fd, 64 << 10)
                    if not data:
                        poller.unregister(event.fileobj)
                        continue
                    target = event.data
                    space = LOG_BYTES - target.tell()
                    target.write(data[:space])
                    if len(data) > space:
                        stop_reason = "log_limit"
                        break
                if stop_reason:
                    break
        finally:
            if stop_reason or process.poll() is None:
                _stop_group(process)
        actual = process.wait(timeout=15)

    free = shutil.disk_usage(work).free
    peak_growth = max(peak_growth, start_free - free)
    if free < DISK_FLOOR or peak_growth > reserve:
        stop_reason = stop_reason or "disk_limit"
    if any(path.stat().st_size > limit for path, limit in outputs.items()):
        stop_reason = stop_reason or "proof_output_limit"
    return {
        "actual_exit": actual, "output_complete": actual == 0 and stop_reason is None,
        "stop_reason": stop_reason, "elapsed_seconds": round(time.monotonic() - started, 3),
        "peak_filesystem_free_space_drop_bytes": peak_growth,
        "stdout": fingerprint(streams["native.stdout"], streams["native.stdout"].stat().st_size),
        "stderr": fingerprint(streams["native.stderr"], streams["native.stderr"].stat().st_size),
    }


def execute(mode, fixture, producer, scratch, timeout, *, handoff=None):
    if sys.platform != "linux" or not scratch.is_absolute() or scratch.resolve(strict=True) != scratch:
        raise ValueError("Use a real, absolute owned scratch directory on Linux")
    if not scratch.is_dir() or scratch.stat().st_uid != os.getuid():
        raise ValueError("Expected a job scratch directory owned by the current user")
    compress = mode == "compress"
    verify = mode == "verify-compressed"
    if verify != (handoff is not None):
        raise ValueError("Provide the transferred bundle, receipt and digest for verification")
    report = {"mode": mode, "status": "allocation_refused", "independent_proof_verification": "NOT_RUN"}
    if compress:
        report["cpu"] = linux_cpu_capacity()
        if not report["cpu"]["meets_cpu_minimum"]:
            return report
        report["memory"] = require_linux_producer_memory(compressed=True)
    reserve = COMPRESSION_RESERVE if compress else STAGING_RESERVE
    report["minimum_free_bytes"] = DISK_FLOOR + reserve + STAGING_RESERVE
    report["initial_free_bytes"] = shutil.disk_usage(scratch).free
    if report["initial_free_bytes"] < report["minimum_free_bytes"]:
        return report

    work = scratch / "checkpoint-run"
    work.mkdir(mode=0o700)
    report["status"] = "incomplete"
    with (work / "run-start.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    outputs = {}
    try:
        if verify:
            bundle, receipt, receipt_sha256 = handoff
            bundle, receipt = bundle.absolute(), receipt.absolute()
            received = check_compressed_handoff(bundle, receipt, receipt_sha256)
            report.update(bundle=received["bundle"], receipt=received["receipt"])
        staged = stage_runner_inputs(fixture, producer, scratch, omit_witness=verify)
        report["staged"] = staged
        inputs = scratch / staged["directory"]
        key = staged["fixture"]["program_vkey"]
        action = {"check-inputs": "--check-inputs", "compress": "--compressed",
                  "verify-compressed": "--verify-compressed"}[mode]
        witness = received["inputs"]["witness"]["sha256"] if verify else inputs / "linux.witness"
        command = [inputs / staged["producer"]["name"], action, inputs / "candidate.elf",
                   witness, inputs / "linux.public", key]
        if verify:
            command.extend((bundle, receipt, receipt_sha256))
            report["independent_proof_verification"] = "NOT_ESTABLISHED"
        if compress:
            outputs = {work / BUNDLE_NAME: MAX_COMPRESSED_BYTES, work / RECEIPT_NAME: MAX_COMPRESSED_RECEIPT_BYTES}
            for output in outputs:
                output.touch(mode=0o600, exist_ok=False)
            command.extend(outputs)
        environment = {
            "PATH": "/usr/bin:/bin", "LC_ALL": "C", "RUST_LOG": "off",
            "SPV_TASK_SCRATCH": str(work), "TMPDIR": str(work),
            "ZENO_GUEST_PROFILE": LINUX_REBUILD_PROFILE, "SP1_CIRCUIT_MODE": "release",
        }
        report["command"] = run_native(command, work, environment, timeout, reserve, outputs)
        if not report["command"]["output_complete"]:
            raise RuntimeError("The native stage did not complete")
        announcement = (work / "native.stdout").read_bytes()
        if compress:
            match = RECEIPT_LINE.fullmatch(announcement)
            if match is None:
                raise ValueError("The native producer did not announce a completed receipt")
            result = check_compressed_handoff(work / BUNDLE_NAME, work / RECEIPT_NAME, match[1].decode("ascii"))
            report.update(bundle=result["bundle"], receipt=result["receipt"], status="compressed")
        elif verify:
            if announcement != VERIFY_OUTPUT:
                raise ValueError("The native receiver did not confirm the pinned checkpoint proof")
            report.update(status="verified", independent_proof_verification="PASS")
        elif announcement == CHECK_INPUTS_OUTPUT:
            report["status"] = "inputs_checked"
        else:
            raise ValueError("The native producer did not confirm the pinned inputs")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report.update(status="failed", failure_type=type(error).__name__)
    finally:
        with (work / "run-result.json").open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check-inputs", "compress", "verify-compressed"))
    parser.add_argument("fixture", type=Path)
    parser.add_argument("producer", type=Path)
    parser.add_argument("--timeout-seconds", type=int)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--receipt-sha256")
    arguments = parser.parse_args()
    supplied = (arguments.bundle, arguments.receipt, arguments.receipt_sha256)
    verifying = arguments.mode == "verify-compressed"
    if verifying and not all(supplied):
        parser.error("Verification requires --bundle, --receipt and --receipt-sha256")
    if not verifying and any(supplied):
        parser.error("Handoff options require verify-compressed")
    seconds = arguments.timeout_seconds
    if seconds is None:
        seconds = {"check-inputs": 30, "compress": 3600, "verify-compressed": 300}[arguments.mode]
    if seconds <= 0 or not os.environ.get("SPV_TASK_SCRATCH"):
        parser.error("Use a positive timeout and set SPV_TASK_SCRATCH to the owned job directory")
    try:
        report = execute(arguments.mode, arguments.fixture, arguments.producer,
                         Path(os.environ["SPV_TASK_SCRATCH"]), seconds, handoff=supplied if verifying else None)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"Checkpoint run could not begin ({type(error).__name__})\n")
    print(json.dumps(report, sort_keys=True))
    sys.exit(0 if report["status"] in {"inputs_checked", "compressed", "verified"} else 1)
