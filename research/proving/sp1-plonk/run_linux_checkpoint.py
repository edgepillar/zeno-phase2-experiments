"""Run, verify, or wrap the pinned synthetic Linux checkpoint in owned scratch."""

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
from circuit_stage import CIRCUIT_VERSION, KEY_BYTES, open_regular
from hosted_fixture import stage_runner_inputs
from proof_run import (
    FIXTURE_REGISTRY_ID, LINUX_REBUILD_PROFILE, LOG_BYTES, MAX_COMPRESSED_BYTES,
    MAX_COMPRESSED_RECEIPT_BYTES, WRAPPED_PROOF_BYTES, _bytes_pin,
    check_wrapped_fixture_proof, fingerprint, proof_stdout_matches,
)
from runner_memory import linux_cpu_capacity, require_linux_producer_memory


DISK_FLOOR = 10 << 30
STAGING_RESERVE = 128 << 20
COMPRESSION_RESERVE = 32 << 30
BUNDLE_NAME = "checkpoint-compressed.bin"
RECEIPT_NAME = "checkpoint-compressed.txt"
WRAPPED_PROOF_NAME = "wrapped-proof.bin"
PUBLIC_OUTPUT_NAME = "prover-public.bin"
MAX_RECEIVER_REPORT_BYTES = 32 << 10
CHECK_INPUTS_OUTPUT = b"prepared fixture inputs match guest profile linux-rebuild\n"
VERIFY_OUTPUT = b"verified compressed checkpoint proof\n"
RECEIPT_LINE = re.compile(rb"verified compressed handoff receipt SHA-256 ([0-9a-f]{64})\n")


def _stop_group(process):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def run_native(command, work, environment, timeout, reserve, outputs, *, log_limit=LOG_BYTES):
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
                    space = log_limit - target.tell()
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


def check_receiver_report(path, expected_sha256, handoff):
    """Match the completed independent receiver to the transferred bundle and receipt."""
    with open_regular(path) as stream:
        raw = stream.read(MAX_RECEIVER_REPORT_BYTES + 1)
    if len(raw) > MAX_RECEIVER_REPORT_BYTES:
        raise ValueError("The receiver report exceeds its byte limit")
    pin = _bytes_pin(raw)
    if pin["sha256"] != expected_sha256:
        raise ValueError("The receiver report differs from its independently supplied SHA-256")
    report = json.loads(raw)
    if not isinstance(report, dict):
        raise ValueError("Expected an independent receiver report")
    command = report.get("command")
    if (report.get("mode") != "verify-compressed" or report.get("status") != "verified"
            or report.get("independent_proof_verification") != "PASS"
            or report.get("bundle") != handoff["bundle"] or report.get("receipt") != handoff["receipt"]
            or not isinstance(command, dict) or type(command.get("actual_exit")) is not int
            or command["actual_exit"] != 0 or command.get("output_complete") is not True
            or command.get("stdout") != _bytes_pin(VERIFY_OUTPUT)):
        raise ValueError("The receiver report does not confirm independent verification of this handoff")
    return pin


def _check_wrap_outputs(work, circuit_base, expected_public, announcement):
    proof_path = work / WRAPPED_PROOF_NAME
    proof = fingerprint(proof_path, WRAPPED_PROOF_BYTES)
    public = fingerprint(work / PUBLIC_OUTPUT_NAME, expected_public["bytes"])
    if public != expected_public:
        raise ValueError("The wrapped proof public values differ from the pinned claim")
    with open_regular(circuit_base / CIRCUIT_VERSION / "plonk_vk.bin", KEY_BYTES) as stream:
        key = stream.read(KEY_BYTES + 1)
    with open_regular(proof_path, WRAPPED_PROOF_BYTES) as stream:
        check_wrapped_fixture_proof(stream.read(WRAPPED_PROOF_BYTES + 1), key, FIXTURE_REGISTRY_ID)
    if not proof_stdout_matches(announcement, "shortened batch proof", public["sha256"], proof["sha256"]):
        raise ValueError("The wrap output did not confirm the captured proof and public values")
    return proof, public


def execute(mode, fixture, producer, scratch, timeout, *, handoff=None, wrap_inputs=None):
    if sys.platform != "linux" or not scratch.is_absolute() or scratch.resolve(strict=True) != scratch:
        raise ValueError("Use a real, absolute owned scratch directory on Linux")
    if not scratch.is_dir() or scratch.stat().st_uid != os.getuid():
        raise ValueError("Expected a job scratch directory owned by the current user")
    compress = mode == "compress"
    verify = mode == "verify-compressed"
    wrap = mode == "wrap-compressed"
    if (verify or wrap) != (handoff is not None) or wrap != (wrap_inputs is not None):
        raise ValueError("Provide the verified handoff and the inputs for the selected stage")
    report = {"mode": mode, "status": "allocation_refused", "independent_proof_verification": "NOT_RUN"}
    if compress or wrap:
        report["cpu"] = linux_cpu_capacity()
        if not report["cpu"]["meets_cpu_minimum"]:
            return report
        report["memory"] = require_linux_producer_memory(compressed=compress)
    reserve = COMPRESSION_RESERVE if compress or wrap else STAGING_RESERVE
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
        if verify or wrap:
            bundle, receipt, receipt_sha256 = handoff
            bundle, receipt = bundle.absolute(), receipt.absolute()
            received = check_compressed_handoff(bundle, receipt, receipt_sha256)
            report.update(bundle=received["bundle"], receipt=received["receipt"])
        if wrap:
            receiver_report, receiver_sha256, circuit_base = wrap_inputs
            circuit_base = circuit_base.absolute()
            report["receiver_verification_record"] = check_receiver_report(receiver_report, receiver_sha256, received)
            report["independent_proof_verification"] = "PASS"
        staged = stage_runner_inputs(fixture, producer, scratch, omit_witness=verify or wrap)
        report["staged"] = staged
        inputs = scratch / staged["directory"]
        key = staged["fixture"]["program_vkey"]
        action = {"check-inputs": "--check-inputs", "compress": "--compressed",
                  "verify-compressed": "--verify-compressed", "wrap-compressed": "--wrap-compressed"}[mode]
        witness = received["inputs"]["witness"]["sha256"] if verify or wrap else inputs / "linux.witness"
        command = [inputs / staged["producer"]["name"], action, inputs / "candidate.elf",
                   witness, inputs / "linux.public", key]
        if verify or wrap:
            command.extend((bundle, receipt, receipt_sha256))
        if verify:
            report["independent_proof_verification"] = "NOT_ESTABLISHED"
        if compress:
            outputs = {work / BUNDLE_NAME: MAX_COMPRESSED_BYTES, work / RECEIPT_NAME: MAX_COMPRESSED_RECEIPT_BYTES}
        if wrap:
            outputs = {work / WRAPPED_PROOF_NAME: WRAPPED_PROOF_BYTES,
                       work / PUBLIC_OUTPUT_NAME: received["inputs"]["public"]["bytes"]}
        for output in outputs:
            output.touch(mode=0o600, exist_ok=False)
        command.extend(outputs)
        environment = {
            "PATH": "/usr/bin:/bin", "LC_ALL": "C", "RUST_LOG": "off",
            "SPV_TASK_SCRATCH": str(work), "TMPDIR": str(work),
            "ZENO_GUEST_PROFILE": LINUX_REBUILD_PROFILE, "SP1_CIRCUIT_MODE": "release",
        }
        if wrap:
            environment["SP1_PLONK_CIRCUIT_PATH"] = str(circuit_base)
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
        elif wrap:
            proof, public = _check_wrap_outputs(work, circuit_base, received["inputs"]["public"], announcement)
            report.update(status="wrapped", proof=proof, public_values=public, go_verification="NOT_RUN")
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
    parser.add_argument("mode", choices=("check-inputs", "compress", "verify-compressed", "wrap-compressed"))
    parser.add_argument("fixture", type=Path)
    parser.add_argument("producer", type=Path)
    parser.add_argument("--timeout-seconds", type=int)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--receipt-sha256")
    parser.add_argument("--receiver-report", type=Path)
    parser.add_argument("--receiver-report-sha256")
    parser.add_argument("--circuit-base", type=Path)
    arguments = parser.parse_args()
    supplied = (arguments.bundle, arguments.receipt, arguments.receipt_sha256)
    wrap_supplied = (arguments.receiver_report, arguments.receiver_report_sha256, arguments.circuit_base)
    receiving = arguments.mode in {"verify-compressed", "wrap-compressed"}
    wrapping = arguments.mode == "wrap-compressed"
    if (receiving and not all(supplied)) or (not receiving and any(supplied)):
        parser.error("Supply --bundle, --receipt and --receipt-sha256 for verification and wrapping")
    if (wrapping and not all(wrap_supplied)) or (not wrapping and any(wrap_supplied)):
        parser.error("Wrap requires --receiver-report, --receiver-report-sha256 and --circuit-base")
    seconds = arguments.timeout_seconds
    if seconds is None:
        seconds = {"check-inputs": 30, "compress": 3600,
                   "verify-compressed": 300, "wrap-compressed": 3600}[arguments.mode]
    if seconds <= 0 or not os.environ.get("SPV_TASK_SCRATCH"):
        parser.error("Use a positive timeout and set SPV_TASK_SCRATCH to the owned job directory")
    try:
        report = execute(arguments.mode, arguments.fixture, arguments.producer,
                         Path(os.environ["SPV_TASK_SCRATCH"]), seconds, handoff=supplied if receiving else None,
                         wrap_inputs=wrap_supplied if wrapping else None)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"Checkpoint run could not begin ({type(error).__name__})\n")
    print(json.dumps(report, sort_keys=True))
    sys.exit(0 if report["status"] in {"inputs_checked", "compressed", "verified", "wrapped"} else 1)
