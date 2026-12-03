"""Capture a completed native Rust prover build as a bounded managed artifact."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from circuit_stage import SDK_COMMIT
from go_build import GO_VERSION, native_target


RECEIPT_PREFIX = "SP1_PREPARED_BUILD "
EXAMPLE = "zeno_shortened_batch"
OVERLAY = Path("crates/sdk/examples") / f"{EXAMPLE}.rs"
LOCK_PINS = {
    "Cargo.lock": "fdaff98cd18d8671e7ead0c626dccdf832644d362cbfb9992a45a5e12143bdcd",
    "crates/recursion/gnark-ffi/go/go.mod": "b1286654011c91fadc9178174fdd3e2475bcfe37d36b9045d79ff3e775cd7d39",
    "crates/recursion/gnark-ffi/go/go.sum": "5e19d9a86d7a07302aab453b64c6ff5393e082df7c3a146d913ab6f6e6ed862c",
}
MIB = 1 << 20
MAX_REPORT_BYTES = 16 * MIB
MAX_BINARY_BYTES = 256 * MIB
TOOL_ENV = {"PATH": "/usr/bin:/bin", "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off"}


def example_sha256():
    return hashlib.sha256(Path(__file__).with_name(OVERLAY.name).read_bytes()).hexdigest()


def regular_input(path):
    stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise ValueError("Expected a regular native build input")
    return stream


def check_sources(sdk):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=sdk, env=TOOL_ENV, text=True, timeout=15)
    status = subprocess.check_output(
        ["git", "--no-optional-locks", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching"],
        cwd=sdk, env=TOOL_ENV, timeout=30,
    )
    if head.strip() != SDK_COMMIT or status != f"?? {OVERLAY.as_posix()}\0".encode():
        raise ValueError("Expected the pinned SP1 checkout with the reviewed example overlay")
    for name, pin in {**LOCK_PINS, str(OVERLAY): example_sha256()}.items():
        with regular_input(sdk / name) as stream:
            data = stream.read(MIB + 1)
        if len(data) > MIB or hashlib.sha256(data).hexdigest() != pin:
            raise ValueError(f"SP1 build source differs from its pin: {name}")


def release_example_artifact(data):
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("Cargo build report exceeds its byte limit")
    messages = [json.loads(line) for line in data.splitlines() if line.strip()]
    finished = [row for row in messages if row["reason"] == "build-finished"]
    if len(finished) != 1 or finished[0] != messages[-1] or finished[0].get("success") is not True:
        raise ValueError("A completed successful Cargo build report is required")
    artifacts = [row for row in messages if row["reason"] == "compiler-artifact"
                 and row["target"]["name"] == EXAMPLE and row["target"]["kind"] == ["example"]]
    if len(artifacts) != 1:
        raise ValueError("Expected one native SP1 example artifact")
    return artifacts[0]


def check_release_example(artifact, sdk, executable):
    profile = artifact["profile"]
    features = set(artifact["features"])
    if (artifact["target"]["src_path"] != str(sdk / OVERLAY) or artifact["executable"] != str(executable)
            or "native-gnark" not in features or features - {"default", "native-gnark"} or profile.get("opt_level") != "3"
            or profile.get("debug_assertions") is not False or profile.get("test") is not False):
        raise ValueError("Cargo report differs from the pinned native-gnark release example")


def checked_report(data, sdk, executable):
    check_release_example(release_example_artifact(data), sdk, executable)


def check_rust_host(rustc, target):
    host = rustc.get("host", "")
    architecture = "aarch64" if target["GOARCH"] == "arm64" else "x86_64"
    suffixes = ("-apple-darwin",) if target["GOOS"] == "darwin" else ("-unknown-linux-gnu", "-unknown-linux-musl")
    release = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", rustc.get("release", ""))
    if (host not in {architecture + suffix for suffix in suffixes}
            or release is None or tuple(map(int, release.groups())) < (1, 91, 1)):
        raise ValueError("Rust compiler differs from the supported native target or minimum stable release")


def binary_target(header):
    if header.startswith(b"\x7fELF\x02\x01") and len(header) >= 20:
        machine = int.from_bytes(header[18:20], "little")
        return {"GOOS": "linux", "GOARCH": {0x3E: "amd64", 0xB7: "arm64"}.get(machine)}
    if header.startswith(b"\xcf\xfa\xed\xfe") and len(header) >= 20:
        machine = int.from_bytes(header[4:8], "little")
        return {"GOOS": "darwin", "GOARCH": {0x01000007: "amd64", 0x0100000C: "arm64"}.get(machine)}
    raise ValueError("Expected a native 64-bit ELF or Mach-O prover executable")


def verify_build_record(record, artifact, *, target=None, example_digest=None):
    if target is None:
        target = native_target()
    report = record.get("cargo_report", {})
    expected_example = example_sha256() if example_digest is None else example_digest
    if (record.get("configuration") != "native-gnark" or record.get("sdk_commit") != SDK_COMMIT
            or record.get("example_sha256") != expected_example or record.get("locks") != LOCK_PINS
            or record.get("target") != target or record.get("go_version") != GO_VERSION
            or not 0 < report.get("bytes", 0) <= MAX_REPORT_BYTES
            or re.fullmatch(r"[0-9a-f]{64}", report.get("sha256", "")) is None
            or record.get("binary") != artifact or not 0 < artifact["bytes"] <= MAX_BINARY_BYTES):
        raise ValueError("SP1 prover build record differs from the pinned native release build")
    check_rust_host(record["rustc"], target)


def capture(sdk, target_dir, cargo_report, rustc, go):
    if not os.environ.get("SPV_TASK_SCRATCH"):
        raise ValueError("Capture the prover executable inside an owned storage task")
    sdk = Path(sdk).resolve(strict=True)
    executable = Path(target_dir).resolve(strict=True) / "release" / "examples" / EXAMPLE
    if executable.resolve(strict=True) != executable:
        raise ValueError("Expected the native prover artifact at the selected target path")
    check_sources(sdk)
    with regular_input(cargo_report) as stream:
        report = stream.read(MAX_REPORT_BYTES + 1)
    checked_report(report, sdk, executable)

    target = native_target()
    tool = Path(go).resolve(strict=True)
    go_env = {**TOOL_ENV, "GOROOT": str(tool.parent.parent), **target}
    host = json.loads(subprocess.check_output(
        [str(tool), "env", "-json", "GOVERSION", "GOHOSTOS", "GOHOSTARCH"], env=go_env, timeout=20,
    ))
    if host != {"GOVERSION": GO_VERSION, "GOHOSTOS": target["GOOS"], "GOHOSTARCH": target["GOARCH"]}:
        raise ValueError("Go tool differs from the pinned toolchain or native target")
    version = subprocess.check_output([str(Path(rustc).resolve(strict=True)), "-vV"], env=TOOL_ENV, text=True, timeout=20)
    fields = dict(line.split(": ", 1) for line in version.splitlines() if ": " in line)
    rust = {key: fields[key] for key in ("release", "host")}
    check_rust_host(rust, target)

    with regular_input(executable) as stream:
        before = os.fstat(stream.fileno())
        header = stream.read(20)
        if not 0 < before.st_size <= MAX_BINARY_BYTES or binary_target(header) != target:
            raise ValueError("Native prover target or size differs from the build receipt")
        digest = hashlib.sha256(header)
        emitted = len(header)
        sys.stdout.buffer.write(header)
        for chunk in iter(lambda: stream.read(MIB), b""):
            emitted += len(chunk)
            if emitted > before.st_size:
                raise ValueError("Native prover grew during capture")
            digest.update(chunk)
            sys.stdout.buffer.write(chunk)
        after = os.fstat(stream.fileno())
    if emitted != before.st_size or before.st_mtime_ns != after.st_mtime_ns or after.st_size != before.st_size:
        raise ValueError("Native prover changed during capture")

    record = {
        "configuration": "native-gnark", "sdk_commit": SDK_COMMIT, "example_sha256": example_sha256(),
        "locks": LOCK_PINS, "target": target, "rustc": rust, "go_version": GO_VERSION,
        "cargo_report": {"bytes": len(report), "sha256": hashlib.sha256(report).hexdigest()},
        "binary": {"bytes": emitted, "sha256": digest.hexdigest()},
    }
    sys.stdout.buffer.flush()
    print(RECEIPT_PREFIX + json.dumps(record, sort_keys=True), file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit("Usage: prover_build.py SDK_SOURCE TARGET_DIR CARGO_REPORT RUSTC GO")
    capture(*sys.argv[1:])
