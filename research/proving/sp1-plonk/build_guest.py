"""Build the checkpoint-tail guest from its pinned Rust source and compiler inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys

from compare_guest_code import ARCHIVED_LOCAL_CRATE_IDS, archival_crate_identity
from verify_tail_handoff import MAX_MANIFEST_BYTES, checked_git_blobs, handoff_pins, read_regular


TARGET = "riscv64im-succinct-zkvm-elf"
PACKAGE = "zeno-sp1-wasm-guest"
CARGO_VERSION = "cargo 1.99.1 (5f94df478 2026-08-27)"
RUSTC_VERBOSE = (
    "rustc 1.96.0-dev",
    "binary: rustc",
    "commit-hash: unknown",
    "commit-date: unknown",
    "host: aarch64-apple-darwin",
    "release: 1.96.0-dev",
    "LLVM version: 22.1.2",
)
RUNTIME_MANIFEST = "research/proving/sp1-wasm/runtime/Cargo.toml"
MAX_GUEST_ELF_BYTES = 16 << 20
LINUX_REBUILD_PROFILE = "linux-rebuild"
LINUX_REBUILD_SCRATCH = Path("/tmp/zeno-sp1-guest-release/build")
LINUX_REBUILD_ELF = {
    "bytes": 8_517_544,
    "sha256": "1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5",
}
NESTED_MANIFEST_SHA256 = "412c5a4aac5dc8b332bace7d9213c6d5c779970410323a75a48657683c6525e7"
COMMAND = ("build", "--locked", "--release", "--target", TARGET, "-p", PACKAGE)


def sha256(payload):
    return hashlib.sha256(payload).hexdigest()


def verify_input(path, pin):
    data = read_regular(path, pin["bytes"], exact=True)
    if sha256(data) != pin["sha256"]:
        raise ValueError("An input differs from its pinned digest")
    return pin


def guest_inputs(raw, manifest_sha256, checkout, evidence_revision, profile, *, standalone_sources=False):
    handoff_pins(raw, manifest_sha256, batch_id="1")
    manifest = json.loads(raw)
    guest = manifest["guest_source"]
    source = guest["historical_build_input_match"]
    builds = guest["workspace_identity_evidence"]
    evidence = {source["evidence"]: {"sha256": source["sha256"]}, builds["path"]: {"sha256": builds["sha256"]}}
    inventory, paired = map(json.loads, checked_git_blobs(checkout, evidence_revision, evidence, prefix=""))
    source_info = inventory["guest"]
    if (source_info["revision"] != guest["revision"] or source_info["workspace_tree"] != guest["workspace_tree"]
            or source_info["retained_elf"] != manifest["inputs"]["guest.elf"]
            or len(source_info["files"]) != source["guest_workspace_and_dependency_files"]):
        raise ValueError("The guest source inventory differs from the handoff")

    pins = source_info["files"]
    blob_revision = evidence_revision if standalone_sources else guest["revision"]
    files = dict(zip(pins, checked_git_blobs(checkout, blob_revision, pins, prefix="")))
    expected = source_info["retained_elf"]
    if profile == LINUX_REBUILD_PROFILE:
        expected = LINUX_REBUILD_ELF
    if profile == "relocatable":
        overlay = files[RUNTIME_MANIFEST].replace(b'path = "../../settlement-claim"', b'path = "../settlement-claim"')
        if sha256(overlay) != NESTED_MANIFEST_SHA256:
            raise ValueError("The relocatable runtime manifest differs from the paired build")
        files[RUNTIME_MANIFEST] = overlay
        run = paired["run"]
        candidates = [row["elf"] for row in run["observations"] if "elf" in row]
        if (run["source_evidence_sha256"] != source["sha256"] or paired["public_result"] != builds["status"]
                or len(candidates) != 2 or candidates[0] != candidates[1] or candidates[0] == expected):
            raise ValueError("Expected the recorded pair of relocatable ELF builds")
        expected = candidates[0]

    staged = {}
    for name, payload in files.items():
        path = Path(name).relative_to("research/proving")
        if path.parts[0] not in ("sp1-wasm", "settlement-claim"):
            raise ValueError("Unexpected path in the guest source inventory")
        if profile == "relocatable" and path.parts[0] == "settlement-claim":
            path = Path("sp1-wasm") / path
        staged[path] = payload
    compiler = inventory["compiler"]
    report = {
        "profile": profile, "target": TARGET, "package": PACKAGE, "cargo_version": CARGO_VERSION,
        "source_revision": guest["revision"], "source_tree": guest["workspace_tree"], "source_files": len(staged),
        **({"source_blob_revision": blob_revision} if standalone_sources else {}),
        "cargo_lock_sha256": sha256(staged[Path("sp1-wasm/Cargo.lock")]),
        "runtime_manifest_sha256": sha256(staged[Path("sp1-wasm/runtime/Cargo.toml")]),
        "gas_table": compiler["executor_files"][compiler["gas_table"]], "compiler_wasm": compiler["retained_wasm"],
        "expected_elf": expected, "archived_elf": manifest["inputs"]["guest.elf"],
    }
    return report, staged


def build_environment(scratch, rustc, gas_table, compiler_wasm, profile):
    flags = [
        "-C", "passes=lower-atomic", "-C", "link-arg=--image-base=2013265920",
        "-C", "panic=abort", "--cfg", 'getrandom_backend="custom"',
        "-C", "llvm-args=-misched-prera-direction=bottomup",
        "-C", "llvm-args=-misched-postra-direction=bottomup", f"--remap-path-prefix={scratch}=/build",
    ]
    cargo_home = scratch / "cargo"
    if profile == "relocatable":
        flags.append(f"--remap-path-prefix={cargo_home}=/cargo")

    env = {key: os.environ[key] for key in ("PATH", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY") if key in os.environ}
    env.update(
        TMPDIR=str(scratch / "tmp"), LC_ALL="C", RUSTC=str(rustc),
        CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(scratch / "target-guest"),
        CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="1", CARGO_TERM_COLOR="never",
        CARGO_PROFILE_RELEASE_DEBUG="0", CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO="off",
        CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags), ZENO_BATCH_NETWORK_NAME="admission-fixture",
        ZENO_EXECUTOR_GAS_TABLE=str(gas_table), ZENO_DEPLOY_COMPILER_WASM=str(compiler_wasm),
    )
    return env



GUEST_CARGO_LINE_LIMIT = 64 << 10


def collect_cargo_metadata(stream, rustc, diagnostics):
    """Keep only target crate metadata from Cargo's verbose command diagnostics."""
    observed = {}
    ambiguous = set()
    complete = True
    while (line := stream.readline(GUEST_CARGO_LINE_LIMIT + 1)):
        if len(line) > GUEST_CARGO_LINE_LIMIT:
            complete = False
            while line and not line.endswith("\n"):
                line = stream.readline(GUEST_CARGO_LINE_LIMIT + 1)
            continue

        command = line.strip()
        if not command.startswith("Running `"):
            diagnostics.write(line)
            continue
        if not command.endswith("`"):
            complete = False
            continue
        try:
            tokens = shlex.split(command[len("Running `"):-1])
        except ValueError:
            complete = False
            continue
        if str(rustc) not in tokens:
            continue

        args = tokens[tokens.index(str(rustc)) + 1:]
        pairs = list(zip(args, args[1:]))
        crate = next((value for option, value in pairs if option == "--crate-name"), None)
        if crate not in ARCHIVED_LOCAL_CRATE_IDS or ("--target", TARGET) not in pairs:
            continue

        words = [value.removeprefix("metadata=") for option, value in pairs
                 if option == "-C" and value.startswith("metadata=")]
        if crate in observed or len(words) != 1 or re.fullmatch("[0-9a-f]{16}", words[0]) is None:
            ambiguous.add(crate)
            observed.pop(crate, None)
        elif crate not in ambiguous:
            observed[crate] = words[0]

    missing = sorted(ARCHIVED_LOCAL_CRATE_IDS.keys() - observed.keys())
    return {
        "status": "COMPLETE" if complete and not missing else "INCOMPLETE",
        "target": TARGET, "metadata": observed, "missing_or_ambiguous_crates": missing,
        "diagnostics_complete": complete,
    }


def run_guest_cargo(cargo, cwd, env, rustc, record_metadata):
    if not record_metadata:
        run = subprocess.run([str(cargo), *COMMAND], cwd=cwd, env=env, stdout=sys.stderr)
        return run.returncode, {}

    with subprocess.Popen(
        [str(cargo), *COMMAND, "-vv"], cwd=cwd, env=env, stdout=sys.stderr, stderr=subprocess.PIPE,
        encoding="utf-8", errors="replace",
    ) as process:
        receipt = collect_cargo_metadata(process.stderr, rustc, sys.stderr)
        return process.wait(), {"cargo_target_metadata": receipt}


def read_linux_cargo_output(path):
    """Read the fresh Cargo ELF into an independent byte buffer."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_GUEST_ELF_BYTES:
            raise ValueError("Unexpected Linux Cargo ELF size or type")
        data = source.read(before.st_size + 1)
        after = os.fstat(source.fileno())
    if len(data) != before.st_size or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError("Linux Cargo ELF changed during the bounded read")
    return data


def build_guest(args, report, sources):
    scratch = args.scratch.resolve(strict=True)
    if args.scratch.is_symlink() or not scratch.is_dir() or any(scratch.iterdir()):
        raise ValueError("Expected an empty isolated build directory")
    cargo, rustc = (path.resolve(strict=True) for path in args.build_tools)
    version = subprocess.check_output([str(cargo), "--version"], timeout=15, text=True).strip()
    compiler = subprocess.check_output([str(rustc), "--version", "--verbose"], timeout=15, text=True).splitlines()
    expected_compiler = RUSTC_VERBOSE
    if args.profile == LINUX_REBUILD_PROFILE:
        if scratch != LINUX_REBUILD_SCRATCH:
            raise ValueError("The Linux profile needs the fixed isolated build directory")
        expected_compiler = tuple(
            "host: aarch64-unknown-linux-gnu" if line.startswith("host: ") else line
            for line in RUSTC_VERBOSE
        )
    if version != CARGO_VERSION or tuple(compiler) != expected_compiler:
        raise ValueError("Build tool version output differs from the recorded profile")
    toolchain = {"cargo": version, "rustc_verbose": compiler}

    for folder in ("tmp", "cargo", "target-guest"):
        (scratch / folder).mkdir()
    for path, data in sources.items():
        target = scratch / "source" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(data)
    env = build_environment(scratch, rustc, args.gas_table.absolute(), args.compiler_wasm.absolute(), args.profile)
    actual_exit, metadata = run_guest_cargo(cargo, scratch / "source/sp1-wasm", env, rustc, args.record_cargo_metadata)
    if actual_exit != 0:
        return {"status": "CARGO_FAILED", "actual_exit": actual_exit, "observed_toolchain": toolchain, **metadata}, 1, None

    elf = scratch / "target-guest" / TARGET / "release" / PACKAGE
    binary = (read_linux_cargo_output(elf) if args.profile == LINUX_REBUILD_PROFILE
              else read_regular(elf, MAX_GUEST_ELF_BYTES))
    observed = {"bytes": len(binary), "sha256": sha256(binary)}
    matches = observed == report["expected_elf"]
    return {
        "status": "GUEST_ELF_MATCH" if matches else "GUEST_ELF_DIFFERS",
        "actual_exit": 0, "observed_elf": observed, "matches_archived_elf": observed == report["archived_elf"],
        "archival_crate_identity": archival_crate_identity(binary),
        "observed_toolchain": toolchain, **metadata,
    }, int(not matches), binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("manifest_sha256")
    parser.add_argument("checkout", type=Path)
    parser.add_argument("evidence_revision")
    parser.add_argument("gas_table", type=Path)
    parser.add_argument("compiler_wasm", type=Path)
    parser.add_argument("--profile", choices=("archived-layout", "relocatable", LINUX_REBUILD_PROFILE), default="relocatable")
    parser.add_argument("--standalone-sources", action="store_true",
                        help="read the digest-pinned guest files at the evidence commit")
    parser.add_argument("--scratch", type=Path, help="empty managed build directory; omit for a read-only input check")
    parser.add_argument("--build-tools", type=Path, nargs=2, metavar=("CARGO", "RUSTC"))
    parser.add_argument("--emit-elf", action="store_true", help="stream the built ELF on stdout and report on stderr")
    parser.add_argument("--record-cargo-metadata", action="store_true",
                        help="record target crate metadata without retaining verbose command lines")
    args = parser.parse_args()
    if (args.scratch is None) != (args.build_tools is None):
        parser.error("--scratch and --build-tools must be supplied together")
    if args.emit_elf and args.scratch is None:
        parser.error("--emit-elf requires a managed build")

    if args.record_cargo_metadata and args.scratch is None:
        parser.error("--record-cargo-metadata requires a managed build")

    try:
        raw = read_regular(args.manifest, MAX_MANIFEST_BYTES)
        report, sources = guest_inputs(
            raw, args.manifest_sha256, args.checkout, args.evidence_revision, args.profile,
            standalone_sources=args.standalone_sources,
        )
        verify_input(args.gas_table, report["gas_table"])
        verify_input(args.compiler_wasm, report["compiler_wasm"])
        outcome, status = {"status": "GUEST_BUILD_INPUTS_MATCH", "actual_exit": None}, 0
        if args.scratch is not None:
            outcome, status, binary = build_guest(args, report, sources)
            if args.emit_elf and binary is not None:
                sys.stdout.buffer.write(binary)
                sys.stdout.buffer.flush()
        print(json.dumps({**report, **outcome}, sort_keys=True), file=sys.stderr if args.emit_elf else sys.stdout)
        return status
    except (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError) as error:
        print(f"Guest input or build check failed ({type(error).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
