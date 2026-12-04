"""Qualify the locked SP1 workspace producer on Linux amd64."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research/proving/sp1-plonk"))
import prover_build

FLOOR = 10 << 30
RESERVATION = 12 << 30
SDK_TREE = "8a6efd6806ce9358a25fef47202d40bdb9b71750"
COMPANION_PIN = "90bdcd1aa818411c6f5afdf74a8c6e0b4a8045e1"
EXAMPLE_PIN = "19f4fc10af9cae3b8237e661d462941a3554ca65d2f2da803650dd659c7ac9b0"
RUST_MANIFEST_SHA256 = "fb152be80975c194aa5fc684b2aec3a6e14e2b855efe2faa4e5f8ae6e590f463"
RUST = (
    ("rustc", 84098960, "2ff05ff9c08a90861e7f6e4065b40a8b87463b4576186fd613871c3e37f2091f"),
    ("cargo", 10954816, "53f3521949404d595efb06a55c12c5658d4ed1c75566f33d3d514eaebe70bd8a"),
    ("rust-std", 31563228, "109b074225bf5b9ea3820890876bfdf4ed161adbfaf94b2b4b5984c85ee5d958"),
    ("llvm-tools", 41066868, "8429c5117debfb45c22cf2f97712ef00e0e94976c96cf92f661974a458ca7e84"),
    ("rustc-dev", 125171268, "e2b1c9ffe50910d5274339b52774eec05433682835219566449cd09c67c1d1d2"),
    ("clippy", 5254436, "458339712a058e52cc4522ff9ef8b59cd1ea1340312216cd94194c464a3f6dc5"),
)
GUEST = ("https://github.com/succinctlabs/rust/releases/download/succinct-1.96.0-64bit-v3/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz",
         393095062, "23905647c8ba007bed72e9207ceada06d08023f4dca73c87a122acbe7468ce07")
GO = ("https://dl.google.com/go/go1.25.14.linux-amd64.tar.gz",
      59909419, "a21ae5633a269bcd7e90cf767e48225633795e99d831742cbf3397064fee7712")
# Protoc archive integrity from the toolchains_protoc v0.4.1 manifest.
PROTOC = ("https://github.com/protocolbuffers/protobuf/releases/download/v29.4/protoc-29.4-linux-x86_64.zip",
          3288836, "14cd3c5e051fe7e13c93795055edabc079764cc65249c797c037e9979d552db5251dafa140eadd7c701e691cb39f850a")
NESTED_LOCKS = {
    "crates/test-artifacts/programs": "9470d2b5e6ffc2429f76a928993a86a5b46b9a5fd33bbc29fc81e714e27e7bd1",
    "crates/test-artifacts/programs/fibonacci-blake3": "69126d5a2cc0c4579a697ca2f1105f35db9c82f446287120e231dd3bb08741f4",
    "crates/test-artifacts/programs/trap-exec": "1f837516acf5dd6944b276186e0027ebe2551b316f5bcef4b743a7cbccd1610f",
    "crates/test-artifacts/programs/trap-load-store": "be0120fcdf4013827ca3dbd97c6540d25e4a62884df0facf5fa324e91ab0db9f",
    "crates/verifier/guest-verify-programs": "cf7041f3f2c30c0aa6c206786cbb397d5a756301ff050ca0e4612a14d2bc689a",
}


def run(argv, *, cwd=None, env=None, timeout=240, capture=False):
    return subprocess.run(argv, cwd=cwd, env=env, timeout=timeout, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def pin(path):
    with path.open("rb") as f:
        return {"bytes": path.stat().st_size, "sha256": hashlib.file_digest(f, "sha256").hexdigest()}


def require_space(path, reservation=0):
    free = shutil.disk_usage(path).free
    if free < FLOOR + reservation:
        raise ValueError(f"Disk admission failed: {free} bytes available, {FLOOR + reservation} required")
    return free


def download(directory, name, spec):
    url, size, digest = spec
    require_space(directory, size)
    out = directory / name
    run(["curl", "--fail", "--location", "--silent", "--show-error", "--proto", "=https",
         "--max-time", "240", "--max-filesize", str(size), "--output", out, url], timeout=255)
    algorithm = "sha384" if len(digest) == 96 else "sha256"
    with out.open("rb") as stream:
        if out.stat().st_size != size or hashlib.file_digest(stream, algorithm).hexdigest() != digest:
            raise ValueError(f"Invalid pinned archive: {name}")
    return out


def tools(work):
    host = work / "host"
    for component, size, digest in RUST:
        stem = f"{component}-1.99.1-x86_64-unknown-linux-gnu"
        name = stem + ".tar.xz"
        bundle = download(work, name, (f"https://static.rust-lang.org/dist/2026-10-15/{name}", size, digest))
        require_space(work, 1 << 30)
        with tempfile.TemporaryDirectory(prefix="component-", dir=work) as extracted:
            run(["tar", "-xJf", bundle, "-C", extracted])
            run(["sh", "install.sh", f"--prefix={host}", "--disable-ldconfig"], cwd=Path(extracted) / stem)
        bundle.unlink()
    guest = work / "guest"
    guest.mkdir()
    archive = download(work, "guest.tar.gz", GUEST)
    require_space(work, 2 << 30)
    run(["tar", "-xzf", archive, "-C", guest])
    archive.unlink()
    archive = download(work, "go.tar.gz", GO)
    run(["tar", "-xzf", archive, "-C", work])
    archive.unlink()
    archive = download(work, "protoc.zip", PROTOC)
    protoc = work / "protoc"
    run(["unzip", "-q", archive, "-d", protoc])
    archive.unlink()

    shim = work / "dispatch" / "rustc"
    shim.parent.mkdir()
    shim.write_text(
        "#!/bin/sh\n"
        'case "$RUSTUP_TOOLCHAIN" in\n'
        '    succinct) exec "$SP1_CI_GUEST_RUSTC" "$@" ;;\n'
        '    "") exec "$SP1_CI_HOST_RUSTC" "$@" ;;\n'
        '    *) exit 2 ;;\n'
        "esac\n",
        encoding="utf-8",
    )
    shim.chmod(0o700)
    rustc, cargo, go = host / "bin/rustc", host / "bin/cargo", work / "go/bin/go"
    env = {
        **os.environ, "RUSTC": str(rustc), "CARGO_HOME": str(work / "cargo-cache"),
        "RUSTUP_TOOLCHAIN": "", "SP1_CI_HOST_RUSTC": str(rustc),
        "SP1_CI_GUEST_RUSTC": str(guest / "bin/rustc"),
        "PATH": f"{shim.parent}:{cargo.parent}:{go.parent}:/usr/local/bin:/usr/bin:/bin",
        "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off",
        "GOROOT": str(go.parent.parent), "GOPATH": str(work / "gopath"),
        "GOMODCACHE": str(work / "go-modules"), "GOCACHE": str(work / "go-cache"),
        "PROTOC": str(protoc / "bin/protoc"), "PROTOC_INCLUDE": str(protoc / "include"),
        "CARGO_TERM_COLOR": "never", "CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "3",
        "CARGO_TARGET_DIR": str(work / "target"),
        "LC_ALL": "C", "CARGO_NET_GIT_FETCH_WITH_CLI": "true", "GOFLAGS": "-mod=readonly",
    }
    return rustc, cargo, go, env


def verify_source(sdk):
    tree = run(["git", "rev-parse", "HEAD^{tree}"], cwd=sdk, capture=True).strip()
    if tree != SDK_TREE:
        raise ValueError("The SP1 Git tree differs from its pin")
    try:
        prover_build.check_sources(sdk)
    except ValueError:
        changed = run(["git", "--no-optional-locks", "status", "--porcelain=v1",
                       "--untracked-files=all", "--ignored=matching"], cwd=sdk, capture=True)
        print("SP1_WORKSPACE_SOURCE_STATUS " + json.dumps(changed.splitlines()[:30]), file=sys.stderr)
        raise
    for folder, digest in NESTED_LOCKS.items():
        if pin(sdk / folder / "Cargo.lock")["sha256"] != digest:
            raise ValueError(f"Invalid locked guest workspace: {folder}")


def prepare(sdk, cargo, go, env):
    online = {**env, "CARGO_NET_OFFLINE": "false", "GOPROXY": "https://proxy.golang.org",
              "GOSUMDB": "sum.golang.org"}
    for directory in (sdk, *(sdk / name for name in NESTED_LOCKS)):
        run([cargo, "fetch", "--manifest-path", directory / "Cargo.toml", "--locked"],
            env=online, cwd=sdk, timeout=480)
        require_space(sdk)
    module = sdk / "crates/recursion/gnark-ffi/go"
    run([go, "mod", "download"], env=online, cwd=module, timeout=480)
    offline = {**env, "CARGO_NET_OFFLINE": "true", "GOPROXY": "off", "GOSUMDB": "off"}
    run([go, "mod", "verify"], env=offline, cwd=module)
    verify_source(sdk)
    return offline


def build(sdk, target, cargo, env, output, receipt):
    cmd = [cargo, "build", "--release", "--locked", "--offline", "--target-dir", target,
           "--message-format=json", "-p", "sp1-sdk", "--features", "sp1-sdk/native-gnark",
           "--example", prover_build.EXAMPLE]
    report, errors = output / "cargo.jsonl", output / "cargo.stderr"
    start = time.monotonic()
    reason = None
    with report.open("xb") as stdout, errors.open("xb") as stderr:
        with subprocess.Popen(cmd, cwd=sdk, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as proc, selectors.DefaultSelector() as ready:
            ready.register(proc.stdout, selectors.EVENT_READ, stdout)
            ready.register(proc.stderr, selectors.EVENT_READ, stderr)
            while ready.get_map():
                if shutil.disk_usage(target.parent).free < FLOOR:
                    reason = "DISK_FLOOR"
                    break
                if time.monotonic() - start > 4500:
                    reason = "TIMEOUT"
                    break
                for key, _ in ready.select(timeout=2):
                    block = os.read(key.fd, 128 << 10)
                    if not block:
                        ready.unregister(key.fileobj)
                        continue
                    remaining = prover_build.MAX_REPORT_BYTES - key.data.tell()
                    key.data.write(block[:remaining])
                    if len(block) > remaining:
                        reason = "OUTPUT_CAP"
                        break
                if reason:
                    break
            if reason:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=15)
                except ProcessLookupError:
                    pass
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
            try:
                code = proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                code = proc.wait()
                reason = reason or "EXIT_TIMEOUT"
    completion = reason is None
    receipt["cargo"] = {"actual_exit": code, "output_complete": reason is None and completion,
                        "reason": reason or ("OUTPUT_CAP" if not completion else None),
                        "elapsed_seconds": round(time.monotonic() - start)}
    for name, path in (("stdout", report), ("stderr", errors)):
        if path.stat().st_size <= prover_build.MAX_REPORT_BYTES:
            receipt["cargo"][name] = pin(path)
    if code or not receipt["cargo"]["output_complete"]:
        with errors.open("rb") as stream:
            stream.seek(max(0, errors.stat().st_size - 4096))
            print(stream.read(4096).decode("utf-8", "replace"), file=sys.stderr)
        raise ValueError("The locked Cargo build did not complete successfully")
    executable = target / "release/examples" / prover_build.EXAMPLE
    prover_build.checked_report(report.read_bytes(), sdk, executable)
    with prover_build.regular_input(executable) as stream:
        if prover_build.binary_target(stream.read(20)) != receipt["target"]:
            raise ValueError("The compiler did not emit a Linux amd64 example")
    if executable.resolve(strict=True) != executable or not 0 < executable.stat().st_size <= prover_build.MAX_BINARY_BYTES:
        raise ValueError("Invalid native example path or length")
    verify_source(sdk)
    require_space(output, executable.stat().st_size)
    staged = output / prover_build.EXAMPLE
    shutil.copyfile(executable, staged)
    receipt["example"] = pin(staged)
    if receipt["example"] != pin(executable):
        raise ValueError("The staged executable differs from the compiled example")


def record_preflight(output, build_record):
    from proof_run import LINUX_REBUILD_PROFILE, LINUX_REBUILD_PROGRAM_KEY, LINUX_REBUILD_INPUT_PINS
    from proof_run import checked_file, guest_elf_pin

    artifact = output / prover_build.EXAMPLE
    target = build_record["target"]
    source = {
        "configuration": "native-gnark",
        "sdk_commit": build_record["sdk_revision"],
        "example_sha256": build_record["overlay_sha256"],
        "locks": prover_build.LOCK_PINS,
        "target": target,
        "rustc": build_record["rustc"],
        "go_version": build_record["go_version"],
        "cargo_report": build_record["cargo"]["stdout"],
        "binary": build_record["example"],
    }
    prover_build.verify_build_record(source, build_record["example"], target=target)
    sp1_work = Path(os.environ["GUEST_WORK"])
    profile = LINUX_REBUILD_PROFILE
    elf = checked_file(sp1_work / "candidate.elf", guest_elf_pin(profile))
    witness = checked_file(sp1_work / "linux.witness", LINUX_REBUILD_INPUT_PINS["witness"])
    public = checked_file(sp1_work / "linux.public", LINUX_REBUILD_INPUT_PINS["public"])
    checked_file(sp1_work / "linux.digest", LINUX_REBUILD_INPUT_PINS["digest"])
    program = (sp1_work / "program.key").read_text(encoding="ascii")
    if program != LINUX_REBUILD_PROGRAM_KEY:
        raise ValueError("Program key differs from the verified Linux fixture")
    artifact.chmod(0o700)
    result = subprocess.run(
        [artifact, "--check-inputs", elf, witness, public, program],
        env={"ZENO_GUEST_PROFILE": profile, "RUST_LOG": "off"}, timeout=30,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    expected = f"prepared fixture inputs match guest profile {profile}\n".encode("ascii")
    build_record["native_build_record"] = source
    build_record["input_preflight"] = {
        "actual_exit": result.returncode,
        "output_complete": True,
        "profile": profile,
        "elf": guest_elf_pin(profile),
        "pins": LINUX_REBUILD_INPUT_PINS,
        "program_vkey": program,
        "stdout": {"bytes": len(result.stdout), "sha256": hashlib.sha256(result.stdout).hexdigest()},
    }
    if result.returncode != 0 or result.stdout != expected:
        raise ValueError("The workspace example rejected its pinned Linux fixture")


def main():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Expected a Linux amd64 runner")
    ref = os.environ["GITHUB_SHA"]
    if not re.fullmatch("[0-9a-f]{40}", ref) or run(["git", "rev-parse", "HEAD"], capture=True).strip() != ref:
        raise ValueError("The checkout differs from its workflow commit")
    if run(["git", "diff", "--name-only", COMPANION_PIN, ref], capture=True).splitlines() != [
        ".github/qualification/sp1-workspace.py", ".github/workflows/linux-amd64-sp1-from-source.yml",
    ]:
        raise ValueError("The workflow tree differs from the published companion source")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    work = Path(tempfile.mkdtemp(prefix="sp1-workspace-", dir=temp))
    output = work / "results"
    output.mkdir()
    receipt = {"workflow_head": ref, "companion_source": COMPANION_PIN, "run_id": os.environ["GITHUB_RUN_ID"],
               "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "sdk_revision": prover_build.SDK_COMMIT,
               "sdk_tree": SDK_TREE, "overlay_sha256": EXAMPLE_PIN,
               "target": {"GOOS": "linux", "GOARCH": "amd64"}, "status": "FAILED",
               "scope": "Native SP1 workspace example build", "proof_generation": "NOT_RUN"}
    try:
        receipt["initial_free_bytes"] = shutil.disk_usage(work).free
        require_space(work, RESERVATION)
        receipt["stage"] = "system build prerequisites"
        packages = ("build-essential", "libclang-dev", "libssl-dev", "pkg-config", "unzip")
        run(["sudo", "apt-get", "-q", "update"], timeout=300)
        run(["sudo", "apt-get", "-q", "-y", "--no-install-recommends", "install", *packages], timeout=600)
        receipt["build_packages"] = run(
            ["dpkg-query", "-W", "-f=${Package}=${Version}\n", *packages], capture=True
        ).splitlines()
        require_space(work)
        receipt["stage"] = "source checkout"
        sdk = work / "sp1"
        sdk.mkdir()
        run(["git", "init", "--quiet"], cwd=sdk)
        run(["git", "fetch", "--quiet", "--no-tags", "--depth", "1", "https://github.com/succinctlabs/sp1.git",
             prover_build.SDK_COMMIT], cwd=sdk)
        run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], cwd=sdk)
        overlay = sdk / prover_build.OVERLAY
        if overlay.exists() or prover_build.example_sha256() != EXAMPLE_PIN:
            raise ValueError("Unexpected example overlay")
        overlay.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(prover_build.__file__).with_name(overlay.name), overlay)
        verify_source(sdk)
        receipt["stage"] = "toolchain staging"
        receipt["toolchain_integrity"] = {
            "rust_release_manifest_sha256": RUST_MANIFEST_SHA256,
            "rust_components": {name: {"bytes": size, "sha256": digest} for name, size, digest in RUST},
            "guest_rust_sha256": GUEST[2], "go_sha256": GO[2], "protoc_sha384": PROTOC[2],
        }
        rustc, cargo, go, env = tools(work)
        raw = dict(line.split(": ", 1) for line in run([rustc, "-vV"], env=env, capture=True).splitlines() if ": " in line)
        receipt["rustc"] = {key: raw[key] for key in ("release", "host")}
        prover_build.check_rust_host(receipt["rustc"], receipt["target"])
        go_host = json.loads(run([go, "env", "-json", "GOVERSION", "GOHOSTOS", "GOHOSTARCH"], env=env, capture=True))
        if go_host != {"GOVERSION": prover_build.GO_VERSION, "GOHOSTOS": "linux", "GOHOSTARCH": "amd64"}:
            raise ValueError("Go version or host differs from its pin")
        if run([env["PROTOC"], "--version"], env=env, capture=True).strip() != "libprotoc 29.4":
            raise ValueError("Protocol Buffers compiler differs from its pin")
        receipt["go_version"] = go_host["GOVERSION"]
        receipt["stage"] = "locked dependency staging"
        offline = prepare(sdk, cargo, go, env)
        receipt["stage"] = "native Cargo build"
        build(sdk, work / "target", cargo, offline, output, receipt)
        receipt["stage"] = "Linux input preflight"
        record_preflight(output, receipt)
        receipt["stage"] = "complete"
        receipt["status"] = "PASSED"
    finally:
        receipt["final_free_bytes"] = shutil.disk_usage(work).free
        (output / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as steps:
            steps.write(f"record_dir={output}\n")
        print("SP1_HOSTED_WORKSPACE_RESULT " + json.dumps(receipt, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
