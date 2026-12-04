"""Build the pinned R4 fixture overlay with xgo and attest native library loads."""

import argparse
import ctypes
import hashlib
import io
import json
import os
import platform
import shutil
import stat
import subprocess
import tarfile
import urllib.request
from pathlib import Path

NODE_REVISION = "a818308382ca23e280bc14e9481889bb13ceb604"
NODE_TREE = "0481c63a851bd0d2839fd8062fa2117eeb06301a"
NODE_GO_MOD = "d7236f557a84f8b81e555e9a0e2e3253df09a56603ea241c191cb8883383e1c7"
VERIFIER_SHA256 = "da94950efc027fc55aa2a1d7e438b94f2169ece64ebe34f927d0bef5a55bf84d"
VERIFIER_SUM_SHA256 = "80ae2b862f3f45880e9d3551c6c4b5e1d2d7bf226d674764d7566f226a97a3c7"
XGO = (
    "https://github.com/crazy-max/xgo/releases/download/v0.36.0/xgo_0.36.0_linux_amd64.tar.gz",
    2594668,
    "e5801dd5abb975c13b11aaf3423e987494dac6e1c7393b9f32da99066253f48e",
)
IMAGE = "ghcr.io/crazy-max/xgo@sha256:eafebe3db491db21994544f02b3513a54d7f14f6ad8ee44b16cc29e1acdc3b31"
IMAGE_CONFIG = "sha256:fc499864142d16c3bbb82092443c91036e478dc3adbd56fcc3dfc4180b141874"
FIXTURE = (
    "https://raw.githubusercontent.com/AbdelStark/verifiable-inference-ethereum/"
    "79e53c451c8db1acbd82dd22bab19cdd3a36a8d7/contracts/fixtures/tinyllama.plonk.json",
    2128,
    "e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16",
)
KEY = (
    "https://raw.githubusercontent.com/succinctlabs/sp1/d454975ac7c1126097e36eceda9bce2cb9899da4/"
    "crates/verifier/vk-artifacts/plonk_vk.bin",
    34368,
    "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac",
)
TARGETS = ("darwin/arm64", "darwin/amd64", "windows/amd64", "linux/amd64", "linux/arm64")
PACKAGES = {"daemon": "cmd/znnd", "library": "cmd/libznn"}
OVERLAY_FILES = ("go.mod", "go.sum", "internal/zeno_r4_platform_fixture/verifier.go",
                 "cmd/libznn/zeno_r4_platform_check.go", "cmd/libznn/sp1_positive_payload.bin",
                 "cmd/libznn/sp1_positive_key.bin")
GO = "/usr/local/go/bin/go"
MAX_ARTIFACT = 96 << 20
FREE_SPACE_FLOOR = 10 << 30
BUILD_RESERVE = 12 << 30
SHIM = r"""//go:build libznn && !detached

package main

import "C"
import (
    _ "embed"

    sp1plonk "github.com/zenon-network/go-zenon/internal/zeno_r4_platform_fixture"
)

//go:embed sp1_positive_payload.bin
var publishedFixture []byte

//go:embed sp1_positive_key.bin
var publishedFixtureKey []byte

//export ZenoSP1FixtureCheck
func ZenoSP1FixtureCheck() C.int {
    verifier, err := sp1plonk.NewVerifier(publishedFixtureKey)
    if err != nil {
        return 1
    }
    program := [32]byte(publishedFixture[:32])
    values := publishedFixture[32:64]
    proof := publishedFixture[64:]
    registry := append([]byte{1}, proof[36:68]...)
    registry = append(registry, publishedFixtureKey...)
    if err := verifier.VerifyRegistered(registry, program, values, proof); err != nil {
        return 2
    }
    return 0
}
"""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def checked_bytes(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= limit:
        raise ValueError("Expected one bounded regular file")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_nlink) != (
            info.st_dev, info.st_ino, info.st_size, 1
        ):
            raise ValueError("File identity changed before reading")
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("File size changed while reading")
    return data


def checked_download(pin):
    url, size, expected = pin
    with urllib.request.urlopen(url, timeout=60) as body:
        data = body.read(size + 1)
    if len(data) != size or sha256(data) != expected:
        raise ValueError("External artifact differs from its SHA-256 and byte-count pin")
    return data


def run(argv, *, cwd=None, capture=False, timeout=120):
    process = subprocess.run(argv, cwd=cwd, check=True, capture_output=capture, text=capture, timeout=timeout)
    return process.stdout.strip() if capture else None


def fixture_payload(fixture):
    parsed = json.loads(fixture)
    values = []
    for name, width in (("programVKey", 32), ("publicValues", 32), ("proofBytes", 964)):
        encoded = parsed[name]
        if not isinstance(encoded, str) or not encoded.startswith("0x") or len(encoded) != 2 + width * 2:
            raise ValueError("Unexpected release fixture field length")
        value = bytes.fromhex(encoded[2:])
        if len(value) != width:
            raise ValueError("Unexpected release fixture field length")
        values.append(value)
    return b"".join(values)


def prepare(work, checkout):
    if shutil.disk_usage(work.parent).free < FREE_SPACE_FLOOR + BUILD_RESERVE:
        raise ValueError("Insufficient space for the pinned image and cross-build scratch")
    work.mkdir(mode=0o700)
    source = work / "node"
    source.mkdir()
    run(["git", "init", "--quiet"], cwd=source)
    run(["git", "fetch", "--quiet", "--no-tags", "--depth=1",
         "https://github.com/digitalSloth/go-zenon.git", NODE_REVISION], cwd=source)
    run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], cwd=source)
    if (run(["git", "rev-parse", "HEAD"], cwd=source, capture=True),
            run(["git", "rev-parse", "HEAD^{tree}"], cwd=source, capture=True)) != (NODE_REVISION, NODE_TREE):
        raise ValueError("Node snapshot changed")
    if sha256(checked_bytes(source / "go.mod", 64 << 10)) != NODE_GO_MOD:
        raise ValueError("Node module changed")
    verifier = checked_bytes(checkout / "verifier.go", 64 << 10)
    verifier_sums = checked_bytes(checkout / "go.sum", 192 << 10)
    if (sha256(verifier), sha256(verifier_sums)) != (VERIFIER_SHA256, VERIFIER_SUM_SHA256):
        raise ValueError("Selected companion source changed")

    adapter = source / "internal" / "zeno_r4_platform_fixture"
    adapter.mkdir(parents=True)
    (adapter / "verifier.go").write_bytes(verifier)
    export = source / "cmd/libznn"
    (export / "sp1_positive_payload.bin").write_bytes(fixture_payload(checked_download(FIXTURE)))
    (export / "sp1_positive_key.bin").write_bytes(checked_download(KEY))
    (export / "zeno_r4_platform_check.go").write_text(SHIM, encoding="utf-8")
    sums = source / "go.sum"
    pinned = set(sums.read_bytes().splitlines()) | set(verifier_sums.splitlines())
    sums.write_bytes(b"\n".join(sorted(pinned)) + b"\n")

    launcher = work / "xgo"
    with tarfile.open(fileobj=io.BytesIO(checked_download(XGO)), mode="r:gz") as archive:
        members = [m for m in archive if m.name in ("xgo", "./xgo") and m.isfile()]
        if len(members) != 1 or not 0 < members[0].size <= 16 << 20:
            raise ValueError("Unexpected pinned xgo launcher archive")
        with archive.extractfile(members[0]) as content:
            launcher.write_bytes(content.read())
    launcher.chmod(0o700)

    run(["docker", "pull", "--platform", "linux/amd64", IMAGE], timeout=600)
    effective = run(["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE], capture=True)
    if effective != IMAGE_CONFIG:
        raise ValueError("Pulled xgo image config differs from the pinned manifest")
    version = run(["docker", "run", "--rm", "--entrypoint", GO, IMAGE, "version"], capture=True)
    if version != "go version go1.24.1 linux/amd64":
        raise ValueError("Unexpected effective Go version")
    ordinary = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                "-e", "HOME=/tmp", "-e", "GOTOOLCHAIN=local",
                "-v", f"{source}:/candidate", "-w", "/candidate", "--entrypoint", GO, IMAGE]
    run([*ordinary, "mod", "edit", "-go=1.24.0", "-require=github.com/consensys/gnark@v0.14.0",
         "-require=github.com/consensys/gnark-crypto@v0.19.0"])
    run([*ordinary, "mod", "tidy"], timeout=420)
    overlay = {name: sha256(checked_bytes(source / name, 192 << 10)) for name in OVERLAY_FILES}
    (work / "overlay.json").write_text(json.dumps(overlay, sort_keys=True), encoding="utf-8")
    print("XGO_PREPARE_RESULT " + json.dumps({"node_source": NODE_REVISION, "node_tree": NODE_TREE, "companion_commit": os.environ["GITHUB_SHA"],
                      "go": version, "verifier_sha256": VERIFIER_SHA256, "probe_sha256": sha256(SHIM.encode()),
                      "image": IMAGE, "xgo_archive_sha256": XGO[2], "overlay_files": overlay}, sort_keys=True))


def build_command(work, target, kind, output):
    package = PACKAGES[kind]
    mode = "c-shared" if kind == "library" else "default"
    return [
        str(work / "xgo"), "-go", "1.24.1", "-docker-image", IMAGE, "-targets", target,
        "-pkg", package, "-dest", str(output), "-out", f"r4-{kind}", "-buildmode", mode,
        "-buildvcs=false", "-trimpath", "-ldflags",
        f"-s -w -X github.com/zenon-network/go-zenon/metadata.GitCommit={NODE_REVISION}",
        *(["-tags", "libznn"] if kind == "library" else []), str(work / "node"),
    ]


def artifact_name(target, kind):
    system = target.split("/")[0]
    if kind == "library":
        suffix = {"darwin": ".dylib", "linux": ".so", "windows": ".dll"}[system]
    else:
        suffix = ".exe" if system == "windows" else ""
    return f"r4-{kind}-{target.replace('/', '-')}{suffix}"


def build(work, target, kind):
    overlay_data = checked_bytes(work / "overlay.json", 8 << 10)
    overlay = json.loads(overlay_data)
    if shutil.disk_usage(work).free < FREE_SPACE_FLOOR + (1 << 30):
        raise ValueError("Insufficient space for the xgo build")
    output = work / kind
    output.mkdir(mode=0o700)
    run(build_command(work, target, kind, output), timeout=960)
    if shutil.disk_usage(work).free < FREE_SPACE_FLOOR:
        raise ValueError("The build crossed the retained free-space floor")
    artifact = output / artifact_name(target, kind)
    if overlay != {name: sha256(checked_bytes(work / "node" / name, 192 << 10)) for name in OVERLAY_FILES}:
        raise ValueError("xgo changed the staged overlay inputs")
    data = checked_bytes(artifact, MAX_ARTIFACT)
    metadata = run(["docker", "run", "--rm", "-v", f"{output}:/out:ro", "--entrypoint", GO,
                    IMAGE, "version", "-m", f"/out/{artifact.name}"], capture=True)
    validate_metadata(metadata, target, kind)
    receipt = {
        "target": target, "package": PACKAGES[kind], "source_revision": NODE_REVISION,
        "companion_commit": os.environ["GITHUB_SHA"], "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "actual_exit": 0, "go_version": "go1.24.1",
        "overlay_files_sha256": sha256(overlay_data),
        "artifact": {"name": artifact.name, "bytes": len(data), "sha256": sha256(data)},
    }
    (output / "receipt.json").write_text(json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as steps:
            steps.write(f"artifact_name={artifact.name}\n")
    print("XGO_BUILD_RESULT " + json.dumps(receipt, sort_keys=True))


def validate_metadata(metadata, target, kind):
    os_name, architecture = target.split("/")
    lines = metadata.splitlines()
    settings = {line.strip(): True for line in lines[1:]}
    expected_mode = "c-shared" if kind == "library" else "exe"
    required = (f"build\tGOOS={os_name}", f"build\tGOARCH={architecture}", f"build\t-buildmode={expected_mode}")
    if not lines or not lines[0].endswith("go1.24.1") or any(key not in settings for key in required):
        raise ValueError("Artifact Go metadata differs from the expected target")
    if kind == "library":
        for module, version in (("gnark", "v0.14.0"), ("gnark-crypto", "v0.19.0")):
            if f"dep\tgithub.com/consensys/{module}\t{version}\t" not in metadata:
                raise ValueError("Library build does not include the pinned gnark module")


def artifact_for_load(directory, target, environment):
    receipt = json.loads(checked_bytes(directory / "receipt.json", 8 << 10))
    expected = {
        "target": target, "package": PACKAGES["library"], "source_revision": NODE_REVISION,
        "companion_commit": environment["GITHUB_SHA"], "run_id": environment["GITHUB_RUN_ID"],
        "run_attempt": environment["GITHUB_RUN_ATTEMPT"], "actual_exit": 0,
    }
    if any(receipt.get(name) != value for name, value in expected.items()):
        raise ValueError("Library receipt differs from the requested build job")
    pin = receipt["artifact"]
    name = pin["name"]
    if name != artifact_name(target, "library"):
        raise ValueError("Unexpected library artifact name")
    library = directory / name
    raw = checked_bytes(library, MAX_ARTIFACT)
    if (len(raw), sha256(raw)) != (pin["bytes"], pin["sha256"]):
        raise ValueError("Library differs from the same-run build digest")
    return library, pin


def load(directory, target):
    host_os = platform.system().lower()
    host_arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower())
    if f"{host_os}/{host_arch}" != target:
        raise ValueError("This load requires a native runner matching the build target")
    library, pin = artifact_for_load(directory, target, os.environ)
    native = ctypes.CDLL(str(library.resolve()))
    exports = ("RunNode", "RunNodeWithConfig", "StopNode")
    for export in exports:
        getattr(native, export)
    fixture = native.ZenoSP1FixtureCheck
    fixture.argtypes = []
    fixture.restype = ctypes.c_int
    if fixture() != 0:
        raise ValueError("Published release fixture did not verify")
    print("\nXGO_LOAD_RESULT " + json.dumps({"target": target, "artifact": pin, "actual_exit": 0,
                                           "exports": exports, "published_fixture_exit": 0,
                                           "entry_point": "VerifyRegistered"}, sort_keys=True),
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("prepare", "build", "load"))
    parser.add_argument("work", type=Path)
    parser.add_argument("--target", choices=TARGETS)
    parser.add_argument("--kind", choices=tuple(PACKAGES))
    args = parser.parse_args()
    work = args.work.resolve()
    if args.step == "prepare":
        prepare(work, Path(__file__).resolve().parent)
    elif args.step == "build" and args.target and args.kind:
        build(work, args.target, args.kind)
    elif args.step == "load" and args.target:
        load(work, args.target)
    else:
        parser.error("The selected step requires a target and build kind where applicable")


if __name__ == "__main__":
    main()
