"""Build and record a tagged Go verifier in managed scratch."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile


MODULE = "github.com/Zeno-L2/zeno-docs/research/proving/sp1-plonk"
GNARK = "github.com/consensys/gnark"
CRYPTO = "github.com/consensys/gnark-crypto"
PROOF_TAG = "sp1_prepared_proof"
GO_VERSION = "go1.25.14"
PROFILES = {
    "go.mod": {GNARK: [GNARK, "v0.14.0"], CRYPTO: [CRYPTO, "v0.19.0"]},
    "sp1.mod": {
        GNARK: ["github.com/p4u/gnark", "v0.0.0-20251217225531-cd7874155e26"],
        CRYPTO: [CRYPTO, "v0.19.3-0.20251115174214-022ec58e8c19"],
    },
}
SOURCES = ("go.mod", "go.sum", "sp1.mod", "sp1.sum", "verifier.go",
           "verifier_test.go", "prepared_proof_test.go")
RECEIPT_PREFIX = "GO_PREPARED_BUILD "
MIB = 1 << 20
MAX_BINARY_BYTES = 12 * MIB
PUBLISHED_NATIVE_DIGEST = "ac9dcdbb31f49b1c25720339961ea0ff70548cd3bb9753a482f95a87e4ae0849"
PUBLISHED_TEST_LOG = (
    "verified five public inputs, 964 wrapped bytes and native SHA-256 " + PUBLISHED_NATIVE_DIGEST
).encode()


def source_pins(directory):
    return {name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in SOURCES}


def native_target():
    system = platform.system().lower()
    machine = platform.machine().lower()
    architecture = {"aarch64": "arm64", "x86_64": "amd64"}.get(machine, machine)
    if system not in ("darwin", "linux") or architecture not in ("arm64", "amd64"):
        raise ValueError("Unsupported native host for the prepared Go verifier")
    return {"GOOS": system, "GOARCH": architecture}


def resolved_modules(output):
    decoder = json.JSONDecoder()
    modules = {}
    remaining = output.lstrip()
    while remaining:
        entry, end = decoder.raw_decode(remaining)
        remaining = remaining[end:].lstrip()
        name = entry["Path"]
        if name in modules:
            raise ValueError(f"Repeated Go module {name}")
        selected = entry.get("Replace") or entry
        modules[name] = [selected["Path"], selected["Version"]]
    return modules


def verify_build_info(info, *, target=None):
    settings = {row["Key"]: row["Value"] for row in info["Settings"]}
    tags = settings.get("-tags")
    if (info["Path"] != MODULE + ".test" or info["Main"]["Path"] != MODULE
            or settings.get("CGO_ENABLED") != "0"
            or (tags is not None and PROOF_TAG not in tags.split(","))):
        raise ValueError("Go verifier build information differs from the test package")
    expected = native_target() if target is None else target
    if info.get("GoVersion") != GO_VERSION or any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError("Go verifier build information differs from the pinned toolchain or native target")


def verify_build_record(record, modfile, binary, sources, *, target=None):
    if (record["modfile"] != modfile or record["modules"] != PROFILES[modfile]
            or record["tag"] != PROOF_TAG or record["sources"] != sources
            or record["binary"] != binary):
        raise ValueError(f"Go verifier build record differs from the pinned {modfile} build")
    verify_build_info(record["build_info"], target=target)
    published = record.get("published_proof")
    if published is not None and (
        published["binary"] != binary or type(published["actual_exit"]) is not int or published["actual_exit"] != 0
        or published["native_proof_sha256"] != PUBLISHED_NATIVE_DIGEST
    ):
        raise ValueError("Published SP1 fixture receipt differs from the captured verifier build")


def published_proof_confirmed(stdout):
    lines = stdout.splitlines()
    return (any(line.startswith(b"--- PASS: TestPublishedProof (") for line in lines)
            and any(line.endswith(PUBLISHED_TEST_LOG) for line in lines))


def check_published_proof(binary, work, env, fixture, key):
    try:
        result = subprocess.run(
            [str(binary), "-test.run=^TestPublishedProof$", "-test.v", "-test.timeout=10s"],
            cwd=work, env={**env, "SP1_PLONK_FIXTURE": fixture, "SP1_PLONK_KEY": key},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20, check=False,
        )
    except subprocess.TimeoutExpired as error:
        sys.stderr.buffer.write(error.output or b"")
        sys.stderr.buffer.flush()
        raise ValueError("Published SP1 fixture check timed out") from None
    sys.stderr.buffer.write(result.stdout)
    sys.stderr.buffer.flush()
    if result.returncode != 0 or not published_proof_confirmed(result.stdout):
        raise ValueError("Published SP1 fixture check did not pass")
    return {
        "actual_exit": result.returncode, "native_proof_sha256": PUBLISHED_NATIVE_DIGEST,
        "stdout": {"bytes": len(result.stdout), "sha256": hashlib.sha256(result.stdout).hexdigest()},
    }


def build(go, modfile, offline_proxy=None, *, published_proof=None):
    if modfile not in PROFILES:
        raise ValueError("Select go.mod or sp1.mod")
    source = Path(__file__).resolve().parent
    builder_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    scratch = Path(os.environ["SPV_TASK_SCRATCH"]).resolve(strict=True)
    go = Path(go).resolve(strict=True)
    if not go.is_file():
        raise ValueError("Expected a checked Go tool")
    if published_proof is not None:
        fixture, key = (Path(path).resolve(strict=True) for path in published_proof)
        if not fixture.is_file() or not key.is_file():
            raise ValueError("Expected regular published proof and release key inputs")
    target = native_target()
    tool_env = {
        "PATH": "/usr/bin:/bin", "GOROOT": str(go.parent.parent),
        "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off",
        "CGO_ENABLED": "0", **target,
    }
    host = json.loads(subprocess.check_output(
        [str(go), "env", "-json", "GOVERSION", "GOHOSTOS", "GOHOSTARCH"], env=tool_env, timeout=20,
    ))
    if host != {"GOVERSION": GO_VERSION, "GOHOSTOS": target["GOOS"], "GOHOSTARCH": target["GOARCH"]}:
        raise ValueError("Go tool differs from the pinned toolchain or native target")
    proxy_url, checksum_db = "https://proxy.golang.org", "sum.golang.org"
    if offline_proxy is not None:
        proxy = Path(offline_proxy).resolve(strict=True)
        if not proxy.is_dir():
            raise ValueError("Expected a directory for the offline Go module proxy")
        proxy_url, checksum_db = proxy.as_uri(), "off"

    with tempfile.TemporaryDirectory(dir=scratch, prefix="prepared-go-") as directory:
        work = Path(directory)
        for name in ("cache", "gopath", "modules", "tmp"):
            (work / name).mkdir()
        for name in SOURCES:
            shutil.copyfile(source / name, work / name)
        pins = source_pins(work)
        env = {
            **tool_env, "GOFLAGS": "-modcacherw", "GOMAXPROCS": "4",
            "GOPROXY": proxy_url, "GOSUMDB": checksum_db,
            "GOPATH": str(work / "gopath"), "GOCACHE": str(work / "cache"), "GOMODCACHE": str(work / "modules"),
            "GOTMPDIR": str(work / "tmp"), "TMPDIR": str(work / "tmp"),
        }
        locked = ["-mod=readonly", f"-modfile={modfile}"]
        selected = subprocess.check_output(
            [str(go), "list", "-m", "-json", *locked, GNARK, CRYPTO],
            cwd=work, env=env, text=True, timeout=60,
        )
        modules = resolved_modules(selected)
        if modules != PROFILES[modfile]:
            raise ValueError(f"Effective Go modules differ from {modfile}")

        binary = work / "prepared-proof.test"
        subprocess.run([
            str(go), "test", "-c", "-trimpath", "-buildvcs=false", *locked,
            f"-tags={PROOF_TAG}", "-o", str(binary), ".",
        ], cwd=work, env=env, stdout=sys.stderr, check=True)
        info = json.loads(subprocess.check_output(
            [str(go), "version", "-m", "-json", str(binary)], cwd=work, env=env,
            text=True, timeout=20,
        ))
        verify_build_info(info)
        identity = binary.stat()
        size = identity.st_size
        if not 0 < size <= MAX_BINARY_BYTES or source_pins(work) != pins:
            raise ValueError("Go verifier output or source pins differ from the bounded build")
        published = None
        if published_proof is not None:
            published = check_published_proof(binary, work, env, str(fixture), str(key))
            current = binary.stat()
            if (current.st_dev, current.st_ino, current.st_size, current.st_ctime_ns) != (
                identity.st_dev, identity.st_ino, size, identity.st_ctime_ns,
            ):
                raise ValueError("Go verifier changed after the published fixture check")
        digest = hashlib.sha256()
        emitted = 0
        with binary.open("rb") as executable:
            for block in iter(lambda: executable.read(MIB), b""):
                emitted += len(block)
                if emitted > size:
                    raise ValueError("Go verifier grew during capture")
                digest.update(block)
                sys.stdout.buffer.write(block)
        if emitted != size:
            raise ValueError("Go verifier was truncated during capture")
        artifact = {"bytes": emitted, "sha256": digest.hexdigest()}
        record = {
            "modfile": modfile, "tag": PROOF_TAG, "modules": modules,
            "sources": pins, "binary": artifact, "build_info": info, "builder_sha256": builder_sha,
        }
        if published is not None:
            record["published_proof"] = {**published, "binary": artifact}
        sys.stdout.buffer.flush()
        print(RECEIPT_PREFIX + json.dumps(record, sort_keys=True), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go")
    parser.add_argument("modfile", choices=PROFILES)
    parser.add_argument("offline_proxy", nargs="?")
    parser.add_argument("--published-proof", nargs=2, metavar=("FIXTURE", "KEY"),
                        help="require a published proof check on the binary before capture")
    args = parser.parse_args()
    build(args.go, args.modfile, args.offline_proxy, published_proof=args.published_proof)


if __name__ == "__main__":
    main()
