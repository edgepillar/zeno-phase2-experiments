"""Run the pinned node's Go build and test prerequisites in hosted scratch."""

import argparse
import hashlib
from collections import Counter
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from run_linux_checkpoint import DISK_FLOOR, run_native
from xgo_qualification import NODE_GO_MOD, NODE_REVISION, NODE_TREE, OVERLAY_FILES, checked_bytes, prepare, run, sha256


GO_VERSIONS = {"baseline": "go1.23.12", "toolchain": "go1.24.1", "candidate": "go1.24.1"}
LANES = ("ordinary", "pre-release")
LOG_LIMIT = 32 << 20
COMMAND_RESERVE = 8 << 30
TEST_STREAM_LIMIT = 2 << 30
TEST_EVENT_LIMIT = 1 << 20
TEST_COMMAND = ["test", "-json", "-failfast", "-p", "1", "./..."]


def report(kind, profile, lane, fields):
    print(f"R4_PREREQ_{kind} " + json.dumps({
        "profile": profile, "lane": lane, "node_source": NODE_REVISION, "node_tree": NODE_TREE,
        "qualification_commit": os.environ["GITHUB_SHA"], "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], **fields,
    }, sort_keys=True), flush=True)


def module_fingerprints(source, profile):
    names = OVERLAY_FILES if profile == "candidate" else ("go.mod", "go.sum")
    return {name: sha256(checked_bytes(source / name, 192 << 10)) for name in names}


def check_source(source, profile, checkout):
    revision = run(["git", "rev-parse", "HEAD"], cwd=source, capture=True)
    tree = run(["git", "rev-parse", "HEAD^{tree}"], cwd=source, capture=True)
    if (revision, tree) != (NODE_REVISION, NODE_TREE):
        raise ValueError("The node checkout differs from the release baseline")
    files = module_fingerprints(source, profile)
    if profile == "candidate":
        receipt = json.loads(checked_bytes(checkout / "current-xgo-results.json", 256 << 10))
        expected = receipt["common_overlay"]["overlay_files"]
        if files != expected or receipt["builds"] != 10 or receipt["native_loads_passed"] != 5:
            raise ValueError("The candidate differs from the tested xgo overlay")
    elif files["go.mod"] != NODE_GO_MOD:
        raise ValueError("The baseline node module has changed")
    return files


def collect_test_events(source):
    tests = Counter()
    packages = Counter()
    outcomes = []
    diagnostics = 0
    total = 0
    digest = hashlib.sha256()
    with subprocess.Popen(["go", "-C", str(source), *TEST_COMMAND], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        try:
            for line in iter(lambda: process.stdout.readline(TEST_EVENT_LIMIT + 1), b""):
                if len(line) > TEST_EVENT_LIMIT or total + len(line) > TEST_STREAM_LIMIT:
                    raise ValueError("Go test exceeded its bounded event stream")
                digest.update(line)
                total += len(line)
                try:
                    event = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    diagnostics += 1
                    continue
                package = event.get("Package")
                action = event.get("Action")
                if action not in ("pass", "fail", "skip") or not isinstance(package, str):
                    continue
                test = event.get("Test")
                (tests if test else packages)[action] += 1
                outcomes.append((package, test or "", action))
            exit_code = process.wait(timeout=15)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=15)
    result = {
        "test_events": {kind: tests[kind] for kind in ("pass", "fail", "skip")},
        "package_events": {kind: packages[kind] for kind in ("pass", "fail", "skip")},
        "outcome_sha256": sha256(json.dumps(sorted(outcomes)).encode()),
        "skipped_tests": sorted(f"{package}:{test}" for package, test, action in outcomes if test and action == "skip"),
        "failed_packages": sorted({package for package, _, action in outcomes if action == "fail"}),
        "failed_tests": sorted(f"{package}:{test}" for package, test, action in outcomes if test and action == "fail"),
        "non_json_lines": diagnostics,
        "go_exit": exit_code,
        "raw_test_stream": {"bytes": total, "sha256": digest.hexdigest()},
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    return exit_code


def run_command(work, source, command, env):
    work.mkdir(mode=0o700)
    return run_native(
        ["go", "-C", str(source), *command], work, env, timeout=1500, reserve=COMMAND_RESERVE,
        outputs={}, log_limit=LOG_LIMIT,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=tuple(GO_VERSIONS))
    parser.add_argument("lane", choices=LANES)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    work = args.work
    if not work.is_absolute() or work.exists() or work.parent.resolve(strict=True) != work.parent:
        raise ValueError("Select an unused absolute path inside hosted scratch")
    if shutil.disk_usage(work.parent).free < DISK_FLOOR + COMMAND_RESERVE + (12 << 30):
        raise ValueError("Insufficient space for the node prerequisites")
    work.mkdir(mode=0o700)
    location = Path(__file__).resolve().parent
    if args.profile == "candidate":
        prepare(work / "overlay", location)
        source = work / "overlay" / "node"
    elif args.baseline is not None:
        source = args.baseline.resolve(strict=True)
    else:
        parser.error("--baseline is required for the two original-module profiles")

    version = run(["go", "version"], cwd=source, capture=True)
    expected = f"go version {GO_VERSIONS[args.profile]} linux/amd64"
    if version != expected:
        raise ValueError("The effective node Go version differs from the tested profile")
    files = check_source(source, args.profile, location)
    profile = args.profile
    lane = args.lane
    report("MODULE", profile, lane, {"go": version, "go_directive": re.search(
        rb"(?m)^go (\S+)$", checked_bytes(source / "go.mod", 64 << 10),
    )[1].decode(), "files_sha256": files})

    env = dict(os.environ, GOCACHE=str(work / "go-cache"), GOMODCACHE=str(work / "go-mod"),
               GOWORK="off", GOTOOLCHAIN="local")
    if lane == "ordinary":
        build_command = ["build", "./..."]
        build = run_command(work / "build", source, build_command, env)
        report("BUILD", profile, lane, {"command": ["go", *build_command], **build})
        if not build["output_complete"]:
            raise SystemExit(1)
    else:
        env_check = run(["go", "env", "GOOS", "GOARCH", "GOVERSION", "GOTOOLCHAIN"], cwd=source, capture=True)
        if env_check.splitlines() != ["linux", "amd64", GO_VERSIONS[profile], "local"]:
            raise ValueError("The pre-release environment differs from the expected host toolchain")
        report("ENV", profile, lane, {"go": version, "sha256": sha256(env_check.encode())})

    target = work / "tests"
    target.mkdir(mode=0o700)
    test = run_native(
        [sys.executable, "-B", str(Path(__file__).resolve()), "--collect-test-events", str(source)],
        target, env, timeout=1500, reserve=COMMAND_RESERVE, outputs={}, log_limit=1 << 20,
    )
    report("TEST_COMMAND", profile, lane, {"command": ["go", *TEST_COMMAND], **test})
    if files != module_fingerprints(source, profile):
        raise ValueError("A prerequisite command changed a pinned overlay file")
    tracked = run(["git", "diff", "--name-only"], cwd=source, capture=True).splitlines()
    expected_diff = {"go.mod", "go.sum"} if profile == "candidate" else set()
    if set(tracked) != expected_diff:
        raise ValueError("A prerequisite command changed an unexpected tracked file")
    if not test["stdout"]["bytes"]:
        raise ValueError("Go tests did not produce a terminal event summary")
    outcome = json.loads(checked_bytes(target / "native.stdout", 1 << 20))
    report("TEST_RESULT", profile, lane, {"go": version, **outcome})
    if not test["output_complete"]:
        raise SystemExit(1)
    if (outcome["go_exit"] != 0 or outcome["test_events"]["fail"] or outcome["package_events"]["fail"]
            or not outcome["test_events"]["pass"]):
        raise ValueError("Successful command did not report a complete passing Go suite")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--collect-test-events":
        raise SystemExit(collect_test_events(Path(sys.argv[2])))
    main()
