"""Verify a shortened-tail runner handoff against its supplied manifest digest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from bind_replay import TAIL_SCOPES, read_regular, read_tail_draft_stream
from circuit_stage import CIRCUIT_VERSION, KEY_BYTES, KEY_SHA256, RELEASE_ARCHIVE, SDK_COMMIT
from go_build import GO_VERSION, PROFILES
from program_setup import SDK_TAG, release_asset
from proof_run import ELF, FIXTURE_CLAIM_BYTES, LOG_BYTES, REPLAY_FIXTURES, checked_file
from prover_build import LOCK_PINS


MAX_MANIFEST_BYTES = 64 << 10
MAX_FAILURE_REPORT_BYTES = 8 << 10
FAILURE_REPORT_SCHEMA = "zeno:sp1-runner-failure:v1"
SHA256 = re.compile("[0-9a-f]{64}")
FILENAME = re.compile("[A-Za-z0-9][A-Za-z0-9._-]*")
SOURCE_DIRECTORY = "research/proving/sp1-plonk"
SNAPSHOT_DIRECTORY = f"{SOURCE_DIRECTORY}/source-snapshots"
GIT_REVISION = re.compile("[0-9a-f]{40}")
SOURCE_REPOSITORIES = ("Zeno-L2/zeno-docs", "edgepillar/zeno-docs")
GO_LINUX_ARCHIVES = {
    "amd64": {"bytes": 59_909_419, "sha256": "a21ae5633a269bcd7e90cf767e48225633795e99d831742cbf3397064fee7712"},
    "arm64": {"bytes": 57_360_344, "sha256": "9bf234ea70ffec9347fdf6b22ce4add51717d3386a38a441e8c8743fceb5eaee"},
}
RUNNER_STEP_PREREQUISITES = {
    "toolchain_setup": set(),
    "circuit_install": set(),
    "program_setup": {"toolchain_setup"},
    "prove": {"program_setup", "circuit_install"},
    "go_upstream": {"toolchain_setup", "prove"},
    "go_sp1_fork": {"toolchain_setup", "prove"},
    "go_benchmark_upstream": {"go_upstream"},
    "go_benchmark_sp1_fork": {"go_sp1_fork"},
}
INPUT_SIZES = {
    "guest.elf": ELF["bytes"],
    "plonk_vk.bin": KEY_BYTES,
    "shortened-tail.draft.public": FIXTURE_CLAIM_BYTES,
    "shortened-tail.draft.witness": REPLAY_FIXTURES["shortened-tail"]["witness_bytes"],
}
DRAFT_SHA256 = {
    "13": {
        "shortened-tail.draft.public": "5a14bbcb0da6da81de5fbfe7cecd2370ba0bb5d8c844259ea0d712e6591c8e2d",
        "shortened-tail.draft.witness": "6e2a814cec144a018dc3a1e5d9f4c9c4f0e794c5f46c70a5e101ecda59b0f9ff",
    },
    "1": {
        "shortened-tail.draft.public": "8bf98c213d4240bbfab9100b22ce485d613a47c45e76aaeb8bf548e088a49297",
        "shortened-tail.draft.witness": "91fe1816c033a88314c22a19237d9a1162d6734c5736941f0fba0e791463f37d",
    },
}
SOURCE_FILES = {
    "README.md", "bind_replay.py", "circuit-archive.mjs", "circuit-release.json",
    "circuit_stage.py", "circuit_transfer.py", "go.mod", "go.sum", "go_build.py",
    "prepared_proof_test.go", "program_setup.py", "proof_run.py", "prover_build.py",
    "sp1.mod", "sp1.sum", "verifier.go", "verifier_test.go", "zeno_shortened_batch.rs",
}


def file_pins(files, required):
    if not isinstance(files, dict) or not required <= files.keys():
        raise ValueError("The manifest does not list every required file")
    pins = {}
    for name, entry in files.items():
        if (FILENAME.fullmatch(name) is None or not isinstance(entry, dict)
                or type(entry.get("bytes")) is not int or entry["bytes"] <= 0
                or not isinstance(entry.get("sha256"), str) or SHA256.fullmatch(entry["sha256"]) is None):
            raise ValueError("Invalid handoff file name, size or digest")
        pins[name] = {field: entry[field] for field in ("bytes", "sha256")}
    return pins


def check_runner_configuration(manifest):
    if manifest.get("circuit_archive") != RELEASE_ARCHIVE:
        raise ValueError("Handoff differs from the pinned circuit archive")
    if manifest.get("go_configurations") != PROFILES:
        raise ValueError("Handoff differs from the pinned Go configurations")
    expected_sp1 = {
        "repository": "succinctlabs/sp1", "revision": SDK_COMMIT, "version": SDK_TAG, "locks": LOCK_PINS,
    }
    if manifest.get("source_references", {}).get("sp1") != expected_sp1:
        raise ValueError("Handoff differs from the pinned SP1 sources")
    expected_targets = {
        arch: {
            "go": {"archive": f"{GO_VERSION}.linux-{arch}.tar.gz", "sha256": pin["sha256"]},
            "sp1_setup_cli": release_asset("Linux", arch),
        }
        for arch, pin in GO_LINUX_ARCHIVES.items()
    }
    if manifest.get("linux_targets") != expected_targets:
        raise ValueError("Handoff differs from the pinned Linux runner toolchain archives")


def runner_source_pins(manifest):
    source = manifest["source_files"]
    if (source.get("repository") not in SOURCE_REPOSITORIES
            or source.get("directory") != SOURCE_DIRECTORY
            or re.fullmatch("[0-9a-f]{40}", source.get("revision", "")) is None):
        raise ValueError("Invalid handoff source revision")
    return source["revision"], file_pins(source["files"], SOURCE_FILES)


def handoff_pins(manifest_bytes, expected_sha256, *, batch_id="13"):
    if hashlib.sha256(manifest_bytes).hexdigest() != expected_sha256:
        raise ValueError("Handoff manifest differs from the supplied SHA-256")
    manifest = json.loads(manifest_bytes)
    if (manifest.get("scope") != "SYNTHETIC_TAIL_SP1_NATIVE_REPRODUCTION"
            or batch_id not in DRAFT_SHA256
            or manifest.get("range") != {"name": "shortened-tail", "start": "3", "end": "4", "batchId": batch_id}):
        raise ValueError("Expected the shortened-tail runner manifest for the selected batch ID")
    revision, sources = runner_source_pins(manifest)
    inputs = file_pins(manifest["inputs"], INPUT_SIZES.keys())
    if ({name: pin["bytes"] for name, pin in inputs.items()} != INPUT_SIZES
            or inputs["guest.elf"] != ELF
            or inputs["plonk_vk.bin"] != {"bytes": KEY_BYTES, "sha256": KEY_SHA256}):
        raise ValueError("Handoff inputs differ from the pinned guest, key or replay profile")
    for name, digest in DRAFT_SHA256[batch_id].items():
        if inputs[name]["sha256"] != digest:
            raise ValueError("Handoff draft digest differs from the selected batch ID")
    check_runner_configuration(manifest)
    return revision, sources, inputs


def check_directory(directory, pins):
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected a real directory for handoff files")
    for name, pin in pins.items():
        checked_file(directory / name, pin)


def check_retained_inputs(elf, release_key, stream, pins):
    for name, path in (("guest.elf", elf), ("plonk_vk.bin", release_key)):
        try:
            checked_file(path, pins[name])
        except (OSError, ValueError):
            raise ValueError(f"Retained input does not match its manifest pin: {name}") from None
    draft_names = ("shortened-tail.draft.witness", "shortened-tail.draft.public")
    drafts = read_tail_draft_stream(stream, *(pins[name]["bytes"] for name in draft_names))
    for name, data in zip(draft_names, drafts):
        if hashlib.sha256(data).hexdigest() != pins[name]["sha256"]:
            raise ValueError(f"Draft stream does not match its manifest pin: {name}")


def linux_toolchain_pins(architecture):
    go = GO_LINUX_ARCHIVES.get(architecture)
    if go is None:
        raise ValueError("Unsupported Linux toolchain architecture")
    setup = release_asset("Linux", architecture)
    return {
        f"{GO_VERSION}.linux-{architecture}.tar.gz": dict(go),
        Path(setup["url"]).name: {field: setup[field] for field in ("bytes", "sha256")},
    }


def check_linux_toolchains(directory, architecture):
    pins = linux_toolchain_pins(architecture)
    check_directory(directory, pins)
    return pins


def check_linux_toolchain_files(files):
    architecture = files[0][0]
    pins = linux_toolchain_pins(architecture)
    selected = {}
    for arch, name, path in files:
        if arch != architecture or name not in pins or name in selected:
            raise ValueError("Select distinct pinned archives for one Linux architecture")
        selected[name] = path
    for name, path in selected.items():
        checked_file(path, pins[name])
    return {"architecture": architecture, "archives": {name: pins[name] for name in selected}}


def git_read(directory, *args):
    try:
        record = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(directory), *args],
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=10, check=False,
        )
    except subprocess.TimeoutExpired:
        raise ValueError("The local Git object check timed out") from None
    if record.returncode != 0:
        raise ValueError("A required handoff source object is unavailable in the local Git checkout")
    return record.stdout


def git_source_location(revision, path, snapshot_revision):
    if GIT_REVISION.fullmatch(revision) is None:
        raise ValueError("Expected the full pinned source commit")
    if snapshot_revision is None:
        return revision, path
    if GIT_REVISION.fullmatch(snapshot_revision) is None:
        raise ValueError("Expected the full snapshot commit")
    return snapshot_revision, f"{SNAPSHOT_DIRECTORY}/{revision}/{path}"


def checked_git_blobs(directory, revision, pins, *, prefix=SOURCE_DIRECTORY, snapshot_revision=None):
    blob_revision, _ = git_source_location(revision, "", snapshot_revision)
    if git_read(directory, "cat-file", "-t", blob_revision) != b"commit\n":
        raise ValueError("Expected the pinned source commit")
    for name, pin in pins.items():
        if (re.fullmatch(r"(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*[A-Za-z0-9][A-Za-z0-9._-]*", name) is None
                or not isinstance(pin.get("sha256"), str) or SHA256.fullmatch(pin["sha256"]) is None):
            raise ValueError("Invalid pinned Git source path or digest")
        path = f"{prefix}/{name}" if prefix else name
        _, path = git_source_location(revision, path, snapshot_revision)
        entry = git_read(directory, "ls-tree", "--full-tree", "-z", blob_revision, "--", path)
        match = re.fullmatch(rb"100(?:644|755) blob ([0-9a-f]{40})\t(.+)\x00", entry)
        if match is None or match[2] != path.encode():
            raise ValueError(f"Expected a regular source file in the pinned commit: {name}")
        blob = match[1].decode("ascii")
        declared = git_read(directory, "cat-file", "-s", blob).strip()
        size = int(declared)
        if size < 1 or size != pin.get("bytes", size) or ("bytes" not in pin and size > MAX_MANIFEST_BYTES):
            raise ValueError(f"Git source differs from its size pin: {name}")
        data = git_read(directory, "cat-file", "blob", blob)
        if len(data) != size or hashlib.sha256(data).hexdigest() != pin["sha256"]:
            raise ValueError(f"Git source differs from its digest pin: {name}")
        yield data


def check_git_source(directory, revision, pins, *, snapshot_revision=None):
    for _ in checked_git_blobs(directory, revision, pins, snapshot_revision=snapshot_revision):
        pass


def describe_handoff(raw, manifest_sha256, revision, sources, inputs, source_mode, *, input_mode=None, toolchains=None):
    manifest = json.loads(raw)
    return {
        "status": "HANDOFF_SOURCE_MATCH" if input_mode is None else "HANDOFF_FILES_MATCH",
        "manifest": {"bytes": len(raw), "sha256": manifest_sha256},
        "range": manifest["range"],
        "source": {
            "repository": manifest["source_files"]["repository"], "revision": revision,
            "mode": source_mode, "files": sources, "total_bytes": sum(pin["bytes"] for pin in sources.values()),
        },
        "retained_inputs": {
            "status": "DECLARED_PINS" if input_mode is None else "VERIFIED",
            "files": inputs, "total_bytes": sum(pin["bytes"] for pin in inputs.values()),
            **({"mode": input_mode} if input_mode is not None else {}),
        },
        "runner_downloads": {
            "status": "DECLARED_PINS" if toolchains is None else "PARTIALLY_VERIFIED",
            "linux_toolchains": {arch: linux_toolchain_pins(arch) for arch in GO_LINUX_ARCHIVES},
            "circuit_archive": {"name": Path(RELEASE_ARCHIVE["url"]).name, **RELEASE_ARCHIVE},
            **({"verified_linux_toolchains": toolchains} if toolchains is not None else {}),
        },
        "versions": {"go": GO_VERSION, "sp1_cli": SDK_TAG, "sp1_commit": SDK_COMMIT},
        "proof_verification": "NOT_RUN",
    }


def recorded_reproduction(manifest, checkout, paired_candidate, *, snapshot_revision=None):
    recorded = manifest["reproduction"]
    roles = ("previous_handoff", "build_driver", "fixture_generator", "elf_evidence",
             "draft_evidence", "native_seed_evidence")
    files = recorded["files"]
    if files.keys() != set(roles):
        raise ValueError("Unexpected recorded reproduction files")
    paths = {role: files[role]["path"] for role in roles}
    pins = {paths[role]: files[role] for role in roles}
    if len(pins) != len(roles):
        raise ValueError("Recorded reproduction file paths must be distinct")
    revision = recorded["companion_revision"]
    payloads = dict(zip(roles, checked_git_blobs(
        checkout, revision, pins, prefix="", snapshot_revision=snapshot_revision,
    )))
    previous = json.loads(payloads["previous_handoff"])
    if any(previous[field] != manifest[field] for field in ("scope", "range", "inputs")):
        raise ValueError("The previous handoff differs from the runner input pins")
    previous_revision, previous_sources = runner_source_pins(previous)
    check_git_source(checkout, previous_revision, previous_sources, snapshot_revision=snapshot_revision)

    elf = json.loads(payloads["elf_evidence"])
    build = elf["result"]
    archived = manifest["inputs"]["guest.elf"]
    if (elf["handoff_sha256"] != files["previous_handoff"]["sha256"] or elf["archived_elf"] != archived
            or elf["driver"]["sha256"] != files["build_driver"]["sha256"]
            or build["artifact"] != paired_candidate or build["cargo_exit"] != 0 or build["capture_exit"] != 0
            or not build["capture_complete"] or not build["matches_paired_relocatable_builds"]):
        raise ValueError("The recorded relocatable build differs from the handoff")

    draft = json.loads(payloads["draft_evidence"])
    generator = {paths["fixture_generator"]: files["fixture_generator"]}
    for _ in checked_git_blobs(
        checkout, draft["prepared_companion"], generator, prefix="", snapshot_revision=snapshot_revision,
    ):
        pass
    expected_drafts = {name: pin for name, pin in manifest["inputs"].items() if name.startswith("shortened-tail.draft.")}
    if draft["observed_outputs"] != expected_drafts or draft["replay_stream"]["actual_exit"] != 0:
        raise ValueError("The recorded draft replay differs from the handoff")

    native = json.loads(payloads["native_seed_evidence"])
    seeds = manifest["fixture_reconstruction"]["seed_files"]
    if native["outputs"] != seeds or native["profiles"]["tracked_cli"]["file_outputs_verified"] != len(seeds) or any(
            native["profiles"][profile]["actual_exit"] != 0
            for profile in ("archived_baseline", "public_dependencies", "tracked_cli")):
        raise ValueError("The recorded native seed export differs from the handoff")
    exporter = native["go_exporter"]
    exporter_pins = {exporter[f"{role}_path"]: {"sha256": exporter[f"{role}_sha256"]}
                     for role in ("driver", "lock")}
    if len(exporter_pins) != 2:
        raise ValueError("The native exporter driver and lock must have distinct paths")
    for _ in checked_git_blobs(
        checkout, exporter["companion"], exporter_pins, prefix="", snapshot_revision=snapshot_revision,
    ):
        pass
    return {
        "companion_revision": revision, "source_files_checked": len(pins),
        "historical_replay_source_checked": True, "native_exporter_source_files_checked": len(exporter_pins),
        "historical_runner_source": {"revision": previous_revision, "files_checked": len(previous_sources)},
        "selected_runner_source_revision": manifest["source_files"]["revision"],
        "previous_handoff_sha256": files["previous_handoff"]["sha256"],
        "relocatable_elf": build["artifact"], "draft_outputs": expected_drafts, "native_seed_outputs": seeds,
        "archived_elf_exact_rebuild": "NOT_ESTABLISHED", "native_plonk_wrap": "NOT_RUN",
    }


def describe_guest_source(manifest, checkout, evidence_revision, executor_checkout, *, snapshot_revision=None):
    guest_pin = manifest["guest_source"]
    provenance_pin = guest_pin["historical_build_input_match"]
    builds_pin = guest_pin["workspace_identity_evidence"]
    evidence_pins = {
        provenance_pin["evidence"]: {"sha256": provenance_pin["sha256"]},
        builds_pin["path"]: {"sha256": builds_pin["sha256"]},
    }
    provenance, builds = map(json.loads, checked_git_blobs(checkout, evidence_revision, evidence_pins, prefix=""))
    guest = provenance["guest"]
    compiler = provenance["compiler"]
    driver = compiler["driver"]
    revision = guest_pin["revision"]
    if any(guest[field] != guest_pin[field] for field in ("repository", "revision", "workspace", "workspace_tree")):
        raise ValueError("The guest source inventory differs from the handoff")
    if guest["retained_elf"] != manifest["inputs"]["guest.elf"]:
        raise ValueError("The archived ELF differs between the handoff and the provenance inventory")
    workspace_revision, workspace_path = git_source_location(revision, guest["workspace"], snapshot_revision)
    workspace = git_read(checkout, "rev-parse", f"{workspace_revision}:{workspace_path}").decode().strip()
    if workspace != guest["workspace_tree"]:
        raise ValueError("The pinned guest workspace tree differs")

    companion_pins = {**guest["files"], driver["path"]: driver}
    executor_pins = compiler["executor_files"]
    if (len(guest["files"]) != provenance_pin["guest_workspace_and_dependency_files"]
            or len(companion_pins) != len(guest["files"]) + provenance_pin["companion_compiler_driver_files"]
            or len(executor_pins) != provenance_pin["executor_compiler_files"]
            or any(compiler[field] != guest_pin["public_compiler_inputs"][field] for field in ("repository", "revision"))):
        raise ValueError("The historical build-input inventory differs from the handoff")
    for _ in checked_git_blobs(
        checkout, revision, companion_pins, prefix="", snapshot_revision=snapshot_revision,
    ):
        pass
    for _ in checked_git_blobs(executor_checkout, compiler["revision"], executor_pins, prefix=""):
        pass

    observations = builds["run"]["observations"]
    paired = [item["elf"] for item in observations if "elf" in item]
    archived = guest["retained_elf"]
    workspace_elf = builds["run"]["historical_elf_check"]["elf"]
    if ({key: workspace_elf[key] for key in ("bytes", "sha256")} != archived
            or builds["run"]["source_evidence_sha256"] != provenance_pin["sha256"]
            or builds["public_result"] != builds_pin["status"]
            or len(paired) != 2 or paired[0] != paired[1] or paired[0] == archived):
        raise ValueError("The paired build evidence differs from the archived and candidate pins")
    return {
        "status": "GUEST_SOURCE_INPUTS_MATCH",
        "evidence_revision": evidence_revision,
        "companion": {"revision": revision, "workspace_tree": workspace, "files": len(companion_pins)},
        "executor": {"revision": compiler["revision"], "files": len(executor_pins)},
        "archived_elf": archived,
        "paired_build_candidate": paired[0],
        "original_handoff_reproduction": builds["original_handoff_elf_reproducibility"],
        "fresh_elf_build": "NOT_RUN",
        "fresh_seed_regeneration": "NOT_RUN",
        **({"recorded_reproduction": recorded_reproduction(
            manifest, checkout, paired[0], snapshot_revision=snapshot_revision,
        )} if "reproduction" in manifest else {}),
    }


def check_failure_capture(report, field, output):
    if field not in report:
        if output is None:
            return {"status": "NOT_PROVIDED"}
        raise ValueError(f"Runner {field} differs from the reported capture")
    pin = report[field]
    if not isinstance(pin, dict):
        raise ValueError(f"Invalid runner {field} capture pin")
    size, digest = pin.get("bytes"), pin.get("sha256")
    if (type(size) is not int or not 0 <= size <= LOG_BYTES
            or not isinstance(digest, str) or SHA256.fullmatch(digest) is None
            or (size == 0 and digest != hashlib.sha256(b"").hexdigest())):
        raise ValueError(f"Invalid runner {field} capture pin")
    if output is not None and (len(output) != size or hashlib.sha256(output).hexdigest() != digest):
        raise ValueError(f"Runner {field} differs from the reported capture")
    return {"status": "REPORTED_PIN" if output is None else "CAPTURE_MATCH", "bytes": size, "sha256": digest}


def check_runner_failure(raw, manifest_sha256, stderr=None, *, stdout=None):
    """Check a reported failure or interruption without requiring later artifacts."""
    report = json.loads(raw)
    required = {"schema", "manifest_sha256", "architecture", "completed_steps", "failed_step", "actual_exit", "output_complete"}
    if (not isinstance(report, dict) or not required <= report.keys() <= required | {"stdout", "stderr"}
            or report["schema"] != FAILURE_REPORT_SCHEMA):
        raise ValueError("Unsupported runner failure report format")
    architecture = report["architecture"]
    if report["manifest_sha256"] != manifest_sha256 or not isinstance(architecture, str) or architecture not in GO_LINUX_ARCHIVES:
        raise ValueError("Runner failure report differs from the pinned Linux handoff")
    completed, failed = report["completed_steps"], report["failed_step"]
    if not isinstance(completed, list) or len(completed) >= len(RUNNER_STEP_PREREQUISITES) or not isinstance(failed, str):
        raise ValueError("Invalid runner failure steps")
    seen = set()
    for step in completed:
        if (not isinstance(step, str) or step in seen or step not in RUNNER_STEP_PREREQUISITES
                or not RUNNER_STEP_PREREQUISITES[step] <= seen):
            raise ValueError("Invalid order of completed runner steps")
        seen.add(step)
    if failed in seen or failed not in RUNNER_STEP_PREREQUISITES or not RUNNER_STEP_PREREQUISITES[failed] <= seen:
        raise ValueError("Failed step is inconsistent with the completed runner steps")
    actual_exit, output_complete = report["actual_exit"], report["output_complete"]
    if actual_exit is not None and (type(actual_exit) is not int or actual_exit == 0
                                   or not -(1 << 31) <= actual_exit < (1 << 31)):
        raise ValueError("Expected a nonzero reported runner exit or null")
    if output_complete is not None and type(output_complete) is not bool:
        raise ValueError("Invalid runner output completeness")
    return {
        "status": "RUNNER_REPORTED_UNKNOWN_EXIT" if actual_exit is None else "RUNNER_REPORTED_FAILURE",
        "architecture": architecture,
        "completed_steps": completed, "last_completed_step": completed[-1] if completed else None,
        "failed_step": failed, "actual_exit": actual_exit, "output_complete": output_complete,
        "stdout": check_failure_capture(report, "stdout", stdout), "stderr": check_failure_capture(report, "stderr", stderr),
        "failure_report": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "proof_verification": "NOT_RUN",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    parser.add_argument("manifest_sha256")
    parser.add_argument("source_directory")
    parser.add_argument("input_directory", nargs="?")
    parser.add_argument("--batch-id", choices=TAIL_SCOPES, default="13")
    parser.add_argument("--git-source", action="store_true", help="read pinned source objects from the supplied Git checkout")
    parser.add_argument("--snapshot-revision", help="read the historical source snapshots at this full companion commit")
    toolchain_inputs = parser.add_mutually_exclusive_group()
    toolchain_inputs.add_argument("--linux-toolchains", nargs=2, metavar=("ARCH", "DIRECTORY"),
                                  help="also check the Go and SP1 CLI archives for Linux amd64 or arm64")
    toolchain_inputs.add_argument("--linux-toolchain-file", nargs=3, action="append", metavar=("ARCH", "NAME", "FILE"),
                                  help="check a retained archive against its pinned release name; repeat for the same architecture")
    parser.add_argument("--retained-inputs", nargs=2, metavar=("ELF", "RELEASE_KEY"),
                        help="verify retained files and read the draft witness followed by the public values from stdin")
    reports = parser.add_mutually_exclusive_group()
    reports.add_argument("--emit-source", metavar="NAME", help="write a listed source blob from the pinned Git commit")
    reports.add_argument("--runner-failure", help="check a failed runner's report against the handoff")
    reports.add_argument("--describe", action="store_true", help="list pinned handoff files and any supplied artifact checks as JSON")
    parser.add_argument("--failure-stdout", help="match supplied stdout to its pin in the runner failure report")
    parser.add_argument("--failure-stderr", help="match supplied stderr to its pin in the runner failure report")
    parser.add_argument("--guest-source", nargs=2, metavar=("EVIDENCE_COMMIT", "EXECUTOR_CHECKOUT"),
                        help="also verify the pinned guest and compiler inputs with --git-source --describe")
    args = parser.parse_args()
    if args.snapshot_revision is not None and not (args.git_source or args.emit_source):
        parser.error("--snapshot-revision requires --git-source or --emit-source")
    if args.guest_source and not (args.git_source and args.describe):
        parser.error("--guest-source requires --git-source and --describe")
    if args.input_directory is not None and args.retained_inputs is not None:
        parser.error("Choose an input directory or --retained-inputs")
    input_supplied = args.input_directory is not None or args.retained_inputs is not None
    source_only = args.emit_source is not None or args.runner_failure is not None
    if not (args.describe or source_only or input_supplied):
        parser.error("An input directory or --retained-inputs is required for handoff verification")
    if source_only and (input_supplied or args.linux_toolchains or args.linux_toolchain_file):
        parser.error("--emit-source and --runner-failure do not take input or toolchain files")
    if (args.failure_stdout is not None or args.failure_stderr is not None) and args.runner_failure is None:
        parser.error("--failure-stdout and --failure-stderr require --runner-failure")
    toolchains = {}
    input_mode = {}
    source_mode = "GIT_OBJECTS" if args.git_source else "DIRECTORY"
    snapshot_fields = {}
    if args.snapshot_revision is not None:
        source_mode = "GIT_SNAPSHOT"
        snapshot_fields["snapshot_revision"] = args.snapshot_revision
    try:
        manifest = read_regular(args.manifest, MAX_MANIFEST_BYTES)
        revision, sources, inputs = handoff_pins(manifest, args.manifest_sha256, batch_id=args.batch_id)
        if args.emit_source is not None:
            name = args.emit_source
            if name not in sources:
                raise ValueError("Requested source file is not listed in the handoff manifest")
            payload = next(checked_git_blobs(
                args.source_directory, revision, {name: sources[name]}, snapshot_revision=args.snapshot_revision,
            ))
            sys.stdout.buffer.write(payload)
            return
        if args.git_source:
            check_git_source(args.source_directory, revision, sources, snapshot_revision=args.snapshot_revision)
        else:
            check_directory(args.source_directory, sources)
        if args.runner_failure is not None:
            failure = read_regular(args.runner_failure, MAX_FAILURE_REPORT_BYTES)
            stdout = read_regular(args.failure_stdout, LOG_BYTES, allow_empty=True) if args.failure_stdout is not None else None
            stderr = read_regular(args.failure_stderr, LOG_BYTES, allow_empty=True) if args.failure_stderr is not None else None
            result = check_runner_failure(failure, args.manifest_sha256, stderr, stdout=stdout)
            print(json.dumps({
                **result, "manifest_sha256": args.manifest_sha256, "source_revision": revision, "batch_id": args.batch_id,
                **snapshot_fields,
            }))
            return
        if args.retained_inputs is not None:
            check_retained_inputs(*args.retained_inputs, sys.stdin.buffer, inputs)
            input_mode["input_mode"] = "RETAINED_FILES_AND_DRAFT_STREAM"
        elif args.input_directory is not None:
            check_directory(args.input_directory, inputs)
        if args.linux_toolchains:
            arch, directory = args.linux_toolchains
            toolchains["linux_toolchains"] = {"architecture": arch, "archives": check_linux_toolchains(directory, arch)}
        elif args.linux_toolchain_file:
            toolchains["linux_toolchains"] = check_linux_toolchain_files(args.linux_toolchain_file)
        if args.describe:
            description = describe_handoff(
                manifest, args.manifest_sha256, revision, sources, inputs, source_mode,
                input_mode=input_mode.get("input_mode", "DIRECTORY") if input_supplied else None,
                toolchains=toolchains.get("linux_toolchains"),
            )
            description["source"].update(snapshot_fields)
            if args.guest_source:
                evidence_revision, executor_checkout = args.guest_source
                description["guest_source"] = describe_guest_source(
                    json.loads(manifest), args.source_directory, evidence_revision, executor_checkout,
                    snapshot_revision=args.snapshot_revision,
                )
            print(json.dumps(description, sort_keys=True))
            return
    except OSError as error:
        raise SystemExit(f"Handoff file check failed: {error.strerror}") from None
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise SystemExit(f"Handoff verification failed: {error}") from None
    print(json.dumps({
        "status": "HANDOFF_FILES_MATCH",
        "manifest_sha256": args.manifest_sha256,
        "source_revision": revision,
        "source_mode": source_mode,
        **snapshot_fields,
        "batch_id": args.batch_id,
        "source_file_count": len(sources),
        "input_file_count": len(inputs),
        "sp1_commit": SDK_COMMIT,
        "circuit_version": CIRCUIT_VERSION,
        **input_mode,
        "go_version": GO_VERSION,
        "linux_architectures": sorted(GO_LINUX_ARCHIVES),
        **toolchains,
    }))


if __name__ == "__main__":
    main()
