"""Authenticate and bind a freshly regenerated synthetic checkpoint in CI."""

import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import tempfile

from build_guest import LINUX_REBUILD_SCRATCH
from bind_replay import bind_tail, read_regular, read_tail_draft_stream
from hosted_fixture import _checked_fixture, fixture_archive_pins
from hosted_prover import reviewed_evidence, verify_archive
from program_setup import (
    SETUP_ALLOCATION_BYTES, SETUP_LOG_BYTES, decode_cli_archive, release_asset, setup_from_stdout,
)
from proof_run import (
    FIXTURE_CLAIM_BYTES, LINUX_REBUILD_INPUT_PINS, LINUX_REBUILD_PROFILE, _bytes_pin, fingerprint,
)
from prover_build import EXAMPLE, native_target
from r5_checkpoint_host import check_execution, measure
from run_linux_checkpoint import CHECK_INPUTS_OUTPUT, DISK_FLOOR, STAGING_RESERVE, run_native


RELEASE = "https://github.com/edgepillar/zeno-phase2-experiments/releases/download/"
FIXTURE = RELEASE + "checkpoint-inputs-linux-amd64-v1/zeno-synthetic-checkpoint-linux-rebuild.zip"
PRODUCER_TAGS = {
    "amd64": "checkpoint-inputs-linux-amd64-v1",
    "arm64": "checkpoint-producer-linux-arm64-v1",
}


def transfer(url, pin, work):
    work.mkdir(mode=0o700)
    target = work / "archive"
    target.touch(mode=0o600, exist_ok=False)
    command = [
        "/usr/bin/curl", "-q", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--max-time", "90",
        "--max-filesize", str(pin["bytes"]), "--output", str(target), url,
    ]
    capture = run_native(command, work, {"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                         100, STAGING_RESERVE, {target: pin["bytes"]}, log_limit=SETUP_LOG_BYTES)
    if not capture["output_complete"]:
        raise ValueError(f"Release download failed with exit {capture['actual_exit']}")
    observed = fingerprint(target, pin["bytes"])
    if observed["sha256"] != pin["sha256"]:
        raise ValueError("Downloaded release does not match its pinned digest")
    return target, {"url": url, "archive": observed, "command": capture}


def execute_guest(executor, work, inputs, environment):
    execution_work = work / "execution"
    execution_work.mkdir(mode=0o700)
    fixture_env = {f"ZENO_LINUX_CHECKPOINT_{field}": str(path) for field, path in inputs.items()}
    result = measure(
        execution_work,
        [str(executor), "--ignored", "--exact", "tests::linux_checkpoint_tail_commits_expected_public_values",
         "--nocapture", "--test-threads=1"],
        {**environment, **fixture_env, "TMPDIR": str(execution_work)},
    )
    result.update(check_execution(execution_work / "native.stdout", None))
    return result


def qualify(draft, scratch, executor=None, rebuilt_elf=None):
    target = native_target()
    if target["GOOS"] != "linux" or target["GOARCH"] not in PRODUCER_TAGS:
        raise ValueError("Use a supported native Linux runner")
    if not scratch.is_absolute() or scratch.resolve(strict=True) != scratch or not scratch.is_dir():
        raise ValueError("Use the absolute CI scratch directory")
    if (draft.parent.parent != scratch or not draft.parent.name.startswith("checkpoint-draft-replay.")
            or draft.name != "draft.stream" or draft.parent.is_symlink()):
        raise ValueError("Use the draft stream from the preceding replay step")
    if executor is not None:
        if (not executor.is_absolute() or executor.resolve(strict=True) != executor
                or not executor.is_file() or not os.access(executor, os.X_OK)
                or not executor.is_relative_to(scratch)
                or not executor.relative_to(scratch).parts[0].startswith("checkpoint-core.")):
            raise ValueError("Use the locally built CI guest executor")
    if shutil.disk_usage(scratch).free < DISK_FLOOR + SETUP_ALLOCATION_BYTES + 2 * STAGING_RESERVE:
        raise ValueError("Insufficient free disk space for checkpoint binding")

    profile = LINUX_REBUILD_PROFILE
    arch = target["GOARCH"]
    asset = release_asset("Linux", arch)
    with tempfile.TemporaryDirectory(prefix="checkpoint-fresh-binding.", dir=scratch) as directory:
        work = Path(directory)
        stream = read_regular(draft, LINUX_REBUILD_INPUT_PINS["witness"]["bytes"] + FIXTURE_CLAIM_BYTES, exact=True)
        draft_witness, draft_public = read_tail_draft_stream(
            BytesIO(stream), LINUX_REBUILD_INPUT_PINS["witness"]["bytes"], FIXTURE_CLAIM_BYTES,
        )

        fixture_pin, _ = fixture_archive_pins()
        archive, fixture_transfer = transfer(FIXTURE, fixture_pin, work / "fixture-download")
        fixture, reviewed = _checked_fixture(archive)
        if rebuilt_elf is None:
            elf_origin = "VERIFIED_RELEASE_FIXTURE"
            elf = work / "candidate.elf"
            elf.write_bytes(reviewed["candidate.elf"])
        else:
            elf_origin = "SAME_JOB_SOURCE_BUILD"
            elf = rebuilt_elf
            if elf != LINUX_REBUILD_SCRATCH.parent / "candidate.elf" or elf.resolve(strict=True) != elf:
                raise ValueError("Use the detached output from the fixed Linux rebuild step")
            archived = reviewed["candidate.elf"]
            if read_regular(elf, len(archived), exact=True) != archived:
                raise ValueError("The freshly built ELF differs from the published Linux fixture")

        archive_path, cli_transfer = transfer(asset["url"], asset, work / "cli-download")
        cli = work / "cargo-prove"
        cli_bytes = decode_cli_archive(BytesIO(read_regular(archive_path, asset["bytes"], exact=True)))
        cli.write_bytes(cli_bytes)
        cli.chmod(0o700)
        setup_work = work / "setup"
        setup_work.mkdir(mode=0o700)
        environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "RUST_LOG": "off", "TMPDIR": str(setup_work)}
        command = run_native([cli, "prove", "vkey", "--elf", elf], setup_work, {**environment, "SP1_PROVER": "light"},
                             120, SETUP_ALLOCATION_BYTES, {}, log_limit=SETUP_LOG_BYTES)
        stdout = read_regular(setup_work / "native.stdout", SETUP_LOG_BYTES, allow_empty=True)
        if not command["output_complete"]:
            raise ValueError(f"Light SP1 setup failed with exit {command['actual_exit']}")
        command["state"] = "COMPLETE"
        setup = {
            "status": "COMPLETE", "command": command,
            "setup": setup_from_stdout(command, stdout, guest_profile=profile),
        }
        manifest, bound = bind_tail(setup, draft_witness, draft_public, batch_id="1", guest_profile=profile)
        for name, content in bound.items():
            if content != reviewed[f"linux.{name}"]:
                raise ValueError(f"Freshly bound {name} differs from the pinned release fixture")
        witness = work / "fresh.witness"
        public = work / "fresh.public"
        witness.write_bytes(bound["witness"])
        public.write_bytes(bound["public"])

        url = RELEASE + f"{PRODUCER_TAGS[arch]}/zeno-synthetic-producer-linux-{arch}.zip"
        pin = reviewed_evidence(profile, host_arch=arch)["archive"]
        producer_archive, producer_transfer = transfer(url, pin, work / "producer-download")
        producer = work / EXAMPLE
        with producer.open("xb") as output:
            reviewed_producer = verify_archive(producer_archive, guest_profile=profile, host_arch=arch, output=output)
        producer.chmod(0o700)
        preflight_work = work / "preflight"
        preflight_work.mkdir(mode=0o700)
        native = run_native(
            [producer, "--check-inputs", elf, witness, public, manifest["programVKey"]],
            preflight_work, {**environment, "TMPDIR": str(preflight_work), "ZENO_GUEST_PROFILE": profile},
            30, STAGING_RESERVE, {}, log_limit=SETUP_LOG_BYTES,
        )
        if not native["output_complete"] or (preflight_work / "native.stdout").read_bytes() != CHECK_INPUTS_OUTPUT:
            raise ValueError(f"Released native input check failed with exit {native['actual_exit']}")
        execution = {}
        if executor is not None:
            digest = work / "fresh.digest"
            digest.write_bytes(bound["digest"])
            execution = {
                "guest_execution": execute_guest(
                    executor, work, {"ELF": elf, "WITNESS": witness, "PUBLIC": public, "DIGEST": digest}, environment,
                ),
                "guest_executor_binary": fingerprint(executor, executor.stat().st_size),
            }
        return {
            **execution, "status": "MATCH", "target": target, "draft": _bytes_pin(stream), "elf_origin": elf_origin,
            "fixture": fixture, "transfers": {"fixture": fixture_transfer, "cli": cli_transfer, "producer": producer_transfer},
            "cli_executable": _bytes_pin(cli_bytes), "setup": setup, "binding": manifest,
            "producer": reviewed_producer["binary"], "native_input_check": native, "proof_generation": "NOT_RUN",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("draft", type=Path)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--executor", type=Path)
    parser.add_argument("--rebuilt-elf", type=Path)
    args = parser.parse_args()
    print("REPLAY_BIND_RESULT " + json.dumps(qualify(args.draft, args.scratch, args.executor, args.rebuilt_elf), sort_keys=True))


if __name__ == "__main__":
    main()
