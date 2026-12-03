"""Retain or reuse the pinned SP1 PLONK circuit archive on an approved store."""

import hashlib
import json
from pathlib import Path
import re
import subprocess

from circuit_stage import RELEASE_ARCHIVE
from proof_run import complete


PROJECT = "zeno-l2-sp1-circuit-transport"
TRANSFER = Path(__file__).resolve().with_name("circuit-archive.mjs")
MIB = 1 << 20
REPORT_LIMIT = 1024


def checked_stream(store, command):
    if not complete(command):
        raise ValueError("Circuit archive transfer did not complete successfully")
    stream = command["stdout"]
    metadata = command["stderr"]
    if stream["bytes"] != RELEASE_ARCHIVE["bytes"] or not 0 < metadata["bytes"] <= REPORT_LIMIT:
        raise ValueError("Circuit archive receipt has an unexpected stream size")
    report = json.loads(store.object(metadata["sha256"], metadata["bytes"]).read_bytes())
    expected = {"bytes": stream["bytes"], "crc64nvme": RELEASE_ARCHIVE["crc64nvme"], "sha256": stream["sha256"]}
    if report != expected:
        raise ValueError("Circuit archive checksums differ from the captured streams")
    store.object(stream["sha256"], stream["bytes"])
    return expected


def require_reconciled_task(directory, row):
    scratch = directory / "scratch"
    if row["state"] != "CLOSED" or scratch.exists() or scratch.is_symlink():
        raise ValueError("An earlier circuit archive task needs reconciliation")


def reusable_transfer(store, read_record):
    with store.locked():
        owned = [(directory, row) for directory, row in store._tasks() if row["project"] == PROJECT]
    for directory, row in owned:
        require_reconciled_task(directory, row)
    for directory, row in sorted(owned, key=lambda item: item[1]["created_at"], reverse=True):
        if len(row["commands"]) != 1:
            continue
        evidence = directory / "evidence"
        command_id, = row["commands"]
        if (evidence.is_symlink() or not isinstance(command_id, str)
                or re.fullmatch(r"command-[0-9a-f]{32}", command_id) is None):
            raise ValueError("An earlier circuit archive receipt needs reconciliation")
        source = read_record(evidence / "archive-source.json")
        if source["archive"] != RELEASE_ARCHIVE:
            continue
        command = read_record(evidence / (command_id + ".json"))
        if complete(command):
            return {
                "outcome": "VERIFIED_CAS_REUSED", "release": dict(RELEASE_ARCHIVE), "source": source,
                "task_id": row["id"], "original_task_outcome": row["outcome"],
                "archive": checked_stream(store, command),
            }
    return None


def verify_retained_circuit_archive(task, node, archive_sha256, *, read_record):
    """Check a reconciled store object in the owned proof task before staging."""
    if not isinstance(archive_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", archive_sha256) is None:
        raise ValueError("Expected a pinned circuit archive SHA-256")
    store = task.store
    owner = read_record(store.root / "object-records" / f"{archive_sha256}.json")
    creator = owner.get("created_by")
    if not isinstance(creator, str) or re.fullmatch(r"[0-9a-f]{32}", creator) is None:
        raise ValueError("Expected a registered circuit archive owner")
    directory = store.root / "tasks" / creator
    row = read_record(directory / "task.json")
    require_reconciled_task(directory, row)
    if archive_sha256 not in row["object_refs"]:
        raise ValueError("The original task does not retain this circuit archive")

    size = RELEASE_ARCHIVE["bytes"]
    archive = store.object(archive_sha256, size)
    node = str(Path(node).resolve(strict=True))
    verifier_sha256 = hashlib.sha256(TRANSFER.read_bytes()).hexdigest()
    command = task.run([node, str(TRANSFER), "--verify-file", str(archive)], timeout=1800, stdout_limit=REPORT_LIMIT)
    if not complete(command) or not 0 < command["stdout"]["bytes"] <= REPORT_LIMIT:
        raise ValueError("Circuit archive file check did not complete")
    stdout = command["stdout"]
    actual = json.loads(store.object(stdout["sha256"], stdout["bytes"]).read_bytes())
    expected = {"bytes": size, "crc64nvme": RELEASE_ARCHIVE["crc64nvme"], "sha256": archive_sha256}
    if actual != {**expected, "source": "LOCAL_FILE"}:
        raise ValueError("File check report differs from the retained archive")
    if hashlib.sha256(TRANSFER.read_bytes()).hexdigest() != verifier_sha256:
        raise ValueError("Circuit archive verifier changed during the file check")

    result = {
        "outcome": "VERIFIED_CAS_FILE", "release": dict(RELEASE_ARCHIVE), "archive": expected,
        "task_id": task.directory.name, "archive_owner_task_id": creator,
        "verifier_sha256": verifier_sha256, "command": command,
    }
    task.record("archive-file-check.json", result)
    return result


def retain_circuit_archive(store, node, *, artifact_lock, read_record):
    """Use the checked store and its ledger reader to return a stageable receipt."""
    if store.policy.min_free_bytes < 10 << 30:
        raise ValueError("Managed circuit storage is below the production free-space floor")

    size = RELEASE_ARCHIVE["bytes"]
    allocation = size + MIB
    lease_key = hashlib.sha256(json.dumps(RELEASE_ARCHIVE, sort_keys=True).encode()).hexdigest()
    with artifact_lock(store.root / "locks" / f"artifact-{lease_key}.lock") as lease:
        existing = reusable_transfer(store, read_record)
        if existing is not None:
            return existing

        with store.locked():
            if len(store._capacity(allocation)) >= store.policy.max_tasks:
                raise ValueError("Task record limit requires explicit retention review")
            objects = store._objects()
            if (sum(info.st_size for info in objects.values()) + allocation > store.policy.store_quota_bytes
                    or len(objects) + 2 > store.policy.max_objects):
                raise ValueError("Protected object capacity is unavailable for the circuit archive")

        node = str(Path(node).resolve(strict=True))
        source = {
            "archive": dict(RELEASE_ARCHIVE),
            "transport_sha256": hashlib.sha256(TRANSFER.read_bytes()).hexdigest(),
            "node": subprocess.check_output([node, "--version"], timeout=10, text=True).strip(),
        }
        with store.task(PROJECT, expected_bytes=allocation, quota_bytes=allocation) as task:
            task.record("archive-source.json", source)
            task._resource_fds.append(lease.fd)
            try:
                command = task.run([node, str(TRANSFER), "--transfer"], timeout=1800,
                                   stdout_limit=size, expected_stdout_bytes=size)
            finally:
                task._resource_fds.remove(lease.fd)
            result = {
                "outcome": "VERIFIED_CAS_RETAINED", "release": dict(RELEASE_ARCHIVE), "source": source,
                "task_id": task.directory.name, "archive": checked_stream(store, command), "command": command,
            }
            task.record("archive-result.json", result)
        return result
