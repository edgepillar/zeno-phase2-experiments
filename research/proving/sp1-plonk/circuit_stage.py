"""Stage or check the three SP1 PLONK circuit files from a verified release archive."""

import argparse
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile


RELEASE_ARCHIVE = json.loads(Path(__file__).with_name("circuit-release.json").read_text(encoding="utf-8"))
CIRCUIT_VERSION = RELEASE_ARCHIVE["circuitVersion"]
SDK_COMMIT = RELEASE_ARCHIVE["sdkCommit"]
KEY_BYTES = 34_368
KEY_SHA256 = "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac"
REQUIRED = {"plonk_circuit.bin", "plonk_pk.bin", "plonk_vk.bin"}
BLOCK_BYTES = 64 << 10
MAX_MEMBERS = 10_000


class BoundedTar:
    def __init__(self, decoded, limit):
        if type(limit) is not int or limit <= 0:
            raise ValueError("A positive decoded tar limit is required")
        self.decoded = decoded
        self.remaining = limit

    def read(self, size):
        block = self.decoded.read(min(size, self.remaining + 1))
        self.remaining -= len(block)
        if self.remaining < 0:
            raise ValueError("Circuit archive exceeded its decoded tar limit")
        return block


def unpack_circuit_members(compressed, allocate, decoded_limit, *, key_bytes=KEY_BYTES,
                           key_sha256=KEY_SHA256):
    members = {}
    with gzip.GzipFile(fileobj=compressed) as decoded:
        bounded = BoundedTar(decoded, decoded_limit)
        with tarfile.open(fileobj=bounded, mode="r|", bufsize=BLOCK_BYTES) as archive:
            for index, member in enumerate(archive, 1):
                if index > MAX_MEMBERS:
                    raise ValueError("Circuit archive has too many members")
                name = member.name.removeprefix("./")
                if member.isdir():
                    continue
                if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse is not None:
                    raise ValueError("Circuit archive contains a nonregular member")
                if name not in REQUIRED:
                    continue
                if name in members or member.size <= 0:
                    raise ValueError(f"Invalid size or repeated member {name}")
                if name == "plonk_vk.bin" and member.size != key_bytes:
                    raise ValueError("PLONK verification key has an unexpected size")
                if member.size > decoded_limit:
                    raise ValueError("Circuit archive member exceeds the decoded tar limit")
                digest = hashlib.sha256()
                written = 0
                with archive.extractfile(member) as content, allocate(name, member.size) as output:
                    for block in iter(lambda: content.read(BLOCK_BYTES), b""):
                        written += len(block)
                        if written > member.size:
                            raise ValueError(f"Circuit archive overran {name}")
                        output.write(block)
                        digest.update(block)
                if written != member.size:
                    raise ValueError(f"Circuit archive truncated {name}")
                checksum = digest.hexdigest()
                if name == "plonk_vk.bin" and checksum != key_sha256:
                    raise ValueError("PLONK verification key differs from the pinned release")
                members[name] = {"bytes": written, "sha256": checksum}

            # The tar reader consumes the first zero block. Drain the rest to check
            # the end blocks and let GzipFile validate the gzip trailer.
            padding = 0
            for block in iter(lambda: archive.fileobj.read(BLOCK_BYTES), b""):
                if any(block):
                    raise ValueError("Unexpected data after the circuit archive end")
                padding += len(block)
            if padding < tarfile.BLOCKSIZE or padding % tarfile.BLOCKSIZE:
                raise ValueError("Circuit archive has an incomplete end marker")
    if members.keys() != REQUIRED:
        raise ValueError("Circuit archive does not contain all required PLONK files")
    return members


@contextmanager
def open_regular(path, size=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or (size is not None and before.st_size != size)):
            raise ValueError(f"Unexpected file identity or size for {path.name}")
        yield source
        after = os.fstat(source.fileno())
        if (after.st_size, after.st_ctime_ns, after.st_nlink) != (before.st_size, before.st_ctime_ns, before.st_nlink):
            raise ValueError(f"File changed during verification: {path.name}")


class ArchiveDigestReader:
    def __init__(self, source, size):
        self.source = source
        self.remaining = size
        self.digest = hashlib.sha256()

    def read(self, size):
        block = self.source.read(min(size, self.remaining + 1))
        self.remaining -= len(block)
        if self.remaining < 0:
            raise ValueError("Circuit archive exceeded its pinned byte count")
        self.digest.update(block)
        return block


def unpack_verified_archive(archive, pin, allocate, decoded_limit):
    with open_regular(archive, pin["bytes"]) as source:
        reader = ArchiveDigestReader(source, pin["bytes"])
        members = unpack_circuit_members(reader, allocate, decoded_limit)
        if reader.remaining or reader.digest.hexdigest() != pin["sha256"]:
            raise ValueError("Circuit archive differs from the verified SHA-256")
    return members


def check_release_install(archive, archive_sha256, circuit_base, decoded_limit):
    """Compare an existing installation with the archive checked by --verify-file."""
    if re.fullmatch(r"[0-9a-f]{64}", archive_sha256) is None:
        raise ValueError("Expected the verified circuit archive SHA-256")
    versioned = circuit_base / CIRCUIT_VERSION
    with open_regular(versioned / ".complete"):
        pass

    class MatchMember:
        def __init__(self, source, name):
            self.source = source
            self.name = name

        def write(self, block):
            if self.source.read(len(block)) != block:
                raise ValueError(f"Staged file differs from the archive: {self.name}")

    @contextmanager
    def compare(name, size):
        with open_regular(versioned / name, size) as source:
            yield MatchMember(source, name)
            if source.read(1):
                raise ValueError(f"Staged file grew during verification: {name}")

    pin = {"bytes": RELEASE_ARCHIVE["bytes"], "sha256": archive_sha256}
    members = unpack_verified_archive(archive, pin, compare, decoded_limit)
    return {
        "status": "RELEASE_INSTALL_MATCH", "release": RELEASE_ARCHIVE,
        "archive": pin,
        "decoded_tar_limit": decoded_limit, "members": members,
    }


def stage_release_circuits(task, transfer, decoded_limit):
    """Stage into a still-open storage task, then pass the returned base to SP1."""
    release = transfer["release"]
    artifact = transfer["archive"]
    outcome = transfer["outcome"]
    if (outcome not in ("VERIFIED_CAS_RETAINED", "VERIFIED_CAS_REUSED", "VERIFIED_CAS_FILE")
            or release != RELEASE_ARCHIVE
            or artifact["bytes"] != release["bytes"]
            or artifact["crc64nvme"] != release["crc64nvme"]):
        raise ValueError("A checked SP1 release transport receipt is required")
    if outcome == "VERIFIED_CAS_FILE" and transfer["task_id"] != task.directory.name:
        raise ValueError("The retained archive must be verified by the current proof task")
    receipt_field = "file_verification_task_id" if outcome == "VERIFIED_CAS_FILE" else "transport_task_id"
    compressed = task.store.object(artifact["sha256"], artifact["bytes"])
    base = PurePosixPath("sp1-circuits/plonk")
    versioned = base / CIRCUIT_VERSION

    def allocate(name, size):
        with task.store.locked():
            row = task._row()
            task._budget(row, size)
            _, fd = task._new_file(row, (versioned / name).as_posix(), disposable=True)
        return os.fdopen(fd, "wb")

    members = unpack_verified_archive(compressed, artifact, allocate, decoded_limit)
    task.record("plonk-circuit-stage.json", {
        "release": release,
        receipt_field: transfer["task_id"],
        "archive": artifact,
        "decoded_tar_limit": decoded_limit,
        "members": members,
    })
    task.write((versioned / ".complete").as_posix(), b"", disposable=True)
    return task.scratch / base


def main():
    parser = argparse.ArgumentParser(description="Check an existing SP1 PLONK release installation")
    parser.add_argument("archive", type=Path)
    parser.add_argument("archive_sha256", help="SHA-256 from the successful circuit archive file check")
    parser.add_argument("circuit_base", type=Path, help="directory containing the versioned circuit installation")
    parser.add_argument("decoded_limit", type=int, help="maximum decoded tar bytes")
    args = parser.parse_args()
    try:
        report = check_release_install(args.archive, args.archive_sha256, args.circuit_base, args.decoded_limit)
    except (EOFError, tarfile.TarError):
        raise SystemExit("Circuit install check failed: invalid or incomplete archive") from None
    except OSError:
        raise SystemExit("Circuit install check failed: unable to read the archive or installation") from None
    except ValueError as error:
        raise SystemExit(f"Circuit install check failed: {error}") from None
    print(json.dumps(report))


if __name__ == "__main__":
    main()
