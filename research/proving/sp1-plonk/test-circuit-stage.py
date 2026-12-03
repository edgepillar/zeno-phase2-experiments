import contextlib
from functools import partial
import hashlib
import io
from pathlib import Path
import tarfile
import unittest
from unittest.mock import MagicMock, patch


import circuit_stage as stage

KEY = b"verification key for the fixture"
ENTRIES = [
    ("./plonk_pk.bin", b"proving key for the fixture"),
    ("README.txt", b"Ignored auxiliary file"),
    ("./plonk_vk.bin", KEY),
    ("plonk_circuit.bin", b"circuit for the fixture"),
]
DECODED_LIMIT = 32 << 10


def tarball(entries):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, payload in entries:
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return stream.getvalue()


class CircuitArchiveTests(unittest.TestCase):
    def unpack(self, data, limit=DECODED_LIMIT):
        self.copied = {}

        @contextlib.contextmanager
        def allocate(name, size):
            with io.BytesIO() as stream:
                yield stream
                self.copied[name] = stream.getvalue()
                self.assertEqual(len(self.copied[name]), size)

        return stage.unpack_circuit_members(
            io.BytesIO(data), allocate, limit,
            key_bytes=len(KEY), key_sha256=hashlib.sha256(KEY).hexdigest(),
        )

    def test_streams_only_the_files_read_by_the_prover(self):
        members = self.unpack(tarball(ENTRIES))
        expected = {name.removeprefix("./"): payload for name, payload in ENTRIES
                    if name.removeprefix("./") in stage.REQUIRED}
        self.assertEqual(self.copied, expected)
        self.assertEqual(members, {
            name: {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
            for name, payload in expected.items()
        })

    def test_requires_all_proving_files(self):
        with self.assertRaisesRegex(ValueError, "does not contain all required"):
            self.unpack(tarball(ENTRIES[:-1]))

    def test_rejects_an_unmatched_verification_key(self):
        for key in (KEY[:-1], KEY[:-1] + b"?"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "verification key"):
                self.unpack(tarball(ENTRIES[:2] + [("plonk_vk.bin", key)] + ENTRIES[3:]))

    def test_respects_the_decoded_archive_limit(self):
        with self.assertRaisesRegex(ValueError, "decoded tar limit"):
            self.unpack(tarball(ENTRIES), limit=2048)

    def test_validates_the_complete_gzip_trailer(self):
        with self.assertRaises(EOFError):
            self.unpack(tarball(ENTRIES)[:-4])

    def test_refuses_two_copies_of_a_proving_file(self):
        with self.assertRaisesRegex(ValueError, "repeated member plonk_pk.bin"):
            self.unpack(tarball(ENTRIES + [("plonk_pk.bin", b"second copy")]))

    def test_refuses_an_archive_receipt_for_a_different_release_object(self):
        release = {**stage.RELEASE_ARCHIVE, "eTag": '"different-object"'}
        transfer = {"outcome": "VERIFIED_CAS_RETAINED", "release": release,
                    "archive": {"bytes": release["bytes"], "crc64nvme": release["crc64nvme"]}}
        with self.assertRaisesRegex(ValueError, "checked SP1 release transport receipt"):
            stage.stage_release_circuits(None, transfer, DECODED_LIMIT)

    def test_checks_the_archive_read_during_staging_before_marking_it_complete(self):
        data = tarball(ENTRIES)
        release = {**stage.RELEASE_ARCHIVE, "bytes": len(data)}
        receipt = {
            "outcome": "VERIFIED_CAS_RETAINED", "release": release, "task_id": "transport",
            "archive": {"bytes": len(data), "crc64nvme": release["crc64nvme"], "sha256": "a" * 64},
        }
        archive = MagicMock()
        task = MagicMock()
        task.scratch = Path("managed-scratch")
        task.store.object.return_value = archive
        task.store.locked.side_effect = contextlib.nullcontext
        task._new_file.return_value = (Path("managed-member"), 1)
        fixture_unpack = partial(
            stage.unpack_circuit_members, key_bytes=len(KEY), key_sha256=hashlib.sha256(KEY).hexdigest(),
        )
        with (patch.object(stage, "RELEASE_ARCHIVE", release),
              patch.object(stage, "open_regular", side_effect=lambda *_: io.BytesIO(data)),
              patch.object(stage.os, "fdopen", side_effect=lambda *_: io.BytesIO()),
              patch.object(stage, "unpack_circuit_members", fixture_unpack)):
            with self.assertRaisesRegex(ValueError, "archive differs from the verified SHA-256"):
                stage.stage_release_circuits(task, receipt, DECODED_LIMIT)
            task.record.assert_not_called()
            task.write.assert_not_called()

            receipt["archive"]["sha256"] = hashlib.sha256(data).hexdigest()
            base = stage.stage_release_circuits(task, receipt, DECODED_LIMIT)
        self.assertEqual(base, task.scratch / "sp1-circuits/plonk")
        task.record.assert_called_once()
        task.write.assert_called_once_with(
            f"sp1-circuits/plonk/{stage.CIRCUIT_VERSION}/.complete", b"", disposable=True,
        )

    def test_checks_existing_install_against_the_verified_archive(self):
        archive = Path("release.tar.gz")
        base = Path("existing")
        versioned = base / stage.CIRCUIT_VERSION
        data = tarball(ENTRIES)
        digest = hashlib.sha256(data).hexdigest()
        installed = {name.removeprefix("./"): payload for name, payload in ENTRIES
                     if name.removeprefix("./") in stage.REQUIRED}
        files = {archive: data, versioned / ".complete": b""}
        files.update({versioned / name: payload for name, payload in installed.items()})

        def open_existing(path, size=None):
            if path not in files:
                raise FileNotFoundError(path)
            payload = files[path]
            if size is not None and size != len(payload):
                raise ValueError("Unexpected file size")
            return io.BytesIO(payload)

        release = {**stage.RELEASE_ARCHIVE, "bytes": len(data)}
        unpack_fixture = partial(stage.unpack_circuit_members, key_bytes=len(KEY), key_sha256=hashlib.sha256(KEY).hexdigest())
        with (
            patch.object(stage, "RELEASE_ARCHIVE", release),
            patch.object(stage, "open_regular", create=True, side_effect=open_existing),
            patch.object(stage, "unpack_circuit_members", unpack_fixture),
        ):
            result = stage.check_release_install(archive, digest, base, DECODED_LIMIT)
            self.assertEqual(result["status"], "RELEASE_INSTALL_MATCH")
            self.assertEqual(result["archive"], {"bytes": len(data), "sha256": digest})
            self.assertEqual(result["members"], {
                name: {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
                for name, payload in installed.items()
            })
            self.assertNotIn(str(base), str(result))
            with self.assertRaisesRegex(ValueError, "archive differs from the verified SHA-256"):
                stage.check_release_install(archive, "a" * 64, base, DECODED_LIMIT)
            with self.assertRaisesRegex(ValueError, "decoded tar limit"):
                stage.check_release_install(archive, digest, base, 2048)

            proving_key = versioned / "plonk_pk.bin"
            files[proving_key] = files[proving_key][:-1] + b"?"
            with self.assertRaisesRegex(ValueError, "Staged file differs from the archive"):
                stage.check_release_install(archive, digest, base, DECODED_LIMIT)
            files[proving_key] += b"?"
            with self.assertRaisesRegex(ValueError, "Unexpected file size"):
                stage.check_release_install(archive, digest, base, DECODED_LIMIT)

            del files[versioned / ".complete"]
            with self.assertRaisesRegex(FileNotFoundError, r"\.complete"):
                stage.check_release_install(archive, digest, base, DECODED_LIMIT)


if __name__ == "__main__":
    unittest.main()
