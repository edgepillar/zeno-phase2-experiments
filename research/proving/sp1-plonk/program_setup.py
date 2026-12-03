"""Derive and check setup evidence for the version 2 Zeno program key."""

import hashlib
from io import BytesIO
import json
import platform
import re
import sys
import tarfile

from bind_replay import MAX_SETUP_RECEIPT_BYTES, read_regular
from proof_run import (
    GUEST_ELF_PROFILES, SCALAR_MODULUS, SETUP_KEY_PREFIX, check_guest_program_key, checked_file,
    complete, guest_elf_pin,
)


SDK_TAG = "v6.10.0"
SDK_COMMIT = "d83ed91f96701209613720708f36ffce0e98ed33"
RELEASE_ASSETS = {
    ("Darwin", "arm64"): ("darwin_arm64", 669532969, 18_135_238,
                          "250cb4ff9f62f849995e939b3b501d394159fe2dedd9caaf9e73dba19004a462"),
    ("Linux", "arm64"): ("linux_arm64", 669538649, 19_932_290,
                         "d8cf8d08a78e21729f3f86ffc2f20d9af3ecf4bc33ac281befde28942266b38a"),
    ("Linux", "amd64"): ("linux_amd64", 669536201, 21_138_096,
                         "10394a834a0ab325b3736a74d0b7087274f2c6a66e2b38f96ecf3e9ecdf9e7b5"),
}
SETUP_ALLOCATION_BYTES = 256 << 20
MAX_CLI_BYTES = 128 << 20
SETUP_LOG_BYTES = 4_096
RUNNER_RECEIPT = "SP1_SETUP_HANDOFF_V1"


def release_asset(system, machine):
    machine = machine.lower()
    machine = {"aarch64": "arm64", "x86_64": "amd64"}.get(machine, machine)
    asset = RELEASE_ASSETS.get((system, machine))
    if asset is None:
        raise ValueError("No pinned SP1 CLI for this host platform")
    platform_name, asset_id, size, digest = asset
    filename = f"cargo_prove_{SDK_TAG}_{platform_name}.tar.gz"
    return {
        "tag": SDK_TAG, "commit": SDK_COMMIT, "platform": platform_name, "asset_id": asset_id,
        "url": f"https://github.com/succinctlabs/sp1/releases/download/{SDK_TAG}/{filename}",
        "bytes": size, "sha256": digest,
    }


def decode_cli_archive(source):
    with tarfile.open(fileobj=source, mode="r|gz") as archive:
        member = archive.next()
        if (member is None or member.name != "cargo-prove" or not member.isreg()
                or not 0 < member.size <= MAX_CLI_BYTES):
            raise ValueError("Unexpected SP1 CLI archive member")
        with archive.extractfile(member) as stream:
            binary = stream.read(member.size + 1)
        if len(binary) != member.size or archive.next() is not None:
            raise ValueError("Unexpected SP1 CLI archive contents")
    return binary


def release_cli_fingerprint(cli_archive, asset):
    archive = read_regular(cli_archive, asset["bytes"], exact=True)
    if hashlib.sha256(archive).hexdigest() != asset["sha256"]:
        raise ValueError("SP1 CLI archive differs from the pinned release asset")
    binary = decode_cli_archive(BytesIO(archive))
    return {"bytes": len(binary), "sha256": hashlib.sha256(binary).hexdigest()}


def setup_from_stdout(command, stdout, *, guest_profile="archived"):
    actual = {"bytes": len(stdout), "sha256": hashlib.sha256(stdout).hexdigest()}
    if not complete(command) or command.get("stdout") != actual:
        raise ValueError("SP1 setup command or captured output is incomplete")
    match = re.fullmatch(re.escape(SETUP_KEY_PREFIX) + rb"([0-9a-f]{64})\n", stdout)
    if match is None or not 0 < int(match[1], 16) < SCALAR_MODULUS:
        raise ValueError("SP1 setup did not return one canonical program key")
    key = match[1].decode("ascii")
    check_guest_program_key(guest_profile, key)
    return {"elfSha256": guest_elf_pin(guest_profile)["sha256"], "programVKey": key}


def runner_setup_receipt(record, stdout, *, cli_archive=None, guest_profile="archived"):
    """Check reported setup evidence and retain fields safe to include in a handoff."""
    if (record.get("record_type", RUNNER_RECEIPT) != RUNNER_RECEIPT
            or record.get("status") != "COMPLETE" or record.get("setup_engine") != "light"):
        raise ValueError("Expected a completed light SP1 setup record")
    elf_pin = guest_elf_pin(guest_profile)
    if record.get("elf") != elf_pin:
        raise ValueError("Setup record differs from the pinned guest")
    asset = next((release_asset(*host) for host, spec in RELEASE_ASSETS.items()
                  if spec[0] == record.get("platform")), None)
    if asset is None or record.get("release_asset") != asset:
        raise ValueError("Setup record differs from the pinned release asset")
    executable = record["executable"]
    size, digest = executable["bytes"], executable["sha256"]
    if (type(size) is not int or not 0 < size <= MAX_CLI_BYTES
            or not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None):
        raise ValueError("Invalid setup executable fingerprint")
    command = record["command"]
    if type(command.get("actual_exit")) is not int:
        raise ValueError("Expected the actual integer exit status")
    setup = setup_from_stdout(command, stdout, guest_profile=guest_profile)
    if record.get("setup") != setup:
        raise ValueError("Reported program key differs from the captured setup output")
    executable = {"bytes": size, "sha256": digest}
    if cli_archive is not None and release_cli_fingerprint(cli_archive, asset) != executable:
        raise ValueError("Captured setup executable differs from the pinned CLI archive")

    return {
        "record_type": RUNNER_RECEIPT,
        "status": "COMPLETE",
        "elf": dict(elf_pin),
        "platform": asset["platform"],
        "release_asset": asset,
        "setup_engine": "light",
        "executable": executable,
        "command": {field: command[field] for field in ("state", "actual_exit", "output_complete", "stdout")},
        "setup": setup,
        **({"checked_cli_archive": {field: asset[field] for field in ("bytes", "sha256")}}
           if cli_archive is not None else {}),
    }


def receipt_from_runner_capture(arch, cli_archive, elf, capture, stdout, *, guest_profile="archived"):
    """Bind a Linux runner's reported setup capture to the pinned input files."""
    asset = release_asset("Linux", arch)
    if capture.get("setup_engine") != "light":
        raise ValueError("Expected a light setup capture")
    elf_pin = guest_elf_pin(guest_profile)
    if capture.get("elf") != elf_pin:
        raise ValueError("Setup capture differs from the pinned guest")
    command = capture["command"]
    if type(command.get("actual_exit")) is not int:
        raise ValueError("Expected the actual integer exit status")
    setup = setup_from_stdout(command, stdout, guest_profile=guest_profile)

    checked_file(elf, elf_pin)
    executable = release_cli_fingerprint(cli_archive, asset)
    if capture.get("executable") != executable:
        raise ValueError("Captured setup executable differs from the pinned CLI archive")

    return runner_setup_receipt({
        "elf": elf_pin, "platform": asset["platform"], "release_asset": asset,
        "setup_engine": "light", "executable": executable,
        "status": "COMPLETE", "command": command, "setup": setup,
    }, stdout, guest_profile=guest_profile)


def run_program_setup(task, elf, *, artifact_lock, guest_profile="archived"):
    """Use a caller-approved store and its artifact lock to capture the light setup."""
    asset = release_asset(platform.system(), platform.machine())
    elf_pin = guest_elf_pin(guest_profile)
    elf = checked_file(elf, elf_pin)
    store = task.store
    if store.policy.min_free_bytes < 10 << 30:
        raise ValueError("Managed setup storage is below the production free-space floor")
    digest, size = asset["sha256"], asset["bytes"]
    with artifact_lock(store.root / "locks" / f"artifact-{digest}.lock") as lease:
        path = store.root / "objects" / digest
        transport = None
        if not path.exists() and not path.is_symlink():
            # Keep the lease attached to the supervised transport process.
            task._resource_fds.append(lease.fd)
            try:
                transport = task.run(
                    ["/usr/bin/curl", "-q", "--fail", "--silent", "--show-error", "--location",
                     "--proto", "=https", "--proto-redir", "=https", "--max-filesize", str(size), asset["url"]],
                    timeout=120, stdout_limit=size, expected_stdout_sha=digest, expected_stdout_bytes=size,
                )
            finally:
                task._resource_fds.remove(lease.fd)
            if not complete(transport) or transport.get("stdout") != {"bytes": size, "sha256": digest}:
                raise ValueError("SP1 CLI release transfer did not complete")
        with store.locked():
            with store.object(digest, size).open("rb") as archive:
                binary = decode_cli_archive(archive)

    cli = task.write("cargo-prove", binary, disposable=True)
    cli.chmod(0o700)
    record = {
        "elf": elf_pin, "platform": asset["platform"], "release_asset": asset,
        "executable": {"bytes": len(binary), "sha256": hashlib.sha256(binary).hexdigest()},
        "release_transport": transport, "setup_engine": "light",
    }
    task.record("setup-inputs.json", record)
    command = task.run(
        ["/usr/bin/env", "-i", "SP1_PROVER=light", "RUST_LOG=off", f"TMPDIR={task.scratch}",
         str(cli), "prove", "vkey", "--elf", str(elf)],
        timeout=600, stdout_limit=SETUP_LOG_BYTES,
    )
    if not complete(command):
        raise ValueError("SP1 setup command or captured output is incomplete")
    capture = command["stdout"]
    with store.locked():
        stdout = store.object(capture["sha256"], capture["bytes"]).read_bytes()
    setup = setup_from_stdout(command, stdout, guest_profile=guest_profile)
    result = {**record, "status": "COMPLETE", "command": command, "setup": setup}
    task.record("setup-result.json", result)
    return result


def main():
    args = sys.argv[1:]
    guest_profile = "archived"
    if len(args) >= 2 and args[0] == "--guest-profile":
        guest_profile, args = args[1], args[2:]
    if guest_profile not in GUEST_ELF_PROFILES:
        raise SystemExit("Unknown SP1 guest profile")
    try:
        if args == ["--pin"]:
            result = release_asset(platform.system(), platform.machine())
        elif len(args) in (3, 4) and args[0] == "--runner-receipt":
            record = json.loads(read_regular(args[1], MAX_SETUP_RECEIPT_BYTES))
            result = runner_setup_receipt(record, read_regular(args[2], SETUP_LOG_BYTES),
                                          cli_archive=args[3] if len(args) == 4 else None,
                                          guest_profile=guest_profile)
        elif len(args) == 6 and args[0] == "--capture-receipt":
            _, arch, archive, elf, capture_file, stdout_file = args
            capture = json.loads(read_regular(capture_file, MAX_SETUP_RECEIPT_BYTES))
            stdout = read_regular(stdout_file, SETUP_LOG_BYTES)
            result = receipt_from_runner_capture(arch, archive, elf, capture, stdout,
                                                 guest_profile=guest_profile)
        else:
            raise SystemExit(
                "Use --pin, --runner-receipt SETUP_RESULT SETUP_STDOUT [CLI_ARCHIVE], or "
                "--capture-receipt ARCH CLI_ARCHIVE GUEST_ELF SETUP_CAPTURE SETUP_STDOUT. "
                "Prefix with --guest-profile relocatable or --guest-profile linux-rebuild to select a pinned guest."
            )
    except OSError as error:
        raise SystemExit(f"Setup evidence read failed: {error.strerror}") from None
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise SystemExit(f"Setup evidence check failed: {error}") from None
    print(json.dumps(result))


if __name__ == "__main__":
    main()
