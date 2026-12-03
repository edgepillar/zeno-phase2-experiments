"""Check the job memory budget before staging SP1 PLONK circuits."""

from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


MIN_PLONK_RAM_BYTES = 64 << 30
MIN_COMPRESSION_RAM_BYTES = 16_000_000_000


def _mount_path(text):
    decoded = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), text)
    result = PurePosixPath(decoded)
    if not result.is_absolute() or ".." in result.parts:
        raise ValueError("Invalid cgroup mount path")
    return result


def _cgroup_memory_limit(read_text):
    memberships = {}
    for line in read_text(Path("/proc/self/cgroup")).splitlines():
        hierarchy, controllers, group = line.split(":", 2)
        if "memory" in controllers.split(","):
            memberships["cgroup"] = group
        elif hierarchy == "0" and not controllers:
            memberships["cgroup2"] = group
    if not memberships:
        return None

    system = "cgroup" if "cgroup" in memberships else "cgroup2"
    group = PurePosixPath(memberships[system])
    if not group.is_absolute() or ".." in group.parts:
        raise ValueError("Invalid cgroup membership path")
    limit_name = "memory.max" if system == "cgroup2" else "memory.limit_in_bytes"
    found_mount = False
    found_limit_file = False
    limits = []
    for line in read_text(Path("/proc/self/mountinfo")).splitlines():
        description, _, filesystem = line.partition(" - ")
        kind, _, options = filesystem.split()
        if kind != system or (system == "cgroup" and "memory" not in options.split(",")):
            continue
        mount_root, mount_field = description.split()[3:5]
        try:
            suffix = group.relative_to(_mount_path(mount_root))
        except ValueError:
            continue
        mount = Path(_mount_path(mount_field))
        current = mount.joinpath(*suffix.parts)
        found_mount = True
        while True:
            try:
                value = read_text(current / limit_name).strip()
            except FileNotFoundError:
                # The unified controller exposes no limit file at the root or
                # in a subtree in which memory accounting is disabled.
                if system != "cgroup2":
                    raise
            else:
                found_limit_file = True
                if not (system == "cgroup2" and value == "max"):
                    if re.fullmatch(r"[0-9]+", value) is None:
                        raise ValueError("Invalid cgroup memory limit")
                    limits.append(int(value))
            if current == mount:
                break
            current = current.parent
    if not found_mount or (system == "cgroup" and not found_limit_file):
        raise ValueError("Unable to resolve the process memory cgroup")
    return min(limits, default=None)


def _process_address_space_limit():
    import resource

    soft_limit, _ = resource.getrlimit(resource.RLIMIT_AS)
    if soft_limit == resource.RLIM_INFINITY:
        return None
    if soft_limit < 0:
        raise ValueError("Invalid process address-space limit")
    return soft_limit


def _memory_report(host_bytes, cgroup_bytes=None, *, address_space_bytes=None, compressed=False):
    effective = min(limit for limit in (host_bytes, cgroup_bytes, address_space_bytes) if limit is not None)
    minimum = MIN_COMPRESSION_RAM_BYTES if compressed else MIN_PLONK_RAM_BYTES
    if effective < minimum:
        phase, threshold = ("compression", "16 GB") if compressed else ("PLONK", "64 GiB")
        source = " from the inherited process address-space limit" if address_space_bytes == effective else ""
        raise RuntimeError(
            f"SP1 {phase} needs at least {threshold} of job memory "
            f"(observed {effective / (1 << 30):.2f} GiB{source})",
        )
    result = {
        "host_memory_bytes": host_bytes, "cgroup_limit_bytes": cgroup_bytes,
        "effective_memory_bytes": effective, "minimum_memory_bytes": minimum,
    }
    if address_space_bytes is not None:
        result["process_address_space_limit_bytes"] = address_space_bytes
    return result


def require_linux_producer_memory(read_text=Path.read_text, *, compressed=False):
    """Return the Linux job memory bounds for the selected proving stage."""
    try:
        match = re.search(r"^MemTotal:[ \t]+([0-9]+)[ \t]+kB$", read_text(Path("/proc/meminfo")), re.M)
        if match is None or int(match[1]) == 0:
            raise ValueError("Invalid Linux physical memory total")
        host_bytes = int(match[1]) * 1024
        cgroup_bytes = _cgroup_memory_limit(read_text)
        address_space_bytes = _process_address_space_limit()
    except (OSError, ValueError) as error:
        phase = "compression" if compressed else "PLONK"
        raise RuntimeError(f"Unable to determine the Linux {phase} job memory limit") from error
    return _memory_report(host_bytes, cgroup_bytes, address_space_bytes=address_space_bytes, compressed=compressed)


def require_darwin_producer_memory(*, compressed=False):
    """Check physical memory and the inherited address-space limit on macOS."""
    try:
        total = subprocess.check_output(
            ["/usr/sbin/sysctl", "-n", "hw.memsize"], text=True, timeout=5,
        ).strip()
        if re.fullmatch(r"[1-9][0-9]*", total) is None:
            raise ValueError("Invalid macOS physical memory total")
        host_bytes = int(total)
        address_space_bytes = _process_address_space_limit()
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        phase = "compression" if compressed else "PLONK"
        raise RuntimeError(f"Unable to determine the macOS {phase} job memory limit") from error
    return _memory_report(host_bytes, address_space_bytes=address_space_bytes, compressed=compressed)


def require_producer_memory(*, compressed=False):
    if sys.platform == "linux":
        return require_linux_producer_memory(compressed=compressed)
    if sys.platform == "darwin":
        return require_darwin_producer_memory(compressed=compressed)
    phase = "compression" if compressed else "PLONK"
    raise RuntimeError(f"Unable to determine the SP1 {phase} job memory limit on this platform")
