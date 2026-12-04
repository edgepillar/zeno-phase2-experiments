"""Check Linux SP1 prover capacity and the platform memory budget."""

from fractions import Fraction
from pathlib import Path, PurePosixPath
import os
import re
import subprocess
import sys


MIN_PLONK_RAM_BYTES = 64 << 30
MIN_COMPRESSION_RAM_BYTES = 16_000_000_000
MIN_PROVING_CPUS = 16


def _mount_path(text):
    decoded = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), text)
    result = PurePosixPath(decoded)
    if not result.is_absolute() or ".." in result.parts:
        raise ValueError("Invalid cgroup mount path")
    return result


def _controller_paths(read_text, controller):
    memberships = {}
    for line in read_text(Path("/proc/self/cgroup")).splitlines():
        hierarchy, controllers, group = line.split(":", 2)
        if controller in controllers.split(","):
            memberships["cgroup"] = group
        elif hierarchy == "0" and not controllers:
            memberships["cgroup2"] = group
    if not memberships:
        return None, ()

    system = "cgroup" if "cgroup" in memberships else "cgroup2"
    group = PurePosixPath(memberships[system])
    if not group.is_absolute() or ".." in group.parts:
        raise ValueError("Invalid cgroup membership path")
    paths = []
    for line in read_text(Path("/proc/self/mountinfo")).splitlines():
        description, _, filesystem = line.partition(" - ")
        kind, _, options = filesystem.split()
        if kind != system or (system == "cgroup" and controller not in options.split(",")):
            continue
        mount_root, mount_field = description.split()[3:5]
        try:
            suffix = group.relative_to(_mount_path(mount_root))
        except ValueError:
            continue
        mount = Path(_mount_path(mount_field))
        current = mount.joinpath(*suffix.parts)
        while current != mount:
            paths.append(current)
            current = current.parent
        paths.append(mount)
    if not paths:
        raise ValueError(f"Unable to resolve the process {controller} cgroup")
    return system, tuple(dict.fromkeys(paths))


def _cgroup_memory_limit(read_text):
    system, paths = _controller_paths(read_text, "memory")
    limit_name = "memory.max" if system == "cgroup2" else "memory.limit_in_bytes"
    limits = []
    for current in paths:
        try:
            value = read_text(current / limit_name).strip()
        except FileNotFoundError:
            # The unified controller can omit memory.max at its root and in
            # subtrees without memory accounting.
            if system != "cgroup2":
                raise
            continue
        if system == "cgroup2" and value == "max":
            continue
        if re.fullmatch(r"[0-9]+", value) is None:
            raise ValueError("Invalid cgroup memory limit")
        limits.append(int(value))
    return min(limits, default=None)


def _cgroup_cpu_quota(read_text):
    system, paths = _controller_paths(read_text, "cpu")
    limits = []
    for current in paths:
        if system == "cgroup2":
            try:
                quota, period = read_text(current / "cpu.max").split()
            except FileNotFoundError:
                # The root and subtrees without CPU accounting omit cpu.max.
                continue
            unlimited = quota == "max"
        else:
            quota = read_text(current / "cpu.cfs_quota_us").strip()
            period = read_text(current / "cpu.cfs_period_us").strip()
            unlimited = quota == "-1"
        if re.fullmatch(r"[1-9][0-9]*", period) is None:
            raise ValueError("Invalid cgroup CPU period")
        if not unlimited:
            if re.fullmatch(r"[1-9][0-9]*", quota) is None:
                raise ValueError("Invalid cgroup CPU quota")
            limits.append(Fraction(int(quota), int(period)))
    return min(limits, default=None)


def linux_cpu_capacity(read_text=Path.read_text, *, affinity=None):
    """Report the process CPU affinity and the tightest visible bandwidth cap."""
    try:
        if affinity is None:
            affinity = os.sched_getaffinity(0)
        visible = len(affinity)
        if visible == 0:
            raise ValueError("Empty process CPU affinity")
        quota = _cgroup_cpu_quota(read_text)
    except (OSError, ValueError) as error:
        raise RuntimeError("Unable to determine the Linux job CPU capacity") from error

    upper_bound = visible if quota is None else min(visible, quota)
    return {
        "affinity_cpus": visible,
        "visible_cgroup_quota_cpus": None if quota is None else float(quota),
        "cpu_capacity_upper_bound": float(upper_bound),
        "minimum_cpus": MIN_PROVING_CPUS,
        "meets_cpu_minimum": upper_bound >= MIN_PROVING_CPUS,
    }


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


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Check visible Linux SP1 prover resource limits")
    parser.add_argument("--phase", choices=("compression", "plonk"), required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.exit(2, "This allocation check requires a Linux prover job\n")

    try:
        cpu = linux_cpu_capacity()
        memory = require_linux_producer_memory(compressed=args.phase == "compression")
    except RuntimeError as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps({"phase": args.phase, "cpu": cpu, "memory": memory}, sort_keys=True))
    if not cpu["meets_cpu_minimum"]:
        parser.exit(2, "The visible Linux CPU capacity is below the SP1 minimum\n")
