"""Source-bound controls for PLONK runner memory admission."""

import resource
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

import proof_run
from runner_memory import (
    MIN_COMPRESSION_RAM_BYTES,
    linux_cpu_capacity,
    require_linux_producer_memory,
    require_producer_memory,
)


GIB = 1 << 30
CGROUP2 = "22 1 0:19 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
CGROUP1 = "22 1 0:19 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n"


def input_files(host, group="0::/jobs/prove\n", mounts=CGROUP2, limits=None):
    files = {
        "/proc/meminfo": f"MemTotal: {host * GIB // 1024} kB\n",
        "/proc/self/cgroup": group,
        "/proc/self/mountinfo": mounts,
        **(limits or {}),
    }

    def read(path):
        key = str(path)
        if key not in files:
            raise FileNotFoundError
        return files[key]

    return read


class RunnerMemoryTests(TestCase):
    def setUp(self):
        inherited = patch.object(resource, "getrlimit",
                                 return_value=(resource.RLIM_INFINITY, resource.RLIM_INFINITY))
        inherited.start()
        self.addCleanup(inherited.stop)

    def test_linux_refuses_an_inherited_address_space_limit_below_the_plonk_floor(self):
        limits = {"/sys/fs/cgroup/jobs/prove/memory.max": str(96 * GIB)}
        with patch.object(resource, "getrlimit", return_value=(32 * GIB, resource.RLIM_INFINITY)):
            with self.assertRaisesRegex(RuntimeError, r"observed 32\.00 GiB.*address-space"):
                require_linux_producer_memory(input_files(128, limits=limits))

    def test_linux_compression_reports_the_effective_process_limit(self):
        limits = {"/sys/fs/cgroup/jobs/prove/memory.max": str(96 * GIB)}
        with patch.object(resource, "getrlimit", return_value=(24 * GIB, 48 * GIB)):
            report = require_linux_producer_memory(input_files(128, limits=limits), compressed=True)
        self.assertEqual(report["process_address_space_limit_bytes"], 24 * GIB)
        self.assertEqual(report["effective_memory_bytes"], 24 * GIB)
        self.assertEqual(report["cgroup_limit_bytes"], 96 * GIB)
        self.assertEqual(report["minimum_memory_bytes"], MIN_COMPRESSION_RAM_BYTES)

    def test_darwin_refuses_an_inherited_address_space_limit_below_the_plonk_floor(self):
        with patch.object(sys, "platform", "darwin"), \
                patch.object(resource, "getrlimit", return_value=(32 * GIB, 96 * GIB)), \
                patch("subprocess.check_output", return_value=f"{96 * GIB}\n"):
            with self.assertRaisesRegex(RuntimeError, r"observed 32\.00 GiB.*address-space"):
                require_producer_memory()

    def test_uses_the_compression_floor_without_relaxing_plonk_admission(self):
        limits = {"/sys/fs/cgroup/jobs/prove/memory.max": str(MIN_COMPRESSION_RAM_BYTES)}
        self.assertEqual(require_linux_producer_memory(input_files(32, limits=limits), compressed=True)[
            "minimum_memory_bytes"], MIN_COMPRESSION_RAM_BYTES)
        with self.assertRaisesRegex(RuntimeError, "SP1 PLONK needs at least 64 GiB"):
            require_linux_producer_memory(input_files(32, limits=limits))
        limits["/sys/fs/cgroup/jobs/prove/memory.max"] = str(MIN_COMPRESSION_RAM_BYTES - 1)
        with self.assertRaisesRegex(RuntimeError, "SP1 compression needs at least 16 GB"):
            require_linux_producer_memory(input_files(32, limits=limits), compressed=True)

    def test_host_memory_when_no_memory_controller_is_active(self):
        report = require_linux_producer_memory(input_files(96, group="4:cpu:/jobs/prove\n", mounts=""))
        self.assertEqual(report["effective_memory_bytes"], 96 * GIB)
        self.assertIsNone(report["cgroup_limit_bytes"])

    def test_rejects_a_32_gib_ancestor_under_an_unlimited_leaf(self):
        limits = {"/sys/fs/cgroup/jobs/prove/memory.max": "max", "/sys/fs/cgroup/jobs/memory.max": str(32 * GIB)}
        with self.assertRaisesRegex(RuntimeError, "observed 32.00 GiB"):
            require_linux_producer_memory(input_files(128, limits=limits))

    def test_accepts_the_exact_floor_on_a_delegated_mount(self):
        mount = r"22 1 0:19 /jobs /sys/fs/cgroup/worker\040view rw - cgroup2 cgroup rw"
        limits = {"/sys/fs/cgroup/worker view/prove/memory.max": str(96 * GIB),
                  "/sys/fs/cgroup/worker view/memory.max": str(64 * GIB)}
        self.assertEqual(require_linux_producer_memory(input_files(128, mounts=mount, limits=limits)),
                         {"host_memory_bytes": 128 * GIB, "cgroup_limit_bytes": 64 * GIB,
                          "effective_memory_bytes": 64 * GIB, "minimum_memory_bytes": 64 * GIB})

    def test_checks_a_root_cgroup_with_no_memory_max_file(self):
        report = require_linux_producer_memory(input_files(96, group="0::/\n"))
        self.assertEqual(report["effective_memory_bytes"], 96 * GIB)

    def test_legacy_memory_controller_checks_its_ancestors(self):
        limits = {"/sys/fs/cgroup/memory/jobs/prove/memory.limit_in_bytes": str(96 * GIB),
                  "/sys/fs/cgroup/memory/jobs/memory.limit_in_bytes": str(32 * GIB),
                  "/sys/fs/cgroup/memory/memory.limit_in_bytes": str(1 << 62)}
        with self.assertRaisesRegex(RuntimeError, "observed 32.00 GiB"):
            require_linux_producer_memory(input_files(128, group="4:memory:/jobs/prove\n",
                                                       mounts=CGROUP1, limits=limits))

    def test_rejects_when_physical_memory_is_below_the_job_floor(self):
        limits = {"/sys/fs/cgroup/jobs/prove/memory.max": "max"}
        with self.assertRaisesRegex(RuntimeError, "observed 32.00 GiB"):
            require_linux_producer_memory(input_files(32, limits=limits))

    def test_refuses_an_unresolved_cgroup_or_invalid_limit(self):
        for read in (input_files(128, mounts=""),
                     input_files(128, limits={"/sys/fs/cgroup/jobs/prove/memory.max": "invalid"})):
            with self.assertRaisesRegex(RuntimeError, "Unable to determine"):
                require_linux_producer_memory(read)

    def test_rejects_darwin_with_20_gib(self):
        with patch.object(sys, "platform", "darwin"), \
                patch("subprocess.check_output", return_value=f"{20 * GIB}\n"):
            with self.assertRaisesRegex(RuntimeError, "observed 20.00 GiB"):
                require_producer_memory()

    def test_accepts_darwin_with_exactly_64_gib(self):
        with patch.object(sys, "platform", "darwin"), \
                patch("subprocess.check_output", return_value=f"{64 * GIB}\n") as sysctl:
            self.assertEqual(require_producer_memory(), {
                "host_memory_bytes": 64 * GIB, "cgroup_limit_bytes": None,
                "effective_memory_bytes": 64 * GIB, "minimum_memory_bytes": 64 * GIB,
            })
        sysctl.assert_called_once_with(["/usr/sbin/sysctl", "-n", "hw.memsize"], text=True, timeout=5)

    def test_refuses_invalid_or_unavailable_darwin_memory(self):
        with patch.object(sys, "platform", "darwin"):
            with patch("subprocess.check_output", return_value="0\n"):
                with self.assertRaisesRegex(RuntimeError, "Unable to determine the macOS"):
                    require_producer_memory()
            with patch("subprocess.check_output", side_effect=subprocess.TimeoutExpired("sysctl", 5)):
                with self.assertRaisesRegex(RuntimeError, "Unable to determine the macOS"):
                    require_producer_memory()

    def test_refuses_platforms_without_a_memory_reader(self):
        with patch.object(sys, "platform", "unrecognized"):
            with self.assertRaisesRegex(RuntimeError, "Unable to determine the SP1 PLONK job memory"):
                require_producer_memory()

    def test_refusal_precedes_prepared_inputs_and_circuit_staging(self):
        with patch.object(proof_run, "require_producer_memory", side_effect=RuntimeError("job memory too low")):
            with self.assertRaisesRegex(RuntimeError, "job memory too low"):
                proof_run.run_prepared_proof(
                    object(), transfer=None, setup_receipt=None, manifest=None, batch=None, inputs=None,
                    binaries=None, decoded_limit=0, prove_timeout=0,
                )


class RunnerCpuCapacityTests(TestCase):
    def test_parent_quota_can_be_smaller_than_affinity_or_the_leaf(self):
        limits = {
            "/sys/fs/cgroup/jobs/prove/cpu.max": "max 100000",
            "/sys/fs/cgroup/jobs/cpu.max": "1599999 100000",
        }
        report = linux_cpu_capacity(input_files(128, limits=limits), affinity=range(32))
        self.assertEqual(report["affinity_cpus"], 32)
        self.assertEqual(report["visible_cgroup_quota_cpus"], 15.99999)
        self.assertEqual(report["cpu_capacity_upper_bound"], 15.99999)
        self.assertFalse(report["meets_cpu_minimum"])

    def test_legacy_cpu_bandwidth_uses_ancestor_periods_and_affinity(self):
        mount = "22 1 0:19 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu,cpuacct\n"
        limits = {
            "/sys/fs/cgroup/cpu/jobs/prove/cpu.cfs_quota_us": "-1",
            "/sys/fs/cgroup/cpu/jobs/prove/cpu.cfs_period_us": "100000",
            "/sys/fs/cgroup/cpu/jobs/cpu.cfs_quota_us": "3600000",
            "/sys/fs/cgroup/cpu/jobs/cpu.cfs_period_us": "200000",
            "/sys/fs/cgroup/cpu/cpu.cfs_quota_us": "-1",
            "/sys/fs/cgroup/cpu/cpu.cfs_period_us": "100000",
        }
        read = input_files(128, group="4:cpu,cpuacct:/jobs/prove\n", mounts=mount, limits=limits)
        self.assertEqual(linux_cpu_capacity(read, affinity=range(16)), {
            "affinity_cpus": 16, "visible_cgroup_quota_cpus": 18.0,
            "cpu_capacity_upper_bound": 16.0, "minimum_cpus": 16, "meets_cpu_minimum": True,
        })

    def test_unlimited_cpu_group_still_respects_the_affinity_mask(self):
        read = input_files(128, group="0::/\n")
        report = linux_cpu_capacity(read, affinity=range(4))
        self.assertIsNone(report["visible_cgroup_quota_cpus"])
        self.assertEqual(report["cpu_capacity_upper_bound"], 4.0)
        self.assertFalse(report["meets_cpu_minimum"])

    def test_delegated_mount_keeps_the_visible_parent_quota(self):
        mount = r"22 1 0:19 /jobs /sys/fs/cgroup/worker\040view rw - cgroup2 cgroup rw"
        limits = {"/sys/fs/cgroup/worker view/prove/cpu.max": "max 100000",
                  "/sys/fs/cgroup/worker view/cpu.max": "1600000 100000"}
        read = input_files(128, mounts=mount, limits=limits)
        report = linux_cpu_capacity(read, affinity=range(24))
        self.assertEqual(report["cpu_capacity_upper_bound"], 16.0)
        self.assertTrue(report["meets_cpu_minimum"])

    def test_invalid_or_unreachable_cpu_controls_return_a_diagnostic(self):
        for settings in ({"mounts": ""}, {"limits": {"/sys/fs/cgroup/jobs/prove/cpu.max": "max 0"}},
                         {"limits": {"/sys/fs/cgroup/jobs/prove/cpu.max": "unknown 100000"}}):
            with self.subTest(settings=settings):
                with self.assertRaisesRegex(RuntimeError, "Unable to determine the Linux job CPU"):
                    linux_cpu_capacity(input_files(128, **settings), affinity=range(32))
