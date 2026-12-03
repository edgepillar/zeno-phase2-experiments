"""Check stream ownership for the optional managed guest ELF capture."""

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO, TextIOWrapper
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

import build_guest


INPUT_ARGS = ["build_guest.py", "handoff", "0" * 64, "checkout", "0" * 40, "gas", "compiler"]
BUILD_ARGS = ["--scratch", "work", "--build-tools", "cargo", "rustc"]


class BuildGuestCaptureTests(TestCase):
    def run_driver(self, argv, result=None, *, check_standalone=False):
        raw = BytesIO()
        err = StringIO()
        out = TextIOWrapper(raw, encoding="utf-8", write_through=True)
        summary = {"gas_table": {}, "compiler_wasm": {}}
        with redirect_stdout(out), redirect_stderr(err), patch.object(sys, "argv", argv), \
                patch.object(build_guest, "read_regular", return_value=b"pinned manifest"), \
                patch.object(build_guest, "guest_inputs", return_value=(summary, {})) as load_inputs, \
                patch.object(build_guest, "verify_input"), patch.object(build_guest, "build_guest", return_value=result):
            status = build_guest.main()
        self.assertIs(load_inputs.call_args.kwargs["standalone_sources"], check_standalone)
        return status, raw.getvalue(), err.getvalue()

    def test_input_check_preserves_the_json_stdout_contract(self):
        status, out, err = self.run_driver(INPUT_ARGS)
        self.assertEqual(status, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["status"], "GUEST_BUILD_INPUTS_MATCH")

    def test_standalone_source_check_selects_the_evidence_commit(self):
        status, out, err = self.run_driver(INPUT_ARGS + ["--standalone-sources"], check_standalone=True)
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(json.loads(out)["status"], "GUEST_BUILD_INPUTS_MATCH")

    def test_default_build_emits_only_the_json_report(self):
        status, out, err = self.run_driver(INPUT_ARGS + BUILD_ARGS,
            ({"status": "GUEST_ELF_MATCH", "actual_exit": 0}, 0, b"synthetic output"))
        self.assertEqual(status, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["status"], "GUEST_ELF_MATCH")

    def test_streams_matching_and_differing_bytes_with_their_status(self):
        binary = b"synthetic output"
        observed = {"bytes": len(binary), "sha256": build_guest.sha256(binary)}
        for result, code in (("GUEST_ELF_MATCH", 0), ("GUEST_ELF_DIFFERS", 1)):
            with self.subTest(result=result):
                status, out, err = self.run_driver(INPUT_ARGS + BUILD_ARGS + ["--emit-elf"],
                    ({"status": result, "actual_exit": 0, "observed_elf": observed}, code, binary))
                self.assertEqual(status, code)
                self.assertEqual(out, binary)
                self.assertEqual(json.loads(err)["observed_elf"], observed)

    def test_preserves_cargo_failure_and_emits_no_artifact(self):
        status, out, err = self.run_driver(INPUT_ARGS + BUILD_ARGS + ["--emit-elf"],
            ({"status": "CARGO_FAILED", "actual_exit": 17}, 1, None))
        self.assertEqual(status, 1)
        self.assertEqual(out, b"")
        self.assertEqual(json.loads(err)["actual_exit"], 17)

    def test_capture_mode_requires_build_arguments(self):
        err = StringIO()
        with redirect_stderr(err), patch.object(sys, "argv", INPUT_ARGS + ["--emit-elf"]):
            with self.assertRaises(SystemExit) as result:
                build_guest.main()
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--emit-elf requires a managed build", err.getvalue())


class CargoMetadataTests(TestCase):
    compiler = Path("/fixture/Compiler Tools/rustc")
    crates = ("zeno_settlement_claim", "zeno_phase1_wasm", "zeno_sp1_wasm_guest")

    def command(self, crate, metadata="0123456789abcdef", *, target=True):
        requested = f" --target {build_guest.TARGET}" if target else ""
        return (
            "     Running `CARGO_HOME='/fixture/private cache' "
            f"'{self.compiler}' --crate-name {crate}{requested} -C metadata={metadata}"
            " --out-dir '/fixture/private build'`\n"
        )

    def collect(self, lines):
        forwarded = StringIO()
        receipt = build_guest.collect_cargo_metadata(StringIO(lines), self.compiler, forwarded)
        self.assertNotIn("/fixture/", json.dumps(receipt) + forwarded.getvalue())
        return receipt, forwarded.getvalue()

    def test_keeps_target_metadata_and_forwards_ordinary_diagnostics(self):
        commands = "".join(self.command(crate) for crate in self.crates)
        host_probe = self.command(self.crates[0], "ffffffffffffffff", target=False)
        receipt, forwarded = self.collect("   Compiling pinned crate\n" + host_probe + commands)
        self.assertEqual(receipt["status"], "COMPLETE")
        self.assertEqual(receipt["metadata"], dict.fromkeys(self.crates, "0123456789abcdef"))
        self.assertEqual(receipt["missing_or_ambiguous_crates"], [])
        self.assertEqual(forwarded, "   Compiling pinned crate\n")

    def test_incomplete_trace_preserves_only_unambiguous_metadata(self):
        duplicate, invalid, retained = self.crates
        lines = self.command(duplicate) * 2 + self.command(invalid, "/fixture/private") + self.command(retained)
        receipt, _ = self.collect(lines)
        self.assertEqual(receipt["status"], "INCOMPLETE")
        self.assertEqual(receipt["metadata"], {retained: "0123456789abcdef"})
        self.assertEqual(receipt["missing_or_ambiguous_crates"], sorted([duplicate, invalid]))

    def test_oversize_command_is_drained_without_forwarding_fragments(self):
        commands = "".join(self.command(crate) for crate in self.crates)
        oversize = "     Running `" + "x" * (128 << 10) + " /fixture/private`\n"
        receipt, diagnostics = self.collect(oversize + commands)
        self.assertEqual(receipt["status"], "INCOMPLETE")
        self.assertFalse(receipt["diagnostics_complete"])
        self.assertEqual(diagnostics, "")

    def test_keeps_cargo_exit_with_a_partial_metadata_receipt(self):
        process = MagicMock()
        process.__enter__.return_value = process
        process.stderr = StringIO(self.command(self.crates[0]))
        process.wait.return_value = 17
        with patch.object(build_guest.subprocess, "Popen", return_value=process) as spawn:
            status, report = build_guest.run_guest_cargo(Path("cargo"), Path("workspace"), {}, self.compiler, True)
        self.assertEqual(status, 17)
        self.assertEqual(report["cargo_target_metadata"]["status"], "INCOMPLETE")
        self.assertIn("-vv", spawn.call_args.args[0])

    def test_recording_requires_a_managed_build(self):
        err = StringIO()
        with redirect_stderr(err), patch.object(sys, "argv", INPUT_ARGS + ["--record-cargo-metadata"]):
            with self.assertRaises(SystemExit) as result:
                build_guest.main()
        self.assertEqual(result.exception.code, 2)
        self.assertIn("--record-cargo-metadata requires a managed build", err.getvalue())


class BuildGuestToolchainTests(TestCase):
    def build_args(self):
        scratch = MagicMock(spec=Path)
        scratch.resolve.return_value = scratch
        scratch.is_symlink.return_value = False
        scratch.is_dir.return_value = True
        return SimpleNamespace(
            scratch=scratch, build_tools=(scratch, scratch),
            gas_table=Path("gas"), compiler_wasm=Path("compiler"), profile="archived-layout",
            record_cargo_metadata=False,
        )

    def test_rejects_an_unrecorded_llvm_version_before_staging(self):
        args = self.build_args()
        compiler = "\n".join(build_guest.RUSTC_VERBOSE[:-1] + ("LLVM version: 21.1.2",))
        with patch.object(build_guest.subprocess, "check_output",
                          side_effect=(build_guest.CARGO_VERSION, compiler)), \
                patch.object(build_guest.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "Build tool version output differs"):
                build_guest.build_guest(args, {}, {})
        args.scratch.__truediv__.assert_not_called()
        run.assert_not_called()

    def test_records_the_toolchain_when_cargo_fails(self):
        args = self.build_args()
        compiler = "\n".join(build_guest.RUSTC_VERBOSE)
        with patch.object(build_guest.subprocess, "check_output",
                          side_effect=(build_guest.CARGO_VERSION, compiler)), \
                patch.object(build_guest, "build_environment", return_value={}), \
                patch.object(build_guest.subprocess, "run", return_value=SimpleNamespace(returncode=17)):
            result, status, binary = build_guest.build_guest(args, {}, {})
        self.assertEqual((status, binary), (1, None))
        self.assertEqual(result["actual_exit"], 17)
        self.assertEqual(result["observed_toolchain"], {
            "cargo": build_guest.CARGO_VERSION, "rustc_verbose": list(build_guest.RUSTC_VERBOSE),
        })
