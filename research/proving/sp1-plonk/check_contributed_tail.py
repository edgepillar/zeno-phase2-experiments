"""Check contributed SP1 fixture files before opening a managed verification task."""

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
from statistics import median

from bind_replay import BATCH, MAX_SETUP_RECEIPT_BYTES, TAIL_SCOPES, bind_fixture, read_regular
from circuit_stage import KEY_SHA256, RELEASE_ARCHIVE, REQUIRED
from go_build import MAX_BINARY_BYTES, MODULE, SOURCES as GO_SOURCES, source_pins, verify_build_record
from program_setup import SETUP_LOG_BYTES, runner_setup_receipt
from prover_build import verify_build_record as verify_prover_build_record
from proof_run import (CHECKPOINT_REPLAY_FIXTURES, FIXTURE_CLAIM_BYTES, FIXTURES_BY_SCOPE, KEY_BYTES,
                       ELF, GO_CONFIGURATIONS, LOG_BYTES, WRAPPED_PROOF_BYTES, _report_pin, build_metadata_from_log,
                       check_wrapped_fixture_proof, complete, proof_stdout_matches)
from verify_tail_handoff import MAX_MANIFEST_BYTES, check_git_source, handoff_pins

PREPARED_BENCHMARK = b"BenchmarkVerifyPreparedValidityProof"
PREPARED_BENCHMARK_FLAGS = [
    "-test.run=^$", "-test.bench=^BenchmarkVerifyPreparedValidityProof$",
    "-test.benchmem", "-test.benchtime=200ms", "-test.count=5", "-test.cpu=1", "-test.v",
]
BENCHMARK_FINGERPRINT_PREFIX = b"benchmarking prepared version 2 batch proof with claim SHA-256 "
RUNNER_RESOURCE_SCHEMA = "zeno:sp1-runner-resources:v1"
RUNNER_PRODUCER_RESOURCE_SCHEMA = "zeno:sp1-runner-resources:v2"
MAX_RUNNER_RESOURCE_BYTES = 8 << 10
RUNNER_ARCHITECTURES = {"linux_amd64": "amd64", "linux_arm64": "arm64"}


def check_contributed_fixture(setup, witness, draft, public, proof, release_key, *,
                              proof_sha256, public_sha256, scope, batch, setup_stdout=None, setup_cli_archive=None,
                              include_prepared_pins=False):
    evidence = {}
    if setup_cli_archive is not None and setup_stdout is None:
        raise ValueError("Checking a setup CLI archive requires the captured setup stdout")
    if setup_stdout is not None:
        setup = runner_setup_receipt(setup, setup_stdout, cli_archive=setup_cli_archive)
        evidence["runner_setup"] = {
            "platform": setup["platform"],
            "cli_release_sha256": setup["release_asset"]["sha256"],
            "stdout": setup["command"]["stdout"],
        }
        if setup_cli_archive is not None:
            evidence["runner_setup"].update(
                executable=setup["executable"], checked_cli_archive=setup["checked_cli_archive"],
            )
    manifest, expected = bind_fixture(setup, witness, draft, scope=scope, batch=batch)
    if public != expected["public"]:
        raise ValueError("Contributed public values differ from the independently prepared claim")
    public_digest = hashlib.sha256(public).hexdigest()
    proof_digest = hashlib.sha256(proof).hexdigest()
    if public_digest != public_sha256 or proof_digest != proof_sha256:
        raise ValueError("Contributed file differs from its reported SHA-256")
    check_wrapped_fixture_proof(proof, release_key, manifest["registryId"])
    if include_prepared_pins:
        evidence["prepared_input_pins"] = {
            "elf": ELF, **{name: manifest["artifacts"][f"{batch}.{name}"] for name in ("witness", "public", "digest")},
        }

    return {
        "status": "CONTRIBUTED_INPUTS_MATCH", "scope": manifest["scope"], "range": manifest["ranges"][0],
        "guest_elf_sha256": manifest["guestElfSha256"], "program_vkey": manifest["programVKey"],
        "registry_id": manifest["registryId"], "proof_verification": "NOT_RUN",
        "proof": {"bytes": len(proof), "sha256": proof_digest},
        "public_values": {"bytes": len(public), "sha256": public_digest},
        "public_values_digest": expected["digest"].hex(),
        **evidence,
    }


def check_contributed_tail(setup, witness, draft, public, proof, release_key, *,
                           proof_sha256, public_sha256, batch_id="1", setup_stdout=None, setup_cli_archive=None):
    if batch_id not in TAIL_SCOPES:
        raise ValueError("Unsupported shortened-tail batch ID")
    return check_contributed_fixture(
        setup, witness, draft, public, proof, release_key,
        proof_sha256=proof_sha256, public_sha256=public_sha256, scope=TAIL_SCOPES[batch_id], batch=BATCH,
        setup_stdout=setup_stdout, setup_cli_archive=setup_cli_archive,
    )


def checked_command_output(command, field, output, label="Go"):
    actual = {"bytes": len(output), "sha256": hashlib.sha256(output).hexdigest()}
    if (type(command.get("actual_exit")) is not int or not complete(command)
            or _report_pin(command[field]) != actual):
        raise ValueError(f"{label} command status or captured output differs from the runner record")
    return actual


def check_runner_handoff(raw, manifest_sha256, checkout, batch_id, *, witness, draft, release_key,
                         snapshot_revision=None):
    """Match the response inputs and verify the pinned runner source."""
    revision, sources, inputs = handoff_pins(raw, manifest_sha256, batch_id=batch_id)
    for name, data in (
        ("shortened-tail.draft.witness", witness), ("shortened-tail.draft.public", draft), ("plonk_vk.bin", release_key),
    ):
        actual = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if actual != inputs[name]:
            raise ValueError(f"Contributed input differs from its handoff pin: {name}")
    check_git_source(checkout, revision, sources, snapshot_revision=snapshot_revision)
    report = {
        "manifest_sha256": manifest_sha256, "source_revision": revision, "source_files_checked": len(sources),
    }
    if snapshot_revision is not None:
        report["snapshot_revision"] = snapshot_revision
    return report, sources


def require_go_configurations(roles, allow_partial, label):
    supplied = set(roles)
    expected = GO_CONFIGURATIONS.keys()
    if len(supplied) != len(roles):
        raise ValueError(f"Repeated Go configuration in {label}")
    if supplied == expected or (allow_partial and supplied and supplied < expected):
        return
    if allow_partial:
        raise ValueError(f"Expected at least one known Go configuration in {label}")
    raise ValueError(f"Expected {label} for both Go configurations")


def check_runner_go_reports(result, reports, source_directory, *, handoff_sources=None, allow_partial=False):
    """Check the runner's reported Go exits and their binding to the contributed files."""
    require_go_configurations(reports.keys(), allow_partial, "runner reports")
    platform = result.get("runner_setup", {}).get("platform")
    if platform not in RUNNER_ARCHITECTURES:
        raise ValueError("Runner Go reports require a checked Linux setup capture")
    target = {"GOOS": "linux", "GOARCH": RUNNER_ARCHITECTURES[platform]}
    if handoff_sources is None:
        sources = source_pins(source_directory)
        builder_sha256 = hashlib.sha256((source_directory / "go_build.py").read_bytes()).hexdigest()
    else:
        sources = {name: handoff_sources[name]["sha256"] for name in GO_SOURCES}
        builder_sha256 = handoff_sources["go_build.py"]["sha256"]
    public_sha, proof_sha = result["public_values"]["sha256"], result["proof"]["sha256"]
    checked = {}
    for role, modfile in GO_CONFIGURATIONS.items():
        if role not in reports:
            continue
        capture, build_stderr, verification_stdout = reports[role]
        build, verification = capture["build"], capture["verification"]
        build_output = checked_command_output(build, "stderr", build_stderr)
        verification_output = checked_command_output(verification, "stdout", verification_stdout)
        binary = _report_pin(build["stdout"])
        if binary["bytes"] > MAX_BINARY_BYTES:
            raise ValueError("Reported Go verifier exceeds the executable size cap")
        record = build_metadata_from_log(role, build_stderr)
        verify_build_record(record, modfile, binary, sources, target=target)
        if record.get("builder_sha256") != builder_sha256:
            raise ValueError("Reported Go build differs from the pinned builder")
        if (not proof_stdout_matches(verification_stdout, "prepared version 2 batch proof", public_sha, proof_sha,
                                     verifier_sha=binary["sha256"])
                or sum(line.startswith(b"--- PASS: TestPreparedValidityProof (")
                       for line in verification_stdout.splitlines()) != 1
                or not verification_stdout.rstrip().endswith(b"\nPASS")):
            raise ValueError(f"Runner output does not confirm the prepared proof for {role}")
        checked[role] = {
            "modfile": modfile, "go_version": record["build_info"]["GoVersion"], "target": target,
            "binary": binary, "build_stderr": build_output, "verification_stdout": verification_output,
            "reported_exit": verification["actual_exit"],
        }
    return checked


def go_benchmark_samples(stdout, fingerprint, target, *, package=MODULE, name=PREPARED_BENCHMARK,
                         fingerprint_prefix=BENCHMARK_FINGERPRINT_PREFIX):
    lines = stdout.rstrip().splitlines()
    if not lines or lines[-1] != b"PASS":
        raise ValueError("Runner benchmark did not pass")
    for header, setting in ((b"goos:", "GOOS"), (b"goarch:", "GOARCH")):
        reported = [line for line in lines if line.startswith(header)]
        if reported != [header + b" " + target[setting].encode("ascii")]:
            raise ValueError("Runner benchmark platform differs from the checked verifier build")
    if [line for line in lines if line.startswith(b"pkg:")] != [b"pkg: " + package.encode("ascii")]:
        raise ValueError("Runner benchmark package differs from the checked verifier build")
    cpu_headers = [line for line in lines if line.startswith(b"cpu:")]
    cpu_model_sha256 = None
    if cpu_headers:
        model = cpu_headers[0].removeprefix(b"cpu: ")
        if (len(cpu_headers) != 1 or not cpu_headers[0].startswith(b"cpu: ")
                or not model.strip() or len(model) > 256
                or any(byte < 32 or byte == 127 for byte in model)):
            raise ValueError("Invalid runner benchmark CPU model header")
        cpu_model_sha256 = hashlib.sha256(model).hexdigest()

    samples = []
    waiting = None
    # Go prints integer counters and uses at most seven decimal places for ns/op.
    pattern = re.compile(
        re.escape(name) + rb"\s+([0-9]{1,19})\s+([0-9]{1,19}(?:\.[0-9]{1,7})?)\s+ns/op"
        rb"\s+([0-9]{1,19})\s+B/op\s+([0-9]{1,19})\s+allocs/op"
    )
    benchmark_output_header = b"--- BENCH: " + name
    for index, line in enumerate(lines):
        if line.startswith(b"Benchmark") and line != name:
            if waiting is not None:
                raise ValueError("Expected a benchmark fingerprint for the preceding sample")
            match = pattern.fullmatch(line.rstrip())
            if match is None or int(match[1]) == 0 or Decimal(match[2].decode("ascii")) <= 0:
                raise ValueError("Unexpected runner benchmark sample")
            waiting = {
                "iterations": int(match[1]), "ns_per_op": match[2].decode("ascii"),
                "bytes_per_op": int(match[3]), "allocations_per_op": int(match[4]),
            }
        elif fingerprint_prefix in line:
            if waiting is None or line.strip().split(b": ", 1)[-1] != fingerprint:
                raise ValueError("Runner benchmark fingerprint differs from the checked proof and verifier")
            if lines[index - 1] != benchmark_output_header:
                raise ValueError("Expected the Go benchmark output header before the sample fingerprint")
            samples.append(waiting)
            waiting = None
    if waiting is not None:
        raise ValueError("Expected a benchmark fingerprint for the final sample")
    if len(samples) != 5:
        raise ValueError("Expected five benchmark samples for each Go configuration")
    return samples, cpu_model_sha256


def go_benchmark_statistics(samples):
    times = [Decimal(sample["ns_per_op"]) for sample in samples]
    return {
        "median_ns_per_op": format(median(times), "f"),
        "min_ns_per_op": format(min(times), "f"),
        "max_ns_per_op": format(max(times), "f"),
        "median_bytes_per_op": median(s["bytes_per_op"] for s in samples),
        "median_allocations_per_op": median(s["allocations_per_op"] for s in samples),
    }


def prepared_benchmark_fingerprint(public_sha, proof_sha, binary_sha):
    return BENCHMARK_FINGERPRINT_PREFIX + (
        f"{public_sha} and proof SHA-256 {proof_sha} using verifier SHA-256 {binary_sha}"
    ).encode("ascii")


def check_runner_go_benchmarks(result, records, logs, *, allow_partial=False):
    """Bind each reported sample to its previously checked Go verification capture."""
    require_go_configurations(logs.keys(), allow_partial, "benchmark reports")
    verified = result.get("runner_go_reports", {})
    if not logs.keys() <= verified.keys() or (not allow_partial and verified.keys() != GO_CONFIGURATIONS.keys()):
        raise ValueError("Benchmark reports require checked Go verification for each supplied configuration")
    if records.keys() != logs.keys():
        raise ValueError("Benchmark command records differ from the supplied logs")
    public_sha, proof_sha = result["public_values"]["sha256"], result["proof"]["sha256"]
    checked = {}
    for role, modfile in GO_CONFIGURATIONS.items():
        if role not in logs:
            continue
        verification = verified[role]
        if verification["modfile"] != modfile:
            raise ValueError("Benchmark role differs from the checked Go configuration")
        command, stdout = records[role], logs[role]
        flags = command.get("flags")
        if (not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags)
                or sorted(flags) != sorted(PREPARED_BENCHMARK_FLAGS)):
            raise ValueError("Runner benchmark flags differ from the comparison profile")
        output = checked_command_output(command, "stdout", stdout)
        binary = verification["binary"]
        fingerprint = prepared_benchmark_fingerprint(public_sha, proof_sha, binary["sha256"])
        samples, cpu_model_sha256 = go_benchmark_samples(stdout, fingerprint, verification["target"])
        checked[role] = {
            "modfile": modfile, "go_version": verification["go_version"], "target": verification["target"],
            "cpu_model_sha256": cpu_model_sha256,
            "binary": binary, "benchmark_stdout": output, "reported_exit": command["actual_exit"],
            "samples": samples, **go_benchmark_statistics(samples),
        }
    return checked


def reported_benchmark_cpu_models(checked):
    models = {report["cpu_model_sha256"] for report in checked.values()}
    if None in models:
        return "NOT_REPORTED"
    return "MATCH" if len(models) == 1 else "DIFFERENT"


def check_runner_circuit_install(raw):
    """Check the shape and release pins of the supplied circuit-install report."""
    report = json.loads(raw)
    if report.get("status") != "RELEASE_INSTALL_MATCH" or report.get("release") != RELEASE_ARCHIVE:
        raise ValueError("Expected a circuit-install report for the pinned SP1 release")
    archive = _report_pin(report["archive"])
    if archive["bytes"] != RELEASE_ARCHIVE["bytes"]:
        raise ValueError("Reported circuit archive size differs from the pinned release")
    if report["members"].keys() != REQUIRED:
        raise ValueError("Expected every reported PLONK circuit file")
    members = {name: _report_pin(entry) for name, entry in report["members"].items()}
    if members["plonk_vk.bin"] != {"bytes": KEY_BYTES, "sha256": KEY_SHA256}:
        raise ValueError("Reported circuit verification key differs from the pinned release")
    limit = report.get("decoded_tar_limit")
    if type(limit) is not int or not sum(member["bytes"] for member in members.values()) < limit < (1 << 64):
        raise ValueError("Invalid reported circuit decode limit")
    return {"status": "RUNNER_REPORTED", "archive": archive, "report": {
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
    }}


def check_runner_producer(result, circuit_install, raw, build_stderr, stdout, *, handoff_sources=None):
    """Check a contributed producer record and its reported Linux build and run captures."""
    platform = result.get("runner_setup", {}).get("platform")
    if platform not in RUNNER_ARCHITECTURES:
        raise ValueError("Runner prover evidence requires a checked Linux setup capture")
    target = {"GOOS": "linux", "GOARCH": RUNNER_ARCHITECTURES[platform]}
    producer = json.loads(raw)
    if (producer.get("scope") != result["scope"] or producer.get("batch") != result["range"]["name"]
            or producer.get("program_vkey") != result["program_vkey"]
            or producer.get("inputs") != result["prepared_input_pins"]
            or producer.get("proof") != result["proof"] or producer.get("public_values") != result["public_values"]):
        raise ValueError("Reported producer output differs from the independently prepared fixture")
    if _report_pin(producer["archive"]) != circuit_install["archive"]:
        raise ValueError("Reported producer circuit archive differs from the checked installation report")
    binary = _report_pin(producer["producer_binary"])
    build_output = {"bytes": len(build_stderr), "sha256": hashlib.sha256(build_stderr).hexdigest()}
    if _report_pin(producer["producer_build_metadata"]) != build_output:
        raise ValueError("Prover build metadata differs from the runner record")
    build = build_metadata_from_log("prover", build_stderr)
    example_digest = None if handoff_sources is None else handoff_sources["zeno_shortened_batch.rs"]["sha256"]
    verify_prover_build_record(build, binary, target=target, example_digest=example_digest)

    command = producer["producer"]
    output = checked_command_output(command, "stdout", stdout, "SP1 prover")
    if not proof_stdout_matches(stdout, "shortened batch proof", result["public_values"]["sha256"], result["proof"]["sha256"]):
        raise ValueError("Runner stdout does not confirm the prepared claim and proof")
    return {
        "status": "RUNNER_REPORTED", "target": target, "go_version": build["go_version"],
        "rustc": {field: build["rustc"][field] for field in ("release", "host")},
        "binary": binary, "build_stderr": build_output, "stdout": output,
        "reported_exit": command["actual_exit"],
        "record": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
    }


def check_runner_resources(result, circuit_install, raw):
    """Bind reported resource measurements to the already checked runner captures."""
    report = json.loads(raw)
    if (not isinstance(report, dict) or report.keys() != {"schema", "bindings", "measurements"}
            or report["schema"] not in (RUNNER_RESOURCE_SCHEMA, RUNNER_PRODUCER_RESOURCE_SCHEMA)):
        raise ValueError("Unsupported runner resource report format")

    setup = result.get("runner_setup")
    go = result.get("runner_go_reports", {})
    if setup is None or go.keys() != GO_CONFIGURATIONS.keys():
        raise ValueError("Resource measurements require the setup capture and both Go verification reports")
    bindings = {
        "platform": setup["platform"],
        "setup_stdout_sha256": setup["stdout"]["sha256"],
        "circuit_archive_sha256": circuit_install["archive"]["sha256"],
        "circuit_install_report_sha256": circuit_install["report"]["sha256"],
        "guest_elf_sha256": result["guest_elf_sha256"],
        "program_vkey": result["program_vkey"],
        "proof_sha256": result["proof"]["sha256"],
        "public_values_sha256": result["public_values"]["sha256"],
        "go_verification_stdout_sha256": {role: report["verification_stdout"]["sha256"] for role, report in go.items()},
    }
    producer_binding = {}
    if report["schema"] == RUNNER_PRODUCER_RESOURCE_SCHEMA:
        producer = result.get("runner_prover")
        if producer is None:
            raise ValueError("Version 2 resource measurements require checked SP1 prover captures")
        producer_binding["prover_record_sha256"] = producer["record"]["sha256"]
        bindings.update(producer_binding)
    if report["bindings"] != bindings:
        raise ValueError("Resource report differs from the checked run bindings")
    measurements = report["measurements"]
    amounts = ("elapsed_ms", "peak_memory_bytes", "peak_disk_bytes")
    if (measurements.keys() != {*amounts, "memory_metric", "disk_metric"}
            or any(type(measurements[name]) is not int or not 0 < measurements[name] < (1 << 64) for name in amounts)
            or measurements["memory_metric"] not in ("max_process_rss", "cgroup_peak")
            or measurements["disk_metric"] not in ("workdir_logical", "workdir_allocated")):
        raise ValueError("Invalid runner resource measurements")
    return {
        "status": "RUNNER_REPORTED", "measurements": measurements,
        "report": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}, **producer_binding,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("draft_witness")
    parser.add_argument("draft_public")
    parser.add_argument("setup_receipt")
    parser.add_argument("wrapped_proof")
    parser.add_argument("prover_public")
    parser.add_argument("release_key")
    parser.add_argument("--proof-sha256", required=True)
    parser.add_argument("--public-sha256", required=True)
    parser.add_argument("--setup-stdout", help="match the runner's captured setup output to its setup receipt")
    parser.add_argument("--setup-cli-archive", help="match the reported setup executable to its pinned release archive")
    parser.add_argument("--runner-handoff", nargs=3, metavar=("MANIFEST", "SHA256", "SOURCE_CHECKOUT"),
                        help="match the original shortened-tail handoff inputs and pinned Git source")
    parser.add_argument("--snapshot-revision", help="verify the runner source snapshots at this full companion commit")
    parser.add_argument("--go-report", action="append", nargs=4, default=[],
                        metavar=("ROLE", "RECORD", "BUILD_STDERR", "TEST_STDOUT"),
                        help="check a reported Go build and verification capture for each configuration")
    parser.add_argument("--go-command-records", action="append", nargs=5, default=[],
                        metavar=("ROLE", "BUILD_RECORD", "BUILD_STDERR", "TEST_RECORD", "TEST_STDOUT"),
                        help="check separate build and verification command records and their original logs")
    parser.add_argument("--go-benchmark-stdout", action="append", nargs=2, default=[], metavar=("ROLE", "BENCH_STDOUT"),
                        help="check a separate benchmark capture and its command record in each Go report")
    parser.add_argument("--go-benchmark-command", action="append", nargs=3, default=[],
                        metavar=("ROLE", "BENCH_RECORD", "BENCH_STDOUT"),
                        help="check a separate benchmark command record and its original stdout")
    parser.add_argument("--partial-go-results", action="store_true",
                        help="check the available Go reports and list configurations with missing captures")
    parser.add_argument("--runner-circuit-install", help="check the runner's reported circuit installation")
    parser.add_argument("--runner-prover", nargs=3, metavar=("RECORD", "BUILD_STDERR", "PROVER_STDOUT"),
                        help="check the reported SP1 producer and its build and run captures")
    parser.add_argument("--runner-resources", help="bind reported elapsed time and peaks to the runner captures")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--batch-id", choices=TAIL_SCOPES, help="select the original shortened-tail batch (default: 1)")
    selection.add_argument("--checkpoint-batch", choices=CHECKPOINT_REPLAY_FIXTURES)
    args = parser.parse_args()
    if args.setup_cli_archive is not None and args.setup_stdout is None:
        parser.error("--setup-cli-archive requires --setup-stdout")
    if args.snapshot_revision is not None and not args.runner_handoff:
        parser.error("--snapshot-revision requires --runner-handoff")
    if args.runner_handoff and args.checkpoint_batch not in (None, BATCH):
        parser.error("--runner-handoff requires a shortened-tail fixture")
    go_roles = [role for role, *_ in args.go_report + args.go_command_records]
    if args.partial_go_results and not go_roles:
        parser.error("--partial-go-results requires --go-report or --go-command-records")
    batch = args.checkpoint_batch or BATCH
    batch_id = args.batch_id or "1"
    scope = TAIL_SCOPES[batch_id] if args.checkpoint_batch is None else "SYNTHETIC_CHECKPOINT_POLICY"
    try:
        fixture = FIXTURES_BY_SCOPE[scope][batch]
        witness = read_regular(args.draft_witness, fixture["witness_bytes"], exact=True)
        draft = read_regular(args.draft_public, FIXTURE_CLAIM_BYTES, exact=True)
        release_key = read_regular(args.release_key, KEY_BYTES, exact=True)
        handoff_report, handoff_sources = None, None
        if args.runner_handoff:
            manifest, manifest_sha256, checkout = args.runner_handoff
            handoff_report, handoff_sources = check_runner_handoff(
                read_regular(manifest, MAX_MANIFEST_BYTES), manifest_sha256, checkout, batch_id,
                witness=witness, draft=draft, release_key=release_key, snapshot_revision=args.snapshot_revision,
            )
        setup_stdout = read_regular(args.setup_stdout, SETUP_LOG_BYTES) if args.setup_stdout is not None else None
        result = check_contributed_fixture(
            json.loads(read_regular(args.setup_receipt, MAX_SETUP_RECEIPT_BYTES)), witness, draft,
            read_regular(args.prover_public, FIXTURE_CLAIM_BYTES, exact=True),
            read_regular(args.wrapped_proof, WRAPPED_PROOF_BYTES, exact=True),
            release_key,
            proof_sha256=args.proof_sha256, public_sha256=args.public_sha256, scope=scope, batch=batch,
            setup_stdout=setup_stdout, setup_cli_archive=args.setup_cli_archive,
            include_prepared_pins=args.runner_prover is not None,
        )
        if handoff_report is not None:
            result["runner_handoff"] = handoff_report
        if go_roles:
            require_go_configurations(go_roles, args.partial_go_results, "runner reports")
            reports = {role: (json.loads(read_regular(record, MAX_SETUP_RECEIPT_BYTES)),
                              read_regular(build_log, LOG_BYTES), read_regular(test_log, LOG_BYTES))
                       for role, record, build_log, test_log in args.go_report}
            for role, build_record, build_log, test_record, test_log in args.go_command_records:
                report = {
                    "build": json.loads(read_regular(build_record, MAX_SETUP_RECEIPT_BYTES)),
                    "verification": json.loads(read_regular(test_record, MAX_SETUP_RECEIPT_BYTES)),
                }
                reports[role] = (report, read_regular(build_log, LOG_BYTES), read_regular(test_log, LOG_BYTES))
            result["runner_go_reports"] = check_runner_go_reports(
                result, reports, Path(__file__).resolve().parent, handoff_sources=handoff_sources,
                allow_partial=args.partial_go_results,
            )
        benchmark_captures = [(role, None, log) for role, log in args.go_benchmark_stdout] + args.go_benchmark_command
        if benchmark_captures:
            if not go_roles:
                raise ValueError("Benchmark captures require checked Go verification reports")
            benchmark_roles = [role for role, _, _ in benchmark_captures]
            require_go_configurations(benchmark_roles, args.partial_go_results, "benchmark reports")
            if not set(benchmark_roles) <= reports.keys():
                raise ValueError("Benchmark reports require checked Go verification for each supplied configuration")
            logs = {role: read_regular(log, LOG_BYTES) for role, _, log in benchmark_captures}
            commands = {
                role: (reports[role][0].get("benchmark") if record is None
                       else json.loads(read_regular(record, MAX_SETUP_RECEIPT_BYTES)))
                for role, record, _ in benchmark_captures
            }
            if any(command is None for command in commands.values()):
                raise ValueError("Supply the benchmark command record with --go-benchmark-command")
            benchmarks = check_runner_go_benchmarks(result, commands, logs, allow_partial=args.partial_go_results)
            result["runner_go_benchmarks"] = benchmarks
            if benchmarks.keys() == GO_CONFIGURATIONS.keys():
                result["runner_go_benchmark_cpu_models"] = reported_benchmark_cpu_models(benchmarks)
        if args.partial_go_results:
            result["runner_go_results"] = {
                "verification_reports_missing": sorted(GO_CONFIGURATIONS.keys() - result["runner_go_reports"].keys()),
                "benchmark_reports_missing": sorted(GO_CONFIGURATIONS.keys() - result.get("runner_go_benchmarks", {}).keys()),
            }
        if args.runner_circuit_install:
            result["runner_circuit_install"] = check_runner_circuit_install(
                read_regular(args.runner_circuit_install, MAX_RUNNER_RESOURCE_BYTES),
            )
        if args.runner_prover:
            if not args.runner_circuit_install:
                raise ValueError("Runner prover evidence requires a runner circuit-install report")
            record, build_log, stdout = args.runner_prover
            result["runner_prover"] = check_runner_producer(
                result, result["runner_circuit_install"], read_regular(record, MAX_SETUP_RECEIPT_BYTES),
                read_regular(build_log, LOG_BYTES), read_regular(stdout, LOG_BYTES), handoff_sources=handoff_sources,
            )
        if args.runner_resources:
            if not args.runner_circuit_install:
                raise ValueError("Resource measurements require a runner circuit-install report")
            result["runner_resources"] = check_runner_resources(
                result, result["runner_circuit_install"], read_regular(args.runner_resources, MAX_RUNNER_RESOURCE_BYTES),
            )
    except OSError as error:
        raise SystemExit(f"Contributed input read failed: {error.strerror}") from None
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise SystemExit(f"Contributed input check failed: {error}") from None
    print(json.dumps(result))


if __name__ == "__main__":
    main()
