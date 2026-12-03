"""Measure a locally verified Zeno proof with the two retained Go builds."""

import hashlib

from check_contributed_tail import (
    PREPARED_BENCHMARK_FLAGS, checked_command_output, go_benchmark_samples,
    go_benchmark_statistics, prepared_benchmark_fingerprint, reported_benchmark_cpu_models,
)
from proof_run import (
    GO_CONFIGURATIONS, LOG_BYTES, check_executables, complete, materialize_captures,
    prepared_go_environment, summarize_proof_verification,
)


def read_benchmark_measurement(task, command, role, report):
    if not complete(command) or not 0 < command["stdout"]["bytes"] <= LOG_BYTES:
        raise ValueError(f"Expected a completed bounded Go benchmark for {role}")
    stream = command["stdout"]
    stdout = task.store.object(stream["sha256"], stream["bytes"]).read_bytes()
    output = checked_command_output(command, "stdout", stdout, label="Go benchmark")
    build = report["go"][role]
    fingerprint = prepared_benchmark_fingerprint(
        report["public_values"]["sha256"], report["proof"]["sha256"], build["binary"]["sha256"],
    )
    target = {"GOOS": build["os"], "GOARCH": build["architecture"]}
    samples, cpu_model = go_benchmark_samples(stdout, fingerprint, target)
    return {
        "modfile": build["modfile"], "go_version": build["go_version"], "target": target,
        "binary": build["binary"], "actual_exit": command["actual_exit"], "stdout": output,
        "cpu_model_sha256": cpu_model, "samples": samples, **go_benchmark_statistics(samples),
    }


def benchmark_verified_proof(task, verification, captures, *, method, prior_benchmarks=None):
    """Use a new managed task to benchmark the exact binaries from local verification."""
    report = summarize_proof_verification(task, verification)
    if captures.keys() != GO_CONFIGURATIONS.keys():
        raise ValueError("Expected both retained Go build captures")
    for role, capture in captures.items():
        entry = verification["go"][role]
        if (not complete(capture) or capture.get("stdout") != entry["binary"]
                or capture.get("stderr") != entry["build_metadata"]):
            raise ValueError(f"Benchmark build differs from the locally verified {role} build")

    prior_benchmarks = {} if prior_benchmarks is None else prior_benchmarks
    if not prior_benchmarks.keys() <= GO_CONFIGURATIONS.keys():
        raise ValueError("Unexpected prior Go benchmark configuration")
    reused = {
        role: read_benchmark_measurement(task, command, role, report)
        for role, command in prior_benchmarks.items()
        if complete(command) and command.get("flags") == PREPARED_BENCHMARK_FLAGS
    }

    public = report["public_values"]
    masked = bytearray.fromhex(public["sha256"])
    masked[0] &= 0x1F
    digest = {"bytes": len(masked), "sha256": hashlib.sha256(masked).hexdigest()}
    if verification["inputs"]["digest"] != digest:
        raise ValueError("Benchmark digest differs from the locally verified claim")
    files = {name: task.store.object(pin["sha256"], pin["bytes"])
             for name, pin in {"public": public, "digest": digest}.items()}
    key = report["wrap_key"]
    release_key = task.store.object(key["sha256"], key["bytes"])
    env = prepared_go_environment(task, verification, files, release_key)
    binaries = materialize_captures(task, captures, GO_CONFIGURATIONS, method, reused=reused)
    executions = check_executables(task, binaries, GO_CONFIGURATIONS)

    measurements = {}
    failed_roles = []
    for role in GO_CONFIGURATIONS:
        name = f"plonk-go-benchmark-{role}.json"
        if role in reused:
            task.record(name, prior_benchmarks[role])
            measurements[role] = {**reused[role], "reused": True}
            continue
        command = task.run(
            [*env, str(executions[role]), *PREPARED_BENCHMARK_FLAGS], timeout=120, stdout_limit=LOG_BYTES,
        )
        command = {**command, "flags": list(PREPARED_BENCHMARK_FLAGS)}
        task.record(name, command)
        exit_code = command.get("actual_exit")
        if (command.get("state") == "COMPLETE" and command.get("output_complete") is True
                and command.get("reason") is None and type(exit_code) is int and exit_code > 0):
            # The command returned normally with a complete capture. The other configuration can still run.
            failed_roles.append(role)
            continue
        measurements[role] = {**read_benchmark_measurement(task, command, role, report), "reused": False}

    if failed_roles:
        raise ValueError(f"Expected a completed bounded Go benchmark for {', '.join(failed_roles)}")
    result = {
        "verification": report, "flags": list(PREPARED_BENCHMARK_FLAGS),
        "cpu_models": reported_benchmark_cpu_models(measurements), "go": measurements,
    }
    task.record("plonk-proof-benchmarks.json", result)
    return result
