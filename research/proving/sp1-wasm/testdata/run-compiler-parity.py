"""Run compiler-stage parity against the pinned Phase 1 vector corpus and SDK."""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


EXECUTOR_REF = "a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f"
SDK_REF = "3a28ff61a2c25a37c08a327a2aedfab47e4101d0"
CORPUS_SHA256 = "81d73132371fe1bcfec57bb5cdbbf80deb2d252df52c2ddbcb7370b3f9c0d860"
MODULE = "plugins/wasm/internal/module"
GAS_TABLE = f"{MODULE}/wasm-gas-table-v1.json"
ENGINE = "plugins/wasm/internal/engine/compile.go"
CORPUS = "plugins/wasm/testdata/execution-conformance-v1.json"
WAZERO = "github.com/tetratelabs/wazero v1.8.2"
SDK_CASES = {
    "examples/vault/artifacts/vault": (
        16114, "c3e638fceb44efad3569cff5233fae76c65f779556a4338d9a70fbd1cc6bd0f5",
    ),
    "examples/vault/artifacts/vault-testhook": (
        16633, "8c38318404eb9f71fdfd81c0b6e5cbaec8ba99c7d1c0366c9beab0327dc00c93",
    ),
    "examples/counter/artifacts/counter": (
        7344, "497f9525a74e1096ee5cb59149aedcf01b7fe5705d02478dd65886ae59e7e272",
    ),
    "examples/counter/artifacts/counter-v2": (
        7945, "06a1a93f2b4b1fea57b34b3f2e5e90831d9c961d27ee0b6e4c584410aca5c3c4",
    ),
    "tests/vault-shape/artifacts/vault-shape": (
        17821, "198313bb912847f41c08cd0793f1c201da131ab642367093202d093ad99c6f01",
    ),
}


def blob(repo, ref, path):
    return subprocess.check_output(["git", "-C", str(repo), "show", f"{ref}:{path}"])


def sha3(data):
    return hashlib.sha3_256(data).hexdigest()


def stage_oracle(executor, stage):
    listing = subprocess.check_output(
        ["git", "-C", str(executor), "ls-tree", "-r", "--name-only", EXECUTOR_REF, MODULE],
        text=True,
    )
    paths = [path for path in listing.splitlines() if path.endswith(".go") and not path.endswith("_test.go")]
    for path in [*paths, GAS_TABLE, ENGINE]:
        dest = stage / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob(executor, EXECUTOR_REF, path))
    go_sum = blob(executor, EXECUTOR_REF, "go.sum").decode().splitlines()
    pins = [line for line in go_sum if line.startswith((f"{WAZERO} ", f"{WAZERO}/go.mod "))]
    if len(pins) != 2:
        raise ValueError("missing checksums for pinned Wazero module")
    (stage / "go.sum").write_text("\n".join(pins) + "\n", encoding="ascii")
    (stage / "go.mod").write_text(
        f"module github.com/Zeno-L2/zeno-executor\n\ngo 1.23\n\nrequire {WAZERO}\n",
        encoding="ascii",
    )
    main = stage / "plugins/wasm/compiler-oracle/main.go"
    main.parent.mkdir()
    main.write_bytes(Path(__file__).with_name("executor-compiler-oracle.go").read_bytes())


def stage_cases(executor, sdk, directory):
    raw = blob(executor, EXECUTOR_REF, CORPUS)
    if hashlib.sha256(raw).hexdigest() != CORPUS_SHA256:
        raise ValueError("unexpected Phase 1 corpus digest")
    vectors = json.loads(raw)["vectors"]
    if len(vectors) != 226 or len({vector["id"] for vector in vectors}) != 226:
        raise ValueError("unexpected Phase 1 corpus inventory")

    cases = {}
    without_source = []
    for vector in vectors:
        ident = vector["id"]
        if not re.fullmatch(r"[A-Z0-9-]+", ident):
            raise ValueError(f"invalid corpus case name: {ident!r}")
        source = vector.get("module_wasm_hex")
        if not source:
            without_source.append(ident)
            continue
        wasm = bytes.fromhex(source)
        if sha3(wasm) != vector["code_hash"]:
            raise ValueError(f"source hash mismatch: {ident}")
        name = f"conformance-{ident}"
        cases[name] = (None, vector.get("instrumented_code_hash"))
        (directory / f"{name}.wasm").write_bytes(wasm)

    for path, expected in SDK_CASES.items():
        wasm = blob(sdk, SDK_REF, path + ".wasm")
        metadata = json.loads(blob(sdk, SDK_REF, path + ".hashes.json"))
        if sha3(wasm) != metadata["code_hash"]:
            raise ValueError(f"SDK source hash mismatch: {path}")
        name = f"sdk-{Path(path).name}"
        cases[name] = expected
        (directory / f"{name}.wasm").write_bytes(wasm)
    return cases, without_source


def generate_manifest(stage, fixtures, cases):
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOENV="off", CGO_ENABLED="0")
    lines = subprocess.check_output(
        ["go", "run", "-mod=readonly", "./plugins/wasm/compiler-oracle", str(fixtures)],
        cwd=stage, env=env, text=True,
    ).splitlines()
    rows = [line.split("\t") for line in lines]
    if len(rows) != len(cases) or {row[0] for row in rows} != cases.keys():
        raise ValueError("Go oracle returned a different case inventory")
    accepted = rejected = 0
    with (fixtures / "manifest.tsv").open("x", encoding="ascii") as manifest:
        for name, outcome in rows:
            size, digest = cases[name]
            if outcome == "accepted":
                compiled = (fixtures / f"{name}.go.wasm").read_bytes()
                actual = sha3(compiled)
                if (size is not None and len(compiled) != size) or (digest is not None and actual != digest):
                    raise ValueError(f"Go result differs from pinned artifact: {name}")
                accepted += 1
                manifest.write(f"{name}\t{actual}\n")
            elif outcome == "rejected" and digest is None:
                rejected += 1
                manifest.write(f"{name}\trejected\n")
            else:
                raise ValueError(f"unexpected Go outcome: {name}")
    return accepted, rejected


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("executor_checkout", type=Path)
    ap.add_argument("sdk_checkout", type=Path)
    ap.add_argument("new_work_directory", type=Path)
    args = ap.parse_args()
    work = args.new_work_directory.resolve()
    work.mkdir(mode=0o700)
    stage = work / "oracle"
    fixtures = work / "fixtures"
    fixtures.mkdir()
    stage_oracle(args.executor_checkout.resolve(), stage)
    cases, without_source = stage_cases(args.executor_checkout.resolve(), args.sdk_checkout.resolve(), fixtures)
    accepted, rejected = generate_manifest(stage, fixtures, cases)
    subprocess.run(
        ["cargo", "test", "--locked", "--lib", "-p", "zeno-phase1-wasm",
         "--features", "native-instrumentor", "instrument::tests::matches_go_instrumentation_bytes",
         "--", "--exact", "--ignored", "--nocapture"],
        cwd=Path(__file__).resolve().parents[1],
        env=dict(os.environ, ZENO_EXECUTOR_GAS_TABLE=str(stage / GAS_TABLE),
                 ZENO_INSTRUMENT_PARITY=str(fixtures)),
        check=True,
    )
    report = {
        "corpus_vectors": 226,
        "compiler_inputs_from_corpus": 226 - len(without_source),
        "vectors_without_module_bytes": without_source,
        "sdk_contracts": len(SDK_CASES),
        "byte_identical_outputs": accepted,
        "matching_rejections": rejected,
        "executor": EXECUTOR_REF,
        "sdk": SDK_REF,
        "corpus_sha256": CORPUS_SHA256,
    }
    (work / "coverage.json").write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
    print("COMPILER_PARITY_COVERAGE " + json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
