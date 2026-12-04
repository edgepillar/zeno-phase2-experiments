#!/usr/bin/env bash
set -euo pipefail

experiments="$GITHUB_WORKSPACE/experiments"
node="$GITHUB_WORKSPACE/node-reference"
executor="$GITHUB_WORKSPACE/executor-reference"
fixture=plugins/wasm/testdata/execution-conformance-v1.json
test "$(git -C "$experiments" rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git -C "$node" rev-parse HEAD)" = 2835c436b197fece5c76adf4ba8dc1decca2e3ea
test "$(git -C "$executor" rev-parse HEAD)" = a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f
test "$(go env GOOS)/$(go env GOARCH)" = linux/arm64
free="$(df --output=avail -B1 "$RUNNER_TEMP" | tail -n 1)"
test "$free" -ge 21474836480
printf '%s  %s\n' 81d73132371fe1bcfec57bb5cdbbf80deb2d252df52c2ddbcb7370b3f9c0d860 \
  "$executor/$fixture" | sha256sum --check

work="$(mktemp -d "$RUNNER_TEMP/successful-transitions.XXXXXX")"
mkdir -m 700 "$work/executor" "$work/output" "$work/go-tmp" "$work/go-cache"
git -C "$executor" archive HEAD | tar -x -C "$work/executor"
source="$experiments/research/proving/sp1-plonk/testdata/go-successful-transition-test.go"
test -z "$(gofmt -l "$source")"
cp "$source" "$work/executor/plugins/wasm/successful_transition_export_test.go"

export TMPDIR="$work/go-tmp" GOCACHE="$work/go-cache"
export ZENO_TRANSITION_OUTPUT="$work/output"
cd "$work/executor"
go mod edit "-replace=github.com/zenon-network/go-zenon=$node"
go list -mod=mod -deps -test ./plugins/wasm >/dev/null
go test -mod=readonly -trimpath -buildvcs=false -count=1 -p 1 -json \
  -run '^TestExportPhase1TransitionOutcomes$' ./plugins/wasm |
  head -c 262145 | tee "$work/test.jsonl"

python3 -B - "$fixture" "$work" <<'PY'
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

fixture, work = map(Path, sys.argv[1:])
data = json.loads(fixture.read_text())
assert len(data["vectors"]) == 226
statuses = {"SUCCESS", "REVERT", "OUT_OF_GAS", "STORAGE_QUOTA_EXCEEDED"}
wanted = [v for v in data["vectors"]
          if v["shape"] == "call" and v["status"] in statuses and v["id"] != "CV-ABORT-2"]
counts = Counter(v["status"] for v in wanted)
assert counts == {"SUCCESS": 52, "REVERT": 7, "OUT_OF_GAS": 12, "STORAGE_QUOTA_EXCEEDED": 3}
assert len(wanted) == 74 and all(v["input_kind"] in (0, 1) for v in wanted)
expected = [v["id"] for v in wanted]
raw = (work / "test.jsonl").read_bytes()
assert 0 < len(raw) <= 256 << 10
rows = [json.loads(line) for line in raw.splitlines()]
assert not any(row["Action"] in {"fail", "skip"} for row in rows)
test = "TestExportPhase1TransitionOutcomes"
passes = [row["Test"] for row in rows if row["Action"] == "pass" and "Test" in row]
assert passes == [f"{test}/{case}" for case in expected] + [test]
output = work / "output"
manifest = []
for v in wanted:
    name = v["id"].lower()
    assert re.fullmatch(r"[a-z0-9-]+", name)
    files = []
    for extension in ("witness", "public"):
        path = output / f"{name}.{extension}"
        assert path.is_file() and not path.is_symlink()
        assert 0 < path.stat().st_size <= 1 << 20
        files.append(path.read_bytes())
    witness, public = files
    manifest.append((name, str(len(witness)), hashlib.sha256(witness).hexdigest(),
                     str(len(public)), hashlib.sha256(public).hexdigest()))
assert len(list(output.iterdir())) == 2 * len(wanted)
(output / "cases.tsv").write_text("".join("\t".join(row) + "\n" for row in manifest))
print("R2_NATIVE_EXPORT " + json.dumps({
    "vectors": len(data["vectors"]), "cases": len(wanted),
    "outcomes": counts,
    "calls": sum(v["input_kind"] == 0 for v in wanted),
    "deposits": sum(v["input_kind"] == 1 for v in wanted),
    "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(),
    "export_sha256": hashlib.sha256((output / "cases.tsv").read_bytes()).hexdigest(),
    "go_jsonl_sha256": hashlib.sha256(raw).hexdigest(),
    "go_sum_sha256": hashlib.sha256(Path("go.sum").read_bytes()).hexdigest(),
}, sort_keys=True))
PY
printf 'output=%s\n' "$ZENO_TRANSITION_OUTPUT" >> "$GITHUB_OUTPUT"
