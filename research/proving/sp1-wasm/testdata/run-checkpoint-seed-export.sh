#!/usr/bin/env bash
set -euo pipefail

experiments="$GITHUB_WORKSPACE/experiments"
node="$GITHUB_WORKSPACE/node-reference"
executor="$GITHUB_WORKSPACE/executor-reference"
testdata="$experiments/research/proving/sp1-wasm/testdata"
source="$testdata/checkpoint-tail-seed-export"
claim="$experiments/research/proving/settlement-claim"
test "$(git -C "$node" rev-parse HEAD^{tree})" = f89d645c7f5be85dfe10dc7a510d80df7965d22f
test "$(git -C "$executor" rev-parse HEAD^{tree})" = 00323994f2165d6dc81da300eabe311ddb30cf43
test "$(git -C "$experiments" rev-parse HEAD)" = "$GITHUB_SHA"

work="$(mktemp -d "$RUNNER_TEMP/checkpoint-seed-export.XXXXXX")"
mkdir "$work/claim" "$work/seeds" "$work/executor"
git -C "$executor" archive HEAD | tar -x -C "$work/executor"
cp "$claim"/{go.mod,go.sum,claim.go,prefix.go} "$work/claim/"
cp "$source/witness.go" "$work/claim/"
for test_source in "$source"/*_test.go; do
  target="$work/executor/plugins/wasm/seed_export_$(basename "$test_source")"
  test ! -e "$target"
  cp "$test_source" "$target"
done

go version
printf 'SEED_GO_BINARY_SHA256 %s\n' "$(sha256sum "$(command -v go)" | cut -d' ' -f1)"
export ZENO_SP1_REPLAY_FIXTURES="$work/seeds"
module=github.com/edgepillar/zeno-phase2-experiments/research/proving/settlement-claim
cd "$work/executor"
go mod edit "-replace=github.com/zenon-network/go-zenon=$node" \
  "-require=$module@v0.0.0" "-replace=$module=$work/claim"
go list -mod=mod -deps -test ./plugins/wasm >/dev/null
go test -mod=readonly -trimpath -buildvcs=false -count=1 -p 1 -json \
  -run '^TestCheckpointTailNativeSeedBundle$' ./plugins/wasm | head -c 196609 | tee "$work/test.jsonl"

python3 -B - "$testdata/checkpoint-tail-native-export-lock.json" "$work" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

lock, work = map(Path, sys.argv[1:])
expected = json.loads(lock.read_bytes())["expected_seeds"]
log = (work / "test.jsonl").read_bytes()
assert 0 < len(log) <= 192 << 10
events = [json.loads(line) for line in log.splitlines()]
passes = [row["Test"] for row in events if row["Action"] == "pass" and "Test" in row]
assert passes == ["TestCheckpointTailNativeSeedBundle"]
assert not any(row["Action"] in {"skip", "fail"} for row in events)

actual = {}
for name, want in sorted(expected.items()):
    path = work / "seeds" / name
    assert path.is_file() and not path.is_symlink() and path.stat().st_size == want["bytes"]
    data = path.read_bytes()
    actual[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
assert actual == expected
print("SEED_EXPORT_RESULT " + json.dumps({
    "status": "MATCH", "outputs": actual,
    "test_events": {"pass": len(passes), "fail": 0, "skip": 0},
    "test_stdout_sha256": hashlib.sha256(log).hexdigest(),
    "executor_go_sum_sha256": hashlib.sha256((work / "executor" / "go.sum").read_bytes()).hexdigest(),
}, sort_keys=True))
PY

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'seeds=%s\n' "$work/seeds" >> "$GITHUB_OUTPUT"
fi
