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

work="$(mktemp -d "$RUNNER_TEMP/lifecycle-seed-export.XXXXXX")"
mkdir "$work/claim" "$work/seeds" "$work/executor"
git -C "$executor" archive HEAD | tar -x -C "$work/executor"
cp "$claim"/{go.mod,go.sum,claim.go,prefix.go} "$work/claim/"
cp "$source/witness.go" "$work/claim/"
for test_source in "$source"/*_test.go; do
  target="$work/executor/plugins/wasm/seed_export_$(basename "$test_source")"
  test ! -e "$target"
  cp "$test_source" "$target"
done

cp "$experiments/research/proving/sp1-wasm/testdata/executor-lifecycle-parity-test.go" "$work/executor/plugins/wasm/lifecycle_export_test.go"

go version
printf 'SEED_GO_BINARY_SHA256 %s\n' "$(sha256sum "$(command -v go)" | cut -d' ' -f1)"
free="$(df --output=avail -B1 "$RUNNER_TEMP" | tail -n 1)"
test "$free" -ge 21474836480
export ZENO_SP1_REPLAY_FIXTURES="$work/seeds"
module=github.com/edgepillar/zeno-phase2-experiments/research/proving/settlement-claim
cd "$work/executor"
go mod edit "-replace=github.com/zenon-network/go-zenon=$node" \
  "-require=$module@v0.0.0" "-replace=$module=$work/claim"
go list -mod=mod -deps -test ./plugins/wasm >/dev/null
go test -mod=readonly -trimpath -buildvcs=false -count=1 -p 1 -json \
  -run '^TestExportDeploymentLifecycle$' ./plugins/wasm | head -c 196609 | tee "$work/test.jsonl"

python3 -B - "$work" <<'PY'
import hashlib
import json
from pathlib import Path
import struct
import sys

work = Path(sys.argv[1])
raw = (work / "test.jsonl").read_bytes()
assert 0 < len(raw) <= 192 << 10
rows = [json.loads(line) for line in raw.splitlines()]
assert not any(row["Action"] in {"fail", "skip"} for row in rows)
test = "TestExportDeploymentLifecycle"
passes = [row["Test"] for row in rows if row["Action"] == "pass" and "Test" in row]
assert passes == [f"{test}/anchored", f"{test}/consumed", test]

root = work / "seeds"
names = ("lifecycle", "consumed-deployment")
ranges = {"full": (0, 17), "staging": (0, 3), "resume": (3, 17)}
program_key = "00328e6c6e2ee28f00c0d738dea997989698495545ea906cd27d3f192e7bd1e6"
tag = b"zeno:settlement-claim:v1\0"
program_offset = len(tag) + 8 + 32 + 4 + 6 + 8 + 20
range_offset = program_offset + 32 + 32 + 8
hash_offset = range_offset + 4 * 8
sha256 = lambda value: hashlib.sha256(value).hexdigest()
claims, manifest = {}, []

def file(name, extension, maximum):
    path = root / f"{name}.{extension}"
    assert path.is_file() and not path.is_symlink()
    assert 0 < path.stat().st_size <= maximum
    return path.read_bytes()

for version, label in enumerate(names, 1):
    for scope, bounds in ranges.items():
        name = f"{label}-{scope}"
        witness, public, digest = (file(name, "witness", 1 << 20), file(name, "public", 540),
                                   file(name, "digest", 32))
        assert len(public) == 540 and public.startswith(tag)
        actual_digest = bytearray(hashlib.sha256(public).digest())
        actual_digest[0] &= 31
        assert actual_digest == digest
        assert public[program_offset:program_offset + 32].hex() == program_key
        assert int.from_bytes(public[len(tag) + 44:len(tag) + 46], "big") == version
        index, end, first_global, last_global = struct.unpack_from(">QQQQ", public, range_offset)
        assert (index, end) == bounds and (first_global, last_global) == (10 * (index + 1), 10 * end)
        hashes = [public[hash_offset + 32 * i:hash_offset + 32 * (i + 1)].hex() for i in range(9)]
        mode_offset = hash_offset + 9 * 32
        fees = int.from_bytes(public[mode_offset + 1:mode_offset + 33], "big")
        gas, flows = struct.unpack_from(">QI", public, mode_offset + 33)
        assert public[mode_offset] == 0 and flows == 0
        assert (fees, gas) == ((0, 0) if scope == "staging" else (72, 20_000_000))
        claims[name] = {"version": version, "range": bounds, "pre": hashes[2], "post": hashes[3],
                        "input": hashes[4], "receipt": hashes[5], "event": hashes[6], "outbox": hashes[7],
                        "da_hash": hashes[8], "fees": fees, "authorized_gas": gas,
                        "prefix_start": hashes[0], "prefix_end": hashes[1]}
        manifest.append((name, str(len(witness)), sha256(witness), str(len(public)), sha256(public)))
    full, staging, resume = (claims[f"{label}-{scope}"] for scope in ranges)
    assert full["pre"] == staging["pre"] == staging["post"] == resume["pre"]
    assert full["post"] == resume["post"] and full["pre"] != full["post"]
    assert full["prefix_start"] == staging["prefix_start"]
    assert staging["prefix_end"] == resume["prefix_start"]
    assert full["prefix_end"] == resume["prefix_end"]

for scope in ranges:
    anchored = claims[f"{names[0]}-{scope}"]
    consumed = claims[f"{names[1]}-{scope}"]
    assert all(anchored[field] == consumed[field] for field in
               ("pre", "post", "input", "receipt", "event", "outbox", "da_hash", "fees", "authorized_gas"))
    assert (anchored["prefix_end"] == consumed["prefix_end"]) == (scope == "staging")

assert len(list(root.iterdir())) == 18
(root / "cases.tsv").write_text("".join("\t".join(row) + "\n" for row in manifest))
print("R2_LIFECYCLE_EXPORT " + json.dumps({
    "go_passes": passes, "program_key": program_key, "claims": claims,
    "manifest_sha256": sha256((root / "cases.tsv").read_bytes()),
    "go_jsonl_sha256": sha256(raw), "go_sum_sha256": sha256(Path("go.sum").read_bytes()),
}, sort_keys=True))
PY
printf 'output=%s\n' "$ZENO_SP1_REPLAY_FIXTURES" >> "$GITHUB_OUTPUT"
printf 'executor=%s\n' "$work/executor" >> "$GITHUB_OUTPUT"
