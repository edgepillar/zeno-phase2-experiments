import hashlib
import json
import struct
import sys
from pathlib import Path


native, planned, log, output = map(Path, sys.argv[1:])
raw = log.read_bytes()
assert 0 < len(raw) <= 192 << 10
rows = [json.loads(line) for line in raw.splitlines()]
assert not any(row["Action"] in {"fail", "skip"} for row in rows)
test = "TestExportDeploymentPartitions"
passes = [row["Test"] for row in rows if row["Action"] == "pass" and "Test" in row]
assert passes == [f"{test}/compiler-only", f"{test}/witness-bytes", test]

tag = b"zeno:settlement-claim:v1\0"
batch_offset = len(tag) + 8 + 32 + 4 + 6
program_offset = batch_offset + 8 + 20
range_offset = program_offset + 32 + 32 + 8
hash_offset = range_offset + 32
program_key = "00328e6c6e2ee28f00c0d738dea997989698495545ea906cd27d3f192e7bd1e6"
digest = lambda data: hashlib.sha256(data).hexdigest()
manifest = []
claims = {}
expected = {
    "compiler": [(0, 9), (9, 16), (16, 17)],
    "bounded": [(0, 5), (5, 16), (16, 17)],
}
plans = {}

def regular(path, limit):
    assert path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit
    return path.read_bytes()

for profile, cuts in expected.items():
    plan = json.loads(regular(planned / f"{profile}.json", 32768))
    assert plan["firstFiveBoundary"] == {"bytes": 35971, "at": "5", "below": "4"}
    assert plan.get("maxWitnessBytes") == (50000 if profile == "bounded" else None)
    assert [(int(row["start"]), int(row["end"])) for row in plan["ranges"]] == cuts
    assert sum(int(row["authorizedGas"]) for row in plan["ranges"]) == 20_000_000
    fees = 0
    previous = None
    for index, row in enumerate(plan["ranges"]):
        name = f"{profile}-{12 + index}"
        start, end = cuts[index]
        assert row["witness"]["name"] == f"{name}.witness"
        assert int(row["batchId"]) == 12 + index and len(row["compilerInputOrdinals"]) == 1
        selected = regular(planned / f"{name}.witness", 1 << 20)
        witness = regular(native / f"{name}.witness", 1 << 20)
        public = regular(native / f"{name}.public", 540)
        masked = regular(native / f"{name}.digest", 32)
        assert witness == selected
        assert row["witness"] == {"name": f"{name}.witness", "bytes": len(witness), "sha256": digest(witness)}
        assert len(public) == 540 and public.startswith(tag)
        assert int.from_bytes(public[len(tag) + 44:len(tag) + 46], "big") == 2
        assert int.from_bytes(public[batch_offset:batch_offset + 8], "big") == 12 + index
        assert public[program_offset:program_offset + 32].hex() == program_key
        begin, stop, first_global, last_global = struct.unpack_from(">QQQQ", public, range_offset)
        assert (begin, stop) == (start, end) and (first_global, last_global) == (10 * (start + 1), 10 * end)
        assert public[hash_offset:hash_offset + 32].hex() == row["startPrefixHash"]
        assert public[hash_offset + 32:hash_offset + 64].hex() == row["endPrefixHash"]
        assert public[hash_offset + 64:hash_offset + 96].hex() == row["preStateRoot"]
        assert public[hash_offset + 96:hash_offset + 128].hex() == row["postStateRoot"]
        assert public[hash_offset + 256:hash_offset + 288].hex() == row["daHash"]
        mode = hash_offset + 288
        fees += int.from_bytes(public[mode + 1:mode + 33], "big")
        gas, flows = struct.unpack_from(">QI", public, mode + 33)
        assert public[mode] == 0 and flows == 0 and gas == int(row["authorizedGas"])
        bounded_digest = bytearray(hashlib.sha256(public).digest())
        bounded_digest[0] &= 31
        assert masked == bounded_digest
        if previous:
            assert previous["postStateRoot"] == row["preStateRoot"]
            assert previous["endPrefixHash"] == row["startPrefixHash"]
        previous = row
        (output / f"{name}.witness").write_bytes(witness)
        (output / f"{name}.public").write_bytes(public)
        manifest.append((name, str(len(witness)), digest(witness), str(len(public)), digest(public)))
        claims[name] = row
    assert fees == 72
    assert previous is not None
    plans[profile] = {"state_root": previous["postStateRoot"], "prefix_hash": previous["endPrefixHash"],
                      "manifest_sha256": digest((planned / f"{profile}.json").read_bytes())}

assert plans["compiler"]["state_root"] == plans["bounded"]["state_root"]
assert plans["compiler"]["prefix_hash"] == plans["bounded"]["prefix_hash"]
assert claims["bounded-12"]["stopReason"] == "witness-byte-limit"
assert claims["compiler-12"]["stopReason"] == "compiler-input-limit"
assert all(claims[name]["witness"]["bytes"] <= 50000 for name in claims if name.startswith("bounded-"))
(output / "cases.tsv").write_text("".join("\t".join(row) + "\n" for row in manifest))
print("R2_PARTITION_EXPORT " + json.dumps({
    "go_passes": passes, "program_key": program_key, "profiles": plans, "claims": claims,
    "boundary": {"bytes": 35971, "at": 5, "below": 4},
    "manifest_sha256": digest((output / "cases.tsv").read_bytes()),
    "go_jsonl_sha256": digest(raw),
}, sort_keys=True))
