import hashlib
import json
from pathlib import Path
import re
import struct
import sys


output, log = map(Path, sys.argv[1:])
data = log.read_bytes()
assert 0 < len(data) <= 196608
rows = [json.loads(line) for line in data.splitlines()]
assert not any(row["Action"] in {"fail", "skip"} for row in rows)
names = {"deploy-15kib": (15360, 1), "deploy-128kib": (131072, 9), "deploy-256kib": (262144, 18)}
test = "TestExportDeploymentSizes"
passes = [row["Test"] for row in rows if row["Action"] == "pass" and "Test" in row]
assert passes == [f"{test}/{name}" for name in names] + [test]
pattern = r"R2_DEPLOY_SIZE case=(\S+) source_bytes=(\d+) instrumented_bytes=(\d+) chunks=(\d+) inputs=(\d+) da_bytes=(\d+)"
samples = {}
for row in rows:
    match = re.search(pattern, row.get("Output", ""))
    if match:
        name, *values = match.groups()
        assert name in names and name not in samples
        samples[name] = dict(zip(("source_bytes", "instrumented_bytes", "chunks", "inputs", "da_bytes"), map(int, values)))
assert list(samples) == list(names)
tag = b"zeno:settlement-claim:v1\0"
program = "00328e6c6e2ee28f00c0d738dea997989698495545ea906cd27d3f192e7bd1e6"
program_offset = len(tag) + 8 + 32 + 4 + 6 + 8 + 20
range_offset = program_offset + 32 + 32 + 8
mode_offset = range_offset + 4 * 8 + 9 * 32
manifest = []
sha256 = lambda value: hashlib.sha256(value).hexdigest()

for name, (size, chunks) in names.items():
    sample = samples[name]
    assert sample["source_bytes"] == size and sample["chunks"] == chunks and sample["inputs"] == chunks + 3
    assert size < sample["instrumented_bytes"] <= 1 << 20
    files = {}
    for extension, limit in (("witness", 1 << 20), ("public", 540), ("digest", 32)):
        path = output / f"{name}.{extension}"
        assert path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit
        files[extension] = path.read_bytes()
    witness, public, digest = (files["witness"], files["public"], files["digest"])
    assert len(public) == 540 and public.startswith(tag)
    assert public[program_offset:program_offset + 32].hex() == program
    assert int.from_bytes(public[len(tag) + 44:len(tag) + 46], "big") == 2
    assert struct.unpack_from(">QQQQ", public, range_offset) == (0, chunks + 3, 10, (chunks + 3) * 10)
    assert public[mode_offset] == 0 and int.from_bytes(public[mode_offset + 1:mode_offset + 33], "big") == 21
    assert struct.unpack_from(">QI", public, mode_offset + 33) == (10_000_000, 0)
    masked = bytearray(hashlib.sha256(public).digest())
    masked[0] &= 31
    assert masked == digest
    manifest.append((name, str(len(witness)), sha256(witness), str(len(public)), sha256(public)))

assert len(list(output.iterdir())) == 9
(output / "cases.tsv").write_text("".join("\t".join(row) + "\n" for row in manifest))
print("R2_SIZE_EXPORT " + json.dumps({
    "program_key": program, "samples": samples, "go_passes": passes,
    "manifest_sha256": sha256((output / "cases.tsv").read_bytes()), "go_jsonl_sha256": sha256(data),
}, sort_keys=True))
