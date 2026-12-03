# Zeno Phase 2 experiments

## Phase 1 V1 conformance

This repository contains the reference runner for the frozen positive
proof vectors of the V1 sparse Merkle tree format. The companion field vector
checks that a stored sibling hash must be nonzero. The retained results
record the reference and SDK qualification of the frozen corpus.

Use Node.js 26.5.0. Set `ZENO_DOCS` to a Git checkout containing the
pinned upstream commit, then run from this directory.

```sh
git -C "$ZENO_DOCS" show d74ba1fc4b01583af0daf33a2dedfc84ea2b9419:artifacts/smt-v1-test-vectors.json |
  node research/proving/verify-v1-positive-vectors.mjs
```

The frozen vectors come from `Zeno-L2/zeno-docs` at
`d74ba1fc4b01583af0daf33a2dedfc84ea2b9419`. Their SHA-256 is
`d57aa52a683b2b768de16e6212058af9079125aca54feb2fdf007e9ba8c5568f`.

[Upstream positive proof vectors](https://github.com/Zeno-L2/zeno-docs/blob/d74ba1fc4b01583af0daf33a2dedfc84ea2b9419/artifacts/smt-v1-test-vectors.json) ·
[Reference runner](research/proving/verify-v1-positive-vectors.mjs) ·
[Field vector](research/proving/v1-negative-vectors.json) ·
[Retained results](research/proving/v1-positive-roundtrip-results.json)

## Phase 2 R3 SMT benchmarks

The R3 suite compares full-depth V1, compressed raw-value leaves and
compressed leaves with a value digest. It measures membership and
neighbor-absence openings on synthetic trees. The benchmark guide
documents the Go and TypeScript commands and links to the retained
samples, fixtures and proof-stream digests.

[R3 benchmark guide](research/proving/r3-smt-bench/README.md) ·
[R3 proposal](https://github.com/Zeno-L2/zeno-docs/pull/5)
