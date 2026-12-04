# Zeno Phase 2 experiments

## Conformance checks

GitHub Actions runs the reference suites on changes to `main` and pull
requests. You can also start the workflow manually from the Actions tab.
Each run records the tested revision, the toolchain versions and the test
counts. The workflow checks the frozen Phase 1 vectors, the R3 Go SMT and
checkpoint controls, both SP1 Go module profiles, the Node and Python suites,
and the Go and Rust claim vectors. Its external fixtures and reference
checkout are pinned. [Conformance workflow](.github/workflows/conformance.yml)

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

## Phase 2 FIFO budgets and round-robin proposer

The TypeScript reference checks single-input batchability over an
authenticated pending range before admitting a tighter gas policy.
The proposer reference checks the epoch length, a positive S2 timeout
and the later S3 boundary. These controls exercise synthetic
checkpoints and the reference rules.

Use Node.js 26.5.0 and run these tests from this directory.

```sh
node --test research/proving/batch-budget.test.mts \
  research/proving/validity-budget-activation.test.mts \
  phase-2/improvements/round-robin-proposer.test.mts
```

[Gas transition record](research/proving/batch-budget-transition-results.json) ·
[Activation results](research/proving/batch-budget-empty-activation-results.json) ·
[Proposer timing controls](phase-2/improvements/proposer-epoch-boundary-results.json) ·
[Phase 2 SPEC proposal](https://github.com/Zeno-L2/zeno-docs/pull/1)

## SP1 synthetic checkpoint guest

The guest source bundle includes the locked Rust workspace, the
deployment compiler driver, and the synthetic checkpoint seed replay.
The public records cover source verification, guest execution,
runner sizing, and bounded published-fixture verifier results.

[Guest build and seed replay guide](SP1-GUEST.md)

## SP1 verifier and runner

[Published-fixture verifier tests](research/proving/sp1-plonk/README.md) ·
[Checkpoint runner](research/proving/sp1-plonk/checkpoint-tail-runner.md) ·
[Split proving design](research/proving/sp1-plonk/checkpoint-tail-split-design.md)
