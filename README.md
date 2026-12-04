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

## R4 node build and verifier checks

The Go prerequisite matrix builds and tests a pinned node snapshot on
Linux amd64 under Go 1.23.12 and Go 1.24.1. The Go 1.24.1 candidate adds
the upstream gnark adapter to a temporary node copy. Each of the six
test jobs recorded 2,807 passed and four skipped test events. The xgo
matrix passed ten builds and five native shared-library checks with
the same candidate overlay and a published SP1 v6.1.0 proof fixture.

| Check | Workflow source | Results |
| --- | --- | --- |
| Go build and release prerequisites | [Pinned Go workflow](https://github.com/edgepillar/zeno-phase2-experiments/blob/78528f8d16b18cc99bb50f11cc35e4fe1647e54f/.github/workflows/r4-node-prerequisites.yml) | [Run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47333467052/attempts/1) · [Receipt](research/proving/sp1-plonk/current-node-prerequisites-results.json) |
| Cross-build and native library load | [Pinned xgo workflow](https://github.com/edgepillar/zeno-phase2-experiments/blob/b9f6ac81b38e8d19cb0f7374ad77cda616ed7d01/.github/workflows/r4-xgo-qualification.yml) | [Run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47330768728/attempts/1) · [Receipt](research/proving/sp1-plonk/current-xgo-results.json) |

To repeat either check from the Actions tab, select its workflow and the
corresponding branch, `qualification/r4-node-current` or
`qualification/r4-xgo-current`. Check that the branch head equals
`tested_source` in the receipt to reproduce the recorded revision.
Native Zeno proof generation and Settlement integration require separate
runs. [R4 proposal](https://github.com/Zeno-L2/zeno-docs/pull/1)
