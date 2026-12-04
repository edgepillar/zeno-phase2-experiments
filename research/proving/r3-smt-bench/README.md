# R3 SHA3-256 benchmark

The archived November 29, 2026 run measured the same synthetic workloads in Go 1.25.14 with `golang.org/x/crypto v0.31.0` and TypeScript on Node.js 26.5.0 with `@noble/hashes 1.8.0`. The host was Darwin arm64 on a virtualized Apple M4 Max.

Each path and 32-byte value comes from SHA3-256 of a fixture label and a big-endian index. The build starts from presorted entries. The fold uses 930 precomputed membership sibling lists and excludes sorting, proof parsing, storage and I/O. The instrumented pass counts permutations by preimage length. Counters are inactive during timed runs.

| Operation | Leaves | V1 → compressed permutations | Go median, ms | TypeScript median, ms |
| --- | ---: | ---: | ---: | ---: |
| Build | 1,024 | 253,043 → 2,522 | 70.770 → 0.781 | 823.530 → 8.689 |
| Build | 4,096 | 1,003,822 → 10,106 | 276.419 → 3.180 | 3,266.804 → 34.933 |
| Replay 930 paths | 4,096 | 239,010 → 13,317 | 66.499 → 3.695 | 779.481 → 45.740 |

Each timing cell is the median of five samples. [Raw samples, allocation counts, fixture roots and projected workloads](results.json)

Both languages agreed on the four fixture roots and permutation counts. The Go full-depth model also compared against `RootOfLeaves`, the incremental `CompactTree`, and a generated member proof per fixture size. The TypeScript harness checked 17 valid inclusion and absence proofs from the SDK fixture. A subsequent run against the published SDK baseline reproduced all four roots, permutation counts and 17 positive cases. Mainnet database rebuilds and guest proving require separate measurements. [Compression RFC](https://github.com/Zeno-L2/zeno-docs/pull/5)

## Reproduce

Set `BENCHMARK_DIR` to the absolute path of this directory and `BENCHMARK_OUTPUT` to a writable directory for build outputs. Use locked dependencies from the relevant source tree. The published baselines below provide the positive reference APIs and vectors used by the harness. The original run used the source candidates recorded in [the Phase 2 proving draft](https://github.com/Zeno-L2/zeno-docs/pull/1).

Run the Go harness from the [go-zenon baseline](https://github.com/digitalSloth/go-zenon/tree/2835c436b197fece5c76adf4ba8dc1decca2e3ea) with its dependencies available.

```sh
GOWORK=off go test -c -mod=readonly -o "$BENCHMARK_OUTPUT/smtbench.test" \
  "$BENCHMARK_DIR/smt_bench_test.go"
"$BENCHMARK_OUTPUT/smtbench.test" -test.run='^TestPhase3Model$' -test.v
GOMAXPROCS=1 "$BENCHMARK_OUTPUT/smtbench.test" -test.run='^$' \
  -test.bench='^BenchmarkPhase3$' -test.benchtime=180ms -test.count=5 \
  -test.benchmem -test.cpu=1
```

Run the TypeScript harness from the [TypeScript SDK baseline](https://github.com/digitalSloth/znn-typescript-sdk/tree/75cd2565bd388c1df6b441bfcc1670e8da483c77) with its locked dependencies available.

```sh
node node_modules/typescript/bin/tsc --noEmit --strict --skipLibCheck \
  --target ES2022 --module NodeNext --typeRoots node_modules/@types --types node \
  "$BENCHMARK_DIR/smt-bench.mts"
node_modules/.bin/esbuild src/state/smt.ts --bundle --format=esm --platform=node \
  --outfile="$BENCHMARK_OUTPUT/sdk-smt.mjs"
node "$BENCHMARK_DIR/smt-bench.mts" "$PWD" "$BENCHMARK_OUTPUT/sdk-smt.mjs"
```

The TypeScript runner warms each operation and alternates case order across five samples. Each sample runs at least 180 ms or stops at 1,024 iterations.


## Pre-hashed and raw openings

The Go and TypeScript opening tests replay a synthetic three-leaf tree
with a terminal at depth nine, a two-byte bitmap and two sibling hashes.
They fold all nine branches and check independent pinned roots for
raw and pre-hashed leaves. [Depth-nine opening results](leaf-opening-results.json)

Run the focused controls with Node.js 26.5.0 and Go 1.25.14.

```sh
node --test research/proving/r3-smt-bench/leaf-openings.test.mts
go test research/proving/r3-smt-bench/leaf_openings_test.go
```


## Host timings for depth-nine openings

Both runtimes fold the same preconstructed openings. Each timed operation
reconstructs the terminal digest and folds nine tagged branches. Fixture
construction and on-wire decoding have separate costs. The portable
benchmarks use the runtimes' built-in SHA3-256 implementations. Run
these commands from the companion repository root.

```sh
node research/proving/r3-smt-bench/leaf-opening-timings.mts
GOMAXPROCS=1 go test -run '^$' -bench '^BenchmarkBranchedLeafOpenings$' \
  -benchmem -benchtime=120ms -count=5 research/proving/r3-smt-bench/leaf_openings_test.go
```

The Go runner reports five calibrated samples per opening. The Node
runner warms each opening, reverses case order on alternate samples and
runs each sample for at least 120 ms. [Raw host timing samples](leaf-opening-timings.json)


## Pre-hashed leaves on the original tree fixture

The Go and TypeScript tree runners now exercise V1, raw compressed
leaves and pre-hashed compressed leaves on the same sorted keys.
Each reported replay traverses the same 930 membership paths. The selected
V1 root and proof checks use the original node and SDK interfaces.
[Tree-wide roots, counts and timing samples](tree-profile-results.json)

The timed build starts with sorted entries. Timed replay starts with
prepared paths. Serialization, persistence and guest proving have
separate costs.


## Mixed-value membership and neighbor openings

The mixed fixture uses the same 4,096 sorted keys. Every eighth value
has 16 KiB and the others have 32 bytes. Each group of 930 openings
selects 116 of the larger values. The verifier replays prepared
membership and neighbor openings through both compressed profiles.
[Historical modeled bytes, roots and host timings](mixed-opening-results.json)

The TypeScript runner also serializes the mixed compressed openings and
folds the encoded proofs back to their fixture root. The benchmark header
uses four ASCII bytes (`R3R1` for raw values and `R3H1` for pre-hashed
values), a two-byte big-endian depth and a terminal byte (1 for member,
2 for neighbor). A root-to-terminal bitmap precedes its ordered nonzero
sibling hashes. A neighbor carries the full path. Variable values use a
two-byte big-endian length. Pre-hashed neighbors carry a fixed 32-byte
digest. The tags are local to this benchmark. `SMT_MIXED_ENCODED`
reports each batch's byte count and ordered proof-stream SHA-256.

Add `--wire-timings-only` to time member and neighbor-absence batches
for V1 and both compressed profiles. The timed path checks 930
prepared wire proofs against the expected root. V1 uses the pinned SDK
and the compressed profiles use the local benchmark codec.
Preparation, serialization and proof-stream hashing happen before
timing. The existing run continues to time its prepared-trace workloads
when invoked without a mode.


Go stages the same 930 member and 930 neighbor openings for each
profile and verifies the encoded bytes against their fixture roots.
Run five samples from the pinned Go node module with Go 1.25 or newer.
Each operation covers a batch of 930 verifications.

```sh
GOWORK=off go test -mod=readonly -run '^$' \
  -bench '^BenchmarkMixedWireVerification$' -benchtime=180ms -count=5 -cpu=1 \
  "$BENCHMARK_DIR/smt_bench_test.go"
```

### Paired Linux amd64 results

Go 1.25.14 and Node.js 26.5.0 verified the same encoded streams on one
Linux amd64 CPU. Each time is the median of five samples for a batch
of 930 already-encoded proofs. The measurements include decoding and
root verification. Preparation and serialization occur before timing.

| Leaf profile | Go member, ms | Go neighbor, ms | TypeScript member, ms | TypeScript neighbor, ms |
| --- | ---: | ---: | ---: | ---: |
| V1 full depth | 89.233 | 80.820 | 1784.789 | 1606.225 |
| Raw compressed | 8.602 | 8.587 | 166.433 | 166.459 |
| Value hashed | 8.811 | 4.325 | 172.452 | 88.461 |

The raw and value-hashed profiles both carried 2,304,153 membership bytes.
Neighbor openings dropped from 2,333,913 to 435,221 bytes with value hashing.
Neighbor permutations dropped from 27,237 to 13,317. Membership permutations
rose from 27,237 to 28,167.

[Raw measurements and proof fingerprints](paired-linux-amd64-wire-results.json) · [Hosted Linux amd64 benchmark](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47241518625/attempts/1)

## V1 absence proof parity

The TypeScript runner verified all 930 V1 absence proofs for the same
last-bit queries. They total 489,094 serialized bytes and require
238,080 SHA3-256 fold permutations. It prints the SHA-256 of the
concatenated proof bytes in query order.

The Go test uses CompactTree to issue and verify the same proofs at
the pinned node baseline. It checks the root, size, fold counts and
proof-stream SHA-256 against the TypeScript run. Go 1.24.1 verified all 930 openings.
The root, 489,094 serialized bytes and proof-stream SHA-256 matched
the pinned TypeScript run. The two compressed profiles reproduced their
prior modeled sizes and permutation counts.
[Native parity results](v1-absence-parity-results.json)

```sh
GOWORK=off go test -mod=readonly -v -run '^TestV1MixedNeighborOpenings$' "$BENCHMARK_DIR/smt_bench_test.go"
```

## V1 membership openings

The TypeScript harness serializes and verifies all 930 membership
openings on the same mixed-value fixture. The V1 membership stream is
2,389,646 bytes and its fold uses 252,930 SHA3-256 permutations. The
runner prints the membership proof-stream SHA-256 under
`SMT_MIXED_V1_MEMBERSHIP` and retains the existing
`SMT_MIXED_V1_ABSENCE` output. The Go and TypeScript runs matched the membership and absence proof
counts, fold counts, byte lengths and ordered SHA-256 fingerprints.
[Paired Linux results](paired-linux-amd64-wire-results.json)

[V1 membership and absence results](v1-mixed-opening-results.json)

## Checkpoint replay controls

The model copies changed paths and lifts a remaining singleton when its
neighbor is deleted. The Go and TypeScript checkpoints compare a sorted
bulk rebuild with reverse-order incremental insertion and two update
sequences. Use the TypeScript benchmark's optional
`--correctness-only` argument to run the controls without timing samples.
The Go control is `TestPrehashedCheckpointReplay`.
[Checkpoint roots and validation receipts](checkpoint-replay-results.json)


## LevelDB restart rehearsal

The synthetic restart fixture batch-writes sorted rows and a frontier
record anchored by height, identity and root. A fresh read-only Go
process opens the selected checkpoint and recomputes its pre-hashed
root from disk rows. The test checks a partial unpublished snapshot,
a same-height replacement, historical reads and restoration of the
original frontier. TypeScript provides an independent root comparison.

From the pinned Go node baseline, run the disk control with the
model and restart test files together.

```sh
go test -mod=readonly -run '^TestPrehashedDiskRestart$' \
  "$BENCHMARK_DIR/smt_bench_test.go" "$BENCHMARK_DIR/checkpoint_reopen_test.go"
```

[Restart results and source pins](checkpoint-reopen-results.json)


## Synthetic node projection

The projection reconstructs 128 account-store rows from the synthetic
audit at node revision 1629cf0b. Both runners check the archived V1 and
raw-compressed roots. The proposed profile compares a sorted rebuild
with an incremental build and replays all 128 membership paths.
Run the Go control with TestPrehashedNodeProjection in smt_bench_test.go.
[Projection results and source pins](node-projection-results.json)


### Signed synthetic checkpoint

The Go and TypeScript controls verify the same offline Ed25519
checkpoint envelope for the retained 128-row projection. They
rebuild its V1 root, derive the value-hashed root, and report the
same SHA-256 of the signed message. The envelope uses a fixture-specific
format and key. The native momentum activation check remains open.

Run Node from the companion root. Run Go from the pinned node module
with the two test files and the fixture JSON in the same directory.

```sh
node --test research/proving/r3-smt-bench/signed-checkpoint.test.mts
go test -mod=readonly -run '^TestSignedCheckpoint$' \
  "$BENCHMARK_DIR/smt_bench_test.go" "$BENCHMARK_DIR/signed_checkpoint_test.go"
```

[Paired signed-checkpoint results](signed-checkpoint-native-results.json) ·
[Original TypeScript results](signed-checkpoint-results.json)

## Paired SP1 guest execution

The Linux arm64 run built one SP1 v6.10.0 guest and ran the same 930
members of a synthetic 4,096-leaf tree with 32-byte values. Each profile
verified the root and committed the 32-byte result digest from the pinned
TypeScript reference. The guest input also carries a one-byte mode.

| Profile | Witness bytes | SHA3-256 permutations | Guest clock units |
| --- | ---: | ---: | ---: |
| Full-depth V1 | 160,217 | 230,536 | 1,640,748,659 |
| Compressed raw leaf | 163,544 | 4,940 | 40,701,178 |
| Compressed pre-hashed leaf | 163,544 | 5,870 | 47,022,420 |

The clock values come from SP1's executor. The workload covers
membership multiproof verification and its public digest. Prover cost,
the complete STF, persistent-state I/O, and release codec qualification
remain separate measurements.

Run the **Execute paired R3 SMT guests** workflow on a GitHub-hosted
Ubuntu arm64 runner. It verifies each generated input against the pinned
manifest, authenticates the guest toolchain, and builds the guest from
the locked Rust packages.

[Execution record](paired-sp1-execution-results.json) ·
[Input manifest](paired-sp1-inputs.tsv) ·
[Hosted execution](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47348415606)

The [separate Rust reference](rust-reference/) keeps the R3 experiment
outside the pinned application guest source inventory. A fresh build
matched all three public values. The two compressed profiles each used
22 fewer guest clock units with the new benchmark ELF. The full-depth
clock was unchanged. [Repeat execution](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47351259034)
