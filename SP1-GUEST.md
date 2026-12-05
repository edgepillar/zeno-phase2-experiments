# Reproduce the SP1 guest

## Check native compiler parity

Use Git checkouts containing the pinned [Go executor revision](https://github.com/Zeno-L2/zeno-executor/tree/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f)
and [Rust SDK revision](https://github.com/Zeno-L2/zeno-contract-sdk-rs/tree/3a28ff61a2c25a37c08a327a2aedfab47e4101d0).
With Go, Cargo, and Python 3 on `PATH`, pass the checkouts and a new child
directory within a managed work area to the parity runner.

```sh
python3 -B research/proving/sp1-wasm/testdata/run-compiler-parity.py \
  "$EXECUTOR" "$CONTRACT_SDK" "$WORK/compiler-parity"
```

The runner checks the pinned corpus digest, extracts its 216 compiler inputs
and the five SDK contracts, and compares Go and Rust decisions and output bytes.
The `coverage.json` receipt lists the ten corpus entries without a Wasm input.
The runner performs compiler validation and instrumentation. The transition
and lifecycle replay tests check execution separately.

## Rebuild and check the default Rust guest

Run the [Linux arm64 qualification workflow](.github/workflows/sp1-native-guest-linux-arm64.yml)
at the tested revision recorded in the [optimized guest results](research/proving/sp1-plonk/optimized-native-guest-linux-results.json).
The locked Rust build uses the pinned SP1 SHA3-256 precompile. The workflow
runs the compiler comparison and Rust unit tests, then loads the rebuilt ELF
by SHA-256 and compares 74 transition outputs and six lifecycle claims with
the Go reference. It records the ELF size and guest execution clocks.

[Verified `main` run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47522827044)

## Guest source and compiler inputs

The remaining sections describe the archived Go WASI checkpoint guest. Its
program key and bound checkpoint inputs apply to that ELF. The source inventory
pins 29 files from the archived revisions of the guest workspace and its
settlement-claim dependency, including the Cargo locks and deployment compiler.

[Source inventory](research/proving/sp1-plonk/checkpoint-tail-guest-source.json) ·
[Public source handoff](research/proving/sp1-plonk/checkpoint-tail-public-source-handoff.json) ·
[Handoff manifest](research/proving/sp1-plonk/checkpoint-tail-handoff.json) ·
[Earlier isolated build results](research/proving/sp1-plonk/checkpoint-tail-elf-build.json)

Use Go 1.25.14 and an isolated checkout of
[zeno-executor at a14bf0e](https://github.com/Zeno-L2/zeno-executor/tree/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f).
Set `EXECUTOR` and `COMPANION` to absolute checkout paths and
`WORK` to an empty managed build directory. Use the executor gas
table at `plugins/wasm/internal/module/wasm-gas-table-v1.json`.
Its SHA-256 is
`1a1cab016d17033fddea289e0e56ba8d382a61f6bf8d65f6b939012b905cbe02`.

```sh
export GOWORK=off GOTOOLCHAIN=local
MODULE="$EXECUTOR/plugins/wasm/internal/module"
GAS_TABLE="$MODULE/wasm-gas-table-v1.json"
COMPILER="$WORK/deployment-compiler"
mkdir -p "$COMPILER/plugins/wasm/internal/module" \
  "$COMPILER/plugins/wasm/internal/engine" "$COMPILER/plugins/wasm/compiler"
cp "$EXECUTOR/go.mod" "$EXECUTOR/go.sum" "$COMPILER/"
for source in "$MODULE"/*.go; do
  case "$source" in *_test.go) continue ;; esac
  cp "$source" "$COMPILER/plugins/wasm/internal/module/"
done
cp "$GAS_TABLE" "$COMPILER/plugins/wasm/internal/module/wasm-gas-table-v1.json"
cp "$EXECUTOR/plugins/wasm/internal/engine/compile.go" "$COMPILER/plugins/wasm/internal/engine/"
cp "$COMPANION/research/proving/sp1-wasm/testdata/executor-compiler-main.go" \
  "$COMPILER/plugins/wasm/compiler/main.go"
COMPILER_WASM="$WORK/deploy-compiler.wasm"
(
  cd "$COMPILER"
  GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags='-s -w -buildid=' -o "$COMPILER_WASM" ./plugins/wasm/compiler
)
```

The pinned compiler output is 5,023,639 bytes with SHA-256
`72eb8cf885a7bb95882e0c0e0f39877587268aabad37a7e41893285b20c3aa2c`.


The public source handoff pins the companion revision used by the
Linux build and fresh execution. Use that revision with
the standalone source option. The earlier handoff retains the
historical build record and its own fingerprints.

## Check the standalone guest inputs

Use `c941b6cd62f818a4f283d9f2121736dc338aae61` as
`COMPANION_REVISION` for the archived compiler and guest inputs. Run the [build driver](research/proving/sp1-plonk/build_guest.py)
for each profile. The input check verifies source and lockfile
digests without invoking Cargo.

```sh
MANIFEST="$COMPANION/research/proving/sp1-plonk/checkpoint-tail-handoff.json"
MANIFEST_SHA256=e46baf02d1dcfd5e52fb86290d130d19318a5791e51344ac6d74202de5c3afb4
for profile in archived-layout relocatable; do
  python3 -B "$COMPANION/research/proving/sp1-plonk/build_guest.py" \
    "$MANIFEST" "$MANIFEST_SHA256" "$COMPANION" "$COMPANION_REVISION" \
    "$GAS_TABLE" "$COMPILER_WASM" --profile "$profile" --standalone-sources
done
```

The archived layout expects the historical handoff ELF. The
relocatable layout uses the separately recorded paired-build ELF.
For an actual Darwin arm64 guest build, use Cargo 1.99.1 and the
[Succinct Rust toolchain](https://github.com/succinctlabs/rust/releases/tag/succinct-1.96.0-64bit-v3).
Append `--scratch "$GUEST_WORK" --build-tools "$CARGO_HOST" "$SUCCINCT_TOOLCHAIN/bin/rustc"`
with an empty managed build directory. Retain the actual Cargo exit,
ELF byte count and digest for the selected profile.

[Relocatable build evidence](research/proving/sp1-plonk/relocatable-guest-reproduction-results.json) ·
[Archived execution evidence](research/proving/sp1-plonk/archived-checkpoint-tail-execution-results.json)

## Rebuild the released Linux arm64 guest

Run the Linux arm64 guest build workflow to reproduce the archived executable.
It reads the 29 pinned guest files from the archived source revision, rebuilds
its embedded deployment compiler, and builds the guest with Cargo 1.99.1 and the
authenticated Succinct Rust toolchain. The build driver uses the fixed
isolated layout for the Linux profile.

Two clean jobs reproduced the 8,517,544-byte ELF from the released
Linux checkpoint archive. Both matched SHA-256
`1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5`.
The older 8,516,112-byte archived ELF has its own source and build
record. Its byte-identical reproduction remains open.

[Build workflow](.github/workflows/sp1-guest-linux-arm64.yml) ·
[Rebuild run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47343215226/attempts/1) ·
[Per-job input and ELF records](research/proving/sp1-plonk/current-linux-guest-rebuild-results.json)

## Replay the synthetic checkpoint seeds

Use Node.js 26.5.0 with the pinned dependencies of
[zeno-client-ts](https://github.com/Zeno-L2/zeno-client-ts/tree/62e07ed81b1fa561274847bf7e198ce5c7af5aac)
and the [TypeScript SDK](https://github.com/digitalSloth/znn-typescript-sdk/tree/75cd2565bd388c1df6b441bfcc1670e8da483c77).
Set `CLIENT_CHECKOUT` and `SDK_CHECKOUT` to those checkouts.
From the companion root, run the generator against the supplied
synthetic seed files.

```sh
SEEDS=research/proving/sp1-wasm/testdata/checkpoint-tail-seeds
node --import "$CLIENT_CHECKOUT/node_modules/tsx/dist/loader.mjs" \
  research/proving/sp1-wasm/testdata/prepare-shortened-batch-replay.mjs \
  "$CLIENT_CHECKOUT" "$SDK_CHECKOUT" "$GAS_TABLE" \
  --checkpoint-tail-draft manifest --seed-files \
  "$SEEDS/batch-main.witness" "$SEEDS/batch-main.public" "$SEEDS/batch-resume.public"
```

The retained replay produced the 3,144-byte witness and 636-byte
public claim recorded in the seed manifest. Native compression and
a Zeno checkpoint PLONK wrap remain open.

[Seed manifest](research/proving/sp1-wasm/testdata/checkpoint-tail-seeds/manifest.json) ·
[Replay evidence](research/proving/sp1-plonk/checkpoint-tail-seed-replay.json)

### Regenerate the three synthetic seeds from public source

Run the checkpoint seed export workflow from the repository's Actions tab
at the tested revision. It uses Go 1.25.14 on Linux amd64 and arm64.
Each job stages the positive fixture test with the pinned executor, node
and companion sources. The test regenerates the main public values, main
witness and resumed public values, then checks them against the retained
lengths and SHA-256 values. Both jobs passed with all three outputs
matching. The retained copies with those digests are the inputs to the
replay command above.

[Workflow](.github/workflows/checkpoint-seed-export.yml) ·
[Positive exporter source](research/proving/sp1-wasm/testdata/checkpoint-tail-seed-export) ·
[Linux run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47338131707/attempts/1) ·
[Per-job results](research/proving/sp1-plonk/checkpoint-tail-portable-seed-export-results.json)

### Reconstruct the draft from freshly exported seeds

The same workflow passes its new seed files directly to the pinned
client and SDK replay with Node.js 26.5.0. Both Linux jobs produced a
3,144-byte witness and a 636-byte public claim. Each output matched its
retained SHA-256, and the complete 3,780-byte stream matched across
amd64 and arm64. The outputs are the unbound synthetic checkpoint
draft. Program binding and native proving are separate steps.

[Go and TypeScript run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47339481635/attempts/1) ·
[Input, output and run records](research/proving/sp1-plonk/checkpoint-tail-fresh-seed-replay-results.json)

### Bind the fresh draft to the Linux checkpoint guest

The workflow also authenticates the released Linux checkpoint archive and
the pinned SP1 v6.10.0 CLI. Each Linux job derives the program key from
the archive's guest ELF and binds its own freshly regenerated witness and
claim. The bound 3,144-byte witness, 636-byte claim and 32-byte digest
match the release archive byte for byte. The architecture-matched native
producer checks those fresh inputs.

[Binding and native input check](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47340662056/attempts/1) ·
[Program, input and run records](research/proving/sp1-plonk/checkpoint-tail-fresh-binding-results.json)

### Execute the guest with the freshly bound witness

The same workflow builds the locked SP1 v6.10.0 core executor with
Rust 1.99.1 on Linux amd64 and arm64. Each job runs the released guest
ELF with the witness regenerated and bound in that job. Both executed
10,020,683 guest clock units and exited with code zero. The test compared
all 636 committed public bytes and the masked digest with the fresh
bound values. Core/Compress, PLONK wrapping and Settlement integration
have separate qualification.

[Guest execution run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47341646835/attempts/1) ·
[Execution and input records](research/proving/sp1-plonk/checkpoint-tail-fresh-guest-execution-results.json)

### Run the source-built guest in the same arm64 job

The arm64 checkpoint workflow uses the same build script as the
standalone Linux guest workflow. It rebuilds the ELF, regenerates and
binds the synthetic witness, and executes that new ELF in one job.
The job requires the rebuild output and compares it byte for byte
with the released guest. The amd64 job executes the verified release
ELF as a separate control. Both committed the same 636-byte public
claim and masked digest at 10,020,683 guest clock units.

[Checkpoint execution workflow](.github/workflows/checkpoint-seed-export.yml) ·
[Source-to-execution run](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47344594218/attempts/1) ·
[Standalone build regression](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47344645419/attempts/1) ·
[Source, input and execution records](research/proving/sp1-plonk/checkpoint-tail-source-built-guest-execution-results.json)
