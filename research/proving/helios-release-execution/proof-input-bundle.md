# Public R7 proof inputs

Download the [verified input artifact](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47309575369/artifacts/15828347714) and
check its [archive SHA-256 and per-file manifest](proof-input-bundle-results.json).
The archive remains available through 2027-01-03. The
[build workflow](../../../.github/workflows/r7-proof-inputs.yml) rebuilds the
same files from pinned sources and checks the downloaded artifact on a
second hosted runner. The first download used an extra directory level.
The corrected extraction verified the same archive without rebuilding the
inputs. Run the workflow from a fork to obtain a fresh artifact.

Verify the extracted files with the checked-in script.

    python3 -B research/proving/helios-release-execution/proof-input-bundle.py EXTRACTED_DIRECTORY

Choose the fixture rows in helios-frames.txt by label. The file supplies the
canonical policy, public journal SHA-256 and exact public journal bytes.

| Fixture labels | Input file | Guest file |
| --- | --- | --- |
| current/light-client | gloas_current.cbor | light_client.elf |
| current/execution-header | gloas_current.cbor | execution_header.elf |
| transition/light-client | gloas_transition.cbor | light_client.elf |
| transition/execution-header | gloas_transition.cbor | execution_header.elf |

## Produce a proof locally

The producer example was type-checked against the original Helios lockfile
with SP1 SDK 6.8.1. See the [qualification record](local-producer-results.json).

Install the pinned Protocol Buffers compiler using the
[qualification workflow](../../../.github/workflows/r7-local-producer.yml).
The [Linux amd64 split-producer executable](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47318087335/artifacts/15832654609)
is available through 2027-01-03. The
[linked build record](split-producer-results.json) pins the binary and
ZIP SHA-256 values. Verify the extracted binary, set its executable
permission and set R7_PRODUCER_BIN to its location. The build passed two
handoff unit tests. A second Ubuntu 24.04 runner checked the downloaded
binary and verified all four fixture selections. The highest referenced
glibc symbol version is 2.39. The
[earlier single-command build](linked-producer-results.json) has its own record.
[Download verification](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47320611522)

For a source build, follow the steps below. The
[linked producer workflow](../../../.github/workflows/r7-local-producer.yml)
accepts a fresh proof-input artifact ID and its run ID.

Stage the example and the frozen vectors in the pinned Helios v1.3.0
checkout. Set R7_EXPERIMENTS to the experiments checkout and R7_HELIOS to the
checkout at 0dd8749f1e6c2c2302cd92931f8af63a6330af08. Set SPV_TASK_SCRATCH
and TMPDIR to the owned job scratch before building.

    cd "$R7_HELIOS"
    git apply --check "$R7_EXPERIMENTS/research/proving/helios-release-execution/r7-split-sdk.patch"
    git apply "$R7_EXPERIMENTS/research/proving/helios-release-execution/r7-split-sdk.patch"
    install -D -m 0644 "$R7_EXPERIMENTS/research/proving/helios-release-execution/r7_prove_fixture.rs" script/examples/r7_prove_fixture.rs
    install -D -m 0644 "$R7_EXPERIMENTS/research/proving/helios-release-execution/r7_split_proof.rs" script/examples/r7_modules/r7_split_proof.rs
    install -m 0644 "$R7_EXPERIMENTS/research/proving/sp1-plonk/v681-wrapper-replay/helios-frames.txt" script/examples/helios-frames.txt
    CARGO_TARGET_DIR="$SPV_TASK_SCRATCH/r7-cargo-target" SP1_SKIP_PROGRAM_BUILD=true cargo +1.96.0 build --release --locked -p sp1-helios-script --example r7_prove_fixture
    R7_PRODUCER_BIN="$SPV_TASK_SCRATCH/r7-cargo-target/release/examples/r7_prove_fixture"

The executable reads the raw fixture CBOR as one SP1 stdin item. Set
R7_INPUTS to the verified artifact directory. The input check matches the
guest, fixture and expected public journal before setting up the prover.

    "$R7_PRODUCER_BIN" --check-inputs current/execution-header "$R7_INPUTS"

Set SP1_PLONK_CIRCUIT_PATH to the parent of the installed v6.1.0 release
circuit directory used by SDK 6.8.1. The
[circuit staging section](../sp1-plonk/checkpoint-tail-runner.md#run-the-native-prover)
describes how to verify the archive and its installation. The default SDK
build uses Docker for the Gnark wrap. Use the recorded Linux amd64 image
digest and verify Docker is available on the allocated runner.

    export SP1_GNARK_IMAGE=ghcr.io/succinctlabs/sp1-gnark@sha256:ef84aae9bba2ac5b8c2626d36dd8e3dee587eac70616ec7333d36fcbf2441c49
    docker info

The Linux allocation check requires at least 16 effective CPUs and 64 GiB
of job memory for the proof run.

    python3 -B "$R7_EXPERIMENTS/research/proving/sp1-plonk/runner_memory.py" --phase plonk &&
      "$R7_PRODUCER_BIN" current/execution-header "$R7_INPUTS" "$SPV_TASK_SCRATCH/wrapped-proof.bin"

The local CPU prover checks the derived program key. The producer verifies
the generated PLONK proof and compares the exact public journal before
writing the 964-byte wrapped proof. Use verifier.elf with the
[Helios proof replay command](../sp1-plonk/v681-wrapper-replay/helios-replay.md)
for the separate guest verification step.

## Split Core and PLONK across runners

Use the same fixture label and verified input artifact in both stages.
On the compression runner, check the Linux allocation before generating
the compressed proof. This uses the configured 16 CPU and 16 GB minimum
for entering Core/Compress.

    python3 -B "$R7_EXPERIMENTS/research/proving/sp1-plonk/runner_memory.py" --phase compression &&
      "$R7_PRODUCER_BIN" --compressed current/execution-header "$R7_INPUTS" "$SPV_TASK_SCRATCH/compressed-proof.bin"

Retain the compressed file and the SHA-256 printed by R7_COMPRESSED_PROOF.
On the receiving runner, set R7_COMPRESSED_PROOF to the received file and
R7_BUNDLE_SHA256 to the independently retained digest. The verifier checks the digest, bound program key,
release version and exact journal before the SDK verifies the proof.

    "$R7_PRODUCER_BIN" --verify-compressed current/execution-header "$R7_INPUTS" "$R7_COMPRESSED_PROOF" "$R7_BUNDLE_SHA256"

For the wrap stage, use the same pinned circuit directory and Gnark image
as the single-command path. With the PLONK allocation check passed, the
producer verifies the compressed proof again and runs shrink, wrap and PLONK.

    python3 -B "$R7_EXPERIMENTS/research/proving/sp1-plonk/runner_memory.py" --phase plonk &&
      "$R7_PRODUCER_BIN" --wrap-compressed current/execution-header "$R7_INPUTS" "$R7_COMPRESSED_PROOF" "$R7_BUNDLE_SHA256" "$SPV_TASK_SCRATCH/wrapped-proof.bin"

Native compression, wrapping and recursive Zeno verification remain
qualification steps for these fixtures.

## Upstream source and license notices

The source-bound guests are based on the pinned
[SP1 Helios package](https://github.com/succinctlabs/sp1-helios/blob/0dd8749f1e6c2c2302cd92931f8af63a6330af08/Cargo.toml)
which declares MIT. The source build uses
[the published patch](helios-v130-source-journal.patch). The verifier guest
uses the pinned SP1 source. SP1 provides the upstream
[MIT license](https://github.com/succinctlabs/sp1/blob/c84ada1ed5911f28c4d3c9d0ed2f9e6cd7edb824/LICENSE-MIT)
and [Apache 2.0 license](https://github.com/succinctlabs/sp1/blob/c84ada1ed5911f28c4d3c9d0ed2f9e6cd7edb824/LICENSE-APACHE).
