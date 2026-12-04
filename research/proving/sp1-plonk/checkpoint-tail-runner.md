# Reproduce the Zeno SP1 checkpoint tail

The fixture covers synthetic batch 1 over `[3,4)`. Use the supplied
[handoff manifest](checkpoint-tail-handoff.json) and its communicated SHA-256. The source
checkpoint, guest ELF, release verification key and two unbound inputs
must match the manifest before setup. Start with a Linux amd64 or arm64
runner with **64 GiB RAM minimum**, **96–128 GiB recommended** and 106 GiB
free disk as initial sizing. Apply the memory floor to the job or container
limit. Shortening the guest replay leaves the fixed wrap circuit in place.
[SP1 hardware requirements](https://docs.succinct.xyz/docs/sp1/getting-started/hardware-requirements)

From this directory inside the Linux job, check the kernel-reported
memory total, visible cgroup limits and inherited process address-space
limit before staging the circuit.

```sh
python3 -B -c 'import json; from runner_memory import require_linux_producer_memory; print(json.dumps(require_linux_producer_memory()))'
```

The managed producer applies the same 64 GiB floor before circuit
staging. The macOS path reads physical memory with the native
`hw.memsize` counter. Successful checks produce `producer-memory.json`.
The effective ceiling is the lowest of physical memory, the visible hard
cgroup limits on Linux, and any finite soft `RLIMIT_AS` inherited by the
producer. The scheduler must allocate memory for the job and its enclosing
cgroups.
[Linux cgroup v2](https://docs.kernel.org/6.6/admin-guide/cgroup-v2.html#memory) ·
[Linux cgroup v1](https://docs.kernel.org/admin-guide/cgroup-v1/memory.html#hierarchy-support) ·
[Process address-space limit](https://docs.python.org/3/library/resource.html#resource.RLIMIT_AS)

Use the [guest reproduction guide](../../../SP1-GUEST.md) to rebuild and
verify the input pins before serving the handoff.

The [two-stage design](checkpoint-tail-split-design.md) records the pinned
SP1 worker boundary for retrying the wrap from a verified compressed
proof. For the source-rebuilt Linux arm64 fixture, use the
[split runner allocation checks](checkpoint-tail-split-design.md#check-the-linux-allocation-before-staging-inputs)
and the [Linux rebuild profile](checkpoint-tail-split-design.md#linux-rebuild-profile).
The native compressed-proof and wrap runs still need qualification.

## Check the source and runner inputs

Use the companion guest preflight for the selected profile and the
current handoff SHA-256
`e46baf02d1dcfd5e52fb86290d130d19318a5791e51344ac6d74202de5c3afb4`.
The preflight binds the Rust tree, compiler and gas table to the
archived or relocatable guest. Compare the independently generated
draft witness and public claim with the seed manifest before setup.
[Standalone guest input check](../../../SP1-GUEST.md#check-the-standalone-guest-inputs) ·
[Synthetic seed replay](../../../SP1-GUEST.md#replay-the-synthetic-checkpoint-seeds)

Use SP1 SDK v6.10.0 at
`d83ed91f96701209613720708f36ffce0e98ed33`, the v6.1.0 PLONK
circuit archive and Go 1.25.14. Verify the selected host toolchain
using its release SHA-256 and retain the actual command output.
[Linux toolchain inputs](linux-runner-toolchain-results.json)

The historical handoff records retain their original runner and
executable fingerprints. Build and capture the Go verifier from this
source checkout for a new public runner execution.

## Derive the program key and bind the fixture

Run the pinned `cargo-prove` with `SP1_PROVER=light` and `RUST_LOG=off`.
Keep its original stdout, command exit and completeness status. Record
the byte count and SHA-256 for the ELF, executable and stdout in the setup
capture. The capture uses `setup_engine`, `elf`, `executable`, and
`command` with `state`, `actual_exit`, `output_complete` and `stdout`.

```sh
SP1_PROVER=light RUST_LOG=off "$CARGO_PROVE" prove vkey --elf "$INPUTS/guest.elf"
python3 -B program_setup.py --capture-receipt "$LINUX_ARCH" "$SP1_CLI_ARCHIVE" \
  "$INPUTS/guest.elf" "$SETUP_CAPTURE" "$SETUP_STDOUT"
```

Retain the exported JSON as `SETUP_RECEIPT`. Export `manifest`, `witness`,
`public` and `digest` with the binder by selecting the corresponding
`OUTPUT_KIND`. Check the bound streams against their declared sizes and
digests. Use the program key from the verified setup receipt. The
[bound checkpoint-tail result](archived-checkpoint-tail-bound-results.json)
records the artifact pins for reproducing the same batch-1 inputs.
Compare each generated file against the handoff before proving.

```sh
python3 -B bind_replay.py "$INPUTS/shortened-tail.draft.witness" \
  "$INPUTS/shortened-tail.draft.public" "$SETUP_RECEIPT" "$OUTPUT_KIND" --batch-id 1
```

## Check guest execution

The [execution check](execution-check/) uses the locked SP1 v6.10.0
executor. From this directory, supply the archived ELF and
the bound files verified against the handoff. Run Cargo in managed
scratch with the host toolchain recorded in the
[execution receipt](archived-checkpoint-tail-execution-results.json).

```sh
ZENO_CHECKPOINT_ELF="$INPUTS/guest.elf" \
  ZENO_CHECKPOINT_WITNESS="$INPUTS/shortened-tail.witness" \
  ZENO_CHECKPOINT_PUBLIC="$INPUTS/shortened-tail.public" \
  ZENO_CHECKPOINT_DIGEST="$INPUTS/shortened-tail.digest" \
  cargo test --manifest-path execution-check/Cargo.toml --release --locked --lib -- --nocapture
```

This check compares public values byte for byte and matches the
masked digest. Continue to the native prover for PLONK wrapping.

## Prepare the relocatable guest

The pinned relocatable build has a separate setup and fixture receipt
for synthetic batch 1. Pass guest_profile="relocatable" to the managed
run_program_setup helper. Check the ELF fingerprint against the
reproduction record and export the setup receipt for that profile.
Use the retained batch-1 draft witness and public values when exporting
manifest, witness, public and digest.

```sh
python3 -B program_setup.py --guest-profile relocatable --runner-receipt \
  "$SETUP_RESULT" "$SETUP_STDOUT" "$CLI_ARCHIVE" > "$RELOCATABLE_SETUP_RECEIPT"
python3 -B bind_replay.py "$DRAFT_WITNESS" "$DRAFT_PUBLIC" \
  "$RELOCATABLE_SETUP_RECEIPT" "$OUTPUT_KIND" --batch-id 1 --guest-profile relocatable
```

Select the relocatable profile explicitly in the native-prover commands below.
[Relocatable setup and input pins](relocatable-checkpoint-setup-results.json)

## Execute the relocatable guest

Use the candidate files verified against the relocatable receipt. Run
the same locked host crate in managed scratch with these inputs.

```sh
ZENO_RELOCATABLE_ELF="$RELOCATABLE_INPUTS/guest.elf" \
  ZENO_RELOCATABLE_WITNESS="$RELOCATABLE_INPUTS/shortened-tail.witness" \
  ZENO_RELOCATABLE_PUBLIC="$RELOCATABLE_INPUTS/shortened-tail.public" \
  ZENO_RELOCATABLE_DIGEST="$RELOCATABLE_INPUTS/shortened-tail.digest" \
  cargo test --manifest-path execution-check/Cargo.toml --release --locked --lib -- \
  --ignored --exact tests::relocatable_checkpoint_tail_commits_expected_public_values --nocapture
```

The same SP1 v6.10.0 executor ran both ELF profiles with their own
bound checkpoint-tail inputs. Each guest exited successfully and
committed all 636 expected public bytes. Both masked digests matched.
The archived guest used 10,020,683 SP1 clock units.
The relocatable guest used 10,020,653.
[Paired execution results](dual-checkpoint-tail-execution-results.json)

## Stage the Linux arm64 workspace inputs

The release source archive verifies against the pinned SP1 Git tree.
Its archive contains three relative circuit-version links. Preserve
those paths in the exact Linux checkout used by the native build.
The input report pins the source archive, Linux arm64 Go archive,
official setup CLI, Protocol Buffers 29.4 and guest Rust archives.

The workspace SDK also builds its SP1 guest test programs. Stage the
published `succinct-1.96.0-64bit-v3` guest Rust toolchain in the
Linux job along with host Rust, host Cargo and the locked Cargo and
Go dependencies. The verified guest compiler uses the GNU arm64
dynamic loader. The build receipt checks the official Git checkout
and the reviewed producer overlay.
[Linux arm64 workspace input report](linux-arm64-workspace-inputs-results.json)

### Stage host Rust and the GNU userspace

The staged host Rust 1.99.1 distribution includes Cargo, the host
standard library and the LLVM tools, rustc-dev and Clippy components
listed by the upstream workspace. The Linux arm64 Ubuntu Base 24.04.5
archive supplies the GNU loader and libc. Retain the component
checksums with the workspace and guest toolchain pins. The input
report records the actual archive inspections and the source toolchain
file.
[Linux arm64 host toolchain input report](linux-arm64-host-toolchain-results.json)

The GNU arm64 runtime check booted the pinned Alpine kernel under
QEMU without a network or host filesystem mount. The verified Ubuntu
and Rust distributions were staged as an initramfs overlay. The guest
started the Ubuntu userspace in a chroot, matched the installed binary
hashes to the inspected archives and ran the locked,
offline Cargo check against the dependency-free host smoke crate.
All four commands exited successfully and Cargo emitted Rust metadata.
[Runtime receipt](linux-arm64-gnu-runtime-results.json)
[Host smoke crate and guest init](host-smoke/)

Before installing the native build tools, resolve the build roots
against the pinned Ubuntu snapshot. The Ubuntu Base keyring verified
the signed `InRelease` files for Noble, Noble Updates and Noble Security.
Those signatures authenticate the six ARM64 package indexes for Main
and Universe. The receipt also pins the installed Ubuntu Base package
state used as the starting point for later package resolution.
[Signed Ubuntu ARM64 build inputs](linux-arm64-ubuntu-build-index-results.json)

Ubuntu APT resolved the declared roots against the signed indexes in a
network-isolated ARM64 guest. The resulting manifest identifies
80 archives by version, size and SHA-256.
The guest's dpkg status matched the starting state after resolution.
[Ubuntu ARM64 build package manifest](linux-arm64-ubuntu-build-packages-results.json)

The offline guest installed all 80 version-pinned packages from the
verified snapshot. Each package matched the signed SHA-256 before
installation, and dpkg reported every selected version and architecture.
GCC linked a C program against libclang. G++ built a C++17 program.
Both programs ran successfully in the same ARM64 guest.
[Ubuntu ARM64 toolchain installation](linux-arm64-ubuntu-toolchain-install-results.json)

### Verify the Linux arm64 setup keys

The pinned Linux arm64 CLI reproduced both expected program keys in a
network-isolated QEMU guest. Go reported the pinned Linux version and
Protocol Buffers generated the same descriptor bytes as the Darwin
control. The archived profile passed the first light setup run.
The relocatable profile passed a separate run with a 360-second
limit after the initial 120-second command exited 143.
[Linux arm64 execution and setup receipts](linux-arm64-tool-execution-results.json)

## Run the native prover

Create `crates/sdk/examples/` in the pinned SP1 checkout and stage
`zeno_shortened_batch.rs` there. Set `RUST_TOOLCHAIN_BIN` to the directory containing the
selected `cargo` and `rustc`, and `GO_TOOLCHAIN_BIN` to the directory
containing the pinned `go`. The SP1 executor build script invokes
`cargo` through `PATH` for its native helper. Use the same toolchain
for both Cargo processes and stage their Cargo dependencies before
the offline build. Supply a C compiler and libclang for native gnark. Set `PROTOC` and
`PROTOC_INCLUDE` to the Protocol Buffers 29.4 compiler and its include
directory, as selected by SP1 CI.
[SP1 CI toolchain setup](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/.github/actions/setup/action.yml#L195-L200)

Keep the Cargo JSON report and record the native executable's digest
with `prover_build.py` in managed scratch.
[SP1 executor build script](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/core/runner/build.rs#L92-L110)

```sh
PATH="$RUST_TOOLCHAIN_BIN:$GO_TOOLCHAIN_BIN:$PATH" \
  CARGO_NET_OFFLINE=true GOTOOLCHAIN=local GOPROXY=off \
  CARGO_TARGET_DIR="$PROVER_TARGET_DIR" \
  PROTOC="$PROTOC" PROTOC_INCLUDE="$PROTOC_INCLUDE" \
  cargo build --manifest-path "$SP1_SOURCE/Cargo.toml" \
  --target-dir "$PROVER_TARGET_DIR" --locked --offline --release --message-format=json \
  -p sp1-sdk --features sp1-sdk/native-gnark --example zeno_shortened_batch \
  > "$CARGO_BUILD_REPORT"
```

The hosted Linux arm64 job built the split `native-gnark` workspace
example with the pinned Rust and Go tools. Its archive contains the
complete Cargo report and a 75,976,152-byte ELF. The same executable
accepted the synthetic relocatable checkpoint inputs in an offline
Linux arm64 guest. The compression and wrap qualifications remain open.
[Hosted build](https://github.com/edgepillar/zeno-docs/actions/runs/47190877307/attempts/1) · [Build and input receipts](hosted-workspace-build-results.json)

The published-package release profile also builds on Darwin arm64.
Use the same pinned tools and the checked-in Cargo lock from this
directory. The resulting executable is also compatible with the
read-only input check below.
[Published SDK producer binary results](published-sdk-producer-binary-results.json)

```sh
cargo build --manifest-path native-sdk-release-check/Cargo.toml --release --locked --bin zeno_shortened_batch
```

To replay the recorded one-job preflight, use the producer source from
`relocatable_producer_preflight.producer_source` in the handoff. To
qualify the [split producer](checkpoint-tail-split-design.md), use the
split example and `prover_build.py` from the same companion revision.
The managed capture checks the example source, pinned workspace locks,
Cargo build record and executable digest. Set `GUEST_PROFILE` to
`archived` or `relocatable` and point
`PRODUCER_ELF`, `BOUND_WITNESS`, `BOUND_PUBLIC` and `PROGRAM_KEY`
to the selected profile. The executable defaults to archived when
`ZENO_GUEST_PROFILE` is unset. Run the read-only input check before
staging the circuit archive.

```sh
ZENO_GUEST_PROFILE="$GUEST_PROFILE" "$PROVER" --check-inputs "$PRODUCER_ELF" \
  "$BOUND_WITNESS" "$BOUND_PUBLIC" "$PROGRAM_KEY"
```

Use the same profile and input paths for the proof command. For a managed
run or resume, supply `guest_profile="relocatable"` to
`run_captured_proof` or `verify_captured_proof`.
[Producer preflight results](producer-profile-preflight-results.json)

Verify the archive bytes with `node circuit-archive.mjs --verify-file`.
Retain the observed SHA-256. Verify an existing install with
`python3 -B circuit_stage.py` using the archive, observed SHA-256,
circuit base and budgeted decoded tar byte limit in that order. The base
contains the `v6.1.0` directory with the completed installation marker.

Use the verified circuit base as `SP1_PLONK_CIRCUIT_PATH` and set
`SPV_TASK_SCRATCH` to the owned task's scratch directory. Register empty
proof and public output files there. The native example checks the
program key and the independently prepared public values and verifies
the proof before writing the result.

```sh
ZENO_GUEST_PROFILE="$GUEST_PROFILE" SP1_CIRCUIT_MODE=release \
  "$PROVER" "$PRODUCER_ELF" "$BOUND_WITNESS" \
  "$BOUND_PUBLIC" "$PROGRAM_KEY" "$PROOF_OUT" "$PUBLIC_OUT"
```

## Verify in both Go configurations

Repeat the build and checks with `MODFILE` set to `go.mod`, then `sp1.mod`.
Keep the captured binary and the build metadata from `go_build.py`. Set
the verifier environment from the independent manifest and prover output.

```sh
python3 -B go_build.py "$GO" "$MODFILE"
export SP1_PLONK_CLAIM_BYTES=636
export SP1_PLONK_EXPECTED_PUBLIC="$BOUND_PUBLIC"
export SP1_PLONK_EXPECTED_DIGEST="$BOUND_DIGEST"
export SP1_PLONK_PROGRAM_KEY="$PROGRAM_KEY"
export SP1_PLONK_PROVER_PUBLIC="$PUBLIC_OUT"
export SP1_PLONK_WRAPPED_PROOF="$PROOF_OUT"
export SP1_PLONK_KEY="$INPUTS/plonk_vk.bin"
"$VERIFIER" -test.run='^TestPreparedValidityProof$' -test.v
"$VERIFIER" -test.run='^$' -test.bench='^BenchmarkVerifyPreparedValidityProof$' \
  -test.benchmem -test.benchtime=200ms -test.count=5 -test.cpu=1 -test.v
```

Run the benchmark after its corresponding verification succeeds. Keep
separate build, verification and benchmark captures for each profile.
Record each command's actual exit, completeness and stdout fingerprint.
Include the build stderr fingerprint and the benchmark argument list.
Match each benchmark's claim, proof and verifier SHA-256 to its
verification log before comparing the five samples.

Report the exact architecture, toolchain versions, source and input
digests, program key, proof and public-value digests, circuit archive
SHA-256, both Go exits, wall time and peak RAM and disk use. For a failure,
record the last completed step and its exit. Use the synthetic batch 1
result for reproduction and interoperability evidence.
