# Split checkpoint proving and PLONK wrapping

This design follows SP1 SDK v6.10.0 at `d83ed91f96701209613720708f36ffce0e98ed33` and the v6.1.0 PLONK circuit.
The checked-in producer still uses one CPU job. The split producer provides a separate path for the verified handoff. Its native proof runs remain open.

## Stage boundaries

| Stage | Input | Output | Runner sizing |
| --- | --- | --- | --- |
| Core and Compress | Pinned guest ELF and bound witness | SDK `SP1ProofWithPublicValues` containing a `Compressed` proof | 16+ CPU cores and the upstream 16 GB RAM minimum. Size the actual job from measurements. |
| Shrink, Wrap and PLONK | Verified compressed proof and its expected public values | Verified PLONK proof in the existing Zeno envelope | 16+ CPU cores and the existing Zeno 64 GiB job memory floor. Recommend 96–128 GiB. |

The upstream requirements report about 60 GB of memory for PLONK wrapping. The fixed circuit and its release artifacts also apply to the second stage of the split.
[SP1 hardware requirements](https://docs.succinct.xyz/docs/sp1/getting-started/hardware-requirements#local-proving)

The SDK's `.compressed()` and `.plonk()` choose an output mode for a request started from the program and stdin. A second `.plonk()` request repeats Core and Compress. The underlying SP1 worker has a separate path. The controller passes the compressed artifact to `run_shrink_wrap`, then passes its `SP1WrapProof` output to `run_plonk`. The latter proves and verifies with the pinned PLONK circuit. The local node also exposes `shrink_wrap` for a compressed proof. A companion adapter can use the worker stages and their typed artifacts to avoid a second guest proving run.
[SDK modes](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/sdk/src/prover/prove.rs#L88-L123) ·
[CPU request](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/sdk/src/cpu/prove.rs#L95-L107) ·
[Controller sequence](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/prover/src/worker/controller/mod.rs#L425-L456) ·
[Worker methods](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/prover/src/worker/prover/engine.rs#L132-L145) ·
[Local node method](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/prover/src/worker/node/full/mod.rs#L258-L301)

## Handoff checks

1. Verify the [fixture manifest](checkpoint-tail-handoff.json), derive the program key from the selected ELF and compare it with the expected key. Generate the compressed proof with the bound witness. Compare the bundled public values byte-for-byte with the 636-byte claim. Verify the compressed proof with the SDK against the program key and successful guest exit before retaining the bundle.
2. Retain the serialized SDK bundle and a bounded receipt that pins its length and SHA-256, SDK commit, circuit version, fixture profile, guest ELF and bound witness digests, program key and expected claim digest. Record the command exit, output completeness, wall time, peak RAM and peak disk. The bundle contains proof material and public values. Keep the witness within the original runner’s input boundary.
3. On the wrap runner, match the receipt against the original manifest, expected witness digest and expected claim digest. Check the bundle length and SHA-256 before bounded decoding. Require the compressed variant, exact circuit version and exact expected public bytes. Verify its proof against the key derived from the same pinned ELF again. Then stage the verified v6.1.0 circuit and feed the typed compressed proof to Shrink/Wrap. Pass its typed output to PLONK.
4. Verify the resulting proof with the pinned release key. Apply the existing checks for the program key, masked SHA-256 public digest, success exit word, recursion root, nonce and 964-byte envelope. Pass the same proof and exact public claim through both Go module profiles. Retain the second command’s exit, output completeness and resource measurements independently.

[SDK serialization](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/sdk/src/proof.rs#L56-L110) ·
[SDK verification](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/sdk/src/prover.rs#L143-L218) ·
[PLONK worker verification](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/prover/src/worker/prover/recursion.rs#L802-L864)

## Qualification

Verify the locked adapter build before scheduling either stage. Run Core and Compress for one pinned fixture profile on the sized runner. Require a completed compressed output that the second runner verifies independently. Qualify Shrink, Wrap and PLONK on the same bundle with a runner that meets the existing floor. Compare the public statement and wrapper format to the one-job producer and report each stage's measured memory use.

The [one-job runner](checkpoint-tail-runner.md) remains available. The source check establishes the upstream call boundary. Compressed bundle creation, a cross-runner transfer, and the native Zeno PLONK wrap are pending.

### Check the Linux allocation before staging inputs

The reviewed native producers support Linux arm64 and amd64 for the
`linux-rebuild` fixture. Confirm `uname -m` reports `aarch64` for arm64 or
`x86_64` for amd64 and select the matching producer. Check the CPUs
guaranteed by the job scheduler alongside the
visible CPU count. Core and Compress requires at least 16 allocated CPUs
and 16 GB of effective job memory. Allow at least 10 GB for the SP1
runtime, plus space for the checkout, any producer build, and the
managed store's required reserve.

From this directory on the intended runner, check the allocation before
staging inputs. `MANAGED_ROOT` is the existing store for this run.
Report the scheduler allocation and the measured limits without the
storage path. The Python check reports the process CPU affinity and the
tightest visible cgroup CPU quota. This is an upper bound on CPU
capacity. Confirm the scheduler allocation separately.

```sh
uname -s -m
df -Pk "$MANAGED_ROOT"
python3 -B runner_memory.py --phase compression
```

Use `python3 -B runner_memory.py --phase plonk` on the wrap
runner and check its free space with the
[one-job memory preflight](checkpoint-tail-runner.md). The wrap requires
at least 64 GiB of effective job memory and has a 106 GiB initial
free-disk estimate. Reserve it after verifying a completed compressed
bundle independently.
[SP1 local-proving requirements](https://docs.succinct.xyz/docs/sp1/getting-started/hardware-requirements#local-proving)

## Build and invoke the split producer

For managed execution, use the pinned SP1 workspace build from the
[runner guide](checkpoint-tail-runner.md#run-the-native-prover).
Stage the split `zeno_shortened_batch.rs` from the same companion
revision as `prover_build.py` under `crates/sdk/examples/`. Build the
native-gnark release example with locked workspace dependencies and a
Cargo JSON report. Capture that build within owned storage. Use its
executable stdout and build metadata stderr as the `prover` capture
for the managed functions.

The published SDK crate build is available for local input checks.
Its package lock and binary target differ from the Git workspace
example. The managed capture checker expects the workspace layout and
lockfile, and validates the Cargo example record.

```sh
cargo build --manifest-path native-sdk-release-check/Cargo.toml \
  --release --locked --bin zeno_shortened_batch
```

### Linux rebuild profile

`GUEST_PROFILE=linux-rebuild` selects the reproducible Linux arm64
guest and checkpoint-tail batch 1, range `[3, 4)`. Use the [Linux arm64 build workflow](../../../SP1-GUEST.md#rebuild-the-released-linux-arm64-guest)
with the pinned companion sources to regenerate the candidate ELF. Its SHA-256 is
`1df75c502358f04309fa002df6890b87233d2aa3266e8582fe6190fa32307ba5`.
Use the light setup with `guest_profile="linux-rebuild"` and regenerate
the draft witness and public claim from the published checkpoint seeds.
Bind the draft with `bind_replay.py --guest-profile linux-rebuild
--batch-id 1`, using the setup receipt from that ELF. The producer
independently checks the expected program key and byte digests.
Set `guest_profile="linux-rebuild"` in each managed stage.
Build the producer from this source revision or use the reviewed Linux
workspace archive. Its manifest pins the run, attempt, archive hash,
Cargo report and executable. Use `hosted_prover.py --check-archive
--guest-profile linux-rebuild` for read-only verification. To capture
the executable, call the same tool inside an owned storage task with
`--guest-profile linux-rebuild` and the verified archive. The retained
producer archive below is the same build and remains available after
the Actions artifact expires.
[Workspace archive record](hosted-linux-rebuild-workspace-results.json) ·
[Workspace build and input check](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47231599328/attempts/1)
[Fixed-path build](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47224181325/attempts/1) ·
[Linux setup and execution](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47226297963/attempts/1)

### Linux amd64 host

The native amd64 producer accepts the same fixture and program key as
the arm64 producer. The official amd64 CLI independently derived the
expected program key from the transferred ELF. Both supported hosts
can use the retained fixture archive. When neither fixture copy is
available, rebuild the exact guest with the pinned arm64 path. A
separate source build with the amd64 guest toolchain produced a
different ELF and stopped at the hash check.
[amd64 producer and host comparison](hosted-linux-amd64-workspace-results.json)

Select `host_arch = "amd64"` for the amd64 producer archive. That setting
changes the host executable and leaves the `linux-rebuild` guest profile
and input pins intact.

Native proof compression and PLONK wrapping for this profile remain open.

### Check the hosted checkpoint inputs

Use the [pinned input archive](https://github.com/edgepillar/zeno-phase2-experiments/releases/download/checkpoint-inputs-linux-amd64-v1/zeno-synthetic-checkpoint-linux-rebuild.zip)
for either native host architecture. It contains the verified Linux
arm64 guest ELF, bound witness, expected public claim, masked digest and
program key. The archive has SHA-256
`cde17b14229d5cda9d4490b73634b7208495a296714d49433ddfc0b7dfe699c8`.
The [original Actions artifact](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47237077256/artifacts/15789194517)
has the same bytes as the release archive. Check the archive before
importing or extracting any inputs.

```sh
python3 -B hosted_fixture.py "$FIXTURE_ZIP"
```

The command checks the full archive, each input fingerprint, the
program key in the witness and public claim, and the masked public
digest. It prints a receipt and leaves the input archive untouched.
If neither copy is available, use the fixed-path arm64 build and
fixture binding procedure above.

### Stage the reviewed Linux inputs

For the `linux-rebuild` profile, select the producer archive for this
host, set `SPV_TASK_SCRATCH` to the existing owned job scratch, and
stage the verified fixture and producer together.

```sh
python3 -B hosted_fixture.py "$FIXTURE_ZIP" --stage-producer "$PRODUCER_ZIP"
```

The command prints the archive and file fingerprints without the
scratch path. It creates `checkpoint-inputs/` inside the job scratch,
refuses an existing staging directory, and leaves an incomplete
producer without execute permission if archive validation fails.
Retain the successful staging receipt with the run. The command
leaves both source archives intact.

On the independent verifier, use the same source archives and add
`--omit-witness` to stage the producer, ELF and public inputs.
The command still authenticates the full fixture archive. The
receiver needs the witness fingerprint in its receipt.

```sh
python3 -B hosted_fixture.py "$FIXTURE_ZIP" --stage-producer "$PRODUCER_ZIP" --omit-witness
```

### Run the Linux checkpoint compression command

Set `SPV_TASK_SCRATCH` to a fresh owned job directory. Confirm the
scheduler allocation and select the verified producer archive for
that host. The command checks the visible CPU and memory limits
before staging the pinned fixture and producer.

```sh
python3 -B run_linux_checkpoint.py compress "$FIXTURE_ZIP" "$PRODUCER_ZIP"
```

The command reserves 32 GiB for observed filesystem growth in
addition to the 10 GiB free-space floor and the staged inputs.
It writes the bounded native logs and separate start and result records
under `checkpoint-run/`. The default timeout is one hour. Set
`--timeout-seconds` if the allocation requires another duration.

Retain `checkpoint-compressed.bin`, `checkpoint-compressed.txt`
and `run-result.json` when the result reports `compressed`.
The record includes the bundle and receipt fingerprints and the actual
native exit. A start record without a terminal result leaves the outcome
unknown. The receiver runs its own native verification.

Use `check-inputs` in a separate owned job directory to confirm
the staged inputs on a smaller Linux host before scheduling compression.

### Independently verify the compressed checkpoint

On a separate Linux job, use the same verified fixture archive and the
reviewed producer for that host. Set `SPV_TASK_SCRATCH` to the owned
receiver scratch. Set `RECEIPT_SHA256` from the completed compression
record and supply the received bundle and receipt.

```sh
python3 -B run_linux_checkpoint.py verify-compressed "$FIXTURE_ZIP" "$PRODUCER_ZIP" \
  --bundle "$BUNDLE" --receipt "$RECEIPT" --receipt-sha256 "$RECEIPT_SHA256"
```

The command checks the received bytes, stages the native verifier
without writing the witness, and records the native verification with
the received fingerprints. Retain `checkpoint-run/run-result.json`.
Use the result for the wrap handoff after
`independent_proof_verification` reports `PASS`.

### Wrap the independently verified checkpoint

Use a separate admitted Linux job and the verified PLONK circuit
installation from the [circuit staging instructions](checkpoint-tail-runner.md#run-the-native-prover).
Retain the independent verifier's `run-result.json` and its SHA-256
across the transfer. Use the same bundle, receipt and sender digest.

```sh
python3 -B run_linux_checkpoint.py wrap-compressed "$FIXTURE_ZIP" "$PRODUCER_ZIP" \
  --bundle "$BUNDLE" --receipt "$RECEIPT" --receipt-sha256 "$RECEIPT_SHA256" \
  --receiver-report "$RECEIVER_REPORT" --receiver-report-sha256 "$RECEIVER_REPORT_SHA256" \
  --circuit-base "$SP1_PLONK_CIRCUIT_PATH"
```

The command checks the Linux CPU allocation and 64 GiB job memory
floor. It binds the independent result to the received bundle and
receipt. The Rust producer verifies the compressed proof again and
checks the installed release key before wrapping. Retain
`wrapped-proof.bin`, `prover-public.bin` and `run-result.json` when it
reports `wrapped`. Run the [two Go verification configurations](checkpoint-tail-runner.md#verify-in-both-go-configurations)
on those exact outputs.

### Direct invocation

With the staged inputs, use these paths on the compression runner.

```sh
INPUTS="$SPV_TASK_SCRATCH/checkpoint-inputs"
GUEST_PROFILE=linux-rebuild
PROVER="$INPUTS/zeno_shortened_batch"
ELF="$INPUTS/candidate.elf"
BOUND_WITNESS="$INPUTS/linux.witness"
EXPECTED_PUBLIC="$INPUTS/linux.public"
PROGRAM_KEY=$(cat "$INPUTS/program.key")
```

For a locally built producer, set the same variables to the inputs
verified for that build. Use the same guest profile, ELF, expected public
claim and program key for both jobs. On the first job, prepare the
bound witness and register empty bundle and receipt output files
in managed scratch.

```sh
ZENO_GUEST_PROFILE="$GUEST_PROFILE" "$PROVER" --compressed "$ELF" \
  "$BOUND_WITNESS" "$EXPECTED_PUBLIC" "$PROGRAM_KEY" "$BUNDLE" "$RECEIPT"
```

Retain the completed job's bundle, receipt, and printed receipt
SHA-256 from its completion log. Transfer the bundle and receipt
to the independent receiver. Set `RECEIPT_SHA256` from the completed
producer record and `WITNESS_SHA256` from the independently bound
fixture.

For the `linux-rebuild` fixture, check the transferred bytes before
starting native verification.

```sh
python3 -B check_compressed_handoff.py "$BUNDLE" "$RECEIPT" --receipt-sha256 "$RECEIPT_SHA256"
```

The command fingerprints the bounded bundle and checks the exact
receipt against the pinned fixture and the producer's reported
SHA-256. It reports `proof_verification: NOT_RUN`.
Run the native verifier before reserving PLONK resources.

```sh
ZENO_GUEST_PROFILE="$GUEST_PROFILE" "$PROVER" --verify-compressed "$ELF" \
  "$WITNESS_SHA256" "$EXPECTED_PUBLIC" "$PROGRAM_KEY" \
  "$BUNDLE" "$RECEIPT" "$RECEIPT_SHA256"
```

For the final job, check the Linux job memory floor with
[runner_memory.py](runner_memory.py), stage the verified circuit,
and set `SP1_PLONK_CIRCUIT_PATH`. Register empty proof and public
output files. The runner verifies the compressed proof again before
running the two worker stages.

```sh
ZENO_GUEST_PROFILE="$GUEST_PROFILE" SP1_CIRCUIT_MODE=release \
  SP1_PLONK_CIRCUIT_PATH="$SP1_PLONK_CIRCUIT_PATH" \
  "$PROVER" --wrap-compressed "$ELF" "$WITNESS_SHA256" \
  "$EXPECTED_PUBLIC" "$PROGRAM_KEY" "$BUNDLE" "$RECEIPT" \
  "$RECEIPT_SHA256" "$PROOF_OUT" "$PUBLIC_OUT"
```

The compressed bundle is capped at 64 MiB. Its byte count and
SHA-256 are checked before decoding. Verification checks the
release proof variant, program key, exact claim and successful
guest exit. Use the [one-job runner's Go verification steps](checkpoint-tail-runner.md#verify-in-both-go-configurations)
for final proof qualification.

## Run the stages with managed storage

Use one owned task per stage and capture the local executables
with the standard producer and Go build helpers. Compression and
independent transfer verification use the producer executable.
The PLONK job also needs both Go verifier captures. Set `guest_profile`
once for every stage. The examples use the verified `linux-rebuild`
inputs. An archived or relocatable run uses its own matching setup,
fixture and producer capture.

```python
from proof_run import run_captured_compression, run_captured_proof

guest_profile = "linux-rebuild"
compressed = run_captured_compression(
    sender_task, setup_receipt=setup, manifest=manifest, batch="shortened-tail",
    captures=sender_captures, method=storage_method,
    prove_timeout=compression_timeout, guest_profile=guest_profile,
)
```

The pinned hosted Linux arm64 producer can also be captured from its
retained archive. Use the [Linux rebuild receipt](hosted-linux-rebuild-workspace-results.json)
for the `linux-rebuild` profile on arm64, or its [amd64 counterpart](hosted-linux-amd64-workspace-results.json). The [historical receipt](hosted-workspace-build-results.json)
covers the archived and relocatable profiles. Verify the repository,
run attempt, artifact ID, byte count and digest before importing the
ZIP into owned storage.
The intake checks the full archive, the completed Cargo example report
and the matching ELF. The proof runner checks the native target and
requires this exact provenance before using the executable.

```python
from hosted_prover import reviewed_evidence

host_arch = "arm64"  # Set to "amd64" when using the reviewed amd64 producer.
evidence = reviewed_evidence(guest_profile, host_arch=host_arch)
archive = evidence["archive"]
binary = evidence["build"]["example"]
verified_zip = sender_task.store.object(archive["sha256"], archive["bytes"])
sender_captures = {
    "prover": sender_task.run(
        [python, "-B", str(companion / "research/proving/sp1-plonk/hosted_prover.py"),
         "--guest-profile", guest_profile, "--host-arch", host_arch, str(verified_zip)],
        stdout_limit=binary["bytes"], expected_stdout_bytes=binary["bytes"],
        expected_stdout_sha=binary["sha256"],
    )
}
```

Here `python` is the Python executable and `companion` is the reviewed
companion checkout. This capture can be prepared on another host.
Core/Compress and the wrap run still require their respective Linux
job resources. The historical producer was captured in owned storage.
The Linux rebuild archive passed read-only intake on Linux arm64.
[Historical managed capture](managed-hosted-prover-results.json) · [Linux archive verification](https://github.com/edgepillar/zeno-phase2-experiments/actions/runs/47234530770/attempts/1)

### Recover the producer after hosted artifact expiry

The [Linux arm64 producer release archive](https://github.com/edgepillar/zeno-phase2-experiments/releases/download/checkpoint-producer-linux-arm64-v1/zeno-synthetic-producer-linux-arm64.zip) is the reviewed
27,817,765-byte Actions archive. Its SHA-256 is
`0b8e25f36d5b255e72b111737ce9a69adee8da869dc358416a423a17f6a4d86d`.
Use this archive on arm64 with the same guest and fixture as amd64.

The [Linux amd64 producer release archive](https://github.com/edgepillar/zeno-phase2-experiments/releases/download/checkpoint-inputs-linux-amd64-v1/zeno-synthetic-producer-linux-amd64.zip)
preserves the 28,717,180 bytes of the reviewed Actions archive. The Actions
download expires after one day. Its SHA-256 is
`0402622ab623317082b80934e5e8ec6d8986590f03931cceb3f90ce27088f8a2`.
Use the existing archive intake to check the Cargo report and ELF before
capturing the executable.

```sh
python3 -B hosted_prover.py --guest-profile linux-rebuild --host-arch amd64 \
  --check-archive "$AMD64_PRODUCER_ZIP"
```

If the archive is unavailable, rebuild from the pinned workspace using
the local build procedure above. Record the new Cargo report, executable
digest and native target with `prover_build.py`. Repeat the read-only
checkpoint input check on the new executable. Use the resulting local
build capture as the `prover` input.
[Linux rebuild workflow](https://github.com/edgepillar/zeno-phase2-experiments/blob/cb0162697aa2ff194d1a5a374cb4d1dc24265306/.github/workflows/linux-sp1-workspace-handoff.yml) ·
[Linux rebuild controller](https://github.com/edgepillar/zeno-phase2-experiments/blob/cb0162697aa2ff194d1a5a374cb4d1dc24265306/.github/qualification/sp1-workspace.py)

The sender checks the memory budget before proving and retains the
bundle and receipt by SHA-256. Retain the completed compression
record. Verify the SHA-256 and byte counts before importing the two
retained payloads into the receiver's managed store. Pass the sender's
compression record alongside the already verified setup and fixture
manifest. The receiver uses the bound witness digest, the pinned guest
ELF and the independently prepared public claim and digest.

Run the independent verification task before provisioning the
PLONK job. It invokes the native light verifier with the pinned
inputs and retains the receiver executable, handoff and command
pins. Circuit staging and the Go verifiers run in the PLONK job.

```python
from proof_run import verify_captured_compression

verified_transfer = verify_captured_compression(
    verification_task, compressed_record=received_compression_record,
    setup_receipt=setup, manifest=manifest, batch="shortened-tail",
    captures=receiver_producer_capture, method=storage_method,
    verify_timeout=verification_timeout, guest_profile=guest_profile,
)
```

`receiver_producer_capture` is a mapping with a single `prover`
entry. Retain `compressed-transfer-verification.json` with the
completed task. The final job independently verifies the pinned
bundle again on its own runner.

Both Linux arm64 Go verifier captures use Go 1.25.14 and the
published v6.1.0 proof. The isolated Linux guest built the tagged
tests with the two locked module profiles and verified the fixture
with each executable. [Go verifier capture results](linux-arm64-managed-go-verifier-results.json)
The historical captures remain bound to their recorded source files.
Use a new managed Go build capture for this public checkout.

```python
result = run_captured_proof(
    receiver_task, transfer=circuit_transfer, setup_receipt=setup,
    manifest=manifest, batch="shortened-tail", captures=receiver_captures,
    method=storage_method, decoded_limit=circuit_limit,
    prove_timeout=wrap_timeout, guest_profile=guest_profile,
    compressed_record=received_compression_record,
)
```

The receiver checks the 64 GiB memory floor, confirms the transferred
compressed proof with the native verifier and then stages the PLONK
circuit. It retains the wrapped proof and runs both Go verifier
configurations. To repeat only those Go checks, pass the retained
producer record to `verify_captured_proof`.

The proof and Settlement rehearsal summaries include the retained
bundle, receipt and receiver-output fingerprints. Keep the completed
receiver command output with the records used for a Go-only replay.
