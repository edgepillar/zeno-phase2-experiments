# Replay a source-bound Helios proof

The executable checks a wrapped PLONK proof against one of four pinned Gloas
fixtures before running the same proof and source data inside the qualified
SP1 verifier guest. Use the exact SP1 v6.8.1 dependency selection in the
[original Rust qualification workflow](https://github.com/edgepillar/zeno-phase2-experiments/blob/6a47f198510ddcbe6395289db8ec3dacd2323d5a/.github/workflows/r7-inner-verifier-candidate.yml)
and the guest ELF described in
[the verifier registration record](helios-verifier-guest-registration.json).

Stage helios_replay.rs alongside the Rust files in that workflow's host
build step. With the same locked dependency selection, invoke the binary with the fixture label, the 964-byte wrapped PLONK
proof and the qualified 398,824-byte verifier guest ELF.

    sp1-v681-wrapper-replay --helios current/execution-header wrapped-proof.bin plonk_verify

The valid fixture labels are current/execution-header, current/light-client,
transition/execution-header and transition/light-client. The executable uses
the registered policy and public values in [the frozen vectors](helios-frames.txt).
The submitted file supplies the proof bytes. The proof must bind the SP1
program key and exact public values for the selected fixture.

A successful replay reports the fixture, proof, policy, frame and receipt
digests, receipt length, guest exit code and executor clock units. The
replay is an execution check of the recursive verifier guest. The outer
Zeno STF proof has a separate qualification step.
