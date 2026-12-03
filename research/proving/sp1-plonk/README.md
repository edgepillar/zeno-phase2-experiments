# SP1 v6.1.0 PLONK verifier

The Go experiment verifies the published SP1 v6.1.0 fixture with the
upstream gnark and SP1 dependency profiles. The test suite covers the
release key, canonical input words, synthetic decoder inputs, and the
registered verifier request. Proof generation and node integration
have separate qualification.

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| [Published SP1 v6.1.0 proof](https://github.com/AbdelStark/verifiable-inference-ethereum/blob/79e53c451c8db1acbd82dd22bab19cdd3a36a8d7/contracts/fixtures/tinyllama.plonk.json) | 2,128 | `e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16` |
| [SP1 v6.1.0 verification key](https://github.com/succinctlabs/sp1/blob/d454975ac7c1126097e36eceda9bce2cb9899da4/crates/verifier/vk-artifacts/plonk_vk.bin) | 34,368 | `5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac` |

Use Go 1.25.14. Set `SP1_PLONK_FIXTURE` and `SP1_PLONK_KEY` to the
verified input files. Run from this directory.

```sh
for modfile in go.mod sp1.mod; do
  GOWORK=off CGO_ENABLED=0 go test -mod=readonly -modfile="$modfile" -count=1 ./...
  GOWORK=off CGO_ENABLED=0 go test -mod=readonly -modfile="$modfile" \
    -run '^$' -bench '^BenchmarkVerifyWrappedProof$' \
    -benchmem -benchtime=200ms -count=5 -cpu=1 .
done
```

[Historical verifier measurements](results.json) ·
[Synthetic input controls](input_validation_test.go) ·
[Checkpoint runner](checkpoint-tail-runner.md) ·
[Split proving design](checkpoint-tail-split-design.md)
