package wasm

import (
	"bytes"
	"fmt"
	"sort"
	"testing"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/keys"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/module"
)

func TestExportDeploymentSizes(t *testing.T) {
	pinLifecycleGuest(t)
	for _, size := range []int{MaxDeployChunkData, 128 << 10, MaxCodeSize} {
		name := fmt.Sprintf("deploy-%dkib", size >> 10)
		t.Run(name, func(t *testing.T) {
			plans, codeBytes, chunks := sizeDeploymentInputs(t, size)
			inputs, records, prefixes := encodeLifecycleAdmissions(t, plans)
			native := nextBatchFixture(t, lifecycleDriver(t, inputs), len(plans))
			assertLifecycleResults(t, plans, native.Receipts)
			bundle, err := codec.DecodeBundle(native.Bundle)
			if err != nil || len(bundle) != len(plans) {
				t.Fatalf("incomplete size fixture bundle: %v", err)
			}
			result, err := codec.DecodeExecutionResult(bundle[len(bundle)-1].ExecutionResult)
			if err != nil || !bytes.Equal(result.ReturnData, []byte("deployment size fixture")) {
				t.Fatalf("deployed module did not return its fixture marker: %v", err)
			}
			writeLifecycleFixture(t, name, 2, prefixes[0], prefixes[len(plans)], records, plans, native)
			t.Logf("R2_DEPLOY_SIZE case=%s source_bytes=%d instrumented_bytes=%d chunks=%d inputs=%d da_bytes=%d",
				name, size, codeBytes, chunks, len(plans), len(native.Bundle))
		})
	}
}

func sizeDeploymentInputs(t *testing.T, size int) ([]lifecycleInput, int, int) {
	t.Helper()
	chunks := (size + MaxDeployChunkData - 1) / MaxDeployChunkData
	owner := repeatedAddr(0x45)
	plain := &nom.Momentum{Version: nom.StateRootMomentumVersion, ChainIdentifier: 100, Height: 1199, TimestampUnix: 1700003199}
	plain.Hash = plain.ComputeHash()
	effects := encodeEffects(t, codec.ContractEffects{
		Version: codec.ExecutionResultVersion, GlobalInputIndex: uint64(chunks+3) * 10,
		ReturnData: []byte("deployment size fixture"),
	})
	build := func(padding int) []byte {
		return buildWasmModule(runModuleSpec(nil, 5, []byte{0}, returnBlobBody(blobOffset, len(effects)),
			[]dataSeg{{offset: blobOffset, bytes: effects}, {offset: 4096, bytes: make([]byte, padding)}}))
	}
	padding := sort.Search(size, func(padding int) bool { return len(build(padding)) >= size })
	raw := build(padding)
	if len(raw) != size {
		t.Fatalf("generated %d source bytes, want %d", len(raw), size)
	}
	if err := module.Validate(raw, moduleLimits()); err != nil {
		t.Fatal(err)
	}
	code, err := module.Instrument(raw, moduleLimits())
	if err != nil {
		t.Fatal(err)
	}
	metadata := codec.ContractMetadata{Version: codec.ContractMetadataVersion}.Encode()
	stage := lifecycleStaging(t, raw, metadata, owner, plain, 1200, 2)
	if int(stage.start.ChunkCount) != chunks {
		t.Fatalf("deployment staged %d chunks, want %d", stage.start.ChunkCount, chunks)
	}

	plans := make([]lifecycleInput, 0, chunks+3)
	plans = append(plans, lifecycleInput{args: stage.start, sender: owner, anchor: plain, status: codec.StatusSuccess})
	for i := 0; i < chunks; i++ {
		start := i * MaxDeployChunkData
		chunk := raw[start:min(start+MaxDeployChunkData, len(raw))]
		plans = append(plans, lifecycleChunk(chunk, uint32(i), stage.start.CodeHash, owner, plain))
	}
	target := contractID(owner, uint64(chunks+2)*10, keys.ChainID(admittedFixtureNetwork))
	plans = append(plans,
		lifecycleInput{
			args: codec.DeployFinalizeArgs{CodeHash: stage.start.CodeHash}, sender: owner, anchor: stage.anchor,
			staging: stage.witness, consumedDeployment: stage.commitment, fee: 21, status: codec.StatusSuccess,
		},
		lifecycleInput{
			args: codec.CallL2Args{TargetContract: target, PlasmaLimit: callPlasmaLimit},
			sender: owner, anchor: stage.anchor, code: code, status: codec.StatusSuccess,
		},
	)
	return plans, len(code), chunks
}
