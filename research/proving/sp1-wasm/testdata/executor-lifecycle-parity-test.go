package wasm

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"

	claim "github.com/edgepillar/zeno-phase2-experiments/research/proving/settlement-claim"
	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/batch"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/ledger"
	"github.com/Zeno-L2/zeno-executor/internal/state"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/keys"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/module"
)

type lifecycleInput struct {
	args               codec.InputArgs
	sender             types.Address
	chunk              []byte
	staging            []byte
	code               []byte
	anchor             *nom.Momentum
	fee                uint64
	status             codec.Status
	consumedDeployment types.Hash
}

func pinLifecycleGuest(t *testing.T) {
	t.Helper()
	key, err := hex.DecodeString("00328e6c6e2ee28f00c0d738dea997989698495545ea906cd27d3f192e7bd1e6")
	if err != nil || len(key) != 32 {
		t.Fatal("invalid released guest program key pin")
	}
	previous := batchFixtureProgram
	batchFixtureProgram = types.Hash(key)
	t.Cleanup(func() { batchFixtureProgram = previous })
}

func TestExportDeploymentLifecycle(t *testing.T) {
	pinLifecycleGuest(t)
	t.Run("anchored", func(t *testing.T) { exportLifecycleClaims(t, "lifecycle", 1) })
	t.Run("consumed", func(t *testing.T) { exportLifecycleClaims(t, "consumed-deployment", 2) })
}

func lifecycleAdmissions(t *testing.T, profile uint16) ([]lifecycleInput, []ledger.Input, []claim.AdmissionRecord, []claim.InputPrefix) {
	t.Helper()
	plans := lifecycleInputs(t, profile)
	inputs, records, prefixes := encodeLifecycleAdmissions(t, plans)
	return plans, inputs, records, prefixes
}

func encodeLifecycleAdmissions(t *testing.T, plans []lifecycleInput) ([]ledger.Input, []claim.AdmissionRecord, []claim.InputPrefix) {
	t.Helper()
	inputs := make([]ledger.Input, 0, len(plans))
	records := make([]claim.AdmissionRecord, 0, len(plans))
	start := claim.NewInputPrefix(plans[0].anchor.ChainIdentifier, repeatedHash(0xc1), admittedFixtureDomain)
	prefixes := []claim.InputPrefix{start}
	for ordinal, plan := range plans {
		index := uint64(ordinal+1) * 10
		header := plan.anchor
		payload, err := (codec.Input{SourceAccountBlockHash: types.NewHash(binary.BigEndian.AppendUint64(nil, index)), Args: plan.args}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		input := ledger.Input{Ctx: domain.InputContext{
			GlobalInputIndex: index, L1Sender: plan.sender, MomentumHeight: header.Height,
			MomentumTime: header.TimestampUnix, MomentumHash: header.Hash, SourceData: plan.chunk,
		}, Payload: payload}
		record := claim.AdmissionRecord{
			DomainID: admittedFixtureDomain, Ordinal: uint64(ordinal), GlobalIndex: index, Sender: plan.sender,
			Anchor:       claim.AdmissionAnchor{Version: header.Version, Height: header.Height, UnixTime: header.TimestampUnix, Hash: header.Hash, StateRoot: header.StateRoot},
			DeveloperFee: [32]byte(u256(plan.fee)), Input: payload, ConsumedDeployment: plan.consumedDeployment,
		}
		next, err := prefixes[len(prefixes)-1].Append(record)
		if err != nil {
			t.Fatal(err)
		}
		prefixes = append(prefixes, next)
		records = append(records, record)
		inputs = append(inputs, input)
	}
	return inputs, records, prefixes
}

func exportLifecycleClaims(t *testing.T, name string, profile uint16) {
	t.Helper()
	plans, inputs, records, prefixes := lifecycleAdmissions(t, profile)
	start := prefixes[0]
	full := nextBatchFixture(t, lifecycleDriver(t, inputs), len(plans))
	assertLifecycleResults(t, plans, full.Receipts)
	writeLifecycleFixture(t, name+"-full", profile, start, prefixes[len(plans)], records, plans, full)

	const staged = 3
	driver := lifecycleDriver(t, inputs)
	staging, found, err := driver.NextBatchTo(inputs[staged-1].Ctx.GlobalInputIndex)
	if err != nil || !found || len(staging.Receipts) != staged || staging.Commitment.PreStateRoot != staging.Commitment.PostStateRoot {
		t.Fatalf("native staging prefix did not close unchanged: %v", err)
	}
	assertLifecycleResults(t, plans[:staged], staging.Receipts)
	writeLifecycleFixture(t, name+"-staging", profile, start, prefixes[staged], records[:staged], plans[:staged], staging)
	suffix := nextBatchFixture(t, driver, len(plans)-staged)
	if suffix.Commitment.PreStateRoot != staging.Commitment.PostStateRoot || suffix.Commitment.PostStateRoot != full.Commitment.PostStateRoot {
		t.Fatal("split execution produced different state roots")
	}
	assertLifecycleResults(t, plans[staged:], suffix.Receipts)
	writeLifecycleFixture(t, name+"-resume", profile, prefixes[staged], prefixes[len(plans)], records[staged:], plans[staged:], suffix)
}

func TestExportDeploymentPartitions(t *testing.T) {
	pinLifecycleGuest(t)
	t.Run("compiler-only", func(t *testing.T) {
		exportDeploymentPartitions(t, "compiler", []int{9, 16, 17})
	})
	t.Run("witness-bytes", func(t *testing.T) {
		exportDeploymentPartitions(t, "bounded", []int{5, 16, 17})
	})
}

func exportDeploymentPartitions(t *testing.T, name string, ends []int) {
	t.Helper()
	const profile = 2
	plans, inputs, records, prefixes := lifecycleAdmissions(t, profile)
	if len(plans) != 17 || ends[len(ends)-1] != len(plans) {
		t.Fatal("partition fixture must cover the full lifecycle")
	}
	driver := lifecycleDriver(t, inputs)
	var previousRoot types.Hash
	start := 0
	for index, end := range ends {
		last := inputs[end-1].Ctx.GlobalInputIndex
		part, found, err := driver.NextBatchTo(last)
		if err != nil || !found || len(part.Receipts) != end-start {
			t.Fatalf("native partition [%d,%d) is incomplete: %v", start, end, err)
		}
		id := admittedFixtureBatch + uint64(index)
		commitment := part.Commitment
		if commitment.BatchID != id || commitment.PreStateRoot != previousRoot {
			t.Fatalf("native partition [%d,%d) changed the batch boundary", start, end)
		}
		assertLifecycleResults(t, plans[start:end], part.Receipts)
		writeLifecycleFixture(t, fmt.Sprintf("%s-%d", name, id), profile,
			prefixes[start], prefixes[end], records[start:end], plans[start:end], part)
		previousRoot = commitment.PostStateRoot
		start = end
	}
	_, found, err := driver.NextBatch()
	if err != nil || found {
		t.Fatalf("native partition did not consume the whole lifecycle: %v", err)
	}
}

func lifecycleInputs(t *testing.T, profile uint16) []lifecycleInput {
	t.Helper()
	owner, successor := repeatedAddr(0x31), repeatedAddr(0x32)
	newOwner := codec.ContractMetadata{Version: codec.ContractMetadataVersion, UpgradePolicy: codec.PolicyOwnerUpgradeable, Owner: owner}.Encode()
	immutable := codec.ContractMetadata{Version: codec.ContractMetadataVersion}.Encode()
	chainID := keys.ChainID(admittedFixtureNetwork)
	target := contractID(owner, 40, chainID)
	firstEffects := encodeEffects(t, codec.ContractEffects{
		Version: codec.ExecutionResultVersion, GlobalInputIndex: 60,
		StateDiff: []codec.LocalStateDiffEntry{{LocalKey: []byte("lifecycle"), Value: []byte{7}}},
	})
	first := buildWasmModule(runModuleSpec(nil, 1, []byte{0}, returnBlobBody(blobOffset, len(firstEffects)), []dataSeg{
		{offset: blobOffset, bytes: firstEffects}, {offset: 4096, bytes: make([]byte, MaxDeployChunkData)},
	}))
	second := blobModule(encodeEffects(t, codec.ContractEffects{
		Version: codec.ExecutionResultVersion, GlobalInputIndex: 110,
		StateDiff: []codec.LocalStateDiffEntry{{LocalKey: []byte("lifecycle"), Value: []byte{9}}},
	}))
	firstCode, err := module.Instrument(first, moduleLimits())
	if err != nil {
		t.Fatal(err)
	}
	secondCode, err := module.Instrument(second, moduleLimits())
	if err != nil {
		t.Fatal(err)
	}
	plain := &nom.Momentum{Version: nom.StateRootMomentumVersion, ChainIdentifier: 100, Height: 1099, TimestampUnix: 1700003099}
	plain.Hash = plain.ComputeHash()
	stage1 := lifecycleStaging(t, first, newOwner, owner, plain, 1100, profile)
	stage2 := lifecycleStaging(t, second, immutable, successor, stage1.anchor, 1101, profile)
	invalid := []byte("invalid wasm header")
	stage3 := lifecycleStaging(t, invalid, immutable, successor, stage2.anchor, 1102, profile)
	start1, start2, start3 := stage1.start, stage2.start, stage3.start
	anchor1, anchor2, anchor3 := stage1.anchor, stage2.anchor, stage3.anchor
	if start1.ChunkCount != 2 || start2.ChunkCount != 1 {
		t.Fatal("fixture did not exercise both one and two deployment chunks")
	}
	return []lifecycleInput{
		{args: start1, sender: owner, anchor: plain, status: codec.StatusSuccess},
		lifecycleChunk(first[:MaxDeployChunkData], 0, start1.CodeHash, owner, plain),
		lifecycleChunk(first[MaxDeployChunkData:], 1, start1.CodeHash, owner, plain),
		{args: codec.DeployFinalizeArgs{CodeHash: start1.CodeHash}, sender: owner, anchor: anchor1, staging: stage1.witness, consumedDeployment: stage1.commitment, fee: 21, status: codec.StatusSuccess},
		{args: codec.BuyStorageArgs{ContractID: target, Bytes: 128}, sender: owner, anchor: anchor1, fee: 8, status: codec.StatusSuccess},
		{args: codec.CallL2Args{TargetContract: target, PlasmaLimit: callPlasmaLimit}, sender: owner, anchor: anchor1, code: firstCode, status: codec.StatusSuccess},
		{args: codec.TransferOwnershipArgs{ContractID: target, NewOwner: successor}, sender: owner, anchor: anchor1, status: codec.StatusSuccess},
		{args: start2, sender: successor, anchor: anchor1, status: codec.StatusSuccess},
		lifecycleChunk(second, 0, start2.CodeHash, successor, anchor1),
		{args: codec.UpgradeArgs{ContractID: target, NewCodeHash: start2.CodeHash}, sender: successor, anchor: anchor2, staging: stage2.witness, consumedDeployment: stage2.commitment, fee: 21, status: codec.StatusSuccess},
		{args: codec.CallL2Args{TargetContract: target, PlasmaLimit: callPlasmaLimit}, sender: successor, anchor: anchor2, code: secondCode, status: codec.StatusSuccess},
		{args: codec.TransferOwnershipArgs{ContractID: target}, sender: successor, anchor: anchor2, status: codec.StatusSuccess},
		{args: codec.TransferOwnershipArgs{ContractID: target, NewOwner: owner}, sender: successor, anchor: anchor2, status: codec.StatusUnauthorized},
		{args: codec.BuyStorageArgs{ContractID: repeatedHash(0x91), Bytes: 1}, sender: successor, anchor: anchor2, fee: 1, status: codec.StatusValidationFailed},
		{args: start3, sender: successor, anchor: anchor2, status: codec.StatusSuccess},
		lifecycleChunk(invalid, 0, start3.CodeHash, successor, anchor2),
		{args: codec.DeployFinalizeArgs{CodeHash: start3.CodeHash}, sender: successor, anchor: anchor3, staging: stage3.witness, consumedDeployment: stage3.commitment, fee: 21, status: codec.StatusValidationFailed},
	}
}

func lifecycleChunk(data []byte, index uint32, hash types.Hash, owner types.Address, anchor *nom.Momentum) lifecycleInput {
	return lifecycleInput{
		args:   codec.DeployChunkArgs{CodeHash: hash, ChunkIndex: index, ChunkHash: types.NewHash(data)},
		sender: owner, chunk: data, anchor: anchor, status: codec.StatusSuccess,
	}
}

type lifecycleStage struct {
	start      codec.DeployStartArgs
	anchor     *nom.Momentum
	witness    []byte
	commitment types.Hash
}

func lifecycleStaging(t *testing.T, source, metadata []byte, owner types.Address, parent *nom.Momentum, height uint64, profile uint16) lifecycleStage {
	t.Helper()
	args := codec.DeployStartArgs{CodeHash: types.NewHash(source), MetadataHash: types.NewHash(metadata),
		TotalSize: uint64(len(source)), ChunkCount: uint32((len(source) + MaxDeployChunkData - 1) / MaxDeployChunkData), Metadata: metadata}
	record := &definition.DeployRecord{
		DeployRecordKey: definition.DeployRecordKey{DomainId: admittedFixtureDomain, Deployer: owner, CodeHash: args.CodeHash},
		MetadataHash:    args.MetadataHash, TotalSize: args.TotalSize, ChunkCount: args.ChunkCount, StartHeight: parent.Height, ReceivedCount: args.ChunkCount,
	}
	storage := db.DisableNotFound(db.NewMemDB())
	if err := record.Save(storage); err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{record.Key()}
	for index := uint32(0); index < args.ChunkCount; index++ {
		start := int(index) * MaxDeployChunkData
		chunk := source[start:min(start+MaxDeployChunkData, len(source))]
		entry := &definition.DeployChunk{
			DeployChunkKey: definition.DeployChunkKey{DeployRecordKey: record.DeployRecordKey, StartHeight: parent.Height, ChunkIndex: index},
			ChunkHash:      types.NewHash(chunk),
		}
		if err := entry.Save(storage); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, entry.Key())
	}
	header := &nom.Momentum{Version: parent.Version, ChainIdentifier: parent.ChainIdentifier, PreviousHash: parent.Hash,
		Height: height, TimestampUnix: parent.TimestampUnix + 1}
	if profile == 2 {
		persisted, err := definition.GetDeployRecord(storage, record.DomainId, record.Deployer, record.CodeHash)
		if err != nil || persisted == nil || persisted.ReceivedCount != persisted.ChunkCount {
			t.Fatalf("incomplete fixture deployment record: %v", err)
		}
		digest := consumedLifecycleStage(t, storage, persisted, source)
		witness := binary.BigEndian.AppendUint64(nil, persisted.StartHeight)
		witness = writeTransitionBytes(witness, metadata)
		witness = writeTransitionBytes(witness, source)
		header.Hash = header.ComputeHash()
		return lifecycleStage{start: args, anchor: header, witness: witness, commitment: digest}
	}
	entries := make([]domain.StateDiffEntry, 0, len(keys))
	for _, key := range keys {
		encoded, err := storage.Get(key)
		if err != nil || len(encoded) == 0 {
			t.Fatalf("missing staged value: %v", err)
		}
		entries = append(entries, domain.StateDiffEntry{Path: domain.Path(lifecycleL1Path(key)), Value: encoded})
	}
	store := state.OpenEmpty()
	root, err := store.Apply(entries)
	if err != nil {
		t.Fatal(err)
	}
	header.StateRoot = root
	header.Hash = header.ComputeHash()
	sortStateDiff(entries)
	leaves := make([]sparseLeaf, 0, len(entries))
	for _, entry := range entries {
		leaves = append(leaves, proveSparseLeaf(t, store, root, trie.Path(entry.Path)))
	}
	var frontier sparseFrontier
	frontier.collect(leaves, 0)
	witness := writeSparseProof(nil, root, leaves, frontier)
	witness = writeTransitionBytes(witness, metadata)
	witness = writeTransitionBytes(witness, source)
	return lifecycleStage{start: args, anchor: header, witness: witness}
}

// consumedLifecycleStage derives the fixture commitment from the Go node's
// typed deployment record and chunk hashes. Native admission of this profile
// is outside the fixture.
func consumedLifecycleStage(t *testing.T, storage db.DB, record *definition.DeployRecord, assembled []byte) types.Hash {
	t.Helper()
	preimage := binary.BigEndian.AppendUint32([]byte("zeno:consumed-deployment:v1\x00"), record.DomainId)
	preimage = append(preimage, record.Deployer[:]...)
	preimage = append(preimage, record.CodeHash[:]...)
	preimage = binary.BigEndian.AppendUint64(preimage, record.StartHeight)
	preimage = append(preimage, record.MetadataHash[:]...)
	preimage = binary.BigEndian.AppendUint64(preimage, record.TotalSize)
	preimage = binary.BigEndian.AppendUint32(preimage, record.ChunkCount)
	for index := uint32(0); index < record.ChunkCount; index++ {
		key := definition.DeployChunkKey{DeployRecordKey: record.DeployRecordKey, StartHeight: record.StartHeight, ChunkIndex: index}
		chunk, err := definition.GetDeployChunk(storage, key)
		start := int(index) * MaxDeployChunkData
		data := assembled[start:min(start+MaxDeployChunkData, len(assembled))]
		if err != nil || chunk == nil || chunk.ChunkHash != types.NewHash(data) {
			t.Fatalf("fixture deployment chunk %d differs from the node record: %v", index, err)
		}
		preimage = append(preimage, chunk.ChunkHash[:]...)
	}
	return types.NewHash(preimage)
}

func lifecycleL1Path(key []byte) trie.Path {
	path := append([]byte{3}, types.SettlementContract.Bytes()...)
	path = append(path, 4)
	return trie.Path(types.NewHash(append(path, key...)))
}

func lifecycleDriver(t *testing.T, inputs []ledger.Input) *batch.Driver {
	t.Helper()
	plugin, err := New(Config{NetworkName: admittedFixtureNetwork, CodeStorePath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := plugin.Close(); err != nil {
			t.Error(err)
		}
	})
	driver, err := batch.New(batch.Config{
		DomainID: admittedFixtureDomain, ExecutorID: batchFixtureSubmitter, FirstBatchID: admittedFixtureBatch,
		Domain: plugin, Store: state.OpenEmpty(), Inputs: &batchInputSource{inputs},
		Bundles: make(batchBundleMemory), Receipts: batchReceiptControl{t},
	})
	if err != nil {
		t.Fatal(err)
	}
	return driver
}

func assertLifecycleResults(t *testing.T, plans []lifecycleInput, receipts []codec.Receipt) {
	t.Helper()
	for index, receipt := range receipts {
		if receipt.Status != plans[index].status {
			t.Fatalf("input %d kind %d got %s, want %s", receipt.InputIndex, plans[index].args.Kind(), receipt.Status, plans[index].status)
		}
	}
}

func writeLifecycleFixture(t *testing.T, name string, profile uint16, start, end claim.InputPrefix, records []claim.AdmissionRecord, plans []lifecycleInput, native batch.Batch) {
	t.Helper()
	admission, err := claim.EncodeReplayWitness(start, end.Endpoint, records)
	if err != nil {
		t.Fatal(err)
	}
	commitment := native.Commitment
	tag := fmt.Sprintf("zeno:admitted-batch-witness:v%d\x00", profile)
	witness := binary.BigEndian.AppendUint64([]byte(tag), commitment.BatchID)
	witness = append(witness, commitment.PreStateRoot[:]...)
	witness = append(witness, batchFixtureSubmitter[:]...)
	witness = append(witness, batchFixtureProgram[:]...)
	witness = append(witness, batchFixtureVerifier[:]...)
	witness = binary.BigEndian.AppendUint64(witness, batchFixtureEpoch)
	witness = writeTransitionBytes(witness, admission)
	witness = writeTransitionBytes(witness, native.Bundle)
	bundle, err := codec.DecodeBundle(native.Bundle)
	if err != nil || len(bundle) != len(records) {
		t.Fatalf("invalid native bundle: %v", err)
	}
	for index, entry := range bundle {
		result, err := codec.DecodeExecutionResult(entry.ExecutionResult)
		if err != nil {
			t.Fatal(err)
		}
		proof := lifecycleSparseProof(t, result.PreStateRoot, entry.Witnesses)
		code := plans[index].staging
		if plans[index].code != nil {
			code = plans[index].code
		}
		witness = writeTransitionBytes(witness, code)
		witness = append(witness, proof...)
		witness = append(witness, 0) // No contract withdrawal in this fixture.
	}
	summary, err := claim.ReplayInputs(start, end.Endpoint, records)
	if err != nil {
		t.Fatal(err)
	}
	commitment.Versions.ProtocolVersion = profile
	public := nativeClaim(t, summary, commitment)
	digest := sha256.Sum256(public)
	digest[0] &= 0x1f
	t.Logf("LIFECYCLE_RANGE %s %d:%d witness=%d public=%d digest=%x bundle=%d", name, start.Endpoint.Ordinal, end.Endpoint.Ordinal, len(witness), len(public), digest, len(native.Bundle))
	dir := os.Getenv("ZENO_SP1_REPLAY_FIXTURES")
	if dir == "" {
		t.Fatal("missing lifecycle fixture directory")
	}
	for extension, data := range map[string][]byte{"witness": witness, "public": public, "digest": digest[:]} {
		if err := os.WriteFile(filepath.Join(dir, name+"."+extension), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func lifecycleSparseProof(t *testing.T, root types.Hash, entries []codec.WitnessEntry) []byte {
	t.Helper()
	leaves := make([]sparseLeaf, 0, len(entries))
	for _, entry := range entries {
		var valid bool
		var err error
		if entry.Value == nil {
			valid, err = trie.VerifyAbsenceByPath(root, entry.DerivedKey, entry.Proof)
		} else {
			valid, err = trie.VerifyProofByPath(root, entry.DerivedKey, entry.Value, entry.Proof)
		}
		if err != nil || !valid {
			t.Fatalf("invalid native state proof: %v", err)
		}
		leaves = append(leaves, sparseLeafFromProof(entry.DerivedKey, entry.Value != nil, entry.Value, entry.Proof))
	}
	var frontier sparseFrontier
	if len(leaves) != 0 {
		frontier.collect(leaves, 0)
	}
	return writeSparseProof(nil, root, leaves, frontier)
}
