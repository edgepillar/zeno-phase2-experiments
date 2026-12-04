package wasm

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"

	claim "github.com/edgepillar/zeno-phase2-experiments/research/proving/settlement-claim"
	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/batch"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/ledger"
	"github.com/Zeno-L2/zeno-executor/internal/state"
)

var (
	batchFixtureSubmitter = repeatedAddr(0x41)
	batchFixtureProgram   = repeatedHash(0x42)
	batchFixtureVerifier  = repeatedHash(0x43)
)

const batchFixtureEpoch = 3

func TestCheckpointTailNativeSeedBundle(t *testing.T) {
	fixtures := batchCapFixtures(t, 11)
	plugin, seed, results := batchFixtureResults(t, fixtures)
	start := claim.NewInputPrefix(fixtures[0].header.ChainIdentifier, repeatedHash(0xbe), admittedFixtureDomain)
	end := advanceBatchPrefix(t, start, results)
	native := nextBatchFixture(t, batchFixtureDriver(t, plugin, seed, fixtures, results), len(results))
	assertBatchFlows(t, native, 20)
	writeBatchFixture(t, "batch-main", start, end, results, native.Bundle, &native)

	first, err := codec.DecodeExecutionResult(results[0].reference.ExecutionResultBlob)
	if err != nil || first.PostStateRoot == first.PreStateRoot {
		t.Fatalf("expected the first call to change state: %v", err)
	}
	suffixSeed := slices.Clone(seed)
	for _, change := range first.StateDiff {
		suffixSeed = append(suffixSeed, domain.StateDiffEntry{Path: domain.Path(change.Key), Value: change.Value})
	}
	suffixStart := advanceBatchPrefix(t, start, results[:1])
	suffix := nextBatchFixture(t, batchFixtureDriver(t, plugin, suffixSeed, fixtures[1:], results[1:]), len(results)-1)
	assertBatchFlows(t, suffix, 14)
	writeBatchFixture(t, "batch-resume", suffixStart, end, results[1:], suffix.Bundle, &suffix)
}

func batchCapFixtures(t *testing.T, nextCap uint64) []admittedFixture {
	t.Helper()
	asset, secondAsset, absent := testAsset(), assetsTestAssetDistinct(1), assetsTestAssetDistinct(2)
	olderState, olderRoot := admittedCapState(t, capTable{asset: u256(6)}, absent)
	newerState, newerRoot := admittedCapState(t, capTable{asset: u256(nextCap), secondAsset: u256(3)}, absent)
	older, newer := admittedMomentumPair(olderRoot, newerRoot)
	first, second, last, undeployed := repeatedHash(0x51), repeatedHash(0x52), repeatedHash(0x53), repeatedHash(0x54)
	initial := codec.ContractEffects{
		GlobalInputIndex: 4,
		StateDiff:        []codec.LocalStateDiffEntry{{LocalKey: []byte("batch"), Value: []byte{1}}},
		Events: []codec.Event{
			{ContractID: first, InputIndex: 4, EventIndex: 0, Data: []byte("start")},
			{ContractID: first, InputIndex: 4, EventIndex: 1, Topics: []types.Hash{repeatedHash(1)}, Data: []byte("update")},
		},
		Outbox: []codec.OutboxMessage{admittedWithdrawal(first, 4, 0, asset, 6)},
	}
	update := codec.ContractEffects{
		GlobalInputIndex: 8,
		Events:           []codec.Event{{ContractID: second, InputIndex: 8, EventIndex: 0, Data: []byte("withdraw")}},
		Outbox:           []codec.OutboxMessage{admittedWithdrawal(second, 8, 0, asset, 5)},
	}
	end := codec.ContractEffects{
		GlobalInputIndex: 16,
		Events:           []codec.Event{{ContractID: last, InputIndex: 16, EventIndex: 0, Data: []byte("end")}},
		Outbox:           []codec.OutboxMessage{admittedWithdrawal(last, 16, 0, secondAsset, 3), admittedWithdrawal(last, 16, 1, absent, 0)},
	}
	return []admittedFixture{
		{
			index: 4, args: codec.CallL2Args{TargetContract: first, PlasmaLimit: callPlasmaLimit, Payload: []byte("batch-v1")},
			rawCode: admittedModule(t, initial, true), header: older, capState: olderState, status: codec.StatusSuccess, frameEcho: true,
		},
		{
			index: 8, args: codec.CallL2Args{TargetContract: second, PlasmaLimit: callPlasmaLimit},
			rawCode: admittedModule(t, update, false), header: newer, capState: newerState, status: codec.StatusSuccess,
		},
		{
			index: 12, args: codec.DepositArgs{TargetContract: undeployed, PlasmaLimit: callPlasmaLimit, DepositAsset: asset, DepositAmount: u256(9)},
			header: newer, capState: newerState, status: codec.StatusValidationFailed,
		},
		{
			index: 16, args: codec.CallL2Args{TargetContract: last, PlasmaLimit: callPlasmaLimit},
			rawCode: admittedModule(t, end, false), header: newer, capState: newerState, status: codec.StatusSuccess,
		},
	}
}

func batchFixtureResults(t *testing.T, fixtures []admittedFixture) (*Plugin, []domain.StateDiffEntry, []admittedResult) {
	t.Helper()
	plugin, seed, codes := admittedRuntime(t, fixtures)
	store := state.OpenEmpty()
	if _, err := store.Apply(seed); err != nil {
		t.Fatal(err)
	}
	results := make([]admittedResult, len(fixtures))
	for index, fixture := range fixtures {
		results[index] = applyAdmittedFixture(t, plugin, store, fixture, uint64(index), codes[index])
	}
	return plugin, seed, results
}

type batchInputSource struct{ inputs []ledger.Input }

func (source *batchInputSource) Next() (ledger.Input, bool, error) {
	if len(source.inputs) == 0 {
		return ledger.Input{}, false, nil
	}
	input := source.inputs[0]
	source.inputs = source.inputs[1:]
	return input, true, nil
}

type batchBundleMemory map[types.Hash][]byte

func (mem batchBundleMemory) Put(hash types.Hash, data []byte) error {
	mem[hash] = bytes.Clone(data)
	return nil
}

func (mem batchBundleMemory) Get(hash types.Hash) ([]byte, error) { return mem[hash], nil }

type batchReceiptControl struct{ t *testing.T }

func (control batchReceiptControl) Put(_ types.Hash, root types.Hash, data []byte) error {
	control.t.Helper()
	_, encoded, err := codec.DecodeReceiptSidecar(data)
	if err != nil || codec.MerkleRoot(encoded) != root {
		control.t.Fatalf("receipt sidecar root mismatch: %v", err)
	}
	return nil
}

func batchFixtureDriver(t *testing.T, plugin *Plugin, seed []domain.StateDiffEntry, fixtures []admittedFixture, results []admittedResult) *batch.Driver {
	t.Helper()
	store := state.OpenEmpty()
	if _, err := store.Apply(seed); err != nil {
		t.Fatal(err)
	}
	inputs := make([]ledger.Input, 0, len(results))
	for index, result := range results {
		record := result.record
		lookup := &admittedCapLookup{
			t: t, state: fixtures[index].capState, root: record.Anchor.StateRoot, domain: record.DomainID,
			leaves: make(map[trie.Path]sparseLeaf),
		}
		inputs = append(inputs, ledger.Input{
			Ctx: domain.InputContext{
				GlobalInputIndex: record.GlobalIndex, L1Sender: record.Sender, MomentumHeight: record.Anchor.Height,
				MomentumHash: record.Anchor.Hash, MomentumTime: record.Anchor.UnixTime, Caps: lookup,
			},
			Payload: record.Input,
		})
	}
	driver, err := batch.New(batch.Config{
		DomainID: admittedFixtureDomain, ExecutorID: batchFixtureSubmitter, FirstBatchID: admittedFixtureBatch,
		Domain: plugin, Store: store, Inputs: &batchInputSource{inputs}, Bundles: make(batchBundleMemory), Receipts: batchReceiptControl{t},
	})
	if err != nil {
		t.Fatal(err)
	}
	return driver
}

func nextBatchFixture(t *testing.T, driver *batch.Driver, count int) batch.Batch {
	t.Helper()
	value, found, err := driver.NextBatch()
	if err != nil || !found || len(value.Receipts) != count {
		t.Fatalf("native batch yielded %d receipts, want %d: %v", len(value.Receipts), count, err)
	}
	return value
}

func assertBatchFlows(t *testing.T, native batch.Batch, debit uint64) {
	t.Helper()
	want := codec.AssetFlowSummary{
		{Asset: assetsTestAssetDistinct(1), WithdrawalDebit: u256(3)},
		{Asset: testAsset(), DepositCredit: u256(9), WithdrawalDebit: u256(debit)},
	}
	if !slices.Equal(native.Commitment.AssetFlowSummary, want) || native.Commitment.EventRoot == (types.Hash{}) {
		t.Fatal("expected a nonempty event root, credited deposit, refund debit and omission of the zero-only asset")
	}
}

func advanceBatchPrefix(t *testing.T, start claim.InputPrefix, results []admittedResult) claim.InputPrefix {
	t.Helper()
	cursor := start
	for _, result := range results {
		next, err := cursor.Append(result.record)
		if err != nil {
			t.Fatal(err)
		}
		cursor = next
	}
	return cursor
}

func writeBatchFixture(t *testing.T, name string, start, end claim.InputPrefix, results []admittedResult, bundle []byte, native *batch.Batch) {
	t.Helper()
	records := make([]claim.AdmissionRecord, 0, len(results))
	for _, result := range results {
		records = append(records, result.record)
	}
	admission, err := claim.EncodeReplayWitness(start, end.Endpoint, records)
	if err != nil {
		t.Fatal(err)
	}
	witness := binary.BigEndian.AppendUint64([]byte("zeno:admitted-batch-witness:v1\x00"), admittedFixtureBatch)
	witness = append(witness, results[0].pre[:]...)
	witness = append(witness, batchFixtureSubmitter[:]...)
	witness = append(witness, batchFixtureProgram[:]...)
	witness = append(witness, batchFixtureVerifier[:]...)
	witness = binary.BigEndian.AppendUint64(witness, batchFixtureEpoch)
	witness = writeTransitionBytes(witness, admission)
	witness = writeTransitionBytes(witness, bundle)
	for _, result := range results {
		witness = writeTransitionBytes(witness, result.code)
		witness = append(witness, result.proof...)
		witness = append(witness, result.caps...)
	}
	files := map[string][]byte{"witness": witness}
	if native != nil {
		summary, err := claim.ReplayInputs(start, end.Endpoint, records)
		if err != nil {
			t.Fatal(err)
		}
		public := nativeBatchClaim(t, summary, results, *native)
		digest := sha256.Sum256(public)
		digest[0] &= 0x1f
		files["public"], files["digest"] = public, digest[:]
		t.Logf("BATCH_RANGE %s %d:%d witness=%d public=%d digest=%x da=%x fees=%x gas=%d",
			name, start.Endpoint.Ordinal, end.Endpoint.Ordinal, len(witness), len(public), digest,
			native.Commitment.DAHash, summary.TotalFees, summary.AuthorizedGas)
	}
	if dir := os.Getenv("ZENO_SP1_REPLAY_FIXTURES"); dir != "" {
		for suffix, data := range files {
			if err := os.WriteFile(filepath.Join(dir, name+"."+suffix), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func nativeBatchClaim(t *testing.T, summary claim.InputSummary, results []admittedResult, native batch.Batch) []byte {
	t.Helper()
	commitment := native.Commitment
	if commitment.PreStateRoot != results[0].pre || commitment.PostStateRoot != results[len(results)-1].post {
		t.Fatal("native batch does not match the state range")
	}
	for index, receipt := range native.Receipts {
		encoded, err := receipt.Encode()
		if err != nil || !bytes.Equal(encoded, results[index].reference.ReceiptBlob) {
			t.Fatalf("native receipt %d mismatch: %v", index, err)
		}
	}
	return nativeClaim(t, summary, commitment)
}

func nativeClaim(t *testing.T, summary claim.InputSummary, commitment codec.BatchCommitment) []byte {
	t.Helper()
	flows := make([]claim.AssetFlow, 0, len(commitment.AssetFlowSummary))
	for _, entry := range commitment.AssetFlowSummary {
		flows = append(flows, claim.AssetFlow{Asset: entry.Asset, DepositCredit: entry.DepositCredit, WithdrawalDebit: entry.WithdrawalDebit})
	}
	c := claim.Claim{
		ChainID: summary.Start.ChainID, GenesisHash: summary.Start.GenesisHash, DomainID: commitment.DomainID,
		ProtocolVersion: commitment.Versions.ProtocolVersion, OutboxVersion: commitment.Versions.OutboxVersion, DAModeVersion: commitment.Versions.DAModeVersion,
		BatchID: commitment.BatchID, Submitter: commitment.ExecutorID, ProgramKey: batchFixtureProgram,
		VerifierProfile: batchFixtureVerifier, VerifierEpoch: batchFixtureEpoch,
		StartOrdinal: summary.Start.Endpoint.Ordinal, EndOrdinal: summary.End.Endpoint.Ordinal,
		FirstGlobalIndex: commitment.FirstInputSeq, LastGlobalIndex: commitment.LastInputSeq,
		StartPrefixHash: summary.Start.Endpoint.Hash, EndPrefixHash: summary.End.Endpoint.Hash,
		PreStateRoot: commitment.PreStateRoot, PostStateRoot: commitment.PostStateRoot, InputRoot: commitment.InputRoot,
		ReceiptRoot: commitment.ReceiptRoot, EventRoot: commitment.EventRoot, OutboxRoot: commitment.OutboxRoot,
		DAHash: commitment.DAHash, DAMode: commitment.DAMode, TotalBatchFees: summary.TotalFees,
		TotalBatchGas: summary.AuthorizedGas, AssetFlows: flows,
	}
	if err := summary.CheckClaimInputs(c); err != nil {
		t.Fatal(err)
	}
	encoded, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
