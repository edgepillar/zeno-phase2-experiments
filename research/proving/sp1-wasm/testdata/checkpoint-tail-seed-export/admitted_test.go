package wasm

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"slices"
	"testing"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"

	claim "github.com/edgepillar/zeno-phase2-experiments/research/proving/settlement-claim"
	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/state"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/module"
)

const admittedFixtureBatch = 12
const admittedFixtureDomain = 7
const admittedFixtureNetwork = "admission-fixture"

type admittedFixture struct {
	index     uint64
	args      codec.InputArgs
	rawCode   []byte
	header    *nom.Momentum
	capState  *state.Store
	status    codec.Status
	frameEcho bool
}

type admittedResult struct {
	record            claim.AdmissionRecord
	pre, post         types.Hash
	code, proof, caps []byte
	reference         refResult
}

func admittedMomentumPair(olderRoot, newerRoot types.Hash) (*nom.Momentum, *nom.Momentum) {
	older := &nom.Momentum{Version: nom.StateRootMomentumVersion, ChainIdentifier: 100, Height: 1099, TimestampUnix: 1700003099, StateRoot: olderRoot}
	older.Hash = older.ComputeHash()
	newer := &nom.Momentum{Version: nom.StateRootMomentumVersion, ChainIdentifier: older.ChainIdentifier, PreviousHash: older.Hash, Height: 1100, TimestampUnix: 1700003100, StateRoot: newerRoot}
	newer.Hash = newer.ComputeHash()
	return older, newer
}

func admittedRuntime(t *testing.T, fixtures []admittedFixture) (*Plugin, []domain.StateDiffEntry, [][]byte) {
	t.Helper()
	modules := make(map[types.Hash][]byte)
	plugin, err := New(Config{NetworkName: admittedFixtureNetwork, FetchModule: func(hash types.Hash) ([]byte, bool, error) {
		code, exists := modules[hash]
		return code, exists, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := plugin.Close(); err != nil {
			t.Error(err)
		}
	})
	codes := make([][]byte, len(fixtures))
	var seed []domain.StateDiffEntry
	for index, fixture := range fixtures {
		if fixture.rawCode == nil {
			continue
		}
		if err := module.Validate(fixture.rawCode, moduleLimits()); err != nil {
			t.Fatal(err)
		}
		instrumented, err := module.Instrument(fixture.rawCode, moduleLimits())
		if err != nil {
			t.Fatal(err)
		}
		codes[index] = instrumented
		preHash, postHash := CodeHash(fixture.rawCode), CodeHash(instrumented)
		modules[preHash] = fixture.rawCode
		args, ok := toCallArgs(fixture.args)
		if !ok {
			t.Fatal("expected call or deposit arguments")
		}
		contract := args.TargetContract
		seed = append(seed,
			domain.StateDiffEntry{Path: derive(contract, keyCodeHash), Value: postHash[:]},
			domain.StateDiffEntry{Path: derive(contract, keyPreCodeHash), Value: preHash[:]},
			domain.StateDiffEntry{Path: derive(contract, keyQuota), Value: encodeQuota(vectorQuota, 0)},
		)
	}
	return plugin, seed, codes
}

func admittedWithdrawal(contract types.Hash, index uint64, message uint32, asset codec.AssetID, amount uint64) codec.OutboxMessage {
	result := withdrawal(index, message, asset, amount)
	result.SourceContract = contract
	return result
}

func admittedModule(t *testing.T, effects codec.ContractEffects, echo bool) []byte {
	t.Helper()
	effects.Version = codec.ExecutionResultVersion
	if !echo {
		return blobModule(encodeEffects(t, effects))
	}
	sentinel := bytes.Repeat([]byte{0xEE}, 120)
	effects.ReturnData = sentinel
	blob := encodeEffects(t, effects)
	if bytes.Count(blob, sentinel) != 1 {
		t.Fatal("expected one return-data placeholder")
	}
	offset := blobOffset + uint32(bytes.Index(blob, sentinel))
	body := frameCopy(blobOffset+2, frameInputIndexOffset, 1)
	body = append(body, frameCopy(offset, 2, 8)...)
	body = append(body, frameCopy(offset+64, frameMomentumHashOffset-16, 6)...)
	body = append(body, frameCopy(offset+112, 254, 1)...)
	return blobModuleBody(blob, append(body, returnBlobBody(blobOffset, len(blob))...))
}

func admittedCapPath(domainID uint32, asset codec.AssetID) trie.Path {
	raw := append([]byte{0x03}, types.SettlementContract.Bytes()...)
	raw = append(raw, 0x04)
	return trie.Path(types.NewHash(append(raw, definition.AssetConfigKey(domainID, types.Hash(asset))...)))
}

func admittedCapState(t *testing.T, table capTable, absent codec.AssetID) (*state.Store, types.Hash) {
	t.Helper()
	store := state.OpenEmpty()
	otherDomain := capTable{absent: u256(999), testAsset(): u256(999)}
	for domainID, caps := range map[uint32]capTable{admittedFixtureDomain: table, admittedFixtureDomain + 1: otherDomain} {
		for asset, value := range caps {
			encoded, err := definition.ABISettlement.PackVariable(definition.AssetConfigVariableName, new(big.Int).SetBytes(value[:]))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Apply([]domain.StateDiffEntry{{Path: domain.Path(admittedCapPath(domainID, asset)), Value: encoded}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	return store, root
}

type admittedCapLookup struct {
	t      *testing.T
	state  *state.Store
	root   types.Hash
	domain uint32
	leaves map[trie.Path]sparseLeaf
}

func (lookup *admittedCapLookup) MaxBatchWithdrawals(assets []codec.AssetID) ([]codec.U256, error) {
	limits := make([]codec.U256, len(assets))
	for index, asset := range assets {
		path := admittedCapPath(lookup.domain, asset)
		leaf := proveSparseLeaf(lookup.t, lookup.state, lookup.root, path)
		lookup.leaves[path] = leaf
		if leaf.present {
			var config definition.AssetConfig
			if err := definition.ABISettlement.UnpackVariable(&config, definition.AssetConfigVariableName, leaf.value); err != nil {
				return nil, err
			}
			limit, err := codec.U256FromBig(config.MaxBatchWithdrawal)
			if err != nil {
				return nil, err
			}
			limits[index] = limit
		}
	}
	return limits, nil
}

func (lookup *admittedCapLookup) encode() []byte {
	if len(lookup.leaves) == 0 {
		return []byte{0}
	}
	leaves := make([]sparseLeaf, 0, len(lookup.leaves))
	for _, leaf := range lookup.leaves {
		leaves = append(leaves, leaf)
	}
	slices.SortFunc(leaves, func(a, b sparseLeaf) int { return bytes.Compare(a.path[:], b.path[:]) })
	var frontier sparseFrontier
	frontier.collect(leaves, 0)
	return writeSparseProof([]byte{1}, lookup.root, leaves, frontier)
}

func applyAdmittedFixture(t *testing.T, plugin *Plugin, store *state.Store, f admittedFixture, ordinal uint64, code []byte) admittedResult {
	t.Helper()
	pre, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := (codec.Input{SourceAccountBlockHash: types.NewHash(binary.BigEndian.AppendUint64(nil, f.index)), Args: f.args}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	lookup := &admittedCapLookup{t: t, state: f.capState, root: f.header.StateRoot, domain: admittedFixtureDomain, leaves: make(map[trie.Path]sparseLeaf)}
	sender := repeatedAddr(byte(f.index))
	ctx := domain.InputContext{
		GlobalInputIndex: f.index, L1Sender: sender, MomentumHeight: f.header.Height,
		MomentumTime: f.header.TimestampUnix, MomentumHash: f.header.Hash, Caps: lookup,
	}
	input, err := plugin.DecodeInput(ctx, canonical)
	if err != nil {
		t.Fatal(err)
	}
	view := store.Accessor()
	defer view.Release()
	eff, err := plugin.Apply(view, input)
	if err != nil || eff.Status != f.status {
		t.Fatalf("input %d: got %s, want %s, error %v", f.index, eff.Status, f.status, err)
	}
	if f.frameEcho {
		args, _ := toCallArgs(f.args)
		frame, err := buildFrame(plugin.chainID, ctx, args, CodeHash(code)).Encode()
		if err != nil {
			t.Fatal(err)
		}
		want := append(append(bytes.Clone(frame[2:66]), frame[130:178]...), frame[254:]...)
		if !bytes.Equal(eff.ReturnData, want) {
			t.Fatal("contract did not return the acknowledged frame data")
		}
	}
	keys := refWitnessKeys(view.Witnesses(), eff.StateDiff)
	leaves := make([]sparseLeaf, 0, len(keys))
	for _, key := range keys {
		leaves = append(leaves, proveSparseLeaf(t, store, pre, trie.Path(key)))
	}
	var frontier sparseFrontier
	frontier.collect(leaves, 0)
	post, err := store.Apply(eff.StateDiff)
	if err != nil {
		t.Fatal(err)
	}
	reference := refDerive(t, eff, view, f.index, admittedFixtureBatch, pre, post, types.NewHash(canonical))
	record := claim.AdmissionRecord{
		DomainID: admittedFixtureDomain, Ordinal: ordinal, GlobalIndex: f.index, Sender: sender,
		Anchor:       claim.AdmissionAnchor{Version: f.header.Version, Height: f.header.Height, UnixTime: f.header.TimestampUnix, Hash: f.header.Hash, StateRoot: f.header.StateRoot},
		DeveloperFee: [32]byte(u256(f.index)), Input: canonical,
	}
	t.Logf("ADMITTED_INPUT index=%d anchor=%d status=%s gas=%d paths=%d caps=%d changed=%t", f.index, f.header.Height, eff.Status, eff.GasUsed, len(leaves), len(lookup.leaves), pre != post)
	return admittedResult{record: record, pre: pre, post: post, code: code, proof: writeSparseProof(nil, pre, leaves, frontier), caps: lookup.encode(), reference: reference}
}
