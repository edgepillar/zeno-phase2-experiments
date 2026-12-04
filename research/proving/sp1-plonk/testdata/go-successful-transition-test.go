package wasm

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zenon-network/go-zenon/common/types"
	"golang.org/x/crypto/sha3"

	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/state"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/module"
)

func TestExportPhase1TransitionOutcomes(t *testing.T) {
	artifact, err := os.ReadFile(vectorFilePath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(artifact)
	if hex.EncodeToString(digest[:]) != vectorFileDigest {
		t.Fatal("Phase 1 artifact differs from the pinned executor fixture")
	}
	var vectors vectorFile
	if err := json.Unmarshal(artifact, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Vectors) != 226 {
		t.Fatalf("unexpected corpus size: %d", len(vectors.Vectors))
	}
	output := os.Getenv("ZENO_TRANSITION_OUTPUT")
	if output == "" {
		t.Fatal("missing output directory")
	}
	plugin, err := New(Config{NetworkName: vectors.NetworkName, CodeStorePath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := plugin.Close(); err != nil {
			t.Error(err)
		}
	})
	count := 0
	for _, vector := range vectors.Vectors {
		if !includedTransitionOutcome(vector) {
			continue
		}
		count++
		t.Run(vector.ID, func(t *testing.T) { exportPhase1Transition(t, plugin, vector, output) })
	}
	if count != 74 {
		t.Fatalf("exported %d transitions, want 74", count)
	}
}

func includedTransitionOutcome(vector vectorJSON) bool {
	if vector.Shape != "call" {
		return false
	}
	switch vector.Status {
	case "SUCCESS", "OUT_OF_GAS", "STORAGE_QUOTA_EXCEEDED":
		return true
	case "REVERT":
		return vector.ID != "CV-ABORT-2"
	default:
		return false
	}
}

func exportPhase1Transition(t *testing.T, plugin *Plugin, v vectorJSON, output string) {
	t.Helper()
	decode := func(encoded string) []byte {
		t.Helper()
		bytes, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return bytes
	}
	callBytes := decode(v.CanonicalInputHex)
	name := strings.ToLower(v.ID)
	caps := capTable{}
	for asset, cap := range v.WithdrawalCaps {
		a, limit := decode(asset), decode(cap)
		if len(a) != 32 || len(limit) != 32 {
			t.Fatal("invalid fixture cap size")
		}
		caps[codec.AssetID(a)] = codec.U256(limit)
	}
	sender, momentum := decode(v.L1Sender), decode(v.MomentumHash)
	if len(sender) != 20 || len(momentum) != 32 {
		t.Fatal("invalid fixture address or momentum hash")
	}
	ctx := domain.InputContext{
		GlobalInputIndex: v.GlobalInputIndex,
		MomentumHeight:   v.MomentumHeight,
		MomentumTime:     v.MomentumTime,
		MomentumHash:     types.Hash(momentum),
		L1Sender:         types.Address(sender),
		Caps:             caps,
	}
	input, err := plugin.DecodeInput(ctx, callBytes)
	if err != nil {
		t.Fatal(err)
	}
	frameBytes := decode(v.InputFrameHex)
	raw := decode(v.ModuleWasmHex)
	if err := module.Validate(raw, moduleLimits()); err != nil {
		t.Fatal(err)
	}
	instrumented, err := module.Instrument(raw, moduleLimits())
	if err != nil {
		t.Fatal(err)
	}
	rawHash, instrumentedHash := CodeHash(raw), CodeHash(instrumented)
	if !bytes.Equal(rawHash[:], decode(v.CodeHash)) || !bytes.Equal(instrumentedHash[:], decode(v.InstrumentedCodeHash)) {
		t.Fatal("module hashes differ from the frozen vector")
	}
	decoded, ok := input.(Input)
	if !ok {
		t.Fatalf("unexpected input type %T", input)
	}
	args, ok := toCallArgs(decoded.Args)
	if !ok {
		t.Fatal("decoded input is not CallL2 or Deposit")
	}
	frame, err := buildFrame(plugin.chainID, ctx, args, instrumentedHash).Encode()
	if err != nil || !bytes.Equal(frame, frameBytes) {
		t.Fatalf("input frame differs from the frozen vector: %v", err)
	}
	if err := plugin.store.put(entryAssembledModule, rawHash[:], raw); err != nil {
		t.Fatal(err)
	}
	if err := plugin.store.put(entryInstrumentedModule, instrumentedHash[:], instrumented); err != nil {
		t.Fatal(err)
	}
	seed := make([]domain.StateDiffEntry, 0, len(v.PreState))
	for encoded, value := range v.PreState {
		path := decode(encoded)
		if len(path) != 32 {
			t.Fatal("invalid fixture path length")
		}
		seed = append(seed, domain.StateDiffEntry{Path: domain.Path(path), Value: decode(value)})
	}
	sortStateDiff(seed)
	store := state.OpenEmpty()
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	pre, err := store.Apply(seed)
	if err != nil {
		t.Fatal(err)
	}
	view := store.Accessor()
	defer view.Release()
	eff, err := plugin.Apply(view, input)
	if err != nil {
		t.Fatal(err)
	}
	post, err := store.Apply(eff.StateDiff)
	if err != nil {
		t.Fatal(err)
	}
	if eff.Status.String() != v.Status {
		t.Fatalf("executor status = %v, want %s", eff.Status, v.Status)
	}
	if eff.GasUsed != v.GasUsed {
		t.Fatalf("executor charged %d gas, want %d", eff.GasUsed, v.GasUsed)
	}
	if v.Status != "SUCCESS" && post != pre {
		t.Fatal("non-success outcome changed the state root")
	}
	ref := refDerive(t, eff, view, v.GlobalInputIndex, v.BatchID, pre, post, sha3.Sum256(callBytes))
	keys := make([]string, 0, len(ref.WitnessKeys))
	for _, key := range ref.WitnessKeys {
		keys = append(keys, hex.EncodeToString(key[:]))
	}
	if !bytes.Equal(ref.ReceiptBlob, decode(v.ReceiptHex)) ||
		!bytes.Equal(ref.ExecutionResultBlob, decode(v.ExecutionResultBlobHex)) ||
		!slices.Equal(keys, v.WitnessKeys) ||
		!bytes.Equal(pre[:], decode(v.PreStateRoot)) || !bytes.Equal(post[:], decode(v.PostStateRoot)) {
		t.Fatal("current Go transition differs from the frozen vector")
	}

	witness := binary.BigEndian.AppendUint64([]byte("zeno:wasm-transition-witness:v1\x00"), v.BatchID)
	witness = binary.BigEndian.AppendUint64(witness, v.GlobalInputIndex)
	witness = append(witness, sender...)
	witness = writeTransitionBytes(witness, callBytes)
	witness = writeTransitionBytes(witness, instrumented)
	witness = writeTransitionBytes(witness, frameBytes)
	witness = binary.BigEndian.AppendUint16(witness, uint16(len(seed)))
	for _, leaf := range seed {
		witness = append(witness, leaf.Path[:]...)
		witness = writeTransitionBytes(witness, leaf.Value)
	}
	witness = binary.BigEndian.AppendUint16(witness, uint16(len(caps)))
	assets := make([]codec.AssetID, 0, len(caps))
	for a := range caps {
		assets = append(assets, a)
	}
	slices.SortFunc(assets, func(a, b codec.AssetID) int { return bytes.Compare(a[:], b[:]) })
	for _, asset := range assets {
		witness = append(witness, asset[:]...)
		limit := caps[asset]
		witness = append(witness, limit[:]...)
	}

	witnessHash := sha3.Sum256(witness)
	public := append([]byte("zeno:wasm-transition:v1\x00"), witnessHash[:]...)
	public = writeTransitionBytes(public, ref.ExecutionResultBlob)
	public = writeTransitionBytes(public, ref.ReceiptBlob)
	public = binary.BigEndian.AppendUint32(public, uint32(len(ref.WitnessKeys)))
	for _, key := range ref.WitnessKeys {
		public = append(public, key[:]...)
	}
	for extension, data := range map[string][]byte{"witness": witness, "public": public} {
		if len(data) == 0 || len(data) > 1<<20 {
			t.Fatal("fixture size")
		}
		if err := os.WriteFile(filepath.Join(output, name+"."+extension), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeTransitionBytes(out, data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(data))), data...)
}
