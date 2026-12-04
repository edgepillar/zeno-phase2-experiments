//go:build r8_history

package settlementclaim

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/zenon-network/go-zenon/chain/account"
	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

type recordedVerifierPolicy struct {
	ChainIdentifier      uint64
	Receive              types.HashHeight
	AcknowledgedMomentum types.HashHeight
	Predecessor          types.HashHeight
	Epoch                uint64
	DomainID             uint32
	ExecutionProfile     uint8
	ProgramKey           types.Hash
	RegistryID           types.Hash
	RegistryPayload      []byte
}

func TestHistoricalVerifierAccountStore(t *testing.T) {
	manager := db.NewMemDBManager(db.NewMemDB())
	t.Cleanup(func() { requireHistoryOK(t, manager.Stop()) })

	const domainID = uint32(7)
	address := types.SettlementContract
	momentum := types.HashHeight{Height: 108, Hash: sha256.Sum256([]byte("fixture acknowledged momentum"))}
	// This selector is a fixture. Phase 1 reserves the registry codec without an activation index.
	selector := []byte{0xf0, 'r', '8'}
	oldProgram := types.Hash(bytes.Repeat([]byte{2}, 32))
	newProgram := types.Hash(bytes.Repeat([]byte{13}, 32))
	domainRecord := definition.DomainRecord{
		DomainRecordKey: definition.DomainRecordKey{DomainId: domainID},
		StfSpecHash:     oldProgram,
		ExecProfile:     definition.ExecProfileZkValidity,
		MinExecutors:    1,
		FinalityModel:   definition.FinalityModelProofVerified,
		Status:          definition.DomainStatusActive,
	}

	makeBlock := func(blockType uint64, previous types.HashHeight, descendants ...*nom.AccountBlock) *nom.AccountBlock {
		block := &nom.AccountBlock{
			Version:              1,
			ChainIdentifier:      100,
			BlockType:            blockType,
			Address:              address,
			Height:               previous.Height + 1,
			PreviousHash:         previous.Hash,
			MomentumAcknowledged: momentum,
			DescendantBlocks:     descendants,
			Amount:               new(big.Int),
		}
		block.Hash = block.ComputeHash()
		return block
	}
	add := func(block *nom.AccountBlock, changes db.Patch) {
		t.Helper()
		requireHistoryOK(t, manager.Add(&nom.AccountBlockTransaction{Block: block, Changes: changes}))
	}
	writeVersion := func(previous types.HashHeight, write func(db.DB)) *nom.AccountBlock {
		t.Helper()
		base := db.NewMemDB()
		write(account.NewAccountStore(address, base).Storage())
		changes, err := base.Changes()
		requireHistoryOK(t, err)
		block := makeBlock(nom.BlockTypeContractReceive, previous)
		add(block, changes)
		return block
	}
	writeRegistry := func(store db.DB, epoch uint64, fill byte) types.Hash {
		t.Helper()
		payload := bytes.Repeat([]byte{fill}, 34_401)
		payload[0] = 1
		id := sha3.Sum256(append([]byte("zeno:validity-verifier:v1\x00"), payload...))
		requireHistoryOK(t, (&definition.ValidityKeyRegistryEntry{VerifyingKeyId: id, Reserved: payload}).Save(store))
		selection := binary.BigEndian.AppendUint64(nil, epoch)
		requireHistoryOK(t, store.Put(selector, append(selection, id[:]...)))
		return id
	}
	addReceive := func(previous types.HashHeight) *nom.AccountBlock {
		send := makeBlock(nom.BlockTypeContractSend, previous)
		receive := makeBlock(nom.BlockTypeContractReceive, send.Identifier(), send)
		add(receive, db.NewPatch())
		return receive
	}

	var oldRegistry, rotatedRegistry types.Hash
	initial := writeVersion(types.ZeroHashHeight, func(store db.DB) {
		requireHistoryOK(t, domainRecord.Save(store))
		oldRegistry = writeRegistry(store, 4, 5)
	})
	first := addReceive(initial.Identifier())
	rotation := writeVersion(first.Identifier(), func(store db.DB) {
		rotatedRegistry = writeRegistry(store, 5, 6)
	})
	second := addReceive(rotation.Identifier())
	rekey := writeVersion(second.Identifier(), func(store db.DB) {
		domainRecord.StfSpecHash = newProgram
		requireHistoryOK(t, domainRecord.Save(store))
	})

	tip := account.NewAccountStore(address, manager.Frontier())
	latest, err := definition.GetDomainRecord(tip.Storage(), domainID)
	requireHistoryOK(t, err)
	if tip.Identifier() != rekey.Identifier() || latest.StfSpecHash != newProgram {
		t.Fatal("latest version did not retain the separate rekey")
	}

	snapshots := make([]recordedVerifierPolicy, 0, 2)
	for _, want := range []struct {
		receive, before *nom.AccountBlock
		epoch           uint64
		id              types.Hash
		fill            byte
	}{{first, initial, 4, oldRegistry, 5}, {second, rotation, 5, rotatedRegistry, 6}} {
		receive, err := tip.ByHeight(want.receive.Height)
		requireHistoryOK(t, err)
		if receive == nil || !receive.EqualBytes(want.receive) || receive.MomentumAcknowledged != momentum {
			t.Fatal("account history did not retain the expected receive")
		}
		before := receive.Previous()
		if before != want.before.Identifier() || before.Hash == receive.PreviousHash {
			t.Fatal("historical base should precede the descendant")
		}
		base := manager.Get(before)
		if base == nil {
			t.Fatal("historical account store is unavailable")
		}
		store := account.NewAccountStore(address, base).Storage()
		selected, err := store.Get(selector)
		requireHistoryOK(t, err)
		if len(selected) != 40 || binary.BigEndian.Uint64(selected) != want.epoch || types.Hash(selected[8:]) != want.id {
			t.Fatal("unexpected historical selector")
		}

		registry, err := definition.GetValidityKeyRegistryEntry(store, want.id)
		requireHistoryOK(t, err)
		domain, err := definition.GetDomainRecord(store, domainID)
		requireHistoryOK(t, err)
		if len(registry.Reserved) != 34_401 || registry.Reserved[0] != 1 ||
			!bytes.Equal(registry.Reserved[1:], bytes.Repeat([]byte{want.fill}, 34_400)) ||
			domain.StfSpecHash != oldProgram || domain.ExecProfile != definition.ExecProfileZkValidity {
			t.Fatal("native account store decoded a different verifier or program")
		}
		snapshots = append(snapshots, recordedVerifierPolicy{
			ChainIdentifier: receive.ChainIdentifier, Receive: receive.Identifier(), AcknowledgedMomentum: momentum,
			Predecessor: before, Epoch: want.epoch, DomainID: domain.DomainId, ExecutionProfile: domain.ExecProfile,
			ProgramKey: domain.StfSpecHash, RegistryID: registry.VerifyingKeyId, RegistryPayload: registry.Reserved,
		})
	}
	body, err := json.Marshal(snapshots)
	requireHistoryOK(t, err)
	if len(body) > 128*1024 {
		t.Fatal("native fixture exceeds the handoff cap")
	}
	if path := os.Getenv("R8_HISTORY_EXPORT"); path != "" {
		requireHistoryOK(t, os.WriteFile(path, body, 0600))
	}
	t.Logf("R8_NATIVE_HISTORY epochs=4,5 predecessors=1,4 receives=3,6 payload_sha256=%x", sha256.Sum256(body))
}

func requireHistoryOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
