//go:build r6_history

package settlementclaim

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/zenon-network/go-zenon/chain/account"
	"github.com/zenon-network/go-zenon/chain/momentum"
	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/chain/store"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/consensus"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

type electionArchiveGenesis struct {
	store.Genesis
	first *nom.Momentum
}

func (g electionArchiveGenesis) GetGenesisMomentum() *nom.Momentum { return g.first }

type electionProjectionRow struct {
	Key, Value []byte
}

type electionNativePillar struct {
	Name, Address, Weight string
}

type cutoffFixture struct {
	Tick, Height uint64
	StateRoot    types.Hash
	Rows         []electionProjectionRow
	Roster       []electionNativePillar
	Schedule     []string
}

func fixtureElectionKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("public-r6-fixture/" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func addElectionAccount(t *testing.T, ledger store.Momentum, address types.Address, write func(store.Account)) {
	t.Helper()
	raw := db.NewMemDB()
	write(account.NewAccountStore(address, raw))
	block := &nom.AccountBlock{
		Version: 1, ChainIdentifier: 100, BlockType: nom.BlockTypeGenesisReceive,
		Address: address, Amount: new(big.Int), Height: 1,
	}
	block.Hash = block.ComputeHash()
	wire, err := block.Serialize()
	requireElectionOK(t, err)
	requireElectionOK(t, db.SetFrontier(raw, block.Identifier(), wire))
	patch, err := raw.Changes()
	requireElectionOK(t, err)
	requireElectionOK(t, ledger.AddAccountBlockTransaction(block.Header(), patch))
}

func makeElectionCutoff(t *testing.T, tick uint64, keys map[string]ed25519.PrivateKey, algorithm consensus.ElectionAlgorithm) cutoffFixture {
	t.Helper()
	raw := db.NewMemDB()
	ledger := momentum.NewStore(nil, raw)
	names := make([]string, 31)
	backers := make([]types.Address, len(names))
	for i := range names {
		names[i] = fmt.Sprintf("pillar-%02d", i)
		backers[i] = types.Address(bytes.Repeat([]byte{byte(i + 1)}, types.AddressSize))
		backers[i][0] = types.UserAddrByte
		amount := int64(30 - i%5)
		if tick == 3 && i == 0 {
			amount += 7
		}
		addElectionAccount(t, ledger, backers[i], func(acc store.Account) {
			requireElectionOK(t, acc.SetBalance(types.ZnnTokenStandard, big.NewInt(amount)))
		})
	}
	addElectionAccount(t, ledger, types.PillarContract, func(acc store.Account) {
		storage := acc.Storage()
		for i, name := range names {
			label := name
			if tick == 3 && i == 1 {
				label += "-rotated"
			}
			key := fixtureElectionKey(label)
			producer := types.PubKeyToAddress(key.Public().(ed25519.PublicKey))
			keys[hex.EncodeToString(producer.Bytes())] = key
			pillar := definition.PillarInfo{
				Name: name, BlockProducingAddress: producer, RewardWithdrawAddress: producer, StakeAddress: producer,
				Amount: big.NewInt(15_000), RegistrationTime: 1000, PillarType: definition.NormalPillarType,
			}
			destination := name
			if tick == 3 && i == len(names)-1 {
				pillar.RevokeTime = 1550
				destination = names[0]
			}
			requireElectionOK(t, pillar.Save(storage))
			delegation := definition.DelegationInfo{Backer: backers[i], Name: destination}
			requireElectionOK(t, delegation.Save(storage))
		}
	})

	snapshot := cutoffFixture{Tick: tick, Height: (tick - 1) * 30}
	var paths []trie.Path
	var values [][]byte
	it := raw.NewIterator(momentum.AccountStorePrefix)
	defer it.Release()
	for it.Next() {
		key, value := it.Key(), it.Value()
		if len(key) <= 1+types.AddressSize || len(value) == 0 {
			continue
		}
		sub := key[1+types.AddressSize]
		if sub != 3 && sub != 4 {
			continue
		}
		row := electionProjectionRow{Key: bytes.Clone(key), Value: bytes.Clone(value)}
		paths = append(paths, trie.Path(types.NewHash(row.Key)))
		values = append(values, row.Value)
		snapshot.Rows = append(snapshot.Rows, row)
	}
	requireElectionOK(t, it.Error())
	if len(snapshot.Rows) != 93 {
		t.Fatalf("unexpected whitelist row count: %d", len(snapshot.Rows))
	}
	var err error
	snapshot.StateRoot, err = trie.RootOfLeaves(paths, values)
	requireElectionOK(t, err)

	details, err := ledger.ComputePillarDelegations()
	requireElectionOK(t, err)
	expected := 31
	if tick == 3 {
		expected = 30
	}
	if len(details) != expected {
		t.Fatalf("unexpected number of active pillars for tick %d: %d", tick, len(details))
	}
	for _, detail := range details {
		snapshot.Roster = append(snapshot.Roster, electionNativePillar{
			Name: detail.Name, Address: hex.EncodeToString(detail.Producing.Bytes()), Weight: detail.Weight.String(),
		})
	}
	proof := types.HashHeight{Height: snapshot.Height}
	producers := algorithm.SelectProducers(consensus.NewAlgorithmContext(types.ToPillarDelegation(details), &proof))
	for _, producer := range producers {
		snapshot.Schedule = append(snapshot.Schedule, hex.EncodeToString(producer.Producing.Bytes()))
	}
	if len(snapshot.Schedule) != 30 {
		t.Fatal("native fixture did not fill the whole tick")
	}
	return snapshot
}

func TestSignedNativeElectionHistory(t *testing.T) {
	const genesisTime = 1000
	ctx := consensus.NewConsensusContext(time.Unix(genesisTime, 0))
	if ctx.BlockTime != 10 || ctx.NodeCount != 30 || ctx.RandCount != 15 {
		t.Fatal("fixture requires the pinned tick constants")
	}
	keys := make(map[string]ed25519.PrivateKey)
	algorithm := consensus.NewElectionAlgorithm(ctx)
	cutoffs := []cutoffFixture{makeElectionCutoff(t, 2, keys, algorithm), makeElectionCutoff(t, 3, keys, algorithm)}

	bootstrap := fixtureElectionKey("bootstrap")
	headers := make([]*nom.Momentum, 0, 119)
	raw := db.NewMemDB()
	parent := types.ZeroHash
	for slot := 0; slot < 120; slot++ {
		if slot == 60 {
			continue // The successor of the second cutoff is one slot late.
		}
		root := cutoffs[0].StateRoot
		if slot >= 59 {
			root = cutoffs[1].StateRoot
		}
		signer := bootstrap
		if slot >= 60 {
			plan := cutoffs[slot/30-2].Schedule
			signer = keys[plan[slot%30]]
		}
		header := &nom.Momentum{
			Version: nom.StateRootMomentumVersion, ChainIdentifier: 100, Height: uint64(len(headers) + 1),
			TimestampUnix: genesisTime + uint64(slot*10), PreviousHash: parent, StateRoot: root,
			NextFusionPrice: 1, NextWorkPrice: 1, PublicKey: signer.Public().(ed25519.PublicKey),
		}
		header.Hash = header.ComputeHash()
		header.Signature = ed25519.Sign(signer, header.Hash[:])
		header.EnsureCache()
		data, err := header.Serialize()
		requireElectionOK(t, err)
		requireElectionOK(t, db.SetFrontier(raw, header.Identifier(), data))
		headers = append(headers, header)
		parent = header.Hash
	}
	archive := momentum.NewStore(electionArchiveGenesis{first: headers[0]}, raw)
	for _, cutoff := range cutoffs {
		_, end := ctx.ToTime(cutoff.Tick - 2)
		before, err := archive.GetMomentumBeforeTime(&end)
		requireElectionOK(t, err)
		if before == nil || before.Height != cutoff.Height || before.StateRoot != cutoff.StateRoot {
			t.Fatalf("native archive selected a different cutoff for tick %d", cutoff.Tick)
		}
		successor, err := archive.GetMomentumByHeight(cutoff.Height + 1)
		requireElectionOK(t, err)
		if successor == nil || successor.PreviousHash != before.Hash || successor.Timestamp.Before(end) {
			t.Fatalf("native archive selected a different successor for tick %d", cutoff.Tick)
		}
	}
	fixture := struct {
		GenesisTime      uint64
		BootstrapKey     []byte
		TrustedFirstHash types.Hash
		Headers          []*nom.Momentum
		Cutoffs          []cutoffFixture
	}{genesisTime, bootstrap.Public().(ed25519.PublicKey), headers[0].Hash, headers, cutoffs}
	body, err := json.Marshal(fixture)
	requireElectionOK(t, err)
	if len(body) > 256*1024 {
		t.Fatal("signed election fixture exceeds the export cap")
	}
	if path := os.Getenv("R6_HISTORY_EXPORT"); path != "" {
		requireElectionOK(t, os.WriteFile(path, body, 0600))
	}
	t.Logf("R6_NATIVE_HISTORY headers=%d cutoffs=30,60 rows=93,93 assigned=60 produced=59 sha256=%x",
		len(headers), sha256.Sum256(body))
}

func requireElectionOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
