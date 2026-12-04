//go:build r9_leveldb

package settlementclaim

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/types"
)

type archiveVersion struct {
	head, parent types.HashHeight
	patch        db.Patch
}

func (v archiveVersion) Identifier() types.HashHeight {
	return v.head
}

func (v archiveVersion) Previous() types.HashHeight {
	return v.parent
}

func (v archiveVersion) Serialize() ([]byte, error) {
	return v.head.Serialize(), nil
}

func (v archiveVersion) GetCommits() []db.Commit {
	return []db.Commit{v}
}

func (v archiveVersion) StealChanges() db.Patch {
	return v.patch
}

func TestLevelDBVersionedRetirementRollback(t *testing.T) {
	records, prefixes := prefixVector(t)
	path := t.TempDir()
	manager := db.NewLevelDBManager(path)
	t.Cleanup(func() { must(t, manager.Stop()) })

	admitted := types.HashHeight{Height: 1, Hash: sha256.Sum256([]byte("admissions"))}
	first := types.HashHeight{Height: 2, Hash: sha256.Sum256([]byte("first retirement"))}
	next := types.HashHeight{Height: 2, Hash: sha256.Sum256([]byte("replacement retirement"))}
	domain := prefixes[0].DomainID
	endpointKey := func(ordinal uint64) []byte { return archiveKey(0x70, domain, ordinal) }
	historyKey := archiveKey(0x72, domain, 2)

	admit := db.NewPatch()
	for i, record := range records {
		wire, err := record.Encode()
		must(t, err)
		admit.Put(archiveKey(0x71, domain, record.Ordinal), wire)
		admit.Put(endpointKey(record.Ordinal+1), prefixes[i+1].Endpoint.Hash[:])
	}
	must(t, manager.Add(archiveVersion{head: admitted, patch: admit}))

	retire := func(head types.HashHeight) {
		patch := db.NewPatch()
		patch.Put(historyKey, prefixes[2].Endpoint.Hash[:])
		patch.Delete(endpointKey(1))
		patch.Delete(endpointKey(2))
		must(t, manager.Add(archiveVersion{head: head, parent: admitted, patch: patch}))
	}

	requireValue := func(view db.DB, key, want []byte) {
		t.Helper()
		value, err := view.Get(key)
		must(t, err)
		if !bytes.Equal(value, want) {
			t.Fatalf("unexpected value for key %x", key)
		}
	}
	requireMissing := func(view db.DB, key []byte) {
		t.Helper()
		has, err := view.Has(key)
		must(t, err)
		if has {
			t.Fatalf("unexpected retained key %x", key)
		}
	}
	requireAdmitted := func(view db.DB) {
		t.Helper()
		if view == nil || db.GetFrontierIdentifier(view) != admitted {
			t.Fatal("admission version is unavailable")
		}
		requireMissing(view, historyKey)
		requireValue(view, endpointKey(1), prefixes[1].Endpoint.Hash[:])
		requireValue(view, endpointKey(2), prefixes[2].Endpoint.Hash[:])
		requireValue(view, endpointKey(8), prefixes[8].Endpoint.Hash[:])
	}
	checkClaim := func(head types.HashHeight) [32]byte {
		t.Helper()
		view := manager.Frontier()
		if db.GetFrontierIdentifier(view) != head {
			t.Fatal("unexpected accepted version")
		}
		requireMissing(view, endpointKey(1))
		requireMissing(view, endpointKey(2))
		requireValue(view, endpointKey(8), prefixes[8].Endpoint.Hash[:])
		end, err := view.Get(historyKey)
		must(t, err)
		if len(end) != 32 {
			t.Fatal("invalid retained endpoint")
		}
		inputs := make([]AdmissionRecord, 2)
		for i := range inputs {
			wire, err := view.Get(archiveKey(0x71, domain, uint64(i)))
			must(t, err)
			inputs[i], err = DecodeAdmissionRecord(wire)
			must(t, err)
		}
		summary, err := ReplayInputs(prefixes[0], Endpoint{Ordinal: 2, Hash: [32]byte(end)}, inputs)
		must(t, err)
		claim := replayFixtureClaim(summary)
		wire, err := claim.Encode()
		must(t, err)
		if !bytes.Equal(wire, hexVector(t, "admission-claim-v1.hex")[0]) {
			t.Fatal("retained admissions do not reconstruct the shared claim")
		}
		return sha256.Sum256(wire)
	}

	retire(first)
	must(t, manager.Stop())
	manager = db.NewLevelDBManager(path)
	before := checkClaim(first)
	requireAdmitted(manager.Get(admitted))
	must(t, manager.Pop())
	requireAdmitted(manager.Frontier())
	if manager.Get(first) != nil {
		t.Fatal("popped retirement is still addressable")
	}

	retire(next)
	after := checkClaim(next)
	requireAdmitted(manager.Get(admitted))
	if before != after || manager.Get(first) != nil {
		t.Fatal("replacing the retirement changed the claim or restored the old version")
	}
	t.Logf("R9_VERSIONED claim_sha256=%x restored_endpoints=2 admitted_tip=8", after)
}
