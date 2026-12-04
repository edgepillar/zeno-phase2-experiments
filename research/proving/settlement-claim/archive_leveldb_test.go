//go:build r9_leveldb

package settlementclaim

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

// Counts calls at the storage API. These are not physical disk reads.
type measuredStore struct {
	db.DB
	gets, puts, deletes, payloadBytes int
}

func (s *measuredStore) Get(key []byte) ([]byte, error) {
	s.gets++
	return s.DB.Get(key)
}

func (s *measuredStore) Put(key, value []byte) error {
	s.puts++
	s.payloadBytes += len(key) + len(value)
	return s.DB.Put(key, value)
}

func (s *measuredStore) Delete(key []byte) error {
	s.deletes++
	return s.DB.Delete(key)
}

func openMeasured(t *testing.T, path string, reopen bool) (*measuredStore, *leveldb.DB) {
	t.Helper()
	engine, err := leveldb.OpenFile(path, &opt.Options{ErrorIfExist: !reopen, ErrorIfMissing: reopen})
	must(t, err)
	return &measuredStore{DB: db.NewLevelDBWrapperWithFullDelete(engine)}, engine
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func archiveKey(tag byte, domain uint32, ordinal uint64) []byte {
	key := binary.BigEndian.AppendUint32([]byte{tag}, domain)
	return binary.BigEndian.AppendUint64(key, ordinal)
}

type diskUsage struct {
	DirectoryBytes int64 `json:"directory_bytes"`
	TableBytes     int64 `json:"table_bytes"`
}

func compactAndMeasure(t *testing.T, path string, engine *leveldb.DB) diskUsage {
	t.Helper()
	must(t, engine.CompactRange(util.Range{}))
	must(t, engine.Close())
	files, err := os.ReadDir(path)
	must(t, err)
	var usage diskUsage
	for _, file := range files {
		info, err := file.Info()
		must(t, err)
		if !info.Mode().IsRegular() {
			t.Fatalf("unexpected LevelDB file type for %s", file.Name())
		}
		usage.DirectoryBytes += info.Size()
		if extension := filepath.Ext(file.Name()); extension == ".ldb" || extension == ".sst" {
			usage.TableBytes += info.Size()
		}
	}
	if usage.TableBytes == 0 {
		t.Fatal("the compacted database has no table files")
	}
	return usage
}

func saveOrdinal(t *testing.T, store db.DB, record AdmissionRecord) {
	t.Helper()
	must(t, (&definition.DomainInputOrdinal{
		DomainId: record.DomainID, Ordinal: record.Ordinal, GlobalInputIndex: record.GlobalIndex,
		SourceAccountBlockHash: types.Hash(record.Input[1:33]),
	}).Save(store))
}

func saveLegacy(t *testing.T, store db.DB, record AdmissionRecord) {
	t.Helper()
	effects, err := record.effects()
	must(t, err)
	saveOrdinal(t, store, record)
	must(t, (&definition.AssignedIndexRecord{
		AssignedIndexRecordKey: definition.AssignedIndexRecordKey{DomainId: record.DomainID, GlobalInputIndex: record.GlobalIndex},
		AssetId:                types.Hash(effects.asset), Amount: new(big.Int).SetBytes(effects.deposit[:]),
		Fee: new(big.Int).SetBytes(record.DeveloperFee[:]),
	}).Save(store))
}

func TestLevelDBInputIntervalStorage(t *testing.T) {
	seeds, initial := prefixVector(t)
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "legacy")
	prefixPath := filepath.Join(dir, "prefix")
	dualPath := filepath.Join(dir, "prefix-with-ordinal")
	legacy, legacyEngine := openMeasured(t, legacyPath, false)
	prefix, prefixEngine := openMeasured(t, prefixPath, false)
	dual, dualEngine := openMeasured(t, dualPath, false)
	const inputs, batch = 4096, 64
	records := make([]AdmissionRecord, inputs)
	chain := initial[0]
	var end InputPrefix
	for ordinal := range records {
		record := seeds[ordinal%len(seeds)]
		record.Ordinal, record.GlobalIndex = uint64(ordinal), uint64(11+3*ordinal)
		record.Input = bytes.Clone(record.Input)
		send := sha256.Sum256(archiveKey(0x73, record.DomainID, record.Ordinal))
		copy(record.Input[1:33], send[:])
		records[ordinal] = record
		saveLegacy(t, legacy, record)
		var err error
		chain, err = chain.Append(record)
		must(t, err)
		key := archiveKey(0x70, record.DomainID, chain.Endpoint.Ordinal)
		must(t, prefix.Put(key, chain.Endpoint.Hash[:]))
		must(t, dual.Put(key, chain.Endpoint.Hash[:]))
		saveOrdinal(t, dual, record)
		if ordinal+1 == batch {
			end = chain
		}
	}
	for _, record := range records[:batch] {
		ordinal, err := definition.GetDomainInputOrdinal(legacy, record.DomainID, record.Ordinal)
		must(t, err)
		assigned, err := definition.GetAssignedIndexRecord(legacy, record.DomainID, ordinal.GlobalInputIndex)
		must(t, err)
		effects, err := record.effects()
		must(t, err)
		if ordinal.SourceAccountBlockHash != types.Hash(record.Input[1:33]) ||
			ordinal.GlobalInputIndex != record.GlobalIndex ||
			assigned.AssetId != types.Hash(effects.asset) ||
			assigned.Amount.Cmp(new(big.Int).SetBytes(effects.deposit[:])) != 0 ||
			assigned.Fee.Cmp(new(big.Int).SetBytes(record.DeveloperFee[:])) != 0 {
			t.Fatal("the native legacy records differ from the admitted fixture")
		}
	}
	terminalKey := archiveKey(0x70, end.DomainID, end.Endpoint.Ordinal)
	terminal, err := prefix.Get(terminalKey)
	must(t, err)
	dualTerminal, err := dual.Get(terminalKey)
	must(t, err)
	if !bytes.Equal(dualTerminal, terminal) {
		t.Fatal("the retained ordinal changed the candidate prefix")
	}
	if len(terminal) != 32 || [32]byte(terminal) != end.Endpoint.Hash {
		t.Fatal("stored endpoint differs from the authenticated prefix")
	}
	if _, err := ReplayInputs(initial[0], Endpoint{Ordinal: batch, Hash: [32]byte(terminal)}, records[:batch]); err != nil {
		t.Fatal(err)
	}
	if legacy.gets != 128 || prefix.gets != 1 || legacy.payloadBytes != inputs*186 || prefix.payloadBytes != inputs*45 || dual.gets != 1 || dual.payloadBytes != inputs*122 {
		t.Fatalf("unexpected reads or payload sizes: %d %d %d %d", legacy.gets, prefix.gets, legacy.payloadBytes, prefix.payloadBytes)
	}
	beforeLegacy := compactAndMeasure(t, legacyPath, legacyEngine)
	beforePrefix := compactAndMeasure(t, prefixPath, prefixEngine)
	beforeDual := compactAndMeasure(t, dualPath, dualEngine)
	retiredLegacy, legacyEngine := openMeasured(t, legacyPath, true)
	retiredPrefix, prefixEngine := openMeasured(t, prefixPath, true)
	retiredDual, dualEngine := openMeasured(t, dualPath, true)
	for _, record := range records[:batch] {
		entry := &definition.DomainInputOrdinal{DomainId: record.DomainID, Ordinal: record.Ordinal}
		must(t, entry.Delete(retiredLegacy))
		must(t, entry.Delete(retiredDual))
		key := &definition.AssignedIndexRecordKey{DomainId: record.DomainID, GlobalInputIndex: record.GlobalIndex}
		must(t, retiredLegacy.Delete(key.Key()))
		endpoint := archiveKey(0x70, record.DomainID, record.Ordinal+1)
		must(t, retiredPrefix.Delete(endpoint))
		must(t, retiredDual.Delete(endpoint))
	}
	if retiredLegacy.deletes != 128 || retiredPrefix.deletes != 64 || retiredDual.deletes != 128 {
		t.Fatal("retirement did not remove precisely the modeled interval")
	}
	afterLegacy := compactAndMeasure(t, legacyPath, legacyEngine)
	afterPrefix := compactAndMeasure(t, prefixPath, prefixEngine)
	afterDual := compactAndMeasure(t, dualPath, dualEngine)
	result := map[string]any{
		"records": inputs, "batch": batch,
		"legacy": map[string]any{"gets": legacy.gets, "puts": legacy.puts, "raw_bytes": legacy.payloadBytes,
			"retirement_deletes": retiredLegacy.deletes, "before_retirement": beforeLegacy, "after_retirement": afterLegacy},
		"prefix": map[string]any{"gets": prefix.gets, "puts": prefix.puts, "raw_bytes": prefix.payloadBytes,
			"retirement_deletes": retiredPrefix.deletes, "before_retirement": beforePrefix, "after_retirement": afterPrefix},
		"prefix_with_ordinal": map[string]any{"gets": dual.gets, "puts": dual.puts, "raw_bytes": dual.payloadBytes,
			"retirement_deletes": retiredDual.deletes, "before_retirement": beforeDual, "after_retirement": afterDual},
	}
	body, err := json.Marshal(result)
	must(t, err)
	t.Logf("R9_LEVELDB_INTERVAL %s", body)
}

func TestLevelDBRetiredClaimReplay(t *testing.T) {
	records, prefixes := prefixVector(t)
	dir := t.TempDir()
	activePath, archivePath := filepath.Join(dir, "active"), filepath.Join(dir, "archive")
	active, activeEngine := openMeasured(t, activePath, false)
	archive, archiveEngine := openMeasured(t, archivePath, false)
	domain := prefixes[0].DomainID
	for ordinal, record := range records {
		encoded, err := record.Encode()
		must(t, err)
		must(t, archive.Put(archiveKey(0x71, domain, record.Ordinal), encoded))
		must(t, active.Put(archiveKey(0x70, domain, record.Ordinal+1), prefixes[ordinal+1].Endpoint.Hash[:]))
	}
	// The experimental batch history records the accepted endpoint before retirement.
	must(t, active.Put(archiveKey(0x72, domain, 2), prefixes[2].Endpoint.Hash[:]))
	for ordinal := uint64(1); ordinal <= 2; ordinal++ {
		must(t, active.Delete(archiveKey(0x70, domain, ordinal)))
	}
	usage := compactAndMeasure(t, archivePath, archiveEngine)
	_ = compactAndMeasure(t, activePath, activeEngine)
	active, activeEngine = openMeasured(t, activePath, true)
	defer func() { must(t, activeEngine.Close()) }()
	archive, archiveEngine = openMeasured(t, archivePath, true)
	defer func() { must(t, archiveEngine.Close()) }()
	for ordinal := uint64(1); ordinal <= 2; ordinal++ {
		if _, err := active.DB.Get(archiveKey(0x70, domain, ordinal)); err != leveldb.ErrNotFound {
			t.Fatalf("retired active endpoint still exists or could not be read: %v", err)
		}
	}
	tip, err := active.DB.Get(archiveKey(0x70, domain, 8))
	must(t, err)
	if !bytes.Equal(tip, prefixes[8].Endpoint.Hash[:]) {
		t.Fatal("retirement changed the admitted tip")
	}
	end, err := active.Get(archiveKey(0x72, domain, 2))
	must(t, err)
	if len(end) != 32 {
		t.Fatal("invalid historical endpoint record")
	}
	var restored []AdmissionRecord
	for ordinal := uint64(0); ordinal < 2; ordinal++ {
		encoded, err := archive.Get(archiveKey(0x71, domain, ordinal))
		must(t, err)
		record, err := DecodeAdmissionRecord(encoded)
		must(t, err)
		restored = append(restored, record)
	}
	summary, err := ReplayInputs(prefixes[0], Endpoint{Ordinal: 2, Hash: [32]byte(end)}, restored)
	must(t, err)
	claim := replayFixtureClaim(summary)
	must(t, summary.CheckClaimInputs(claim))
	encoded, err := claim.Encode()
	must(t, err)
	if !bytes.Equal(encoded, hexVector(t, "admission-claim-v1.hex")[0]) || active.gets != 1 || archive.gets != 2 {
		t.Fatal("the reopened archive did not reconstruct the exact accepted claim")
	}
	claimDigest := sha256.Sum256(encoded)
	claimHash := hex.EncodeToString(claimDigest[:])
	body, err := json.Marshal(map[string]any{
		"history_gets": active.gets, "archive_gets": archive.gets, "archive_usage": usage,
		"claim_bytes": len(encoded), "claim_sha256": claimHash,
	})
	must(t, err)
	t.Logf("R9_LEVELDB_REOPEN %s", body)
}
