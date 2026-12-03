package smtbench

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
)

// These keys belong only to the restart fixture.
var restartFrontierKey = []byte{0}

type restartCheckpoint struct {
	Height   int
	Identity string
	Root     string
	Rows     int
}

func restartPrefix(namespace byte, id []byte) []byte {
	key := make([]byte, 1+len(id), 1+len(id)+32)
	key[0] = namespace
	copy(key[1:], id)
	return key
}

func readRestartCheckpoint(directory, identity string) (checkpoint restartCheckpoint, err error) {
	db, err := leveldb.OpenFile(directory, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
	if err != nil {
		return checkpoint, err
	}
	defer func() {
		err = errors.Join(err, db.Close())
	}()
	key := restartFrontierKey
	if identity != "" {
		id, err := hex.DecodeString(identity)
		if err != nil || len(id) != 32 {
			return checkpoint, errors.New("invalid synthetic checkpoint identity")
		}
		key = restartPrefix(2, id)
	}
	metadata, err := db.Get(key, nil)
	if err != nil {
		return checkpoint, err
	}
	if err := json.Unmarshal(metadata, &checkpoint); err != nil {
		return checkpoint, err
	}
	id, err := hex.DecodeString(checkpoint.Identity)
	if err != nil || len(id) != 32 || checkpoint.Rows < 0 || checkpoint.Rows > 4096 {
		return checkpoint, errors.New("invalid synthetic checkpoint metadata")
	}
	if identity != "" && checkpoint.Identity != identity {
		return checkpoint, errors.New("checkpoint identity mismatch")
	}
	prefix := restartPrefix(1, id)
	it := db.NewIterator(util.BytesPrefix(prefix), nil)
	defer it.Release()
	rows := make([]entry, 0, checkpoint.Rows)
	for it.Next() {
		if len(it.Key()) != len(prefix)+32 || len(it.Value()) > 16384 || len(rows) >= checkpoint.Rows {
			return checkpoint, errors.New("invalid synthetic checkpoint row")
		}
		path := digest(it.Key()[len(prefix):])
		rows = append(rows, entry{path, bytes.Clone(it.Value())})
	}
	if err := it.Error(); err != nil {
		return checkpoint, err
	}
	if len(rows) != checkpoint.Rows {
		return checkpoint, errors.New("incomplete synthetic checkpoint")
	}
	h := treeHash{profile: prehashed}
	rebuilt := root(h.build(rows, 0))
	if hex.EncodeToString(rebuilt[:]) != checkpoint.Root {
		return checkpoint, errors.New("synthetic checkpoint root mismatch")
	}
	return checkpoint, nil
}

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "r3-read-checkpoint" {
		checkpoint, err := readRestartCheckpoint(os.Args[2], os.Args[3])
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(checkpoint)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestPrehashedDiskRestart(t *testing.T) {
	dir := t.TempDir()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	write := func(batch *leveldb.Batch) {
		t.Helper()
		db, err := leveldb.OpenFile(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(db.Write(batch, &opt.WriteOptions{Sync: true}), db.Close()); err != nil {
			t.Fatal(err)
		}
	}
	h := treeHash{profile: prehashed}
	writeSnapshot := func(id digest, height int, rows []entry, publish bool) restartCheckpoint {
		t.Helper()
		batch := new(leveldb.Batch)
		for _, row := range rows {
			batch.Put(append(restartPrefix(1, id[:]), row.path[:]...), row.value)
		}
		sum := root(h.build(rows, 0))
		checkpoint := restartCheckpoint{height, hex.EncodeToString(id[:]), hex.EncodeToString(sum[:]), len(rows)}
		if publish {
			raw, err := json.Marshal(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			batch.Put(restartPrefix(2, id[:]), raw)
			batch.Put(restartFrontierKey, raw)
		}
		write(batch)
		return checkpoint
	}
	check := func(stage, identity string, want restartCheckpoint) {
		t.Helper()
		cmd := exec.Command(program, "r3-read-checkpoint", dir, identity)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: fresh reader failed: %v", stage, err)
		}
		var got restartCheckpoint
		if err := json.Unmarshal(out, &got); err != nil || got != want {
			t.Fatalf("%s: expected %+v, got %+v (%v)", stage, want, got, err)
		}
		record, err := json.Marshal(map[string]any{"stage": stage, "checkpoint": got})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("SMT_DISK %s\n", record)
	}

	baseRows := fixture(4096)
	nextRows := append([]entry(nil), baseRows...)
	nextRows[61].value = bytes.Repeat([]byte{0x7a}, 16384)
	replacementRows := append([]entry(nil), baseRows[:61]...)
	replacementRows = append(replacementRows, baseRows[62:]...)
	baseID := fixtureHash("r3-restart-checkpoint/", 0)
	nextID := fixtureHash("r3-restart-checkpoint/", 1)
	replacementID := fixtureHash("r3-restart-checkpoint/", 2)

	base := writeSnapshot(baseID, 1, baseRows, true)
	check("open-base", "", base)
	writeSnapshot(nextID, 2, nextRows[:len(nextRows)/2], false)
	inspection, err := leveldb.OpenFile(dir, &opt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	diskValue, rowErr := inspection.Get(append(restartPrefix(1, nextID[:]), nextRows[61].path[:]...), nil)
	_, metadataErr := inspection.Get(restartPrefix(2, nextID[:]), nil)
	if err := errors.Join(rowErr, inspection.Close()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskValue, nextRows[61].value) || !errors.Is(metadataErr, leveldb.ErrNotFound) {
		t.Fatal("expected persisted rows without a published checkpoint")
	}
	check("open-with-unpublished-rows", "", base)
	next := writeSnapshot(nextID, 2, nextRows, true)
	check("open-after-publish", "", next)
	replacement := writeSnapshot(replacementID, 2, replacementRows, true)
	check("open-same-height-replacement", "", replacement)
	check("open-historical-sibling", next.Identity, next)
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	restore := new(leveldb.Batch)
	restore.Put(restartFrontierKey, raw)
	write(restore)
	check("open-restored-frontier", "", base)
	check("open-replacement-after-restore", replacement.Identity, replacement)
}
