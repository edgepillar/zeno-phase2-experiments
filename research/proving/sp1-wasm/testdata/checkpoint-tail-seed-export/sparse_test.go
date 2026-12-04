package wasm

import (
	"encoding/binary"
	"sort"
	"testing"

	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"

	"github.com/Zeno-L2/zeno-executor/internal/state"
)

type sparseLeaf struct {
	path     trie.Path
	present  bool
	value    []byte
	siblings [256]types.Hash
}

func writeSparseProof(out []byte, root types.Hash, leaves []sparseLeaf, frontier sparseFrontier) []byte {
	out = append(out, root[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(leaves)))
	for _, leaf := range leaves {
		out = append(out, leaf.path[:]...)
		if leaf.present {
			out = append(out, 1)
			out = writeTransitionBytes(out, leaf.value)
		} else {
			out = append(out, 0)
		}
	}
	out = binary.BigEndian.AppendUint32(out, frontier.slots)
	out = append(out, frontier.bitmap...)
	for _, sibling := range frontier.hashes {
		out = append(out, sibling[:]...)
	}
	return out
}

func proveSparseLeaf(t *testing.T, store *state.Store, pre types.Hash, path trie.Path) sparseLeaf {
	t.Helper()
	present, value, proof, err := store.Prove(path)
	if err != nil {
		t.Fatal(err)
	}
	var verified bool
	if present {
		verified, err = trie.VerifyProofByPath(pre, path, value, proof)
	} else {
		verified, err = trie.VerifyAbsenceByPath(pre, path, proof)
	}
	if err != nil || !verified {
		t.Fatalf("native inclusion or absence verification failed: %v", err)
	}
	return sparseLeafFromProof(path, present, value, proof)
}

func sparseLeafFromProof(path trie.Path, present bool, value, proof []byte) sparseLeaf {
	leaf := sparseLeaf{path: path, present: present, value: value}
	// The native verifier checked the bitmap, hash count and encoded length.
	bitmap, suffix := proof[65:97], proof[99:]
	for bit := 0; bit < 256; bit++ {
		if bitmap[bit/8]&(0x80>>(bit%8)) != 0 {
			copy(leaf.siblings[255-bit][:], suffix[:32])
			suffix = suffix[32:]
		}
	}
	return leaf
}

type sparseFrontier struct {
	slots  uint32
	bitmap []byte
	hashes []types.Hash
}

func (f *sparseFrontier) add(hash types.Hash) {
	bit := f.slots % 8
	if bit == 0 {
		f.bitmap = append(f.bitmap, 0)
	}
	if hash != (types.Hash{}) {
		f.bitmap[len(f.bitmap)-1] |= 0x80 >> bit
		f.hashes = append(f.hashes, hash)
	}
	f.slots++
}

func (f *sparseFrontier) collect(leaves []sparseLeaf, depth int) {
	if depth == 256 {
		return
	}
	split := sort.Search(len(leaves), func(index int) bool {
		return leaves[index].path[depth/8]&(0x80>>(depth%8)) != 0
	})
	if split == 0 {
		f.add(leaves[0].siblings[depth])
	} else {
		f.collect(leaves[:split], depth+1)
	}
	if split == len(leaves) {
		f.add(leaves[0].siblings[depth])
	} else {
		f.collect(leaves[split:], depth+1)
	}
}
