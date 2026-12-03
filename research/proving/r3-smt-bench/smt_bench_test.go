package smtbench

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"testing"

	"github.com/zenon-network/go-zenon/common/trie"
	"golang.org/x/crypto/sha3"
)

const depthLimit = 256

type digest [32]byte
type profile string

const (
	fullDepth  profile = "full"
	compressed profile = "compressed"
	prehashed  profile = "prehashed"
)

type entry struct {
	path  digest
	value []byte
}

type node struct {
	sum         digest
	leaf        *entry
	left, right *node
}

type counts struct {
	Leaves       int `json:"leaf_hashes"`
	ValueHashes  int `json:"value_hashes,omitempty"`
	Branches     int `json:"branch_hashes"`
	Padding      int `json:"singleton_padding"`
	Permutations int `json:"permutations"`
}

type treeHash struct {
	profile profile
	stats   *counts
}

func (h treeHash) valueHash(value []byte) digest {
	tagged := make([]byte, 1+len(value))
	tagged[0] = 2
	copy(tagged[1:], value)
	if h.stats != nil {
		h.stats.ValueHashes++
		h.stats.Permutations += 1 + len(tagged)/136
	}
	return sha3.Sum256(tagged)
}

func (h treeHash) leafHash(e entry) digest {
	payload := e.value
	if h.profile == prehashed {
		digest := h.valueHash(payload)
		payload = digest[:]
	}
	return h.leafPayload(e.path, payload)
}

func (h treeHash) leafPayload(path digest, payload []byte) digest {
	prefix := 0
	if h.profile != fullDepth {
		prefix = 1
	}
	preimage := make([]byte, prefix, prefix+32+len(payload))
	preimage = append(preimage, path[:]...)
	preimage = append(preimage, payload...)
	if h.stats != nil {
		h.stats.Leaves++
		h.stats.Permutations += 1 + len(preimage)/136
	}
	return sha3.Sum256(preimage)
}

func (h treeHash) branch(left, right digest) digest {
	if left == (digest{}) && right == (digest{}) {
		return digest{}
	}
	var input [65]byte
	input[0] = 1
	copy(input[1:33], left[:])
	copy(input[33:], right[:])
	if h.stats != nil {
		h.stats.Branches++
		h.stats.Permutations++
	}
	if h.profile != fullDepth {
		return sha3.Sum256(input[:])
	}
	return sha3.Sum256(input[1:])
}

func (h treeHash) fold(path digest, sum, sibling digest, level int) digest {
	if pathBit(path, level) == 0 {
		return h.branch(sum, sibling)
	}
	return h.branch(sibling, sum)
}

func (h treeHash) terminal(e entry, depth int) digest {
	sum := h.leafHash(e)
	if h.profile == fullDepth {
		if h.stats != nil {
			h.stats.Padding += depthLimit - depth
		}
		for level := depthLimit - 1; level >= depth; level-- {
			sum = h.fold(e.path, sum, digest{}, level)
		}
	}
	return sum
}

func pathBit(path digest, level int) byte {
	return path[level/8] >> (7 - level%8) & 1
}

func root(n *node) digest {
	if n == nil {
		return digest{}
	}
	return n.sum
}

func (h treeHash) build(entries []entry, depth int) *node {
	switch len(entries) {
	case 0:
		return nil
	case 1:
		return &node{leaf: &entries[0], sum: h.terminal(entries[0], depth)}
	default:
		split := sort.Search(len(entries), func(i int) bool {
			return pathBit(entries[i].path, depth) == 1
		})
		left := h.build(entries[:split], depth+1)
		right := h.build(entries[split:], depth+1)
		return &node{left: left, right: right, sum: h.branch(root(left), root(right))}
	}
}

type trace struct {
	leaf     entry
	siblings []digest // root first, including empty siblings on shared prefixes
}

func traceTerminal(n *node, path digest) trace {
	var siblings []digest
	for n != nil && n.leaf == nil {
		if pathBit(path, len(siblings)) == 0 {
			siblings = append(siblings, root(n.right))
			n = n.left
		} else {
			siblings = append(siblings, root(n.left))
			n = n.right
		}
	}
	if n == nil {
		panic("expected a nonempty terminal in the benchmark fixture")
	}
	return trace{leaf: *n.leaf, siblings: siblings}
}

func traceMember(n *node, path digest) trace {
	t := traceTerminal(n, path)
	if t.leaf.path != path {
		panic("traceMember requires a member of the benchmark fixture")
	}
	return t
}

func (h treeHash) replay(t trace) digest {
	return h.foldTrace(t.leaf.path, h.terminal(t.leaf, len(t.siblings)), t.siblings)
}

func (h treeHash) foldTrace(query digest, sum digest, siblings []digest) digest {
	for level := len(siblings) - 1; level >= 0; level-- {
		sum = h.fold(query, sum, siblings[level], level)
	}
	return sum
}

func fixtureHash(label string, index uint64) digest {
	data := binary.BigEndian.AppendUint64([]byte(label), index)
	return sha3.Sum256(data)
}

func fixture(size int) []entry {
	entries := make([]entry, size)
	for i := range entries {
		value := fixtureHash("zeno-smt-rfc/value/", uint64(i))
		entries[i] = entry{
			path: fixtureHash("zeno-smt-rfc/path/", uint64(i)), value: value[:],
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		return bytes.Compare(entries[i].path[:], entries[j].path[:]) < 0
	})
	return entries
}

func readBatch(n *node, entries []entry) []trace {
	traces := make([]trace, 0, 930)
	for input := 0; input < 64; input++ {
		reads := 14
		if input < 34 {
			reads++
		}
		for j := 0; j < reads; j++ {
			index := (len(traces)*1973 + 61) % len(entries)
			traces = append(traces, traceMember(n, entries[index].path))
		}
	}
	return traces
}

func productionRoot(t *testing.T, entries []entry) digest {
	t.Helper()
	paths := make([]trie.Path, 0, len(entries))
	values := make([][]byte, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, trie.Path(e.path))
		values = append(values, e.value)
	}
	got, err := trie.RootOfLeaves(paths, values)
	if err != nil {
		t.Fatal(err)
	}
	return digest(got)
}

func TestPhase3Model(t *testing.T) {
	zero := entry{path: digest{}, value: []byte{}}
	lastBit := entry{path: digest{31: 1}, value: []byte{1}}
	for _, entries := range [][]entry{nil, {zero}, {zero, lastBit}, fixture(1024), fixture(4096)} {
		h := treeHash{profile: fullDepth}
		if got, want := root(h.build(entries, 0)), productionRoot(t, entries); got != want {
			t.Fatalf("full-depth model differs from go-zenon for %d entries", len(entries))
		}
	}

	v2 := treeHash{profile: compressed}
	single := root(v2.build([]entry{zero}, 0))
	if single == (digest{}) || single != sha3.Sum256(make([]byte, 33)) {
		t.Fatal("compressed empty-value singleton must retain a present leaf")
	}
	valueDigest := sha3.Sum256([]byte{2})
	prehashedSingleton := (treeHash{profile: prehashed}).build([]entry{zero}, 0)
	if root(prehashedSingleton) != sha3.Sum256(append(make([]byte, 33), valueDigest[:]...)) {
		t.Fatal("pre-hashed empty-value singleton must retain a present leaf")
	}
	withNeighbor := v2.build([]entry{zero, lastBit}, 0)
	for _, e := range []entry{zero, lastBit} {
		if v2.replay(traceMember(withNeighbor, e.path)) != root(withNeighbor) {
			t.Fatal("compressed replay must support the full depth")
		}
	}
	for _, size := range []int{1024, 4096} {
		entries := fixture(size)
		for _, p := range []profile{fullDepth, compressed, prehashed} {
			var buildStats, replayStats counts
			n := (treeHash{profile: p, stats: &buildStats}).build(entries, 0)
			traces := readBatch(n, entries)
			maxDepth, totalDepth := 0, 0
			for _, member := range traces {
				depth := len(member.siblings)
				maxDepth = max(maxDepth, depth)
				totalDepth += depth
				if (treeHash{profile: p, stats: &replayStats}).replay(member) != n.sum {
					t.Fatal("member replay differs from bulk root")
				}
			}
			if p == fullDepth {
				tr := trie.NewCompactTree()
				for _, e := range entries {
					tr.Insert(trie.Path(e.path), e.value)
				}
				if digest(tr.Root()) != n.sum {
					t.Fatalf("CompactTree root differs for %d entries", size)
				}
				member := traces[len(traces)/2]
				present, value, proof := tr.ProveByPath(trie.Path(member.leaf.path))
				ok, err := trie.VerifyProofByPath(tr.Root(), trie.Path(member.leaf.path), member.leaf.value, proof)
				if !present || !bytes.Equal(value, member.leaf.value) || !ok || err != nil {
					t.Fatalf("go-zenon proof API disagrees on the synthetic fixture: %v", err)
				}
			}
			data, err := json.Marshal(map[string]any{
				"size": size, "profile": p, "root": hex.EncodeToString(n.sum[:]),
				"build": buildStats, "fold": replayStats, "witnesses": len(traces),
				"depth_sum": totalDepth, "depth_max": maxDepth,
			})
			if err != nil {
				t.Fatal(err)
			}
			fmt.Printf("SMT_DATA %s\n", data)
		}
	}
}

type neighborTrace struct {
	query, path digest
	payload     []byte
	siblings    []digest
}

func mixedFixture() []entry {
	entries := fixture(4096)
	for i := 0; i < len(entries); i += 8 {
		entries[i].value = bytes.Repeat(entries[i].value, 512)
	}
	return entries
}

func (h treeHash) neighborBatch(n *node, members []trace) []neighborTrace {
	result := make([]neighborTrace, 0, len(members))
	for _, member := range members {
		query := member.leaf.path
		query[31] ^= 1
		t := traceTerminal(n, query)
		if t.leaf.path != member.leaf.path || t.leaf.path == query {
			panic("expected a distinct neighboring leaf")
		}
		payload := t.leaf.value
		if h.profile == prehashed {
			digest := h.valueHash(payload)
			payload = digest[:]
		}
		result = append(result, neighborTrace{query, t.leaf.path, payload, t.siblings})
	}
	return result
}

func (h treeHash) replayNeighbor(t neighborTrace) digest {
	return h.foldTrace(t.query, h.leafPayload(t.path, t.payload), t.siblings)
}

func mixedOpeningTag(p profile) string {
	if p == prehashed {
		return "R3H1"
	}
	return "R3R1"
}

// encodeMixedOpening is the benchmark encoding used by the TypeScript runner.
func encodeMixedOpening(p profile, siblings []digest, payload []byte, neighbor *digest) []byte {
	encoded := make([]byte, 7+(len(siblings)+7)/8)
	copy(encoded[:4], mixedOpeningTag(p))
	binary.BigEndian.PutUint16(encoded[4:6], uint16(len(siblings)))
	encoded[6] = 1
	if neighbor != nil {
		encoded[6] = 2
	}
	for level, sibling := range siblings {
		if sibling == (digest{}) {
			continue
		}
		encoded[7+level/8] |= 0x80 >> (level & 7)
		encoded = append(encoded, sibling[:]...)
	}
	if neighbor != nil {
		encoded = append(encoded, neighbor[:]...)
	}
	if neighbor == nil || p == compressed {
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(payload)))
	}
	return append(encoded, payload...)
}

// verifyMixedOpening folds a benchmark member or neighbor record to its root.
func (h treeHash) verifyMixedOpening(query digest, encoded []byte, expected digest) bool {
	if h.profile != compressed && h.profile != prehashed {
		return false
	}
	if len(encoded) < 7 || string(encoded[:4]) != mixedOpeningTag(h.profile) {
		return false
	}
	depth := int(binary.BigEndian.Uint16(encoded[4:6]))
	member := encoded[6] == 1
	if depth > depthLimit || (!member && encoded[6] != 2) {
		return false
	}
	offset := 7 + (depth+7)/8
	if len(encoded) < offset {
		return false
	}
	bitmap := encoded[7:offset]
	if used := depth % 8; used != 0 && bitmap[len(bitmap)-1]&(0xff>>used) != 0 {
		return false
	}
	siblings := make([]digest, depth)
	for level := range siblings {
		if bitmap[level/8]&(0x80>>(level&7)) == 0 {
			continue
		}
		if len(encoded)-offset < 32 {
			return false
		}
		copy(siblings[level][:], encoded[offset:offset+32])
		offset += 32
		if siblings[level] == (digest{}) {
			return false
		}
	}
	if depth > 0 && siblings[depth-1] == (digest{}) {
		return false
	}

	path := query
	if !member {
		if len(encoded)-offset < 32 {
			return false
		}
		copy(path[:], encoded[offset:offset+32])
		offset += 32
		if path == query {
			return false
		}
		for level := 0; level < depth; level++ {
			if pathBit(path, level) != pathBit(query, level) {
				return false
			}
		}
	}
	length := 32
	if member || h.profile == compressed {
		if len(encoded)-offset < 2 {
			return false
		}
		length = int(binary.BigEndian.Uint16(encoded[offset : offset+2]))
		offset += 2
	}
	if length != len(encoded)-offset {
		return false
	}
	payload := encoded[offset:]
	if member {
		return h.replay(trace{leaf: entry{path: path, value: payload}, siblings: siblings}) == expected
	}
	return h.replayNeighbor(neighborTrace{query: query, path: path, payload: payload, siblings: siblings}) == expected
}

func proofBranchBytes(siblings []digest) int {
	size := 7 + (len(siblings)+7)/8
	for _, sibling := range siblings {
		if sibling != (digest{}) {
			size += len(sibling)
		}
	}
	return size
}

func TestV1MixedNeighborOpenings(t *testing.T) {
	entries := mixedFixture()
	model := treeHash{profile: fullDepth}
	tree := model.build(entries, 0)
	tr := trie.NewCompactTree()
	for _, e := range entries {
		tr.Insert(trie.Path(e.path), e.value)
	}
	nativeRoot := tr.Root()
	if digest(nativeRoot) != tree.sum || hex.EncodeToString(tree.sum[:]) != "6472383672766584a2ff197f910b8343bf90ae3f09aef69b1a3d1ac93b5273a5" {
		t.Fatal("V1 roots differ from the pinned TypeScript comparison")
	}

	members := readBatch(tree, entries)
	var fold counts
	measured := treeHash{profile: fullDepth, stats: &fold}
	fingerprint := sha256.New()
	totalBytes := 0
	for _, member := range members {
		query := member.leaf.path
		query[31] ^= 1
		if traceTerminal(tree, query).leaf.path != member.leaf.path || len(member.siblings) >= depthLimit {
			t.Fatal("expected a last-bit neighbor")
		}
		var siblings [depthLimit]digest
		copy(siblings[:], member.siblings)
		siblings[depthLimit-1] = model.leafHash(member.leaf)
		if measured.foldTrace(query, digest{}, siblings[:]) != tree.sum {
			t.Fatal("V1 absence fold differs from the mixed fixture root")
		}

		path := trie.Path(query)
		present, value, proof := tr.ProveByPath(path)
		verified, err := trie.VerifyAbsenceByPath(nativeRoot, path, proof)
		if present || value != nil || err != nil || !verified {
			t.Fatalf("native V1 absence verification failed: %v", err)
		}
		totalBytes += len(proof)
		fingerprint.Write(proof)
	}

	proofSHA256 := hex.EncodeToString(fingerprint.Sum(nil))
	if len(members) != 930 || totalBytes != 489094 || fold.Permutations != 238080 ||
		proofSHA256 != "7eb5fe4c35a687c3d55eed9a21ecf3f09ab19636b42a81780fd42a28455d802f" {
		t.Fatalf("mixed V1 comparison differs: %d proofs, %d bytes, %d permutations, digest %s",
			len(members), totalBytes, fold.Permutations, proofSHA256)
	}
	data, err := json.Marshal(map[string]any{
		"profile": fullDepth, "root": hex.EncodeToString(tree.sum[:]), "openings": len(members),
		"proof_bytes": totalBytes, "proof_sha256": proofSHA256, "fold": fold,
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("SMT_MIXED_V1_ABSENCE %s\n", data)

	t.Run("membership", func(t *testing.T) {
		var fold counts
		measured := treeHash{profile: fullDepth, stats: &fold}
		fingerprint := sha256.New()
		totalBytes := 0
		for i, member := range members {
			if measured.replay(member) != tree.sum {
				t.Fatalf("V1 membership fold differs from the mixed fixture root at opening %d", i)
			}

			path := trie.Path(member.leaf.path)
			present, value, proof := tr.ProveByPath(path)
			if !present || !bytes.Equal(value, member.leaf.value) {
				t.Fatalf("native V1 proof returned the wrong member value at opening %d", i)
			}
			verified, err := trie.VerifyProofByPath(nativeRoot, path, member.leaf.value, proof)
			if err != nil || !verified {
				t.Fatalf("native V1 membership verification failed at opening %d: %v", i, err)
			}
			totalBytes += len(proof)
			fingerprint.Write(proof)
		}

		// Compare the ordered proof stream with v1-mixed-opening-results.json.
		wantFold := counts{Leaves: 930, Branches: 238080, Padding: 225693, Permutations: 252930}
		proofSHA256 := hex.EncodeToString(fingerprint.Sum(nil))
		if len(members) != 930 || totalBytes != 2389646 || fold != wantFold ||
			proofSHA256 != "41a03918c8bded817876bb071d4239748e546318145be5cac9460c6e9e0960e5" {
			t.Fatalf("mixed V1 membership differs: %d proofs, %d bytes, fold %+v, digest %s",
				len(members), totalBytes, fold, proofSHA256)
		}
		data, err := json.Marshal(map[string]any{
			"profile": fullDepth, "root": hex.EncodeToString(tree.sum[:]), "openings": len(members),
			"proof_bytes": totalBytes, "proof_sha256": proofSHA256, "fold": fold,
		})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("SMT_MIXED_V1_MEMBERSHIP %s\n", data)
	})
}

func TestMixedNeighborOpenings(t *testing.T) {
	entries := mixedFixture()
	expected := map[profile][2]string{
		compressed: {"48bfadfae07f4378ae0ec5907187e9a3997f84664817f641eec20fd4c646f3c1", "609e4ac06a0573819922b373ae47c63a48939e8bc75958ff95039f19ae22c8fb"},
		prehashed:  {"205978c09b26e35a6bfdfc7c61ce4b16af3edfad10a641a22919632e41b7e2a3", "0da7d76a0c90677c976576036d15eb72b07472a485a799115ca8bd7a4e23f17a"},
	}
	for _, p := range []profile{compressed, prehashed} {
		h := treeHash{profile: p}
		n := h.build(entries, 0)
		members := readBatch(n, entries)
		neighbors := h.neighborBatch(n, members)
		var memberStats, neighborStats counts
		memberStream, neighborStream := sha256.New(), sha256.New()
		var memberBytes, neighborBytes, large int
		for i, member := range members {
			neighbor := neighbors[i]
			if len(member.leaf.value) == 16384 {
				large++
			}
			memberProof := encodeMixedOpening(p, member.siblings, member.leaf.value, nil)
			neighborProof := encodeMixedOpening(p, neighbor.siblings, neighbor.payload, &neighbor.path)
			if !(treeHash{profile: p, stats: &memberStats}).verifyMixedOpening(member.leaf.path, memberProof, n.sum) ||
				!(treeHash{profile: p, stats: &neighborStats}).verifyMixedOpening(neighbor.query, neighborProof, n.sum) {
				t.Fatal("encoded opening did not reproduce the mixed fixture root")
			}
			memberLength := proofBranchBytes(member.siblings) + 2 + len(member.leaf.value)
			neighborLength := proofBranchBytes(neighbor.siblings) + 32 + len(neighbor.payload)
			if p == compressed {
				neighborLength += 2
			}
			if len(memberProof) != memberLength || len(neighborProof) != neighborLength {
				t.Fatal("encoded opening differs from its modeled size")
			}
			memberBytes += len(memberProof)
			neighborBytes += len(neighborProof)
			memberStream.Write(memberProof)
			neighborStream.Write(neighborProof)
		}
		if len(members) != 930 || large != 116 {
			t.Fatal("unexpected mixed fixture sample distribution")
		}
		result := map[string]any{
			"profile": p, "root": hex.EncodeToString(n.sum[:]), "size": len(entries),
			"openings": len(members), "large_values": large,
			"member_bytes": memberBytes, "neighbor_bytes": neighborBytes,
			"member": memberStats, "neighbor": neighborStats,
		}
		data, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("SMT_MIXED %s\n", data)
		fingerprints := [2]string{hex.EncodeToString(memberStream.Sum(nil)), hex.EncodeToString(neighborStream.Sum(nil))}
		if fingerprints != expected[p] {
			t.Fatalf("%s ordered compressed proof streams differ from TypeScript: %v", p, fingerprints)
		}
		encoded, err := json.Marshal(map[string]any{
			"profile": p, "root": hex.EncodeToString(n.sum[:]), "openings": len(members),
			"member_bytes": memberBytes, "member_sha256": fingerprints[0],
			"neighbor_bytes": neighborBytes, "neighbor_sha256": fingerprints[1],
		})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("SMT_MIXED_ENCODED %s\n", encoded)
	}
}

// updatePrehashed copies the changed path and lifts surviving singleton children.
func (h treeHash) updatePrehashed(n *node, e entry, depth int) *node {
	if n == nil || n.leaf != nil {
		if n == nil || n.leaf.path == e.path {
			if e.value == nil {
				return nil
			}
			return &node{leaf: &e, sum: h.leafHash(e)}
		}
		if e.value == nil {
			return n
		}
		pair := []entry{*n.leaf, e}
		if bytes.Compare(pair[0].path[:], pair[1].path[:]) > 0 {
			pair[0], pair[1] = pair[1], pair[0]
		}
		return h.build(pair, depth)
	}
	left, right := n.left, n.right
	if pathBit(e.path, depth) == 0 {
		left = h.updatePrehashed(left, e, depth+1)
	} else {
		right = h.updatePrehashed(right, e, depth+1)
	}
	if left == n.left && right == n.right {
		return n
	}
	if left == nil && (right == nil || right.leaf != nil) {
		return right
	}
	if right == nil && left.leaf != nil {
		return left
	}
	return &node{left: left, right: right, sum: h.branch(root(left), root(right))}
}

func TestPrehashedCheckpointReplay(t *testing.T) {
	h := treeHash{profile: prehashed}
	projected := fixture(4096)
	values := make(map[digest][]byte, len(projected))
	var current *node
	for i := len(projected) - 1; i >= 0; i-- {
		e := projected[i]
		current = h.updatePrehashed(current, e, 0)
		values[e.path] = e.value
	}
	check := func(name string) {
		rows := make([]entry, 0, len(values))
		for path, value := range values {
			rows = append(rows, entry{path, value})
		}
		sort.Slice(rows, func(i, j int) bool {
			return bytes.Compare(rows[i].path[:], rows[j].path[:]) < 0
		})
		actual := root(current)
		if actual != root(h.build(rows, 0)) {
			t.Fatalf("%s: incremental and bulk roots differ", name)
		}
		record, err := json.Marshal(map[string]any{
			"case": name, "entries": len(values), "root": hex.EncodeToString(actual[:]),
		})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("SMT_REPLAY %s\n", record)
	}
	apply := func(name string, path digest, value []byte) {
		current = h.updatePrehashed(current, entry{path, value}, 0)
		if value == nil {
			delete(values, path)
		} else {
			values[path] = value
		}
		check(name)
	}

	check("reverse-insert-checkpoint")
	checkpoint, snapshot := current, maps.Clone(values)
	path := projected[61].path
	neighbor := path
	neighbor[31] ^= 1
	if _, present := values[neighbor]; present {
		t.Fatal("expected an unused path")
	}
	apply("overwrite-16-kib", path, bytes.Repeat([]byte{0x7a}, 16384))
	apply("split-at-bit-255", neighbor, []byte{0x31})
	if len(traceMember(current, neighbor).siblings) != depthLimit {
		t.Fatal("expected the full-depth shared-prefix split")
	}
	apply("lift-surviving-singleton", neighbor, nil)
	if len(traceMember(current, path).siblings) != len(traceMember(checkpoint, path).siblings) {
		t.Fatal("expected the original terminal depth")
	}
	apply("delete-member", path, nil)
	prior := current
	apply("absent-delete", path, nil)
	if prior != current {
		t.Fatal("expected an unchanged tree on absent deletion")
	}

	current, values = checkpoint, maps.Clone(snapshot)
	check("restore-checkpoint")
	if h.replay(traceMember(checkpoint, path)) != root(checkpoint) {
		t.Fatal("checkpoint member did not survive replay")
	}
	apply("alternate-present-empty", path, []byte{})
	apply("alternate-neighbor", neighbor, []byte{0x42})
	apply("alternate-delete-member", path, nil)
}

var digestSink digest

func syntheticNodeProjection() (entries []entry, valueBytes int) {
	// Match the account-store rows in cmd/audit-state-root at 1629cf0b.
	entries = make([]entry, 128)
	for i := range entries {
		var key [30]byte
		key[0], key[21] = 3, byte(3+i%2)
		binary.BigEndian.PutUint64(key[22:], uint64(i))
		unit := binary.BigEndian.AppendUint64(nil, uint64(i+1))
		value := bytes.Repeat(unit, 1+7*(i%2))
		entries[i] = entry{path: sha3.Sum256(key[:]), value: value}
		valueBytes += len(value)
	}
	return entries, valueBytes
}

func TestPrehashedNodeProjection(t *testing.T) {
	const legacy = "39d990ce6c650ee62de3d576306ee49c594d9f67eb3485ddf9984192ee513ab1"
	const raw = "b871b92ca72f686194418117dad756d2522f8339bd9010e9bfc89135cae39930"
	entries, valueBytes := syntheticNodeProjection()
	model := treeHash{profile: prehashed}
	var incremental *node
	for i := len(entries) - 1; i >= 0; i-- {
		incremental = model.updatePrehashed(incremental, entries[i], 0)
	}
	sort.Slice(entries, func(i, j int) bool {
		return bytes.Compare(entries[i].path[:], entries[j].path[:]) < 0
	})
	if want := productionRoot(t, entries); fmt.Sprintf("%x", want) != legacy {
		t.Fatalf("native V1 root differs from the retained audit: %x", want)
	}

	type result struct {
		Profile    profile `json:"profile"`
		Root       string  `json:"root"`
		Entries    int     `json:"entries"`
		ValueBytes int     `json:"value_bytes"`
		Membership int     `json:"membership_checks"`
		Build      counts  `json:"build"`
	}
	for _, p := range []profile{fullDepth, compressed, prehashed} {
		var stats counts
		measured := treeHash{profile: p, stats: &stats}
		tree := measured.build(entries, 0)
		sum := fmt.Sprintf("%x", root(tree))
		if p == fullDepth && (sum != legacy || stats.Permutations != 32032) {
			t.Fatalf("V1 projection differs from the retained audit: %s", sum)
		}
		if p == compressed && (sum != raw || stats.Permutations != 301) {
			t.Fatalf("raw compressed projection differs from the retained audit: %s", sum)
		}
		if p == prehashed && (root(tree) != root(incremental) || stats.ValueHashes != len(entries)) {
			t.Fatal("pre-hashed bulk reconstruction differs from incremental projection")
		}
		replay := treeHash{profile: p}
		for _, e := range entries {
			if replay.replay(traceMember(tree, e.path)) != root(tree) {
				t.Fatalf("%s membership replay failed for path %x", p, e.path)
			}
		}
		payload, err := json.Marshal(result{p, sum, len(entries), valueBytes, len(entries), stats})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("SMT_NODE_PROJECTION %s\n", payload)
	}
}

func BenchmarkMixedNeighborOpenings(b *testing.B) {
	entries := mixedFixture()
	for _, p := range []profile{compressed, prehashed} {
		h := treeHash{profile: p}
		n := h.build(entries, 0)
		members := readBatch(n, entries)
		neighbors := h.neighborBatch(n, members)
		b.Run(fmt.Sprintf("mixedMember930/4096/%s", p), func(b *testing.B) {
			for b.Loop() {
				for _, member := range members {
					digestSink = h.replay(member)
				}
			}
		})
		b.Run(fmt.Sprintf("mixedNeighbor930/4096/%s", p), func(b *testing.B) {
			for b.Loop() {
				for _, neighbor := range neighbors {
					digestSink = h.replayNeighbor(neighbor)
				}
			}
		})
	}
}

type mixedWireProof struct {
	path  digest
	value []byte
	wire  []byte
}

func benchmarkMixedWireBatch(b *testing.B, name string, proofs []mixedWireProof, verify func(mixedWireProof) bool) {
	b.Run(name, func(b *testing.B) {
		if len(proofs) != 930 {
			b.Fatal("mixed wire fixture must contain 930 proofs")
		}
		for _, proof := range proofs {
			if !verify(proof) {
				b.Fatal("mixed wire proof failed the warm-up verification")
			}
		}
		for b.Loop() {
			for _, proof := range proofs {
				if !verify(proof) {
					b.Fatal("mixed wire proof did not verify")
				}
			}
		}
	})
}

func benchmarkMixedV1Wire(b *testing.B, entries []entry) {
	tr := trie.NewCompactTree()
	for _, e := range entries {
		tr.Insert(trie.Path(e.path), e.value)
	}
	nativeRoot := tr.Root()
	model := treeHash{profile: fullDepth}
	tree := model.build(entries, 0)
	if digest(nativeRoot) != tree.sum {
		b.Fatal("compact tree and model roots differ")
	}
	members := readBatch(tree, entries)
	memberProofs := make([]mixedWireProof, 0, len(members))
	neighborProofs := make([]mixedWireProof, 0, len(members))
	for _, member := range members {
		path := member.leaf.path
		present, value, wire := tr.ProveByPath(trie.Path(path))
		if !present || !bytes.Equal(value, member.leaf.value) {
			b.Fatal("V1 membership fixture is missing")
		}
		memberProofs = append(memberProofs, mixedWireProof{path: path, value: member.leaf.value, wire: wire})
		query := path
		query[31] ^= 1
		present, _, wire = tr.ProveByPath(trie.Path(query))
		if present {
			b.Fatal("V1 neighbor-absence query is present")
		}
		neighborProofs = append(neighborProofs, mixedWireProof{path: query, wire: wire})
	}
	benchmarkMixedWireBatch(b, "wireMember930/full", memberProofs, func(proof mixedWireProof) bool {
		ok, err := trie.VerifyProofByPath(nativeRoot, trie.Path(proof.path), proof.value, proof.wire)
		return err == nil && ok
	})
	benchmarkMixedWireBatch(b, "wireNeighbor930/full", neighborProofs, func(proof mixedWireProof) bool {
		ok, err := trie.VerifyAbsenceByPath(nativeRoot, trie.Path(proof.path), proof.wire)
		return err == nil && ok
	})
}

func BenchmarkMixedWireVerification(b *testing.B) {
	entries := mixedFixture()
	benchmarkMixedV1Wire(b, entries)
	for _, p := range []profile{compressed, prehashed} {
		model := treeHash{profile: p}
		tree := model.build(entries, 0)
		members := readBatch(tree, entries)
		neighbors := model.neighborBatch(tree, members)
		memberProofs := make([]mixedWireProof, 0, len(members))
		neighborProofs := make([]mixedWireProof, 0, len(neighbors))
		for i, member := range members {
			neighbor := neighbors[i]
			memberProofs = append(memberProofs, mixedWireProof{
				path: member.leaf.path, wire: encodeMixedOpening(p, member.siblings, member.leaf.value, nil),
			})
			neighborProofs = append(neighborProofs, mixedWireProof{
				path: neighbor.query, wire: encodeMixedOpening(p, neighbor.siblings, neighbor.payload, &neighbor.path),
			})
		}
		verify := func(proof mixedWireProof) bool {
			return model.verifyMixedOpening(proof.path, proof.wire, tree.sum)
		}
		benchmarkMixedWireBatch(b, "wireMember930/"+string(p), memberProofs, verify)
		benchmarkMixedWireBatch(b, "wireNeighbor930/"+string(p), neighborProofs, verify)
	}
}

func BenchmarkPhase3(b *testing.B) {
	for _, size := range []int{1024, 4096} {
		entries := fixture(size)
		for _, p := range []profile{fullDepth, compressed, prehashed} {
			h := treeHash{profile: p}
			b.Run(fmt.Sprintf("build/%d/%s", size, p), func(b *testing.B) {
				for b.Loop() {
					digestSink = root(h.build(entries, 0))
				}
			})
			if size == 4096 {
				traces := readBatch(h.build(entries, 0), entries)
				b.Run(fmt.Sprintf("fold930/%d/%s", size, p), func(b *testing.B) {
					for b.Loop() {
						for _, member := range traces {
							digestSink = h.replay(member)
						}
					}
				})
			}
		}
	}
}
