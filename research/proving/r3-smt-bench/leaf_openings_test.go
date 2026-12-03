package smtbench

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"testing"
)

func leafOpeningHash(tag byte, parts ...[]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{tag})
	for _, part := range parts {
		h.Write(part)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func TestLeafOpeningCosts(t *testing.T) {
	for _, fixture := range []struct {
		size int
		want [6]int
	}{
		{32, [6]int{41, 73, 71, 1, 2, 1}},
		{16 * 1024, [6]int{16393, 16425, 71, 121, 122, 1}},
	} {
		t.Run(fmt.Sprint(fixture.size), func(t *testing.T) {
			path := bytes.Repeat([]byte{1}, 32)
			value := bytes.Repeat([]byte{2}, fixture.size)
			valueDigest := leafOpeningHash(2, value)
			memberDigest := leafOpeningHash(2, value)
			member := leafOpeningHash(0, path, memberDigest[:])
			neighbor := leafOpeningHash(0, path, valueDigest[:])
			if member != neighbor || member == leafOpeningHash(0, path, value) {
				t.Fatal("unexpected root agreement for the opening profiles")
			}
			cost := func(size int) int { return 1 + size/136 }
			got := [6]int{7 + 2 + fixture.size, 7 + 32 + 2 + fixture.size, 7 + 32 + len(valueDigest),
				cost(33 + fixture.size), cost(1+fixture.size) + cost(65), cost(65)}
			if got != fixture.want {
				t.Fatalf("got %v, want %v", got, fixture.want)
			}
			t.Logf("member and neighbor proof bytes and leaf permutations %v", got)
		})
	}
}

type branchedOpening struct {
	member, query [32]byte
	bitmap        [2]byte
	siblings      [2][32]byte
	payload       []byte
	hashPayload   bool
	proofBytes    int
}

func newBranchedOpenings(size int, hashed bool) [2]branchedOpening {
	// Two keys share eight bits. A third key sits on the other root branch.
	member := [32]byte{0x80, 0x80}
	neighborQuery := member
	neighborQuery[31] = 1
	samePrefix := [32]byte{0x80}
	otherBranch := [32]byte{}
	siblingLeaf := func(key [32]byte, fill byte) [32]byte {
		value := bytes.Repeat([]byte{fill}, 32)
		if hashed {
			digest := leafOpeningHash(2, value)
			value = digest[:]
		}
		return leafOpeningHash(0, key[:], value)
	}
	memberOpening := branchedOpening{
		member: member, query: member, bitmap: [2]byte{0x80, 0x80},
		siblings: [2][32]byte{siblingLeaf(otherBranch, 4), siblingLeaf(samePrefix, 3)},
		payload:  bytes.Repeat([]byte{2}, size), hashPayload: hashed,
	}
	memberOpening.proofBytes = 7 + len(memberOpening.bitmap) + 32*len(memberOpening.siblings) + 2 + size
	neighbor := memberOpening
	neighbor.query = neighborQuery
	neighbor.hashPayload = false
	neighbor.proofBytes += len(member)
	if hashed {
		digest := leafOpeningHash(2, neighbor.payload)
		neighbor.payload = digest[:]
		neighbor.proofBytes += len(neighbor.payload) - size - 2
	}
	return [2]branchedOpening{memberOpening, neighbor}
}

func (o branchedOpening) replay(hash func(byte, ...[]byte) [32]byte) [32]byte {
	payload := o.payload
	if o.hashPayload {
		digest := hash(2, payload)
		payload = digest[:]
	}
	root := hash(0, o.member[:], payload)
	var zero [32]byte
	index := len(o.siblings)
	for level := 8; level >= 0; level-- {
		mask := byte(0x80 >> (level % 8))
		sibling := zero
		if o.bitmap[level/8]&mask != 0 {
			index--
			sibling = o.siblings[index]
		}
		if o.query[level/8]&mask == 0 {
			root = hash(1, root[:], sibling[:])
		} else {
			root = hash(1, sibling[:], root[:])
		}
	}
	return root
}

func TestBranchedLeafOpeningCosts(t *testing.T) {
	for _, fixture := range []struct {
		name             string
		size             int
		hashed           bool
		wantRoot         string
		wantBytes        [2]int
		wantPermutations [2]int
	}{
		{"32/raw", 32, false, "99a66cafb50897be130efbaffc7adf5b8d3e69496ae1a52828c78a4aee64b287", [2]int{107, 139}, [2]int{10, 10}},
		{"32/prehashed", 32, true, "5296de88cffe3e1e79bc577393d6131f9067c40d79ed6ba9e00610bc7ba8f34d", [2]int{107, 137}, [2]int{11, 10}},
		{"16384/raw", 16384, false, "052960237251e97bb8ac8e79ef0e9860a7d5a07f6c847482827724a62bdfafeb", [2]int{16459, 16491}, [2]int{130, 130}},
		{"16384/prehashed", 16384, true, "a9a6727a02a97d149e1d29e1867c4b9ba88bbecfa5d16b7616a637ef5564eaf0", [2]int{16459, 137}, [2]int{131, 10}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			for index, opening := range newBranchedOpenings(fixture.size, fixture.hashed) {
				permutations := 0
				measuredHash := func(tag byte, parts ...[]byte) [32]byte {
					length := 1
					for _, part := range parts {
						length += len(part)
					}
					permutations += 1 + length/136
					return leafOpeningHash(tag, parts...)
				}
				root := opening.replay(measuredHash)
				if hex.EncodeToString(root[:]) != fixture.wantRoot {
					t.Fatal("proof replay did not match the pinned root")
				}
				if opening.proofBytes != fixture.wantBytes[index] || permutations != fixture.wantPermutations[index] {
					t.Fatalf("opening %d: %d bytes, %d permutations", index, opening.proofBytes, permutations)
				}
			}
		})
	}
}

var openingRootSink [32]byte

func BenchmarkBranchedLeafOpenings(b *testing.B) {
	for _, size := range []int{32, 16384} {
		for _, profile := range []struct {
			name   string
			hashed bool
		}{{"raw", false}, {"prehashed", true}} {
			for index, opening := range newBranchedOpenings(size, profile.hashed) {
				kind := [...]string{"member", "neighbor"}[index]
				b.Run(fmt.Sprintf("%d/%s/%s", size, profile.name, kind), func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						openingRootSink = opening.replay(leafOpeningHash)
					}
				})
			}
		}
	}
}
