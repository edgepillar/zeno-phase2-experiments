package smtbench

import (
	"bytes"
	"crypto/sha3"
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
