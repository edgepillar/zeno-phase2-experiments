package sp1plonk

import (
	"bytes"
	"io"
	"math/big"
	"strings"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	plonk "github.com/consensys/gnark/backend/plonk/bn254"
)

func TestStatementInputPreflight(t *testing.T) {
	// These buffers contain synthetic headers and an empty proof body.
	v := &Verifier{key: new(plonk.VerifyingKey), selector: [4]byte{1, 2, 3, 4}}
	header := make([]byte, WrappedProofSize)
	copy(header[:4], v.selector[:])
	copy(header[36:68], recursionRoot[:])

	program := [32]byte{31: 1}
	var modulus [32]byte
	fr.Modulus().FillBytes(modulus[:])
	otherRoot := recursionRoot
	otherRoot[31] ^= 1
	for _, tc := range []struct {
		name    string
		program [32]byte
		digest  [32]byte
		root    [32]byte
		error   string
	}{
		{name: "zero_program_key", root: recursionRoot, error: "program verification key is zero"},
		{
			name: "noncanonical_scalar", program: modulus, root: recursionRoot,
			error: "SP1 public input 0",
		},
		{
			name: "digest_width", program: program, digest: [32]byte{0x20}, root: recursionRoot,
			error: "digest exceeds 253 bits",
		},
		{
			name: "recursion_root", program: program, root: [32]byte{},
			error: "unexpected SP1 recursion root",
		},
		{
			name: "different_nonzero_recursion_root", program: program, root: otherRoot,
			error: "unexpected SP1 recursion root",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy(header[36:68], tc.root[:])
			_, err := v.prepareStatement(tc.program, tc.digest, header)
			if err == nil || !strings.Contains(err.Error(), tc.error) {
				t.Fatalf("expected %q, got %v", tc.error, err)
			}
		})
	}
}

func TestSolidityScalarDecoding(t *testing.T) {
	modulus := fr.Modulus()
	var largest, limit [32]byte
	new(big.Int).Sub(modulus, big.NewInt(1)).FillBytes(largest[:])
	modulus.FillBytes(limit[:])

	var value fr.Element
	reader := bytes.NewReader(append(largest[:], 1))
	if err := readSolidityScalar(reader, &value); err != nil {
		t.Fatalf("decode largest canonical scalar: %v", err)
	}
	if !bytes.Equal(value.Marshal(), largest[:]) || reader.Len() != 1 {
		t.Fatal("scalar decoder must consume one field word")
	}
	if err := readSolidityScalar(bytes.NewReader(limit[:]), &value); err == nil {
		t.Fatal("scalar equal to the modulus must be rejected")
	}
	if err := readSolidityScalar(bytes.NewReader(largest[:31]), &value); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated field word: got %v, want %v", err, io.ErrUnexpectedEOF)
	}
}

func TestSolidityPointDecoding(t *testing.T) {
	// The BN254 G1 generator has affine coordinates (1, 2).
	var generator [64]byte
	generator[31] = 1
	generator[63] = 2

	var point curve.G1Affine
	reader := bytes.NewReader(append(generator[:], 1))
	if err := readSolidityPoint(reader, &point); err != nil {
		t.Fatalf("decode canonical G1 generator: %v", err)
	}
	if point.IsInfinity() || point.RawBytes() != generator || reader.Len() != 1 {
		t.Fatal("point decoder must consume one uncompressed G1 point")
	}

	var identity [64]byte
	if err := readSolidityPoint(bytes.NewReader(identity[:]), &point); err == nil || !strings.Contains(err.Error(), "point at infinity") {
		t.Fatalf("expected infinity rejection, got %v", err)
	}
	if err := readSolidityPoint(bytes.NewReader(generator[:63]), &point); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated point: got %v, want %v", err, io.ErrUnexpectedEOF)
	}
}

func TestStatementInputWordOrder(t *testing.T) {
	v := &Verifier{key: new(plonk.VerifyingKey), selector: [4]byte{1, 2, 3, 4}}
	header := make([]byte, WrappedProofSize)
	copy(header[:4], v.selector[:])
	copy(header[36:68], recursionRoot[:])
	header[99] = 7

	program, digest := [32]byte{31: 1}, [32]byte{31: 2}
	statement, err := v.prepareStatement(program, digest, header)
	if err != nil {
		t.Fatalf("assemble canonical statement inputs: %v", err)
	}
	want := [...][32]byte{program, digest, {}, recursionRoot, {31: 7}}
	checkWords := func(t *testing.T, witness fr.Vector, expected [5][32]byte) {
		t.Helper()
		if len(witness) != len(expected) {
			t.Fatalf("got %d statement words, want %d", len(witness), len(expected))
		}
		for index, field := range witness {
			if field.Bytes() != expected[index] {
				t.Errorf("unexpected statement word at position %d", index)
			}
		}
	}
	checkWords(t, statement.witness, want)

	// Change one canonical input at a time using the same synthetic header.
	for _, tc := range []struct {
		name  string
		index int
		value [32]byte
	}{
		{name: "program_key", index: 0, value: [32]byte{31: 3}},
		{name: "public_values_digest", index: 1, value: [32]byte{31: 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected := want
			expected[tc.index] = tc.value
			next, err := v.prepareStatement(expected[0], expected[1], header)
			if err != nil {
				t.Fatalf("assemble changed statement inputs: %v", err)
			}
			checkWords(t, next.witness, expected)
			checkWords(t, statement.witness, want)
		})
	}
}
