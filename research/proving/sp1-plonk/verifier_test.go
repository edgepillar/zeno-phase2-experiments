package sp1plonk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	plonk "github.com/consensys/gnark/backend/plonk/bn254"
)

const (
	fixtureJSONSize   = 2128
	fixtureJSONSHA256 = "e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16"
	nativeProofSHA256 = "ac9dcdbb31f49b1c25720339961ea0ff70548cd3bb9753a482f95a87e4ae0849"
	inputWordsSHA256  = "336306f515950be167a7fd68834dc76057d783b5e629de7991e628a500ed172d"
)

type fixture struct {
	ProgramKey   string `json:"programVKey"`
	PublicValues string `json:"publicValues"`
	Proof        string `json:"proofBytes"`
}

func readFixtureFile(t testing.TB, env string, size int) []byte {
	t.Helper()
	path := os.Getenv(env)
	if path == "" {
		t.Fatalf("set %s to the pinned input described in README.md", env)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(size+1)))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != size {
		t.Fatalf("expected %d bytes for %s", size, env)
	}
	return raw
}

func loadFixture(t testing.TB) (*Verifier, [32]byte, []byte, []byte) {
	t.Helper()
	raw := readFixtureFile(t, "SP1_PLONK_FIXTURE", fixtureJSONSize)
	if digest := sha256.Sum256(raw); hex.EncodeToString(digest[:]) != fixtureJSONSHA256 {
		t.Fatal("published fixture digest mismatch")
	}
	var input fixture
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	readHex := func(value string, size int) []byte {
		t.Helper()
		payload, canonical := strings.CutPrefix(value, "0x")
		decoded, err := hex.DecodeString(payload)
		if !canonical || err != nil || len(decoded) != size {
			t.Fatalf("expected a prefixed %d-byte fixture value", size)
		}
		return decoded
	}
	verifier, err := NewVerifier(readFixtureFile(t, "SP1_PLONK_KEY", verifyingKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return verifier, [32]byte(readHex(input.ProgramKey, 32)), readHex(input.PublicValues, 32), readHex(input.Proof, WrappedProofSize)
}

func TestPublishedProof(t *testing.T) {
	verifier, program, values, wrapped := loadFixture(t)
	for i, point := range verifier.key.Kzg.G2 {
		if verifier.key.Kzg.Lines[i] != curve.PrecomputeLines(point) {
			t.Fatalf("release KZG pairing table %d differs from its G2 point", i)
		}
	}
	registry := append([]byte{registryBackend}, recursionRoot[:]...)
	registry = append(registry, readFixtureFile(t, "SP1_PLONK_KEY", verifyingKeySize)...)
	if err := verifier.VerifyRegistered(registry, program, values, wrapped); err != nil {
		t.Fatalf("verify published proof through its registered profile: %v", err)
	}

	digest := HashPublicValues(values)
	s, err := verifier.prepareStatement(program, digest, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("release input words", func(t *testing.T) {
		// Match the canonical field words in the first-party Rust control.
		var words [5 * fr.Bytes]byte
		for i := range s.witness {
			word := s.witness[i].Bytes()
			copy(words[i*fr.Bytes:], word[:])
		}
		digest := sha256.Sum256(words[:])
		if hex.EncodeToString(digest[:]) != inputWordsSHA256 {
			t.Fatalf("release input words SHA-256 = %x, want %s", digest, inputWordsSHA256)
		}
		t.Logf("release input words SHA-256 %x", digest)
	})
	proof, err := decodeSolidityProof(s)
	if err != nil {
		t.Fatal(err)
	}
	var native bytes.Buffer
	if _, err := proof.WriteTo(&native); err != nil {
		t.Fatal(err)
	}
	if hash := sha256.Sum256(native.Bytes()); native.Len() != 584 || hex.EncodeToString(hash[:]) != nativeProofSHA256 {
		t.Fatal("native proof differs from the measured fixture")
	}
	reader := bytes.NewReader(native.Bytes())
	var restored plonk.Proof
	if _, err := restored.ReadFrom(reader); err != nil {
		t.Fatal(err)
	}
	if reader.Len() != 0 || !bytes.Equal(restored.MarshalSolidity(), s.wire) {
		t.Fatal("native round trip changed the original Solidity proof")
	}
	if err := plonk.Verify(&restored, s.key, s.witness); err != nil {
		t.Fatalf("verify native round trip: %v", err)
	}
	t.Logf("verified five public inputs, %d wrapped bytes and native SHA-256 %s", len(wrapped), nativeProofSHA256)
}

func TestFixedProfileBounds(t *testing.T) {
	if _, err := NewVerifier(make([]byte, verifyingKeySize)); err == nil {
		t.Fatal("accepted a key that does not match the release digest")
	}
	var unset Verifier
	if err := unset.Verify([32]byte{}, [32]byte{}, nil); err == nil {
		t.Fatal("accepted a verification request without a configured key")
	}
	verifier, program, values, wrapped := loadFixture(t)
	digest := HashPublicValues(values)
	if err := verifier.Verify(program, digest, wrapped[:len(wrapped)-1]); err == nil {
		t.Fatal("accepted a shorter wrapped proof")
	}
	if err := verifier.Verify(program, digest, append(wrapped, 0)); err == nil {
		t.Fatal("accepted an extra byte after the wrapped proof")
	}
	registry := append([]byte{registryBackend}, recursionRoot[:]...)
	registry = append(registry, make([]byte, verifyingKeySize)...)
	if err := verifier.VerifyRegistered(registry, program, values, wrapped); err == nil {
		t.Fatal("accepted a registry key different from the loaded release key")
	}
}

func TestRejectsInfinityPointEncoding(t *testing.T) {
	_, err := decodeSolidityProof(statement{wire: make([]byte, solidityProofSize)})
	if err == nil || !strings.Contains(err.Error(), "point at infinity") {
		t.Fatalf("expected infinity rejection, got %v", err)
	}
}

func BenchmarkVerifyWrappedProof(b *testing.B) {
	verifier, program, values, wrapped := loadFixture(b)
	b.ReportAllocs()
	for b.Loop() {
		if err := verifier.Verify(program, HashPublicValues(values), wrapped); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyRegistered(b *testing.B) {
	verifier, program, values, wrapped := loadFixture(b)
	key := readFixtureFile(b, "SP1_PLONK_KEY", verifyingKeySize)
	registry := append([]byte{registryBackend}, recursionRoot[:]...)
	registry = append(registry, key...)

	b.Run("CachedKey", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := verifier.VerifyRegistered(registry, program, values, wrapped); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("InitializeKey", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			fresh, err := NewVerifier(key)
			if err != nil {
				b.Fatal(err)
			}
			if err := fresh.VerifyRegistered(registry, program, values, wrapped); err != nil {
				b.Fatal(err)
			}
		}
	})
}
