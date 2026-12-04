//go:build sp1_published_legacy

package sp1plonk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	plonk "github.com/consensys/gnark/backend/plonk/bn254"
)

const (
	officialV60FixtureSHA256 = "33ac7470d160c3a9cfec26b345dcd6515f2ce6fa7da2734f384f787984d91f9f"
	officialV60KeySHA256     = "bb1a6f2930e94bfe8b35e794faf43133214534a17d2ad8e51358cad437b3c317"
	officialV60Root          = "008cd56e10c2fe24795cff1e1d1f40d3a324528d315674da45d26afb376e8670"
	officialV60WordsSHA256   = "f4413c7565c738bef8471997f0124d5cae2f95cded488ca75cc321a72c50806c"
	officialV60NativeSHA256  = "e3b1bef0ec6fe897df93f22a83c2a9e0e8b16723f1b4f13dab375bafb69ac916"
)

type officialV60Fixture struct {
	verifier *Verifier
	program  [32]byte
	root     [32]byte
	public   []byte
	wrapped  []byte
}

func loadOfficialV60(t testing.TB) officialV60Fixture {
	t.Helper()
	source := readFixtureFile(t, "SP1_V60_SOLIDITY_FIXTURE", 3052)
	contract := sha256.Sum256(source)
	if hex.EncodeToString(contract[:]) != officialV60FixtureSHA256 {
		t.Fatal("v6.0.0 Solidity fixture digest mismatch")
	}
	extract := func(pattern string, size int) []byte {
		t.Helper()
		regex := regexp.MustCompile(pattern)
		captures := regex.FindAllSubmatch(source, 2)
		if len(captures) != 1 {
			t.Fatal("expected one published fixture field")
		}
		data, err := hex.DecodeString(string(captures[0][1]))
		if err != nil || len(data) != size {
			t.Fatalf("expected a %d-byte published fixture field", size)
		}
		return data
	}
	key := readFixtureFile(t, "SP1_V60_KEY", verifyingKeySize)
	verifier, err := newReleaseVerifier(key, officialV60KeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	root, err := hex.DecodeString(officialV60Root)
	if err != nil {
		t.Fatal(err)
	}
	return officialV60Fixture{
		verifier: verifier,
		root:     [32]byte(root),
		program:  [32]byte(extract("PROGRAM_VKEY\\s*=\\s*bytes32\\(0x([a-f0-9]+)\\)", 32)),
		public:   extract("PUBLIC_VALUES\\s*=\\s*hex\"([a-f0-9]+)\"", 96),
		wrapped:  extract("PROOF_BYTES\\s*=\\s*hex\"([a-f0-9]+)\"", WrappedProofSize),
	}
}

func (f officialV60Fixture) statement() (statement, error) {
	wrapped := f.wrapped
	if len(wrapped) != WrappedProofSize || [4]byte(wrapped[:4]) != f.verifier.selector ||
		[32]byte(wrapped[4:36]) != ([32]byte{}) || [32]byte(wrapped[36:68]) != f.root ||
		f.program == ([32]byte{}) {
		return statement{}, errors.New("unexpected v6.0.0 fixture header")
	}
	digest := HashPublicValues(f.public)
	witness := make(fr.Vector, 5)
	for index, word := range [5][]byte{f.program[:], digest[:], wrapped[4:36], f.root[:], wrapped[68:100]} {
		if err := witness[index].SetBytesCanonical(word); err != nil {
			return statement{}, err
		}
	}
	return statement{key: f.verifier.key, witness: witness, wire: wrapped[envelopeHeaderSize:]}, nil
}

func (f officialV60Fixture) verify() error {
	s, err := f.statement()
	if err != nil {
		return err
	}
	proof, err := decodeSolidityProof(s)
	if err != nil {
		return err
	}
	return plonk.Verify(proof, s.key, s.witness)
}

func TestOfficialV60Proof(t *testing.T) {
	f := loadOfficialV60(t)
	for i, point := range f.verifier.key.Kzg.G2 {
		if f.verifier.key.Kzg.Lines[i] != curve.PrecomputeLines(point) {
			t.Fatalf("v6.0.0 KZG pairing table %d differs from its G2 point", i)
		}
	}
	if _, err := NewVerifier(readFixtureFile(t, "SP1_V60_KEY", verifyingKeySize)); err == nil {
		t.Fatal("the v6.1.0 entry point accepted the v6.0.0 key")
	}
	if err := f.verify(); err != nil {
		t.Fatalf("verify the official v6.0.0 proof: %v", err)
	}
	s, err := f.statement()
	if err != nil {
		t.Fatal(err)
	}
	var words [5 * fr.Bytes]byte
	for i := range s.witness {
		word := s.witness[i].Bytes()
		copy(words[i*fr.Bytes:], word[:])
	}
	if digest := sha256.Sum256(words[:]); hex.EncodeToString(digest[:]) != officialV60WordsSHA256 {
		t.Fatal("v6.0.0 public field words differ from the source vector")
	}
	proof, err := decodeSolidityProof(s)
	if err != nil {
		t.Fatal(err)
	}
	var native bytes.Buffer
	if _, err := proof.WriteTo(&native); err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(native.Bytes()); native.Len() != 584 || hex.EncodeToString(digest[:]) != officialV60NativeSHA256 {
		t.Fatal("v6.0.0 native proof differs from the pinned round trip")
	}
	reader := bytes.NewReader(native.Bytes())
	var restored plonk.Proof
	if _, err := restored.ReadFrom(reader); err != nil {
		t.Fatal(err)
	}
	if reader.Len() != 0 || !bytes.Equal(restored.MarshalSolidity(), s.wire) {
		t.Fatal("v6.0.0 native proof round trip changed the Solidity body")
	}
	if err := plonk.Verify(&restored, s.key, s.witness); err != nil {
		t.Fatalf("verify the v6.0.0 native round trip: %v", err)
	}
	t.Logf("R4_V60_VERIFIED words_sha256=%s native_sha256=%s wrapped=964 native=584", officialV60WordsSHA256, officialV60NativeSHA256)
}

func BenchmarkVerifyOfficialV60(b *testing.B) {
	f := loadOfficialV60(b)
	b.ReportAllocs()
	for b.Loop() {
		if err := f.verify(); err != nil {
			b.Fatal(err)
		}
	}
}
