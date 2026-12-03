//go:build sp1_prepared_proof

package sp1plonk

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"testing"
)

type preparedValidityProof struct {
	verifier *Verifier
	program  [32]byte
	claim    []byte
	proof    []byte
}

func loadPreparedValidityProof(t testing.TB) preparedValidityProof {
	t.Helper()
	const fixedClaimBytes, assetFlowBytes, maxAssetFlows = 540, 96, 16
	const claimTag = "zeno:settlement-claim:v1\x00"
	claimSize, err := strconv.Atoi(os.Getenv("SP1_PLONK_CLAIM_BYTES"))
	if err != nil || claimSize < fixedClaimBytes || claimSize > fixedClaimBytes+assetFlowBytes*maxAssetFlows {
		t.Fatal("set SP1_PLONK_CLAIM_BYTES to the bounded size from the preparation manifest")
	}
	expected := readFixtureFile(t, "SP1_PLONK_EXPECTED_PUBLIC", claimSize)
	observed := readFixtureFile(t, "SP1_PLONK_PROVER_PUBLIC", claimSize)
	if !bytes.Equal(expected, observed) {
		t.Fatal("SP1 public values differ from the independently reconstructed claim")
	}
	if !bytes.HasPrefix(expected, []byte(claimTag)) ||
		binary.BigEndian.Uint16(expected[69:71]) != 2 ||
		binary.BigEndian.Uint16(expected[71:73]) != 1 ||
		binary.BigEndian.Uint16(expected[73:75]) != 1 ||
		expected[495] != 0 {
		t.Fatal("expected a version 2 Settlement claim with the qualified outbox and DA profile")
	}
	flowCount := binary.BigEndian.Uint32(expected[536:540])
	if flowCount > maxAssetFlows || claimSize != fixedClaimBytes+assetFlowBytes*int(flowCount) {
		t.Fatal("expected the canonical asset-flow length")
	}

	programHex := os.Getenv("SP1_PLONK_PROGRAM_KEY")
	if len(programHex) != 64 {
		t.Fatal("set SP1_PLONK_PROGRAM_KEY to the authorized 32-byte program key in hex")
	}
	programBytes, err := hex.DecodeString(programHex)
	if err != nil || !bytes.Equal(programBytes, expected[103:135]) {
		t.Fatal("prepared claim differs from the authorized program key")
	}
	key := readFixtureFile(t, "SP1_PLONK_KEY", verifyingKeySize)
	verifier, err := NewVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	registryID := sha3.New256()
	registryID.Write([]byte("zeno:validity-verifier:v1\x00"))
	registryID.Write([]byte{1})
	registryID.Write(recursionRoot[:])
	registryID.Write(key)
	if !bytes.Equal(registryID.Sum(nil), expected[135:167]) {
		t.Fatal("prepared claim differs from the pinned wrapper registry ID")
	}

	digest := HashPublicValues(expected)
	if digest != [32]byte(readFixtureFile(t, "SP1_PLONK_EXPECTED_DIGEST", 32)) {
		t.Fatal("prepared public-values digest differs from the independently captured digest")
	}
	return preparedValidityProof{
		verifier: verifier,
		program:  [32]byte(programBytes),
		claim:    expected,
		proof:    readFixtureFile(t, "SP1_PLONK_WRAPPED_PROOF", WrappedProofSize),
	}
}

func (p preparedValidityProof) verify() error {
	return p.verifier.Verify(p.program, HashPublicValues(p.claim), p.proof)
}

func (p preparedValidityProof) logFingerprint(t testing.TB, label string) {
	t.Helper()
	executablePath, err := os.Executable()
	if err != nil {
		t.Fatalf("locate the executing verifier: %v", err)
	}
	executable, err := os.Open(executablePath)
	if err != nil {
		t.Fatalf("open the executing verifier: %v", err)
	}
	defer executable.Close()
	binaryDigest := sha256.New()
	if _, err := io.Copy(binaryDigest, executable); err != nil {
		t.Fatalf("hash the executing verifier: %v", err)
	}
	t.Logf("%s with claim SHA-256 %x and proof SHA-256 %x using verifier SHA-256 %x",
		label, sha256.Sum256(p.claim), sha256.Sum256(p.proof), binaryDigest.Sum(nil))
}

// TestPreparedValidityProof checks one independently reconstructed Zeno claim
// against the public values and wrapped proof returned by the SP1 prover.
func TestPreparedValidityProof(t *testing.T) {
	prepared := loadPreparedValidityProof(t)
	if err := prepared.verify(); err != nil {
		t.Fatalf("verify prepared version 2 batch proof: %v", err)
	}
	prepared.logFingerprint(t, "verified prepared version 2 batch proof")
}

// BenchmarkVerifyPreparedValidityProof measures the checked Zeno proof with the key already loaded.
func BenchmarkVerifyPreparedValidityProof(b *testing.B) {
	prepared := loadPreparedValidityProof(b)
	if err := prepared.verify(); err != nil {
		b.Fatalf("verify prepared version 2 batch proof before benchmarking: %v", err)
	}
	prepared.logFingerprint(b, "benchmarking prepared version 2 batch proof")
	b.ReportAllocs()
	for b.Loop() {
		if err := prepared.verify(); err != nil {
			b.Fatal(err)
		}
	}
}
