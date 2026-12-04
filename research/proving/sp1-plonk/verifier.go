// Package sp1plonk verifies the fixed SP1 v6.1.0 BN254 PLONK wrapping profile.
package sp1plonk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/hash_to_field"
	"github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	"github.com/consensys/gnark-crypto/fiat-shamir"
	plonk "github.com/consensys/gnark/backend/plonk/bn254"
)

const (
	envelopeHeaderSize = 4 + 3*32
	solidityProofSize  = 864
	WrappedProofSize   = envelopeHeaderSize + solidityProofSize
	verifyingKeySize   = 34_368
	verifyingKeySHA256 = "5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac"
	registryHeaderSize = 1 + 32
	registryBackend    = 1
)

var recursionRoot = [32]byte{
	0x00, 0x2f, 0x85, 0x0e, 0xe9, 0x98, 0x97, 0x4d,
	0x6c, 0xc0, 0x0e, 0x50, 0xcd, 0x08, 0x14, 0xb0,
	0x98, 0xc0, 0x5b, 0xfa, 0xde, 0x46, 0x6d, 0x28,
	0x57, 0x32, 0x40, 0xd0, 0x57, 0xf2, 0x53, 0x52,
}

// Verifier holds a decoded and checked release verification key.
type Verifier struct {
	key      *plonk.VerifyingKey
	selector [4]byte
}

type statement struct {
	key     *plonk.VerifyingKey
	witness fr.Vector
	wire    []byte
}

// NewVerifier loads the one supported SP1 verification key. Callers select the
// authorized wrapper and program key from their own protocol state.
func NewVerifier(keyBytes []byte) (*Verifier, error) {
	return newReleaseVerifier(keyBytes, verifyingKeySHA256)
}

func newReleaseVerifier(keyBytes []byte, expectedDigest string) (*Verifier, error) {
	if len(keyBytes) != verifyingKeySize {
		return nil, fmt.Errorf("expected %d verification key bytes", verifyingKeySize)
	}
	digest := sha256.Sum256(keyBytes)
	if hex.EncodeToString(digest[:]) != expectedDigest {
		return nil, errors.New("SP1 verification key digest mismatch")
	}

	key := new(plonk.VerifyingKey)
	reader := bytes.NewReader(keyBytes)
	if _, err := key.ReadFrom(reader); err != nil {
		return nil, fmt.Errorf("decode SP1 verification key: %w", err)
	}
	if reader.Len() != 0 || key.NbPublicVariables != 5 || len(key.Qcp) != 1 ||
		len(key.CommitmentConstraintIndexes) != 1 {
		return nil, errors.New("unexpected SP1 verification key layout")
	}
	if key.Kzg.G1.IsInfinity() || key.Kzg.G2[0].IsInfinity() || key.Kzg.G2[1].IsInfinity() {
		return nil, errors.New("unexpected SP1 KZG key point at infinity")
	}

	// SP1's serialized key leaves the fixed-G2 pairing precomputations out.
	// Derive them from the authenticated G2 points for gnark's KZG verifier.
	for i, point := range key.Kzg.G2 {
		key.Kzg.Lines[i] = curve.PrecomputeLines(point)
	}
	return &Verifier{key: key, selector: [4]byte(digest[:4])}, nil
}

// HashPublicValues applies the v6.1.0 wrapper's SHA-256 to BN254 field conversion.
func HashPublicValues(canonicalValues []byte) [32]byte {
	digest := sha256.Sum256(canonicalValues)
	digest[0] &= 0x1f
	return digest
}

// VerifyRegistered checks that Settlement selected this verifier's release
// profile before passing its reconstructed claim to the proof verifier.
func (v *Verifier) VerifyRegistered(registry []byte, programKey [32]byte, canonicalValues, wrappedProof []byte) error {
	if len(registry) != registryHeaderSize+verifyingKeySize || registry[0] != registryBackend ||
		[32]byte(registry[1:registryHeaderSize]) != recursionRoot {
		return errors.New("unexpected SP1 verifier registry profile")
	}
	digest := sha256.Sum256(registry[registryHeaderSize:])
	if hex.EncodeToString(digest[:]) != verifyingKeySHA256 {
		return errors.New("SP1 registry verification key digest mismatch")
	}
	return v.Verify(programKey, HashPublicValues(canonicalValues), wrappedProof)
}

// Verify checks the wrapped proof against an authorized program key and the
// digest of independently reconstructed public values.
func (v *Verifier) Verify(programKey, publicValuesDigest [32]byte, wrappedProof []byte) error {
	s, err := v.prepareStatement(programKey, publicValuesDigest, wrappedProof)
	if err != nil {
		return err
	}
	proof, err := decodeSolidityProof(s)
	if err != nil {
		return err
	}
	return plonk.Verify(proof, s.key, s.witness)
}

func (v *Verifier) prepareStatement(programKey, publicValuesDigest [32]byte, wrapped []byte) (statement, error) {
	if v == nil || v.key == nil {
		return statement{}, errors.New("SP1 verification key is unavailable")
	}
	if len(wrapped) != WrappedProofSize {
		return statement{}, fmt.Errorf("expected %d wrapped proof bytes", WrappedProofSize)
	}
	if [4]byte(wrapped[:4]) != v.selector {
		return statement{}, errors.New("unexpected SP1 verification key selector")
	}
	if [32]byte(wrapped[4:36]) != ([32]byte{}) {
		return statement{}, errors.New("expected a successful SP1 execution")
	}
	if [32]byte(wrapped[36:68]) != recursionRoot {
		return statement{}, errors.New("unexpected SP1 recursion root")
	}
	if publicValuesDigest[0]&0xe0 != 0 {
		return statement{}, errors.New("SP1 public-values digest exceeds 253 bits")
	}

	if programKey == ([32]byte{}) {
		return statement{}, errors.New("SP1 program verification key is zero")
	}
	witness := make(fr.Vector, 5)
	inputs := [5][]byte{programKey[:], publicValuesDigest[:], wrapped[4:36], recursionRoot[:], wrapped[68:100]}
	for index, input := range inputs {
		if err := witness[index].SetBytesCanonical(input); err != nil {
			return statement{}, fmt.Errorf("SP1 public input %d: %w", index, err)
		}
	}
	return statement{key: v.key, witness: witness, wire: wrapped[envelopeHeaderSize:]}, nil
}

func readSolidityScalar(reader io.Reader, out *fr.Element) error {
	var data [32]byte
	if _, err := io.ReadFull(reader, data[:]); err != nil {
		return err
	}
	return out.SetBytesCanonical(data[:])
}

func readSolidityPoint(reader io.Reader, out *curve.G1Affine) error {
	var data [64]byte
	if _, err := io.ReadFull(reader, data[:]); err != nil {
		return err
	}
	n, err := out.SetBytes(data[:])
	if err != nil {
		return err
	}
	if n != len(data) || out.RawBytes() != data {
		return fmt.Errorf("non-canonical Solidity point encoding")
	}
	if out.IsInfinity() {
		return errors.New("point at infinity in Solidity proof")
	}
	return nil
}

// decodeSolidityProof translates the one-commitment Solidity proof body.
func decodeSolidityProof(s statement) (*plonk.Proof, error) {
	if len(s.wire) != solidityProofSize {
		return nil, fmt.Errorf("expected %d proof-body bytes", solidityProofSize)
	}
	reader := bytes.NewReader(s.wire)
	proof := &plonk.Proof{
		BatchedProof:     kzg.BatchOpeningProof{ClaimedValues: make([]fr.Element, 7)},
		Bsb22Commitments: make([]curve.G1Affine, 1),
	}
	for _, dst := range []*curve.G1Affine{
		&proof.LRO[0], &proof.LRO[1], &proof.LRO[2], &proof.H[0], &proof.H[1], &proof.H[2],
	} {
		if err := readSolidityPoint(reader, dst); err != nil {
			return nil, err
		}
	}
	for i := 1; i <= 5; i++ {
		if err := readSolidityScalar(reader, &proof.BatchedProof.ClaimedValues[i]); err != nil {
			return nil, err
		}
	}
	if err := readSolidityPoint(reader, &proof.Z); err != nil {
		return nil, err
	}
	if err := readSolidityScalar(reader, &proof.ZShiftedOpening.ClaimedValue); err != nil {
		return nil, err
	}
	for _, dst := range []*curve.G1Affine{&proof.BatchedProof.H, &proof.ZShiftedOpening.H} {
		if err := readSolidityPoint(reader, dst); err != nil {
			return nil, err
		}
	}
	if err := readSolidityScalar(reader, &proof.BatchedProof.ClaimedValues[6]); err != nil {
		return nil, err
	}
	if err := readSolidityPoint(reader, &proof.Bsb22Commitments[0]); err != nil {
		return nil, err
	}
	if reader.Len() != 0 {
		return nil, fmt.Errorf("trailing Solidity proof data")
	}
	claim, err := linearizationClaim(s.key, proof, s.witness)
	if err != nil {
		return nil, err
	}
	proof.BatchedProof.ClaimedValues[0] = claim
	return proof, nil
}

func verificationChallenges(vk *plonk.VerifyingKey, p *plonk.Proof, witness fr.Vector) ([4]fr.Element, error) {
	labels := []string{"gamma", "beta", "alpha", "zeta"}
	transcript := fiatshamir.NewTranscript(sha256.New(), labels...)
	commitments := []*curve.G1Affine{
		&vk.S[0], &vk.S[1], &vk.S[2], &vk.Ql, &vk.Qr, &vk.Qm, &vk.Qo, &vk.Qk, &vk.Qcp[0],
	}
	for _, v := range commitments {
		if err := transcript.Bind("gamma", v.Marshal()); err != nil {
			return [4]fr.Element{}, err
		}
	}
	for i := range witness {
		if err := transcript.Bind("gamma", witness[i].Marshal()); err != nil {
			return [4]fr.Element{}, err
		}
	}
	dependencies := [4][]*curve.G1Affine{
		{&p.LRO[0], &p.LRO[1], &p.LRO[2]},
		nil,
		{&p.Bsb22Commitments[0], &p.Z},
		{&p.H[0], &p.H[1], &p.H[2]},
	}
	var result [4]fr.Element
	for step, label := range labels {
		for _, point := range dependencies[step] {
			raw := point.RawBytes()
			if err := transcript.Bind(label, raw[:]); err != nil {
				return [4]fr.Element{}, err
			}
		}
		challenge, err := transcript.ComputeChallenge(label)
		if err != nil {
			return [4]fr.Element{}, err
		}
		result[step].SetBytes(challenge)
	}
	return result, nil
}

// The Solidity encoding omits this evaluation. Derive it from the same
// transcript and inputs before passing the completed proof to gnark.Verify.
func linearizationClaim(vk *plonk.VerifyingKey, p *plonk.Proof, witness fr.Vector) (fr.Element, error) {
	challenges, err := verificationChallenges(vk, p, witness)
	if err != nil {
		return fr.Element{}, err
	}
	gamma, beta, alpha, zeta := challenges[0], challenges[1], challenges[2], challenges[3]

	var factor fr.Element
	one := fr.One()
	factor.Exp(zeta, new(big.Int).SetUint64(vk.Size))
	factor.Sub(&factor, &one)
	if factor.IsZero() {
		return fr.Element{}, fmt.Errorf("evaluation challenge is on the domain")
	}
	factor.Mul(&factor, &vk.SizeInv)
	at := func(w fr.Element) fr.Element {
		var basis fr.Element
		basis.Sub(&zeta, &w)
		basis.Inverse(&basis)
		basis.Mul(&basis, &w)
		basis.Mul(&basis, &factor)
		return basis
	}

	var inputPolynomial fr.Element
	power := one
	for i := range witness {
		evaluation := at(power)
		inputPolynomial.Add(&inputPolynomial, evaluation.Mul(&evaluation, &witness[i]))
		power.Mul(&power, &vk.Generator)
	}
	commitmentHasher := hash_to_field.New([]byte("BSB22-Plonk"))
	if _, err := commitmentHasher.Write(p.Bsb22Commitments[0].Marshal()); err != nil {
		return fr.Element{}, err
	}
	var commitmentValue, commitmentPower fr.Element
	commitmentValue.SetBytes(commitmentHasher.Sum(nil))
	commitmentIndex := uint64(vk.NbPublicVariables) + vk.CommitmentConstraintIndexes[0]
	commitmentPower.Exp(vk.Generator, new(big.Int).SetUint64(commitmentIndex))
	evaluation := at(commitmentPower)
	inputPolynomial.Add(&inputPolynomial, evaluation.Mul(&evaluation, &commitmentValue))

	values := p.BatchedProof.ClaimedValues
	var left, right, output, permutation fr.Element
	left.Mul(&beta, &values[4]).Add(&left, &gamma).Add(&left, &values[1])
	right.Mul(&beta, &values[5]).Add(&right, &gamma).Add(&right, &values[2])
	output.Add(&gamma, &values[3])
	permutation.Mul(&left, &right).Mul(&permutation, &output).Mul(&permutation, &alpha)
	permutation.Mul(&permutation, &p.ZShiftedOpening.ClaimedValue)

	linearized := at(one)
	linearized.Mul(&linearized, &alpha).Mul(&linearized, &alpha)
	linearized.Sub(&linearized, &inputPolynomial).Sub(&linearized, &permutation)
	return linearized, nil
}
