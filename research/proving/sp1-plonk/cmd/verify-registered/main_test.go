package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	sp1plonk "github.com/edgepillar/zeno-phase2-experiments/research/proving/sp1-plonk"
)

func TestVerifyRequestRejectsInvalidFrames(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{strings.Repeat(" ", maxRequestSize+1), "size limit"},
		{`{"unexpected":true}`, "unknown field"},
		{`{} {}`, "expected one verification request"},
		{`{}`, "invalid verification input size"},
	} {
		var receipt bytes.Buffer
		err := verifyAndWriteReceipt(strings.NewReader(test.input), &receipt)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("expected request rejection containing %q, got %v", test.want, err)
		}
		if receipt.Len() != 0 {
			t.Fatal("rejected request returned a verification receipt")
		}
	}
}

func TestVerifyRequestBoundsHeliosReceiptPublicValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		bytes int
		tag   string
		want  string
	}{
		{"legacy maximum", 2_076, "", "SP1 verification key digest mismatch"},
		{"Helios receipt maximum", 2_097, "ZHR1", "SP1 verification key digest mismatch"},
		{"Helios receipt over maximum", 2_098, "ZHR1", "invalid verification input size"},
		{"untagged above legacy maximum", 2_077, "", "invalid verification input size"},
	} {
		t.Run(test.name, func(t *testing.T) {
			publicValues := make([]byte, test.bytes)
			copy(publicValues, test.tag)
			request, err := json.Marshal(verificationRequest{
				RegistryPayload: make([]byte, registrySize),
				ProgramVKey:     make([]byte, 32),
				PublicValues:    publicValues,
				WrappedProof:    make([]byte, sp1plonk.WrappedProofSize),
			})
			if err != nil {
				t.Fatal(err)
			}
			var receipt bytes.Buffer
			err = verifyAndWriteReceipt(bytes.NewReader(request), &receipt)
			if err == nil || err.Error() != test.want {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
			if receipt.Len() != 0 {
				t.Fatal("invalid proof request returned a verification receipt")
			}
		})
	}
}

func TestVerifyPublishedProofRequest(t *testing.T) {
	fixturePath, keyPath := os.Getenv("SP1_PLONK_FIXTURE"), os.Getenv("SP1_PLONK_KEY")
	if fixturePath == "" || keyPath == "" {
		t.Skip("set SP1_PLONK_FIXTURE and SP1_PLONK_KEY to the pinned inputs")
	}
	fixture, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(fixture); hex.EncodeToString(digest[:]) !=
		"e27f39ff21309ab408ab7a094c40d0ec0d286baa60c279d16302d1c9e1cb3d16" {
		t.Fatal("published fixture digest mismatch")
	}
	var published struct {
		ProgramVKey  string `json:"programVKey"`
		PublicValues string `json:"publicValues"`
		ProofBytes   string `json:"proofBytes"`
	}
	if err := json.Unmarshal(fixture, &published); err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		t.Helper()
		decoded, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := decode(published.ProofBytes)
	registry := append([]byte{1}, wrapped[36:68]...)
	request, err := json.Marshal(verificationRequest{
		RegistryPayload: append(registry, key...),
		ProgramVKey:     decode(published.ProgramVKey),
		PublicValues:    decode(published.PublicValues),
		WrappedProof:    wrapped,
	})
	if err != nil {
		t.Fatal(err)
	}
	var receipt bytes.Buffer
	if err := verifyAndWriteReceipt(bytes.NewReader(request), &receipt); err != nil {
		t.Fatalf("verify published proof through registered request: %v", err)
	}
	if want := fmt.Sprintf("sp1-plonk-v6.1.0 verified %x\n", sha256.Sum256(request)); receipt.String() != want {
		t.Fatalf("unexpected verification receipt: %q", receipt.String())
	}
}
