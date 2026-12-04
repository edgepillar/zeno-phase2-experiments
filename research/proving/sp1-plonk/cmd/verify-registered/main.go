package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	sp1plonk "github.com/edgepillar/zeno-phase2-experiments/research/proving/sp1-plonk"
	"github.com/consensys/gnark/logger"
)

const (
	registryHeaderSize    = 33
	registrySize          = registryHeaderSize + 34_368
	maxPublicValues       = 2_076
	maxHeliosReceiptBytes = 36 + 141 + 384 + 16*96
	maxRequestSize        = 51 * 1024
)

type verificationRequest struct {
	RegistryPayload []byte `json:"registryPayload"`
	ProgramVKey     []byte `json:"programVKey"`
	PublicValues    []byte `json:"publicValues"`
	WrappedProof    []byte `json:"wrappedProof"`
}

func supportsPublicValues(publicValues []byte) bool {
	size := len(publicValues)
	return size > 0 && (size <= maxPublicValues ||
		(size <= maxHeliosReceiptBytes && bytes.HasPrefix(publicValues, []byte("ZHR1"))))
}

func verifyRequest(input io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(input, maxRequestSize+1))
	if err != nil {
		return fmt.Errorf("read verification request: %w", err)
	}
	if len(raw) > maxRequestSize {
		return errors.New("verification request exceeds the size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var request verificationRequest
	if err := decoder.Decode(&request); err != nil {
		return fmt.Errorf("decode verification request: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected one verification request")
	}
	if len(request.RegistryPayload) != registrySize || len(request.ProgramVKey) != 32 ||
		!supportsPublicValues(request.PublicValues) ||
		len(request.WrappedProof) != sp1plonk.WrappedProofSize {
		return errors.New("invalid verification input size")
	}

	verifier, err := sp1plonk.NewVerifier(request.RegistryPayload[registryHeaderSize:])
	if err != nil {
		return err
	}
	return verifier.VerifyRegistered(
		request.RegistryPayload, [32]byte(request.ProgramVKey), request.PublicValues, request.WrappedProof,
	)
}

func verifyAndWriteReceipt(input io.Reader, output io.Writer) error {
	digest := sha256.New()
	if err := verifyRequest(io.TeeReader(input, digest)); err != nil {
		return err
	}
	_, err := fmt.Fprintf(output, "sp1-plonk-v6.1.0 verified %x\n", digest.Sum(nil))
	return err
}

func main() {
	// Keep stdout reserved for the verifier receipt.
	logger.SetOutput(os.Stderr)
	if err := verifyAndWriteReceipt(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
