package settlementclaim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func testClaim() Claim {
	word := func(v byte) [32]byte {
		return [32]byte(bytes.Repeat([]byte{v}, 32))
	}
	c := Claim{
		ChainID:          0x0102030405060708,
		GenesisHash:      word(0x10),
		DomainID:         0x10203040,
		ProtocolVersion:  3,
		OutboxVersion:    1,
		DAModeVersion:    1,
		BatchID:          0x1112131415161718,
		ProgramKey:       word(0x08),
		VerifierProfile:  word(0x30),
		VerifierEpoch:    2,
		StartOrdinal:     19,
		EndOrdinal:       21,
		FirstGlobalIndex: 100,
		LastGlobalIndex:  103,
		StartPrefixHash:  word(0x40),
		EndPrefixHash:    word(0x41),
		PreStateRoot:     word(0x42),
		PostStateRoot:    word(0x43),
		InputRoot:        word(0x44),
		ReceiptRoot:      word(0x45),
		EventRoot:        word(0x46),
		OutboxRoot:       word(0x47),
		DAHash:           word(0x48),
		DAMode:           1,
		TotalBatchGas:    75_000_000,
		AssetFlows:       make([]AssetFlow, 2),
	}
	for i := 1; i < len(c.Submitter); i++ {
		c.Submitter[i] = 0x20
	}
	c.TotalBatchFees[15], c.TotalBatchFees[31] = 1, 5
	c.AssetFlows[0].Asset[31] = 0x11
	c.AssetFlows[0].DepositCredit[16], c.AssetFlows[0].DepositCredit[31] = 1, 0x42
	c.AssetFlows[0].WithdrawalDebit[31] = 0x13
	c.AssetFlows[1].Asset[31] = 0x22
	c.AssetFlows[1].WithdrawalDebit[31] = 55
	return c
}

func TestSharedClaimVector(t *testing.T) {
	fixture, err := os.ReadFile("testdata/two-assets.hex")
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(strings.TrimSpace(string(fixture)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := testClaim().Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 732 || !bytes.Equal(want, got) {
		t.Fatal("claim bytes differ from the shared vector")
	}
	t.Logf("claim bytes %d and SHA-256 %x", len(got), sha256.Sum256(got))
}

func TestRangeAndAssetBounds(t *testing.T) {
	c := testClaim()
	c.StartOrdinal, c.EndOrdinal = 0, 1
	c.FirstGlobalIndex, c.LastGlobalIndex = 0, 0
	c.AssetFlows = nil
	if got, err := c.Encode(); err != nil || len(got) != fixedSize {
		t.Fatalf("first domain input and no asset flow should encode: %v", err)
	}
	c.LastGlobalIndex = 1
	if _, err := c.Encode(); err == nil {
		t.Fatal("one ordinal must bind one global index")
	}
	c = testClaim()
	c.AssetFlows[1].Asset = c.AssetFlows[0].Asset
	if _, err := c.Encode(); err == nil {
		t.Fatal("duplicate asset entry")
	}
	c = testClaim()
	c.AssetFlows = make([]AssetFlow, maxAssets)
	for i := range c.AssetFlows {
		c.AssetFlows[i].Asset[31] = byte(i + 1)
		c.AssetFlows[i].DepositCredit[31] = 1
	}
	if got, err := c.Encode(); err != nil || len(got) != 2076 {
		t.Fatalf("expected 2,076 bytes at the asset limit: %v", err)
	}
	c.AssetFlows = append(c.AssetFlows, AssetFlow{})
	if _, err := c.Encode(); err == nil {
		t.Fatal("more than 16 asset entries")
	}
}
