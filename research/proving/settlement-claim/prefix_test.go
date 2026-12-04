package settlementclaim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func hexVector(t *testing.T, name string) [][]byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var words [][]byte
	for _, word := range strings.Fields(string(data)) {
		raw, err := hex.DecodeString(word)
		if err != nil {
			t.Fatal(err)
		}
		words = append(words, raw)
	}
	return words
}

func prefixVector(t *testing.T) ([]AdmissionRecord, []InputPrefix) {
	t.Helper()
	want := hexVector(t, "admission-prefix-v1.hex")
	if len(want) != 17 {
		t.Fatal("expected genesis hash and eight records with their prefix hashes")
	}
	claim := testClaim()
	start := NewInputPrefix(claim.ChainID, claim.GenesisHash, claim.DomainID)
	if !bytes.Equal(start.Endpoint.Hash[:], want[0]) {
		t.Fatal("genesis prefix differs from the shared vector")
	}
	records := make([]AdmissionRecord, 8)
	prefixes := []InputPrefix{start}
	for i := range records {
		encode := want[2*i+1]
		word := func(v byte) [32]byte { return [32]byte(bytes.Repeat([]byte{v}, 32)) }
		record := AdmissionRecord{
			DomainID:    start.DomainID,
			Ordinal:     uint64(i),
			GlobalIndex: uint64(11 + 3*i),
			Anchor: AdmissionAnchor{
				Version: 3, Height: uint64(1000 + i), UnixTime: uint64(1700000000 + 10*i),
				Hash: word(byte(0x60 + i)), StateRoot: word(byte(0x70 + i)),
			},
			Input: encode[164:],
		}
		for j := 1; j < len(record.Sender); j++ {
			record.Sender[j] = byte(0x20 + i)
		}
		switch i {
		case 4:
			record.DeveloperFee[30], record.DeveloperFee[31] = 3, 232
		case 7:
			record.DeveloperFee[15], record.DeveloperFee[31] = 1, 0x43
		}
		got, err := record.Encode()
		if err != nil || !bytes.Equal(got, encode) {
			t.Fatalf("record %d differs from the shared vector: %v", i, err)
		}
		next, err := prefixes[i].Append(record)
		if err != nil || !bytes.Equal(next.Endpoint.Hash[:], want[2*i+2]) {
			t.Fatalf("prefix %d differs from the shared vector: %v", i+1, err)
		}
		records[i] = record
		prefixes = append(prefixes, next)
	}
	return records, prefixes
}

func TestAdmissionPrefixSharedVector(t *testing.T) {
	records, prefixes := prefixVector(t)
	for _, row := range []struct {
		count int
		root  string
	}{
		{5, "074288b9fa53e780096e8e40fa3c8e6b90a3320e9451e6b74e6fc4f37a88ad36"},
		{8, "47f19e1e068fa6f6ba7f62688536a8956f4d8d865a4e161e5e024e0f5ec3ad09"},
	} {
		summary, err := ReplayInputs(prefixes[0], prefixes[row.count].Endpoint, records[:row.count])
		if err != nil || hex.EncodeToString(summary.InputRoot[:]) != row.root {
			t.Fatalf("input root differs from CV-INPUTROOT-1 at %d leaves: %v", row.count, err)
		}
	}
	remaining, err := ReplayInputs(prefixes[2], prefixes[8].Endpoint, records[2:])
	if err != nil {
		t.Fatal(err)
	}
	var fees [32]byte
	fees[15], fees[30], fees[31] = 1, 4, 0x2b
	if remaining.TotalFees != fees || remaining.AuthorizedGas != 0 ||
		remaining.FirstGlobalIndex != 17 || remaining.End.LastGlobalIndex != 32 {
		t.Fatal("replayed suffix changed the fee or global-index accounting")
	}
	t.Logf("matched eight admission records and prefix %x", prefixes[8].Endpoint.Hash)
}

func TestReplayClaimFromRetainedEndpoint(t *testing.T) {
	records, prefixes := prefixVector(t)
	// The live tip has advanced to C8. The candidate still covers [0, 2).
	summary, err := ReplayInputs(prefixes[0], prefixes[2].Endpoint, records[:2])
	if err != nil {
		t.Fatal(err)
	}
	if summary.AuthorizedGas != 300 || len(summary.Deposits) != 2 ||
		summary.Deposits[0].DepositCredit[31] != 2 || summary.Deposits[1].DepositCredit[31] != 1 {
		t.Fatal("replayed deposit credits or gas limits differ from the accepted inputs")
	}
	claim := replayFixtureClaim(summary)
	if err := summary.CheckClaimInputs(claim); err != nil {
		t.Fatal(err)
	}
	got, err := claim.Encode()
	if err != nil || !bytes.Equal(got, hexVector(t, "admission-claim-v1.hex")[0]) {
		t.Fatalf("reconstructed claim differs from the shared bytes: %v", err)
	}
	t.Logf("reconstructed claim %d bytes SHA-256 %x", len(got), sha256.Sum256(got))

	if _, err := ReplayInputs(prefixes[2], prefixes[2].Endpoint, records[:2]); err == nil {
		t.Fatal("an already consumed range must no longer replay from the cursor")
	}
	alternate := records[1]
	alternate.Anchor.Height++
	alternate.Anchor.Hash[0] ^= 1
	alternate.Anchor.StateRoot[0] ^= 1
	reorganized, err := prefixes[1].Append(alternate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReplayInputs(prefixes[0], reorganized.Endpoint, records[:2]); err == nil {
		t.Fatal("the old range must not replay against a new retained endpoint")
	}
	claim.AssetFlows[1].DepositCredit[31]++
	if err := summary.CheckClaimInputs(claim); err == nil {
		t.Fatal("claim deposit credit must come from the admitted inputs")
	}
}

func TestAggregateU256Bound(t *testing.T) {
	maximum := [32]byte(bytes.Repeat([]byte{0xff}, 32))
	one := [32]byte{31: 1}
	if _, overflow := addU256(maximum, one); !overflow {
		t.Fatal("sum above the u256 limit")
	}
	if got, overflow := addU256([32]byte{31: 255}, one); overflow || got != ([32]byte{30: 1}) {
		t.Fatal("sum must carry into the next byte")
	}
}

func replayFixtureClaim(summary InputSummary) Claim {
	claim := testClaim()
	claim.StartOrdinal, claim.EndOrdinal = 0, 2
	claim.StartPrefixHash, claim.EndPrefixHash = summary.Start.Endpoint.Hash, summary.End.Endpoint.Hash
	claim.FirstGlobalIndex, claim.LastGlobalIndex = summary.FirstGlobalIndex, summary.End.LastGlobalIndex
	claim.InputRoot = summary.InputRoot
	claim.TotalBatchFees = summary.TotalFees
	claim.TotalBatchGas = summary.AuthorizedGas + 25
	claim.AssetFlows = append([]AssetFlow(nil), summary.Deposits...)
	claim.AssetFlows[1].WithdrawalDebit[31] = 1
	return claim
}

func TestDecodeAdmissionRecord(t *testing.T) {
	records, _ := prefixVector(t)
	for _, record := range records {
		encoded, err := record.Encode()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := DecodeAdmissionRecord(encoded)
		if err != nil {
			t.Fatal(err)
		}
		got, err := restored.Encode()
		if err != nil || !bytes.Equal(got, encoded) {
			t.Fatalf("archive round trip changed the record: %v", err)
		}
		if _, err := DecodeAdmissionRecord(append(bytes.Clone(encoded), 0)); err == nil {
			t.Fatal("record accepted an extra byte")
		}
		if _, err := DecodeAdmissionRecord(encoded[:len(encoded)-1]); err == nil {
			t.Fatal("record accepted a truncated input")
		}
	}

	record := records[0]
	record.Input = make([]byte, inputHeaderSize+32)
	record.Input[0] = 4
	record.ConsumedDeployment[31] = 1
	encoded, err := record.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeAdmissionRecord(encoded)
	if err != nil || decoded.ConsumedDeployment != record.ConsumedDeployment {
		t.Fatalf("consumed deployment did not survive archive decoding: %v", err)
	}
	clear(encoded[len(encoded)-32:])
	if _, err := DecodeAdmissionRecord(encoded); err == nil {
		t.Fatal("an empty flagged deployment commitment was accepted")
	}
}
