package smtbench

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"testing"
)

//go:embed signed-checkpoint-fixture.json
var signedCheckpointFixture []byte

func TestSignedCheckpoint(t *testing.T) {
	// The fixture uses a public offline envelope key and synthetic state rows.
	var fixture struct {
		Domain       string
		Height       uint64
		Identity     string
		V1Root       string
		PublicKey    string
		Signature    string
		ProposedRoot string
	}
	if err := json.Unmarshal(signedCheckpointFixture, &fixture); err != nil {
		t.Fatal(err)
	}
	decode := func(encoded string) []byte {
		t.Helper()
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	key, err := x509.ParsePKIXPublicKey(decode(fixture.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		t.Fatal("expected an Ed25519 fixture key")
	}
	prefix := binary.BigEndian.AppendUint64(append([]byte(fixture.Domain), 0), fixture.Height)
	prefix = append(prefix, decode(fixture.Identity)...)
	signedRoot := decode(fixture.V1Root)
	message := append(bytes.Clone(prefix), signedRoot...)
	if !ed25519.Verify(pub, message, decode(fixture.Signature)) {
		t.Fatal("synthetic checkpoint signature did not verify")
	}

	entries, valueBytes := syntheticNodeProjection()
	sort.Slice(entries, func(i, j int) bool {
		return bytes.Compare(entries[i].path[:], entries[j].path[:]) < 0
	})
	legacy := productionRoot(t, entries)
	if !bytes.Equal(append(bytes.Clone(prefix), legacy[:]...), message) {
		t.Fatal("native V1 reconstruction differs from the signed envelope")
	}
	model := treeHash{profile: prehashed}
	proposed := root(model.build(entries, 0))
	if hex.EncodeToString(proposed[:]) != fixture.ProposedRoot {
		t.Fatal("proposed root differs from the fixture")
	}
	fmt.Printf("SMT_SIGNED_CHECKPOINT {\"rows\":%d,\"value_bytes\":%d,\"v1_root\":\"%x\",\"proposed_root\":\"%x\",\"signed_message_sha256\":\"%x\"}\n",
		len(entries), valueBytes, legacy, proposed, sha256.Sum256(message))
}
