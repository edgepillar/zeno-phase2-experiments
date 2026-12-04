// Package settlementclaim implements the draft Phase 2 public-value layout.
package settlementclaim

import (
	"bytes"
	"encoding/binary"
	"errors"
)

const (
	tag            = "zeno:settlement-claim:v1\x00"
	fixedSize      = 540
	assetEntrySize = 96
	maxAssets      = 16
	maxInputs      = 64
)

// AssetFlow records the L1 deposit credit and withdrawal debit for one asset.
// The asset identifier uses the Phase 1 zero-padded 32-byte ZTS encoding.
type AssetFlow struct {
	Asset           [32]byte
	DepositCredit   [32]byte
	WithdrawalDebit [32]byte
}

// Claim contains the values independently reconstructed by the node and guest.
type Claim struct {
	ChainID          uint64
	GenesisHash      [32]byte
	DomainID         uint32
	ProtocolVersion  uint16
	OutboxVersion    uint16
	DAModeVersion    uint16
	BatchID          uint64
	Submitter        [20]byte
	ProgramKey       [32]byte
	VerifierProfile  [32]byte
	VerifierEpoch    uint64
	StartOrdinal     uint64
	EndOrdinal       uint64
	FirstGlobalIndex uint64
	LastGlobalIndex  uint64
	StartPrefixHash  [32]byte
	EndPrefixHash    [32]byte
	PreStateRoot     [32]byte
	PostStateRoot    [32]byte
	InputRoot        [32]byte
	ReceiptRoot      [32]byte
	EventRoot        [32]byte
	OutboxRoot       [32]byte
	DAHash           [32]byte
	DAMode           uint8
	TotalBatchFees   [32]byte
	TotalBatchGas    uint64
	AssetFlows       []AssetFlow
}

// Encode returns the public values for the draft profile. The caller supplies
// the authorized versions and keys and checks the claim against L1 state.
func (c Claim) Encode() ([]byte, error) {
	if c.EndOrdinal <= c.StartOrdinal || c.EndOrdinal-c.StartOrdinal > maxInputs {
		return nil, errors.New("invalid exclusive input ordinal range")
	}
	count := c.EndOrdinal - c.StartOrdinal
	if c.LastGlobalIndex < c.FirstGlobalIndex ||
		c.LastGlobalIndex-c.FirstGlobalIndex < count-1 ||
		(count == 1 && c.LastGlobalIndex != c.FirstGlobalIndex) {
		return nil, errors.New("global input indices do not match the ordinal range")
	}
	if err := validateAssetFlows(c.AssetFlows); err != nil {
		return nil, err
	}

	buf := make([]byte, 0, fixedSize+len(c.AssetFlows)*assetEntrySize)
	buf = append(buf, tag...)
	buf = binary.BigEndian.AppendUint64(buf, c.ChainID)
	buf = append(buf, c.GenesisHash[:]...)
	buf = binary.BigEndian.AppendUint32(buf, c.DomainID)
	buf = binary.BigEndian.AppendUint16(buf, c.ProtocolVersion)
	buf = binary.BigEndian.AppendUint16(buf, c.OutboxVersion)
	buf = binary.BigEndian.AppendUint16(buf, c.DAModeVersion)
	buf = binary.BigEndian.AppendUint64(buf, c.BatchID)
	buf = append(buf, c.Submitter[:]...)
	buf = append(buf, c.ProgramKey[:]...)
	buf = append(buf, c.VerifierProfile[:]...)
	buf = binary.BigEndian.AppendUint64(buf, c.VerifierEpoch)
	buf = binary.BigEndian.AppendUint64(buf, c.StartOrdinal)
	buf = binary.BigEndian.AppendUint64(buf, c.EndOrdinal)
	buf = binary.BigEndian.AppendUint64(buf, c.FirstGlobalIndex)
	buf = binary.BigEndian.AppendUint64(buf, c.LastGlobalIndex)
	for _, hash := range [...][32]byte{
		c.StartPrefixHash, c.EndPrefixHash, c.PreStateRoot, c.PostStateRoot, c.InputRoot,
		c.ReceiptRoot, c.EventRoot, c.OutboxRoot, c.DAHash,
	} {
		buf = append(buf, hash[:]...)
	}
	buf = append(buf, c.DAMode)
	buf = append(buf, c.TotalBatchFees[:]...)
	buf = binary.BigEndian.AppendUint64(buf, c.TotalBatchGas)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(c.AssetFlows)))
	for _, entry := range c.AssetFlows {
		buf = append(buf, entry.Asset[:]...)
		buf = append(buf, entry.DepositCredit[:]...)
		buf = append(buf, entry.WithdrawalDebit[:]...)
	}
	return buf, nil
}

func canonicalAsset(asset [32]byte) bool {
	return [22]byte(asset[:22]) == ([22]byte{})
}

func validateAssetFlows(flows []AssetFlow) error {
	if len(flows) > maxAssets {
		return errors.New("asset flow count exceeds the profile limit")
	}
	var zero [32]byte
	for i, entry := range flows {
		if !canonicalAsset(entry.Asset) {
			return errors.New("asset identifier has nonzero padding")
		}
		if entry.DepositCredit == zero && entry.WithdrawalDebit == zero {
			return errors.New("asset flow has no credit or debit")
		}
		if i > 0 && bytes.Compare(flows[i-1].Asset[:], entry.Asset[:]) >= 0 {
			return errors.New("asset identifiers must be strictly increasing")
		}
	}
	return nil
}
