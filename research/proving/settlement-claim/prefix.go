package settlementclaim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"sort"

	"golang.org/x/crypto/sha3"
)

const (
	genesisTag          = "zeno:input-prefix:genesis:v1\x00"
	linkTag             = "zeno:input-prefix:link:v1\x00"
	admissionRecordSize = 164
	consumedStageFlag   = uint32(1 << 31)
	inputHeaderSize     = 1 + 32
	depositInputSize    = inputHeaderSize + 32 + 8 + 32 + 32
	maxCallPayload      = 8 << 10
	maxMetadata         = 256
	maxInputGas         = 100_000_000
)

// AdmissionAnchor identifies the already committed header acknowledged by the receive.
type AdmissionAnchor struct {
	Version   uint64
	Height    uint64
	UnixTime  uint64
	Hash      [32]byte
	StateRoot [32]byte
}

// AdmissionRecord contains facts from an accepted L1 receive and its source send.
// Input carries the complete canonical Phase 1 input encoding.
type AdmissionRecord struct {
	DomainID           uint32
	Ordinal            uint64
	GlobalIndex        uint64
	Sender             [20]byte
	Anchor             AdmissionAnchor
	DeveloperFee       [32]byte
	Input              []byte
	ConsumedDeployment [32]byte
}

type inputEffects struct {
	asset   [32]byte
	deposit [32]byte
	gas     uint64
}

// Encode returns the draft admission record preimage.
func (r AdmissionRecord) Encode() ([]byte, error) {
	if _, err := r.effects(); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, admissionRecordSize+len(r.Input))
	return r.appendEncoding(buf), nil
}

// DecodeAdmissionRecord opens one canonical archived admission preimage.
func DecodeAdmissionRecord(data []byte) (AdmissionRecord, error) {
	if len(data) < admissionRecordSize {
		return AdmissionRecord{}, errors.New("incomplete admission record header")
	}
	header, input := data[:admissionRecordSize], data[admissionRecordSize:]
	length := binary.BigEndian.Uint32(header[160:164])
	consumed := length&consumedStageFlag != 0
	length &^= consumedStageFlag
	trailer := uint64(0)
	if consumed {
		trailer = 32
	}
	if length > depositInputSize+4+maxCallPayload || uint64(len(input)) != uint64(length)+trailer {
		return AdmissionRecord{}, errors.New("invalid admission record length")
	}
	record := AdmissionRecord{
		DomainID:    binary.BigEndian.Uint32(header[0:4]),
		Ordinal:     binary.BigEndian.Uint64(header[4:12]),
		GlobalIndex: binary.BigEndian.Uint64(header[12:20]),
		Sender:      [20]byte(header[20:40]),
		Anchor: AdmissionAnchor{
			Version:   binary.BigEndian.Uint64(header[40:48]),
			Height:    binary.BigEndian.Uint64(header[48:56]),
			UnixTime:  binary.BigEndian.Uint64(header[56:64]),
			Hash:      [32]byte(header[64:96]),
			StateRoot: [32]byte(header[96:128]),
		},
		DeveloperFee: [32]byte(header[128:160]),
		Input:        bytes.Clone(input[:length]),
	}
	if consumed {
		record.ConsumedDeployment = [32]byte(input[length:])
		if record.ConsumedDeployment == ([32]byte{}) {
			return AdmissionRecord{}, errors.New("consumed deployment commitment is empty")
		}
	}
	if _, err := record.effects(); err != nil {
		return AdmissionRecord{}, err
	}
	return record, nil
}

func (r AdmissionRecord) appendEncoding(dst []byte) []byte {
	header := r.header()
	dst = append(dst, header[:]...)
	dst = append(dst, r.Input...)
	if r.ConsumedDeployment != ([32]byte{}) {
		dst = append(dst, r.ConsumedDeployment[:]...)
	}
	return dst
}

func (r AdmissionRecord) header() [admissionRecordSize]byte {
	var out [admissionRecordSize]byte
	binary.BigEndian.PutUint32(out[0:4], r.DomainID)
	binary.BigEndian.PutUint64(out[4:12], r.Ordinal)
	binary.BigEndian.PutUint64(out[12:20], r.GlobalIndex)
	copy(out[20:40], r.Sender[:])
	binary.BigEndian.PutUint64(out[40:48], r.Anchor.Version)
	binary.BigEndian.PutUint64(out[48:56], r.Anchor.Height)
	binary.BigEndian.PutUint64(out[56:64], r.Anchor.UnixTime)
	copy(out[64:96], r.Anchor.Hash[:])
	copy(out[96:128], r.Anchor.StateRoot[:])
	copy(out[128:160], r.DeveloperFee[:])
	length := uint32(len(r.Input))
	if r.ConsumedDeployment != ([32]byte{}) {
		length |= consumedStageFlag
	}
	binary.BigEndian.PutUint32(out[160:164], length)
	return out
}

func (r AdmissionRecord) effects() (inputEffects, error) {
	if r.Anchor.Version < 3 || r.Anchor.Height == 0 {
		return inputEffects{}, errors.New("admission requires a committed state-root header")
	}
	if r.Ordinal == math.MaxUint64 || r.GlobalIndex == math.MaxUint64 {
		return inputEffects{}, errors.New("input sequence exhausted")
	}
	input := r.Input
	if len(input) < inputHeaderSize {
		return inputEffects{}, errors.New("incomplete canonical input header")
	}
	var valid bool
	switch input[0] {
	case 0: // CallL2
		valid = hasBoundedTail(input, depositInputSize, maxCallPayload)
	case 1: // Deposit
		valid = len(input) == depositInputSize
	case 2: // DeployStart
		valid = hasBoundedTail(input, inputHeaderSize+32+32+8+4, maxMetadata)
	case 3: // DeployChunk
		valid = len(input) == inputHeaderSize+32+4+32
	case 4: // DeployFinalize
		valid = len(input) == inputHeaderSize+32
	case 5: // Upgrade
		valid = len(input) == inputHeaderSize+32+32
	case 6: // TransferOwnership
		valid = len(input) == inputHeaderSize+32+20
	case 7: // BuyStorage
		valid = len(input) == inputHeaderSize+32+8 && binary.BigEndian.Uint64(input[inputHeaderSize+32:]) > 0
	}
	if !valid {
		return inputEffects{}, errors.New("invalid canonical input framing")
	}
	if r.ConsumedDeployment != ([32]byte{}) && input[0] != 4 && input[0] != 5 {
		return inputEffects{}, errors.New("unexpected consumed deployment commitment")
	}
	if input[0] > 1 {
		return inputEffects{}, nil
	}
	offset := inputHeaderSize + 32
	effects := inputEffects{
		gas:     binary.BigEndian.Uint64(input[offset : offset+8]),
		asset:   [32]byte(input[offset+8 : offset+40]),
		deposit: [32]byte(input[offset+40 : depositInputSize]),
	}
	if !canonicalAsset(effects.asset) || (effects.deposit == ([32]byte{}) && effects.asset != ([32]byte{})) {
		return inputEffects{}, errors.New("invalid canonical deposit fields")
	}
	if effects.gas > maxInputGas {
		return inputEffects{}, errors.New("input gas exceeds the profile limit")
	}
	return effects, nil
}

func hasBoundedTail(input []byte, offset, limit int) bool {
	if len(input) < offset+4 || len(input) > offset+4+limit {
		return false
	}
	return binary.BigEndian.Uint32(input[offset:offset+4]) == uint32(len(input)-offset-4)
}

// Endpoint binds the exclusive ordinal and digest of a committed prefix.
type Endpoint struct {
	Ordinal uint64
	Hash    [32]byte
}

// InputPrefix is the authenticated per-domain cursor used to extend or replay a prefix.
type InputPrefix struct {
	ChainID         uint64
	GenesisHash     [32]byte
	DomainID        uint32
	Endpoint        Endpoint
	LastGlobalIndex uint64
}

// NewInputPrefix derives the initial prefix for one L1 chain and domain.
func NewInputPrefix(chainID uint64, genesisHash [32]byte, domainID uint32) InputPrefix {
	preimage := make([]byte, 0, len(genesisTag)+8+32+4)
	preimage = append(preimage, genesisTag...)
	preimage = binary.BigEndian.AppendUint64(preimage, chainID)
	preimage = append(preimage, genesisHash[:]...)
	preimage = binary.BigEndian.AppendUint32(preimage, domainID)
	return InputPrefix{
		ChainID:     chainID,
		GenesisHash: genesisHash,
		DomainID:    domainID,
		Endpoint:    Endpoint{Hash: sha3.Sum256(preimage)},
	}
}

// Append derives the next prefix from one admitted receive.
func (p InputPrefix) Append(r AdmissionRecord) (InputPrefix, error) {
	next, _, err := p.append(r)
	return next, err
}

func (p InputPrefix) append(r AdmissionRecord) (InputPrefix, inputEffects, error) {
	if r.DomainID != p.DomainID || r.Ordinal != p.Endpoint.Ordinal {
		return InputPrefix{}, inputEffects{}, errors.New("input does not extend this domain ordinal")
	}
	if p.Endpoint.Ordinal > 0 && r.GlobalIndex <= p.LastGlobalIndex {
		return InputPrefix{}, inputEffects{}, errors.New("global indices must increase within a domain")
	}
	effects, err := r.effects()
	if err != nil {
		return InputPrefix{}, inputEffects{}, err
	}
	hash := sha3.New256()
	hash.Write([]byte(linkTag))
	hash.Write(p.Endpoint.Hash[:])
	header := r.header()
	hash.Write(header[:])
	hash.Write(r.Input)
	if r.ConsumedDeployment != ([32]byte{}) {
		hash.Write(r.ConsumedDeployment[:])
	}
	hash.Sum(p.Endpoint.Hash[:0])
	p.Endpoint.Ordinal++
	p.LastGlobalIndex = r.GlobalIndex
	return p, effects, nil
}

// InputSummary holds the fields established by replay of an authenticated batch range.
type InputSummary struct {
	Start            InputPrefix
	End              InputPrefix
	FirstGlobalIndex uint64
	InputRoot        [32]byte
	TotalFees        [32]byte
	AuthorizedGas    uint64
	Deposits         []AssetFlow
}

// ReplayInputs reconstructs an exclusive range from a consumed cursor and the
// retained endpoint for that range. Both anchors come from L1 state.
func ReplayInputs(start InputPrefix, endpoint Endpoint, records []AdmissionRecord) (InputSummary, error) {
	if len(records) == 0 || len(records) > maxInputs || endpoint.Ordinal <= start.Endpoint.Ordinal ||
		endpoint.Ordinal-start.Endpoint.Ordinal != uint64(len(records)) {
		return InputSummary{}, errors.New("records do not cover the claimed input interval")
	}
	summary := InputSummary{Start: start, End: start, FirstGlobalIndex: records[0].GlobalIndex}
	for _, record := range records {
		next, effects, err := summary.End.append(record)
		if err != nil {
			return InputSummary{}, err
		}
		summary.End = next
		total, overflow := addU256(summary.TotalFees, record.DeveloperFee)
		if overflow {
			return InputSummary{}, errors.New("total batch fees overflow u256")
		}
		summary.TotalFees = total
		summary.AuthorizedGas += effects.gas // At most 64 capped input budgets.
		if effects.deposit != ([32]byte{}) {
			if err := summary.addDeposit(effects); err != nil {
				return InputSummary{}, err
			}
		}
	}
	if summary.End.Endpoint != endpoint {
		return InputSummary{}, errors.New("replayed prefix differs from the retained endpoint")
	}
	summary.InputRoot = inputRoot(records)
	return summary, nil
}

// inputRoot preserves the Phase 1 input Merkle tree, including odd-node promotion.
func inputRoot(records []AdmissionRecord) [32]byte {
	var leaves [maxInputs][32]byte
	level := leaves[:len(records)]
	for i, record := range records {
		hash := sha3.New256()
		hash.Write([]byte{0})
		hash.Write(record.Input)
		hash.Sum(level[i][:0])
	}
	for len(level) > 1 {
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				level[i/2] = level[i]
				continue
			}
			var node [65]byte
			node[0] = 1
			copy(node[1:33], level[i][:])
			copy(node[33:], level[i+1][:])
			level[i/2] = sha3.Sum256(node[:])
		}
		level = level[:(len(level)+1)/2]
	}
	return level[0]
}

func (s *InputSummary) addDeposit(effects inputEffects) error {
	i := sort.Search(len(s.Deposits), func(i int) bool {
		return bytes.Compare(s.Deposits[i].Asset[:], effects.asset[:]) >= 0
	})
	if i < len(s.Deposits) && s.Deposits[i].Asset == effects.asset {
		total, overflow := addU256(s.Deposits[i].DepositCredit, effects.deposit)
		if overflow {
			return errors.New("batch deposit credit overflows u256")
		}
		s.Deposits[i].DepositCredit = total
		return nil
	}
	if len(s.Deposits) == maxAssets {
		return errors.New("batch input deposits exceed the asset flow limit")
	}
	s.Deposits = append(s.Deposits, AssetFlow{})
	copy(s.Deposits[i+1:], s.Deposits[i:])
	s.Deposits[i] = AssetFlow{Asset: effects.asset, DepositCredit: effects.deposit}
	return nil
}

// CheckClaimInputs compares a public claim to the input-derived replay fields.
// Runtime effects and the exact structural gas allowance are checked by the STF.
func (s InputSummary) CheckClaimInputs(c Claim) error {
	if c.ChainID != s.Start.ChainID || c.GenesisHash != s.Start.GenesisHash || c.DomainID != s.Start.DomainID ||
		c.StartOrdinal != s.Start.Endpoint.Ordinal || c.StartPrefixHash != s.Start.Endpoint.Hash ||
		c.EndOrdinal != s.End.Endpoint.Ordinal || c.EndPrefixHash != s.End.Endpoint.Hash ||
		c.FirstGlobalIndex != s.FirstGlobalIndex || c.LastGlobalIndex != s.End.LastGlobalIndex ||
		c.InputRoot != s.InputRoot || c.TotalBatchFees != s.TotalFees || c.TotalBatchGas < s.AuthorizedGas {
		return errors.New("claim differs from the authenticated input summary")
	}
	if err := validateAssetFlows(c.AssetFlows); err != nil {
		return err
	}
	index := 0
	for _, flow := range c.AssetFlows {
		if flow.DepositCredit == ([32]byte{}) {
			continue
		}
		if index >= len(s.Deposits) || flow.Asset != s.Deposits[index].Asset ||
			flow.DepositCredit != s.Deposits[index].DepositCredit {
			return errors.New("claim deposit credit differs from the admitted inputs")
		}
		index++
	}
	if index != len(s.Deposits) {
		return errors.New("claim is missing an admitted deposit credit")
	}
	return nil
}

func addU256(a, b [32]byte) (out [32]byte, overflow bool) {
	var carry uint64
	for offset := 24; offset >= 0; offset -= 8 {
		total, next := bits.Add64(binary.BigEndian.Uint64(a[offset:]), binary.BigEndian.Uint64(b[offset:]), carry)
		binary.BigEndian.PutUint64(out[offset:], total)
		carry = next
	}
	return out, carry != 0
}
