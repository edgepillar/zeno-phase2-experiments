package settlementclaim

import (
	"encoding/binary"
	"errors"
)

const replayWitnessTag = "zeno:admission-witness:v1\x00"

// EncodeReplayWitness serializes the admission range used by the synthetic seed fixture.
func EncodeReplayWitness(start InputPrefix, end Endpoint, records []AdmissionRecord) ([]byte, error) {
	if len(records) == 0 || len(records) > maxInputs || end.Ordinal <= start.Endpoint.Ordinal ||
		end.Ordinal-start.Endpoint.Ordinal != uint64(len(records)) {
		return nil, errors.New("invalid replay witness range")
	}
	if start.Endpoint.Ordinal == 0 && start != NewInputPrefix(start.ChainID, start.GenesisHash, start.DomainID) {
		return nil, errors.New("invalid initial replay prefix")
	}
	out := binary.BigEndian.AppendUint64([]byte(replayWitnessTag), start.ChainID)
	out = append(out, start.GenesisHash[:]...)
	out = binary.BigEndian.AppendUint32(out, start.DomainID)
	out = appendCursor(out, start)
	out = binary.BigEndian.AppendUint64(out, end.Ordinal)
	out = append(out, end.Hash[:]...)
	for _, record := range records {
		encoded, err := record.Encode()
		if err != nil {
			return nil, err
		}
		out = append(out, encoded...)
	}
	return out, nil
}

func appendCursor(out []byte, p InputPrefix) []byte {
	out = binary.BigEndian.AppendUint64(out, p.Endpoint.Ordinal)
	out = append(out, p.Endpoint.Hash[:]...)
	return binary.BigEndian.AppendUint64(out, p.LastGlobalIndex)
}
