package wasm

import "encoding/binary"

func writeTransitionBytes(out, data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(data))), data...)
}
