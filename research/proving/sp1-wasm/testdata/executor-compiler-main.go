// Build this command for wasip1/wasm within the pinned executor module.
package main

import (
	"context"

	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/engine"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/module"
)

//go:wasmimport zeno source_size
func sourceSize() uint32

//go:wasmimport zeno read_source
func readSource(dst *byte, length uint32)

//go:wasmimport zeno write_instrumented
func writeInstrumented(src *byte, length uint32)

//go:wasmimport zeno finish
func finish(status uint32)

func main() {
	// These limits mirror the executor's moduleLimits at the pinned source revision.
	limits := module.Limits{
		MaxCodeSize: 256 << 10, MaxMemoryPages: 64, MaxLocalsPerFunction: 8192, MaxTotalLocals: 1 << 20,
		MaxTableEntries: 10000, MaxTotalParams: 1 << 16, MaxGlobals: 1024, MaxDataSegments: 1024,
		MaxFunctions: 8192, MaxTotalElementEntries: 16384, MaxTypeCount: 1024,
	}
	length := sourceSize()
	if length == 0 || length > uint32(limits.MaxCodeSize) {
		finish(0)
		return
	}
	source := make([]byte, length)
	readSource(&source[0], length)
	ctx := context.Background()
	if module.Validate(source, limits) != nil || engine.Compile(ctx, source) != nil {
		finish(0)
		return
	}
	instrumented, err := module.Instrument(source, limits)
	if err != nil || engine.Compile(ctx, instrumented) != nil {
		finish(0)
		return
	}
	writeInstrumented(&instrumented[0], uint32(len(instrumented)))
	finish(1)
}
