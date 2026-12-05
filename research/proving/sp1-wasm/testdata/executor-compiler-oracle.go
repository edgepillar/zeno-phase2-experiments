// This command is staged inside the pinned executor module for compiler parity.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/engine"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/module"
)

func instrument(source []byte) ([]byte, bool) {
	// Mirrors moduleLimits in the pinned executor deploy path.
	limits := module.Limits{
		MaxCodeSize: 256 << 10, MaxMemoryPages: 64, MaxLocalsPerFunction: 8192, MaxTotalLocals: 1 << 20,
		MaxTableEntries: 10000, MaxTotalParams: 1 << 16, MaxGlobals: 1024, MaxDataSegments: 1024,
		MaxFunctions: 8192, MaxTotalElementEntries: 16384, MaxTypeCount: 1024,
	}
	ctx := context.Background()
	if module.Validate(source, limits) != nil || engine.Compile(ctx, source) != nil {
		return nil, false
	}
	result, err := module.Instrument(source, limits)
	if err != nil || engine.Compile(ctx, result) != nil {
		return nil, false
	}
	return result, true
}

func run(path string) error {
	inputs, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range inputs {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".wasm") {
			return fmt.Errorf("expected a regular Wasm input: %q", entry.Name())
		}
		source, err := os.ReadFile(filepath.Join(path, entry.Name()))
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(entry.Name(), ".wasm")
		compiled, accepted := instrument(source)
		if !accepted {
			fmt.Printf("%s\trejected\n", name)
			continue
		}
		if err := os.WriteFile(filepath.Join(path, name+".go.wasm"), compiled, 0600); err != nil {
			return err
		}
		fmt.Printf("%s\taccepted\n", name)
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: compiler-oracle INPUT_DIRECTORY")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
