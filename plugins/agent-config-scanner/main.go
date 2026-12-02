// Command thureon-agent-config-scanner is the reference Scanner plugin for MCP
// configs, MCP tool manifests, Agent Skills and agent instruction files. It
// reads THUREON_TARGET (or argv[1]) and writes scanner findings as JSON lines.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/thureon/thureon/plugins/agent-config-scanner/rules"
)

func main() {
	target := os.Getenv("THUREON_TARGET")
	if target == "" && len(os.Args) > 1 {
		target = os.Args[1]
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "THUREON_TARGET is not set")
		os.Exit(2)
	}
	fs, err := rules.ScanPath(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	for _, f := range fs {
		if err := enc.Encode(f); err != nil {
			os.Exit(1)
		}
	}
}
