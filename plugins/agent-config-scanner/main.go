// Command cigua-agent-config-scanner is the reference Scanner plugin for MCP
// configs, MCP tool manifests, Agent Skills and agent instruction files. It
// reads CIGUA_TARGET (or argv[1]) and writes scanner findings as JSON lines.
package main

import (
	"fmt"
	"os"

	"github.com/ayege/cigua/plugins/agent-config-scanner/rules"
)

func main() {
	target := os.Getenv("CIGUA_TARGET")
	if target == "" && len(os.Args) > 1 {
		target = os.Args[1]
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "CIGUA_TARGET is not set")
		os.Exit(2)
	}
	if err := rules.Run(target, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
