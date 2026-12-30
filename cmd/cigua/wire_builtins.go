package main

import (
	"context"
	"fmt"
	"os"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	picklescanner "github.com/ayege/cigua/plugins/pickle-scanner"

	"github.com/ayege/cigua/plugins/agent-config-scanner/rules"
)

func init() { registry = append(registry, builtinCommands) }

// installBuiltins lets a cigua with no release archive beside it (`go install`)
// run the reference scanners: the agent-config scanner is this binary started
// as its own process (the Scanner contract is unchanged: CIGUA_TARGET in,
// JSON lines out), and the pickle scanner is the script built in, written to
// the cache directory and checked against its SHA-256 (ADR-0078). A scanner
// found next to the binary or on PATH always wins. It runs in main, not in
// init, so that a test binary never starts itself as a scanner.
func installBuiltins() {
	pluginrt.SelfAgentConfig = func() []string {
		exe, err := os.Executable()
		if err != nil {
			exe = os.Args[0]
		}
		return []string{exe, "internal", "agent-config-scanner"}
	}
	pluginrt.EmbeddedPickle.Source = picklescanner.Source
	pluginrt.EmbeddedPickle.SHA256 = picklescanner.SHA256()
}

func builtinCommands() []cli.Command {
	return []cli.Command{{
		Name: "internal agent-config-scanner", Hidden: true,
		Summary: "the agent-config Scanner plugin, run from this binary (reads CIGUA_TARGET)",
		Run: func(_ context.Context, env *cli.Env, _ []string) int {
			target := env.Getenv("CIGUA_TARGET")
			if target == "" {
				fmt.Fprintln(env.Err, "CIGUA_TARGET is not set")
				return 2
			}
			if err := rules.Run(target, env.Out); err != nil {
				fmt.Fprintln(env.Err, err)
				return 1
			}
			return 0
		},
	}}
}
