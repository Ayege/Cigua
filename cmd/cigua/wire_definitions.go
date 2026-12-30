package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/inbound/guard"
)

// maxToolList bounds the file runToolDigests reads.
const maxToolList = 32 << 20

// runToolDigests prints the approvedDefinitions entries for the tools of a
// list. A person reads the list first: the entry approves what it says.
func runToolDigests(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "policy tool-digests")
	server := fs.String("server", "", "server `NAME` to bind the entries to, as the guard names it (default: any server)")
	if fs.Parse(args) != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(env.Err, "policy tool-digests: needs one FILE, or - for standard input: the reply to tools/list, a chat request, or an array of tools")
		return 2
	}
	raw, err := readToolList(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(env.Err, "policy tool-digests:", err)
		return 2
	}
	defs, err := guard.ToolDefinitions(raw)
	if err == nil && len(defs) == 0 {
		err = fmt.Errorf("no tool definition in %s", fs.Arg(0))
	}
	if err != nil {
		fmt.Fprintln(env.Err, "policy tool-digests:", err)
		return 2
	}
	fmt.Fprintln(env.Out, "approvedDefinitions:")
	for _, d := range defs {
		at := ""
		if *server != "" {
			at = fmt.Sprintf("server: %q, ", *server)
		}
		// %q: the name is the server's text.
		fmt.Fprintf(env.Out, "  - {%stool: %q, digest: %q}\n", at, d.Tool, d.Digest)
	}
	return 0
}

func readToolList(name string) ([]byte, error) {
	in := io.Reader(os.Stdin)
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxToolList+1))
	if err == nil && len(raw) > maxToolList {
		err = fmt.Errorf("%s is larger than %d bytes", name, maxToolList)
	}
	return raw, err
}
