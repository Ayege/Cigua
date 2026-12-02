// Command thureon is the Thureon CLI (shift-left surface). In Phase 0 it only
// reports its version; scanning commands arrive in Phase 2.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "version" || args[0] == "--version" {
		fmt.Fprintf(stdout, "thureon %s\n", version)
		return 0
	}
	fmt.Fprintf(stderr, "thureon: unknown command %q (only \"version\" exists in Phase 0)\n", args[0])
	return 2
}
