// Command cigua is the Cigua CLI: the shift-left surface (laptop,
// pre-commit, CI) running the same engine and profiles as the cluster.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = devVersion

// devVersion is what a build without that flag has.
const devVersion = "0.0.0-dev"

func main() {
	installBuiltins()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := newApp().Run(ctx, newEnv(), os.Args[1:])
	stop()
	os.Exit(code)
}

func newEnv() *cli.Env {
	return &cli.Env{Out: os.Stdout, Err: os.Stderr, Version: releaseVersion(), Catalog: catalog.Default(), Getenv: os.Getenv}
}

// newApp registers every command. Each area wires its own commands in a
// wire_<area>.go file.
func newApp() *cli.App {
	var cmds []cli.Command
	for _, f := range registry {
		cmds = append(cmds, f()...)
	}
	return cli.New(cmds...).Group(helpGroups...)
}

// registry is filled by init functions in wire_*.go.
var registry []func() []cli.Command
