package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
)

// Every command is in exactly one group, and every group names real commands:
// a command added without a group, or a renamed one, fails here.
func TestEveryCommandIsInOneHelpGroup(t *testing.T) {
	app := newApp()
	if rest := app.Unlisted(); len(rest) > 0 {
		t.Errorf("commands in no group of helpGroups (cmd/cigua/help.go): %v", rest)
	}
	seen := map[string]string{}
	all := app.Names()
	for _, g := range helpGroups {
		for _, n := range g.Names {
			if !slices.Contains(all, n) {
				t.Errorf("group %q names %q, which is not a command", g.Title, n)
			}
			if other, dup := seen[n]; dup {
				t.Errorf("%q is in %q and %q", n, other, g.Title)
			}
			seen[n] = g.Title
		}
	}
}

func TestHelpStartsWithTheCommandsANewUserNeeds(t *testing.T) {
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	if code := newApp().Run(context.Background(), env, []string{"--help"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	h := out.String()
	start := strings.Index(h, "Start here:\n")
	next := strings.Index(h, "Scanning and gating:\n")
	if start < 0 || next < start {
		t.Fatalf("help:\n%s", h)
	}
	var names []string
	for _, l := range strings.Split(strings.TrimSpace(h[start+len("Start here:\n"):next]), "\n") {
		names = append(names, strings.Fields(l)[0])
	}
	if want := []string{"scan", "ci", "baseline", "init", "doctor", "version"}; !slices.Equal(names, want) {
		t.Errorf("Start here lists %v, want %v", names, want)
	}
	for _, title := range []string{"Runtime guard and agents:", "Red teaming and benchmarks:", "Posture and inventory:", "Compliance and evidence:", "Operations:"} {
		if !strings.Contains(h, "\n"+title+"\n") {
			t.Errorf("no group %q", title)
		}
	}
	if strings.Contains(h, "Other commands") || strings.Contains(h, "internal agent-config") {
		t.Errorf("an unlisted or hidden command shows:\n%s", h)
	}
	if !strings.Contains(h, "Run `cigua <command> -h` for flags.") {
		t.Error("the flags hint is gone")
	}
}
