package app

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLaunchPackage (B333): the one runner table the agent-config scanner
// and the filesystem inventory read. Expected values are hand-built.
func TestLaunchPackage(t *testing.T) {
	for _, c := range []struct {
		cmd       string
		args      []string
		eco, spec string
		ok        bool
	}{
		{"npx", []string{"-y", "pkg@1.2.3"}, "npm", "pkg@1.2.3", true},
		{"npx", []string{"--package", "pkg@1", "bin"}, "npm", "pkg@1", true},
		{"npx", []string{"--package=pkg@1", "bin"}, "npm", "pkg@1", true},
		{"npx", []string{"--registry", "https://r.example", "pkg"}, "npm", "pkg", true},
		{"npx", []string{"--package"}, "", "", false},
		{"npx", []string{"--package=", "bin"}, "", "", false},
		{"npx", []string{"-p", "a", "-p", "b", "bin"}, "npm", "a", true},
		{"npx", []string{"bin", "--package=pkg"}, "npm", "bin", true},
		{"npx", []string{"-y"}, "", "", false},
		{"bunx", []string{"-p", "pkg", "bin"}, "npm", "pkg", true},
		{"npm", []string{"exec", "--yes", "--", "pkg"}, "npm", "pkg", true},
		{"pnpm", []string{"dlx", "--package", "pkg@2", "bin"}, "npm", "pkg@2", true},
		{"uvx", []string{"-p", "3.12", "pkg==1"}, "PyPI", "pkg==1", true},
		{"uvx", []string{"--python=3.12", "pkg"}, "PyPI", "pkg", true},
		{"uvx", []string{"--from", "pkg[cli]==1", "bin"}, "PyPI", "pkg[cli]==1", true},
		{"uv", []string{"tool", "run", "--with", "extra", "pkg"}, "PyPI", "pkg", true},
		{"uvx", []string{"-w=extra", "pkg"}, "PyPI", "pkg", true},
		{"uv", []string{"run", "server.py"}, "", "", false},
		{"pipx", []string{"run", "--spec", "pkg==1", "bin"}, "PyPI", "pkg==1", true},
		{"pipx", []string{"install", "pkg"}, "", "", false},
		{"docker", []string{"run", "img"}, "", "", false},
		// B416: the create commands fetch and run the create- package of
		// the name they are given.
		{"npm", []string{"init", "foo", "my-app"}, "npm", "create-foo", true},
		{"npm", []string{"create", "@scope/foo@1.0.0"}, "npm", "@scope/create-foo@1.0.0", true},
		{"npm", []string{"innit", "-y", "@scope"}, "npm", "@scope/create", true},
		{"npm", []string{"create", "create-foo"}, "npm", "create-create-foo", true},
		{"npm", []string{"init"}, "", "", false},
		{"npm", []string{"init", "-y"}, "", "", false},
		{"pnpm", []string{"create", "create-vite"}, "npm", "create-vite", true},
		{"pnpm", []string{"create", "vite@5"}, "npm", "create-vite@5", true},
		{"yarn", []string{"create", "@scope@2"}, "npm", "@scope/create@2", true},
		{"bun", []string{"create", "hono", "app"}, "npm", "create-hono", true},
		{"cmd", []string{"/c", "npm create vite@latest app"}, "npm", "create-vite@latest", true},
		// B417: the manager's flags before its subcommand, read as the
		// package guard reads them.
		{"npm", []string{"--cache", "exec", "exec", "pkg"}, "npm", "pkg", true},
		{"npm", []string{"--yes", "true", "exec", "pkg"}, "npm", "pkg", true},
		{"pnpm", []string{"--dir", "dlx", "dlx", "pkg"}, "npm", "pkg", true},
		{"uv", []string{"-q", "tool", "run", "pkg"}, "PyPI", "pkg", true},
		{"uv", []string{"--directory", "/x", "tool", "run", "pkg"}, "PyPI", "pkg", true},
		{"uv", []string{"tool", "-q", "run", "pkg"}, "PyPI", "pkg", true},
		{"uv", []string{"--offline", "tool", "--python", "3.12", "run", "pkg"}, "PyPI", "pkg", true},
		{"uv", []string{"tool", "list", "run"}, "", "", false},
		{"npm", []string{"--before", "2024-01-01", "exec", "pkg"}, "npm", "pkg", true},
		{"yarn", []string{"workspace", "web", "dlx", "pkg"}, "npm", "pkg", true},
		{"NPM.CMD", []string{"exec", "pkg"}, "npm", "pkg", true},
		{"yarn", []string{"create", "create-foo"}, "npm", "create-create-foo", true},
	} {
		ls := Launches(c.cmd, c.args)
		if len(ls) != 1 {
			t.Fatalf("%s %v: %d launches", c.cmd, c.args, len(ls))
		}
		eco, spec, ok := ls[0].Package()
		if eco != c.eco || spec != c.spec || ok != c.ok {
			t.Errorf("%s %v: Package() = %q %q %v, want %q %q %v", c.cmd, c.args, eco, spec, ok, c.eco, c.spec, c.ok)
		}
	}
}

// TestLaunchesUnwrap: a launch line through cmd /c, a shell and env gives
// the commands it runs, with the launchers they came through.
func TestLaunchesUnwrap(t *testing.T) {
	ls := Launches(`C:\Windows\System32\CMD.EXE`, []string{"/c", `bash -c "env A=1 npx -y pkg && docker run img"`})
	var got []string
	for _, l := range ls {
		got = append(got, l.Cmd)
	}
	if !slices.Equal(got, []string{"npx", "docker"}) {
		t.Fatalf("commands %v", got)
	}
	if !slices.Equal(ls[0].Via, []string{"cmd /c", "bash -c", "env"}) || !slices.Equal(ls[0].Args, []string{"-y", "pkg"}) {
		t.Fatalf("npx launch %+v", ls[0])
	}
	// sudo is unwrapped, and a redirection target is no argument of the
	// command it follows.
	ls = Launches("sudo", []string{"-E", "--", "sh", "-c", "docker run img > /tmp/log"})
	if len(ls) != 1 || ls[0].Cmd != "docker" || !slices.Equal(ls[0].Args, []string{"run", "img"}) || !slices.Equal(ls[0].Via, []string{"sudo", "sh -c"}) {
		t.Fatalf("launches %+v", ls)
	}
	if !IsShell(CommandName("/bin/BASH")) || IsShell("npx") {
		t.Fatal("IsShell")
	}
}

// TestLaunchesAmbiguousManagerFlag (B417): a flag that only abbreviates one
// the manager takes a value with (npm reads --regi as --registry) is read
// both ways, so the launch reader lists both packages.
func TestLaunchesAmbiguousManagerFlag(t *testing.T) {
	var got []string
	for _, l := range Launches("npm", []string{"--regi", "exec", "exec", "pkg"}) {
		if _, spec, ok := l.Package(); ok {
			got = append(got, spec)
		}
	}
	if !slices.Equal(got, []string{"exec", "pkg"}) {
		t.Fatalf("packages %v, want [exec pkg]", got)
	}
}

// TestLaunchRunnerFlags (B419): a package runner's own value flags are read
// from the managers' table, so their value is not the package; a flag the
// table lacks is read both with and without a value, the reading without
// first, so every package it may run is listed.
func TestLaunchRunnerFlags(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		args []string
		want []string // Packages(), in order; Package() is the first
	}{
		{"npx", []string{"--loglevel", "warn", "evil-pkg"}, []string{"evil-pkg"}},
		{"npx", []string{"-c", "eslint .", "evil-pkg"}, []string{"evil-pkg"}},
		{"npx", []string{"--call", "eslint .", "evil-pkg"}, []string{"evil-pkg"}},
		{"npx", []string{"--call=eslint", "evil-pkg"}, []string{"evil-pkg"}},
		{"npx", []string{"-c", "eslint ."}, nil},
		{"npx", []string{"--yes", "true", "evil-pkg"}, []string{"evil-pkg"}},
		{"npx", []string{"--tag", "beta", "evil-pkg"}, []string{"evil-pkg"}},
		{"npm", []string{"exec", "--loglevel", "warn", "evil-pkg"}, []string{"evil-pkg"}},
		{"npm", []string{"init", "--scope", "@x", "foo"}, []string{"create-foo"}},
		{"npm", []string{"init", "--scope=@x", "foo"}, []string{"create-foo"}},
		{"pnpm", []string{"dlx", "-c", "evil-pkg"}, []string{"evil-pkg"}},
		{"pnpx", []string{"--shell-mode", "evil-pkg"}, []string{"evil-pkg"}},
		{"pnpm", []string{"-c", "dlx", "evil-pkg"}, []string{"evil-pkg"}},
		{"bunx", []string{"--bun", "evil-pkg"}, []string{"evil-pkg"}},
		{"uvx", []string{"--prerelease", "allow", "evil"}, []string{"evil"}},
		{"uvx", []string{"--isolated", "evil", "serve"}, []string{"evil"}},
		{"uvx", []string{"--no-cache", "evil", "serve"}, []string{"evil"}},
		{"uvx", []string{"--no-binary-package", "numpy", "evil"}, []string{"evil"}},
		{"pipx", []string{"run", "--backend", "uv", "evil"}, []string{"evil"}},
		// A flag the table lacks: both readings.
		{"npx", []string{"--frobnicate", "x-pkg", "evil-pkg"}, []string{"x-pkg", "evil-pkg"}},
		{"uvx", []string{"--frobnicate", "x", "evil"}, []string{"x", "evil"}},
		{"npm", []string{"init", "--frobnicate", "x", "foo"}, []string{"create-x", "create-foo"}},
		// After the package flag, the next word is the program, not a package.
		{"npx", []string{"-p", "evil-pkg", "--frobnicate", "x", "bin"}, []string{"evil-pkg"}},
		// A value in the word of its short flag and a cluster of short flags,
		// as clap and argparse read them, and a prefix of a long flag, as
		// argparse reads it (B419 audit).
		{"uvx", []string{"-qp", "3.12", "evil"}, []string{"evil"}},
		{"uvx", []string{"-qp3.12", "evil"}, []string{"evil"}},
		{"pipx", []string{"run", "--spe=evil", "cowsay"}, []string{"evil"}},
		{"pipx", []string{"run", "--spe", "evil", "cowsay"}, []string{"evil"}},
		{"pipx", []string{"run", "--p=3.12", "evil"}, []string{"evil"}},
	} {
		ls := Launches(c.cmd, c.args) // npx -c: npx, then the commands of its line
		_, got := ls[0].Packages()
		if _, first, ok := ls[0].Package(); ok != (len(c.want) > 0) || ok && first != c.want[0] {
			t.Errorf("%s %v: Package() = %q %v, want the first of %q", c.cmd, c.args, first, ok, c.want)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s %v: Packages() = %q, want %q", c.cmd, c.args, got, c.want)
		}
	}
}

// TestLaunchesNpxCall (B419): the command line npx -c or --call runs is
// read for launches as a shell's is, beside npx itself.
func TestLaunchesNpxCall(t *testing.T) {
	var got []string
	for _, l := range Launches("npx", []string{"-p", "a-pkg", "--call", "uvx evil-py && pnpm dlx evil-js"}) {
		_, specs := l.Packages()
		got = append(got, l.Cmd+" "+strings.Join(specs, ",")+" "+strings.Join(l.Via, ","))
	}
	want := []string{"npx a-pkg ", "uvx evil-py npx -c", "pnpx evil-js npx -c,pnpm dlx"}
	if !slices.Equal(got, want) {
		t.Fatalf("launches %q, want %q", got, want)
	}
	// The -c after the package is the program's own.
	if ls := Launches("npx", []string{"pkg", "-c", "uvx evil-py"}); len(ls) != 1 {
		t.Fatalf("launches %+v", ls)
	}
}

// TestLaunchPackagesBounded (B419 audit): the readings of a manager's flags
// that each start the runner share what they read, so Packages reads a
// hostile line in linear time (it took 12 s for 50,000 words).
func TestLaunchPackagesBounded(t *testing.T) {
	args := []string{"--f", "tool"}
	for range 25_000 {
		args = append(args, "--f", "run")
	}
	args = append(args, "evil-last")
	start := time.Now()
	ls := Launches("uv", args)
	_, got := ls[0].Packages()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("uv --f tool (--f run) x 25000: %v", d)
	}
	if len(got) == 0 || got[len(got)-1] != "evil-last" {
		t.Errorf("the last package is not read: %q", got[max(0, len(got)-3):])
	}
}

// TestLaunchWithPackages (B415): the packages a launch installs beside the
// one it runs (uvx --with, uv run --with, the -p of a create command) are
// among Packages, after the package it runs, so the scanner and the
// inventory read what the package guard reads; Package stays the one it
// runs.
func TestLaunchWithPackages(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		args []string
		want []string
	}{
		{"uvx", []string{"--with", "evil-pkg", "mcp-server-fetch"}, []string{"mcp-server-fetch", "evil-pkg"}},
		{"uvx", []string{"--with=evil-pkg", "mcp-server-fetch"}, []string{"mcp-server-fetch", "evil-pkg"}},
		{"uvx", []string{"-wevil-pkg", "mcp-server-fetch"}, []string{"mcp-server-fetch", "evil-pkg"}},
		{"uvx", []string{"-qwevil-pkg", "mcp-server-fetch"}, []string{"mcp-server-fetch", "evil-pkg"}},
		{"uvx", []string{"-w", "evil-pkg", "mcp-server-fetch"}, []string{"mcp-server-fetch", "evil-pkg"}},
		{"uvx", []string{"--with", "a", "--with", "b", "mcp-server-fetch"}, []string{"mcp-server-fetch", "a", "b"}},
		{"uvx", []string{"--with", "a,b", "mcp-server-fetch"}, []string{"mcp-server-fetch", "a", "b"}},
		{"uvx", []string{"--with", "a>=1,<2,b[x,y]", "mcp-server-fetch"}, []string{"mcp-server-fetch", "a>=1,<2", "b[x,y]"}},
		{"uvx", []string{"--with", " a , b ", "mcp-server-fetch"}, []string{"mcp-server-fetch", "a", "b"}},
		{"uvx", []string{"--with", "", "mcp-server-fetch"}, []string{"mcp-server-fetch"}},
		{"uvx", []string{"--with", "mcp-server-fetch", "mcp-server-fetch"}, []string{"mcp-server-fetch"}},
		{"uvx", []string{"--from", "main-pkg", "--with", "evil-pkg", "bin"}, []string{"main-pkg", "evil-pkg"}},
		{"uv", []string{"tool", "run", "--with", "evil-pkg", "x"}, []string{"x", "evil-pkg"}},
		{"uv", []string{"-q", "tool", "run", "--with", "evil-pkg", "x"}, []string{"x", "evil-pkg"}},
		// uv run runs a program: only the --with packages are packages.
		{"uv", []string{"run", "--with", "evil-pkg", "server.py"}, []string{"evil-pkg"}},
		{"uv", []string{"-q", "run", "--with=evil-pkg", "server.py"}, []string{"evil-pkg"}},
		{"uv", []string{"--directory", "/x", "run", "-wevil-pkg", "--", "server.py"}, []string{"evil-pkg"}},
		{"uv", []string{"run", "--with-requirements", "r.txt", "server.py"}, nil},
		{"uv", []string{"run", "server.py", "--with", "not-a-package"}, nil},
		{"uv", []string{"run", "server.py"}, nil},
		{"uv", []string{"sync"}, nil},
		// The -p of a create command installs a package beside the create- one.
		{"npm", []string{"init", "-p", "evil-pkg", "foo"}, []string{"create-foo", "evil-pkg"}},
		{"yarn", []string{"create", "--package=evil-pkg", "foo"}, []string{"create-foo", "evil-pkg"}},
		// npx names its packages with -p: all of them, not beside another.
		{"npx", []string{"-p", "a", "-p", "b", "bin"}, []string{"a", "b"}},
	} {
		ls := Launches(c.cmd, c.args)
		_, got := ls[0].Packages()
		if !slices.Equal(got, c.want) {
			t.Errorf("%s %q: Packages() = %q, want %q", c.cmd, c.args, got, c.want)
		}
		if _, first, ok := ls[0].Package(); ok && first != c.want[0] {
			t.Errorf("%s %q: Package() = %q, want the package it runs, %q", c.cmd, c.args, first, c.want[0])
		}
	}
}

// TestLaunchWithPackagesBounded (B415): many --with flags are read in a
// pass, and each requirement of a long comma list is read.
func TestLaunchWithPackagesBounded(t *testing.T) {
	var args []string
	for i := range 20_000 {
		args = append(args, "--with", "w"+strings.Repeat("x", i%7))
	}
	args = append(args, "evil-last")
	start := time.Now()
	_, got := Launches("uvx", args)[0].Packages()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("uvx --with x 20000: %v", d)
	}
	if len(got) == 0 || got[0] != "evil-last" || !slices.Contains(got, "wxxxxxx") {
		t.Errorf("packages not read: %q", got[:min(3, len(got))])
	}
}
