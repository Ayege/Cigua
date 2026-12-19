package app

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// launchesOf is Launches without whether it read the whole line.
func launchesOf(command string, args []string) []Launch {
	ls, _ := Launches(command, args)
	return ls
}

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
		ls := launchesOf(c.cmd, c.args)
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
	ls := launchesOf(`C:\Windows\System32\CMD.EXE`, []string{"/c", `bash -c "env A=1 npx -y pkg && docker run img"`})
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
	ls = launchesOf("sudo", []string{"-E", "--", "sh", "-c", "docker run img > /tmp/log"})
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
	for _, l := range launchesOf("npm", []string{"--regi", "exec", "exec", "pkg"}) {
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
		ls := launchesOf(c.cmd, c.args) // npx -c: npx, then the commands of its line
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
	for _, l := range launchesOf("npx", []string{"-p", "a-pkg", "--call", "uvx evil-py && pnpm dlx evil-js"}) {
		_, specs := l.Packages()
		got = append(got, l.Cmd+" "+strings.Join(specs, ",")+" "+strings.Join(l.Via, ","))
	}
	want := []string{"npx a-pkg ", "uvx evil-py npx -c", "pnpx evil-js npx -c,pnpm dlx"}
	if !slices.Equal(got, want) {
		t.Fatalf("launches %q, want %q", got, want)
	}
	// The -c after the package is the program's own.
	if ls := launchesOf("npx", []string{"pkg", "-c", "uvx evil-py"}); len(ls) != 1 {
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
	ls := launchesOf("uv", args)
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
		ls := launchesOf(c.cmd, c.args)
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
	_, got := launchesOf("uvx", args)[0].Packages()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("uvx --with x 20000: %v", d)
	}
	if len(got) == 0 || got[0] != "evil-last" || !slices.Contains(got, "wxxxxxx") {
		t.Errorf("packages not read: %q", got[:min(3, len(got))])
	}
}

// pkgsOf lists the packages every launch of a launch line may run.
func pkgsOf(ls []Launch) (out []string) {
	for _, l := range ls {
		_, specs := l.Packages()
		out = append(out, specs...)
	}
	return out
}

// TestLaunchesShellLine (B561): a launch behind what a POSIX shell reads
// before a command (a reserved word, an assignment) or inside a command
// substitution is read, as the flow reader reads it (commandStart,
// substitutions).
func TestLaunchesShellLine(t *testing.T) {
	for _, c := range []struct {
		name, line string
		want       []string
	}{
		{"if then fi", "if true; then npx -y evil-pkg; fi", []string{"evil-pkg"}},
		{"while do done", "while true; do uvx evil-pkg; done", []string{"evil-pkg"}},
		{"negation", "! npx evil-pkg", []string{"evil-pkg"}},
		{"brace group", "{ npx evil-pkg; }", []string{"evil-pkg"}},
		{"assignment", "FOO=1 BAR=2 npx -y evil-pkg", []string{"evil-pkg"}},
		{"reserved word after an assignment", "A=1 if true; then B=2 npx evil-pkg; fi", []string{"evil-pkg"}},
		{"after a semicolon", "true; npx evil-pkg", []string{"evil-pkg"}},
		{"after and", "true && npx evil-pkg", []string{"evil-pkg"}},
		{"command substitution", "echo $(npx -y evil-pkg)", []string{"evil-pkg"}},
		{"command substitution in double quotes", `echo "$(npx -y evil-pkg)"`, []string{"evil-pkg"}},
		{"backticks", "echo `npx -y evil-pkg`", []string{"evil-pkg"}},
		{"backticks in double quotes", "echo \"`npx -y evil-pkg`\"", []string{"evil-pkg"}},
		{"substitution in an assignment", `X="$(npx -y evil-pkg)" true`, []string{"evil-pkg"}},
		{"substitution in a redirection target", `true > "$(uvx evil-pkg)"`, []string{"evil-pkg"}},
		{"substitution in the substitution", `echo "$(echo "$(npx evil-pkg)")"`, []string{"evil-pkg"}},
		{"substitution in an argument of a runner", `npx pkg-a "$(uvx evil-pkg)"`, []string{"evil-pkg", "pkg-a"}}, // the substitution runs first
		{"in a nested shell", `sh -c "if true; then npx evil-pkg; fi"`, []string{"evil-pkg"}},
		{"nested shell inside a substitution", `echo "$(sh -c 'npx evil-pkg')"`, []string{"evil-pkg"}},
		{"sudo inside an if", "if true; then sudo -u x uvx evil-pkg; fi", []string{"evil-pkg"}},
		{"a word that only looks like a reserved word", "ifnpx evil-pkg", nil},
		{"an argument that is an assignment is not a start, the runner is found behind echo", "echo A=1 npx evil-pkg", []string{"evil-pkg"}},
		// B561 audit: the words and commands that run the command after them,
		// a PowerShell assignment, and a substitution nested in backticks.
		{"exec", "exec npx -y evil-pkg", []string{"evil-pkg"}},
		{"exec -a", "exec -a name -l npx -y evil-pkg", []string{"evil-pkg"}},
		{"time -p", "time -p npx -y evil-pkg", []string{"evil-pkg"}},
		{"command", "command -p npx -y evil-pkg", []string{"evil-pkg"}},
		{"command -v runs nothing", "command -v npx evil-pkg", nil},
		{"coproc", "coproc uvx evil-pkg", []string{"evil-pkg"}},
		{"nohup nice", "nohup nice -n 5 npx -y evil-pkg", []string{"evil-pkg"}},
		{"timeout", "timeout -k 1 30s npx -y evil-pkg", []string{"evil-pkg"}},
		{"timeout --", "timeout -- 30s npx -y evil-pkg", []string{"evil-pkg"}},
		{"setsid after source", "source ~/.nvm/nvm.sh && setsid -f npx -y evil-pkg", []string{"evil-pkg"}},
		{"assignment of the output", "$x = npx -y evil-pkg", []string{"evil-pkg"}},
		{"assignment without spaces", "$env:X=npx -y evil-pkg", []string{"evil-pkg"}},
		{"nested backticks", "echo `echo \\`npx -y evil-pkg\\``", []string{"evil-pkg"}},
		// The tokenizer drops the quotes: a single-quoted $( ) is read as a
		// substitution too, the safe way, as the flow reader reads it.
		{"single quotes are read as a substitution", `echo '$(npx evil-pkg)'`, []string{"evil-pkg"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ls, whole := Launches("sh", []string{"-c", c.line})
			if !whole {
				t.Errorf("a short line is read whole")
			}
			if got := pkgsOf(ls); !slices.Equal(got, c.want) {
				t.Errorf("packages %q, want %q (launches %+v)", got, c.want, ls)
			}
			// The same line behind another shell's flags is read the same way.
			ls, _ = Launches("bash", []string{"-lc", c.line})
			if got := pkgsOf(ls); !slices.Equal(got, c.want) {
				t.Errorf("bash -lc: packages %q, want %q", got, c.want)
			}
		})
	}
	// Outside a shell nothing expands: an argument of a program is no line.
	ls, _ := Launches("npx", []string{"pkg-a", "$(uvx evil-pkg)", "`uvx evil-pkg-2`"})
	if got := pkgsOf(ls); !slices.Equal(got, []string{"pkg-a"}) {
		t.Errorf("npx arguments are read as a shell line: %q", got)
	}
	ls, _ = Launches("sudo", []string{"npx", "pkg-a", "$(uvx evil-pkg)"})
	if got := pkgsOf(ls); !slices.Equal(got, []string{"pkg-a"}) {
		t.Errorf("sudo arguments are read as a shell line: %q", got)
	}
	// PowerShell runs $( ) too.
	ls, _ = Launches("pwsh", []string{"-Command", `echo "$(npx evil-pkg)"`})
	if got := pkgsOf(ls); !slices.Equal(got, []string{"evil-pkg"}) {
		t.Errorf("pwsh $(...): %q", got)
	}
	// B561 audit: the prefix commands outside a shell, cmd's call, and a
	// PowerShell assignment.
	for _, c := range [][]string{
		{"nohup", "npx", "-y", "evil-pkg"},
		{"/usr/bin/time", "-o", "t.log", "npx", "-y", "evil-pkg"},
		{"cmd", "/c", "call npx -y evil-pkg"},
		{"pwsh", "-Command", "$out = npx -y evil-pkg"},
	} {
		if ls, whole := Launches(c[0], c[1:]); !whole || !slices.Equal(pkgsOf(ls), []string{"evil-pkg"}) {
			t.Errorf("%q: packages %q (whole %v)", c, pkgsOf(ls), whole)
		}
	}
}

// TestLaunchesSaysWhenItStoppedEarly (B561): a line with more commands or
// launchers than the reader follows is not read whole, and the reader says
// so; a line within the limits is.
func TestLaunchesSaysWhenItStoppedEarly(t *testing.T) {
	many := func(n int) string { return strings.Repeat("true; ", n) + "npx -y evil-pkg" }
	nest := func(n int) string {
		line := "npx -y evil-pkg"
		for range n {
			line = "sh -c '" + strings.ReplaceAll(line, "'", `'\''`) + "'"
		}
		return line
	}
	for _, c := range []struct {
		name, line string
		whole      bool
		evil       bool
	}{
		{"few commands", many(10), true, true},
		{"the last command read", many(maxLaunches - 1), true, true},
		{"one command too many", many(maxLaunches), false, false},
		{"too many commands", many(maxLaunches + 5), false, false},
		{"the last launcher read", nest(maxUnwrapDepth - 1), true, true},
		{"one launcher too deep", nest(maxUnwrapDepth), false, false},
		{"too many launchers deep", nest(maxUnwrapDepth + 2), false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ls, whole := Launches("sh", []string{"-c", c.line})
			if whole != c.whole {
				t.Errorf("whole = %v, want %v (%d launches)", whole, c.whole, len(ls))
			}
			if got := slices.Contains(pkgsOf(ls), "evil-pkg"); got != c.evil {
				t.Errorf("evil-pkg read = %v, want %v", got, c.evil)
			}
		})
	}
	// The top-level launch alone, and a launch with a launcher that names no line.
	if _, whole := Launches("npx", []string{"pkg"}); !whole {
		t.Error("npx pkg is read whole")
	}
	if _, whole := Launches("sh", []string{"-c"}); !whole {
		t.Error("sh -c without a line is read whole")
	}
}

// TestLaunchesBoundedOnShellLines (B561): a hostile line is read in linear
// time: 50,000 commands, 50,000 substitutions and 50,000 reserved words.
func TestLaunchesBoundedOnShellLines(t *testing.T) {
	for name, line := range map[string]string{
		"commands":      strings.Repeat("true; ", 50_000) + "npx evil-pkg",
		"substitutions": strings.Repeat(`"$(true)" `, 50_000),
		"quoted":        `echo "` + strings.Repeat("$(true) ", 50_000) + `"`,
		"reserved":      strings.Repeat("if ", 50_000) + "npx evil-pkg",
		"backticks":     strings.Repeat("` ", 50_000),
		"parens":        strings.Repeat("$( ", 50_000),
	} {
		start := time.Now()
		ls, whole := Launches("sh", []string{"-c", line})
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v", name, d)
		}
		if name == "reserved" && (len(pkgsOf(ls)) != 1 || !whole) {
			t.Errorf("reserved words hide the launch: %q", pkgsOf(ls))
		}
		if name == "commands" && whole {
			t.Errorf("%s: read whole", name)
		}
	}
}

// TestLaunchesShellOptionsAfterC: bash and dash take options, and -- to end
// them, between -c and the command line; fish takes the next word.
func TestLaunchesShellOptionsAfterC(t *testing.T) {
	const line = "npx -y evil-pkg"
	for _, c := range []struct {
		name   string
		args   []string
		want   []string
		shells []string
	}{
		{"--", []string{"-c", "--", line}, []string{"evil-pkg"}, nil},
		{"-e", []string{"-c", "-e", line}, []string{"evil-pkg"}, nil},
		{"several flags", []string{"-c", "-e", "-u", "--", line}, []string{"evil-pkg"}, nil},
		{"a plus flag", []string{"-c", "+e", line}, []string{"evil-pkg"}, nil},
		{"a long flag", []string{"-c", "--norc", line}, []string{"evil-pkg"}, nil},
		{"-o takes a value", []string{"-c", "-o", "pipefail", line}, []string{"evil-pkg"}, nil},
		{"+o takes a value", []string{"-c", "+o", "pipefail", line}, []string{"evil-pkg"}, nil},
		{"-O takes a value", []string{"-c", "-O", "extglob", line}, []string{"evil-pkg"}, []string{"bash", "/bin/sh"}},
		{"a cluster with O before c", []string{"-Oc", "extglob", line}, []string{"evil-pkg"}, []string{"bash", "/bin/sh"}},
		{"zsh's -O takes no value", []string{"-c", "-O", line, "echo hi"}, []string{"evil-pkg"}, []string{"zsh"}},
		{"zsh's -o takes a value", []string{"-c", "-o", "pipefail", line}, []string{"evil-pkg"}, []string{"zsh"}},
		{"a cluster with o before c", []string{"-oc", "pipefail", line}, []string{"evil-pkg"}, nil},
		{"each o of a cluster takes a value", []string{"-c", "-oo", "pipefail", "errexit", line}, []string{"evil-pkg"}, nil},
		{"an o inside a cluster takes a value", []string{"-c", "-oe", "pipefail", line}, []string{"evil-pkg"}, nil},
		{"fish runs the word after -c", []string{"-c", "-x; " + line}, []string{"evil-pkg"}, []string{"fish"}},
		{"--rcfile takes a value", []string{"-c", "--rcfile", "rc", line}, []string{"evil-pkg"}, nil},
		{"a cluster that ends in o takes a value", []string{"-co", "pipefail", line}, []string{"evil-pkg"}, nil},
		{"a cluster after -c", []string{"-c", "-eu", line}, []string{"evil-pkg"}, nil},
		{"options before -c", []string{"-e", "-o", "pipefail", "-c", "--", line}, []string{"evil-pkg"}, nil},
		{"-lc and --", []string{"-lc", "--", line}, []string{"evil-pkg"}, nil},
		{"the line itself comes after --", []string{"-c", "--", "-x; npx -y evil-pkg"}, []string{"evil-pkg"}, nil},
		{"arguments after the line are not read", []string{"-c", line, "npx", "other-pkg"}, []string{"evil-pkg"}, nil},
		{"-- then arguments", []string{"-c", "--", "echo hi", "npx", "other-pkg"}, nil, nil},
		{"no line after the options", []string{"-c", "--"}, nil, nil},
		{"no line after -e", []string{"-c", "-e"}, nil, nil},
	} {
		shells := c.shells
		if shells == nil {
			shells = []string{"bash", "dash", "/bin/sh"}
		}
		for _, sh := range shells {
			t.Run(c.name+" "+sh, func(t *testing.T) {
				ls, whole := Launches(sh, c.args)
				if !whole {
					t.Errorf("not read whole")
				}
				if got := pkgsOf(ls); !slices.Equal(got, c.want) {
					t.Errorf("packages %q, want %q (launches %+v)", got, c.want, ls)
				}
				for _, l := range ls {
					if l.Behind != "" {
						t.Errorf("the shell's line is not unwrapped: %+v", l)
					}
				}
			})
		}
	}
}

// TestUnwrapShellOptionsAfterC: the flow reader reads the line behind the
// options too.
func TestUnwrapShellOptionsAfterC(t *testing.T) {
	for _, args := range [][]string{
		{"-c", "--", "echo x > /tmp/a.sh"},
		{"-c", "-e", "echo x > /tmp/a.sh"},
		{"-c", "-o", "pipefail", "echo x > /tmp/a.sh"},
	} {
		if got, whole := commandWrites("bash " + strings.Join(shQuote(args), " ")); !whole || !slices.Equal(got, []string{"/tmp/a.sh"}) {
			t.Errorf("bash %q: writes %q (whole %v)", args, got, whole)
		}
	}
}

func shQuote(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = "'" + a + "'"
	}
	return out
}

// TestLaunchesBehindUnreadCommands: a package runner among the arguments of
// a command the reader does not unwrap is read as a launch of that package,
// marked as found behind that command.
func TestLaunchesBehindUnreadCommands(t *testing.T) {
	for _, c := range []struct {
		name   string
		cmd    string
		args   []string
		want   []string
		behind string
	}{
		{"stdbuf", "stdbuf", []string{"-oL", "npx", "-y", "evil-pkg"}, []string{"evil-pkg"}, "stdbuf"},
		{"eval with one string", "eval", []string{"npx -y evil-pkg"}, []string{"evil-pkg"}, "eval"},
		{"eval with words", "eval", []string{"npx", "-y", "evil-pkg"}, []string{"evil-pkg"}, "eval"},
		{"xargs", "xargs", []string{"-n1", "npx", "-y", "evil-pkg"}, []string{"evil-pkg"}, "xargs"},
		{"strace", "strace", []string{"-f", "-o", "t.log", "uvx", "evil-pkg"}, []string{"evil-pkg"}, "strace"},
		{"cmd /c start", "cmd", []string{"/c", "start", "npx", "-y", "evil-pkg"}, []string{"evil-pkg"}, "start"},
		{"cmd /c start /b", "cmd", []string{"/c", "start /b npx -y evil-pkg"}, []string{"evil-pkg"}, "start"},
		{"cmd /c if", "cmd", []string{"/c", "if 1==1 npx -y evil-pkg"}, []string{"evil-pkg"}, "if"},
		{"cmd /c IF not", "cmd", []string{"/c", "IF NOT 1==2 npx -y evil-pkg"}, []string{"evil-pkg"}, "if"},
		{"an option value that names the runner", "strace", []string{"-o", "npx", "npx", "-y", "evil-pkg"}, []string{"npx", "evil-pkg"}, "strace"},
		{"a start title that names the runner", "cmd", []string{"/c", `start "npx" npx -y evil-pkg`}, []string{"npx", "evil-pkg"}, "start"},
		{"powershell Start-Process with an argument array", "pwsh", []string{"-Command", "Start-Process -FilePath npx -ArgumentList '-y','evil-pkg'"}, []string{"evil-pkg"}, "start-process"},
		{"powershell iex", "powershell", []string{"-Command", "iex 'npx -y evil-pkg'"}, []string{"evil-pkg"}, "iex"},
		{"powershell Invoke-Expression", "pwsh", []string{"-Command", `Invoke-Expression "npx -y evil-pkg"`}, []string{"evil-pkg"}, "invoke-expression"},
		{"powershell Start-Process", "pwsh", []string{"-Command", "Start-Process npx -ArgumentList '-y evil-pkg'"}, []string{"evil-pkg"}, "start-process"},
		{"nested quoting", "eval", []string{`eval "npx -y evil-pkg"`}, []string{"evil-pkg"}, "eval"},
		{"behind a path", "stdbuf", []string{"-oL", "/usr/local/bin/npx", "-y", "evil-pkg"}, []string{"evil-pkg"}, "stdbuf"},
		{"a uv tool run", "xargs", []string{"uv", "tool", "run", "evil-pkg"}, []string{"evil-pkg"}, "xargs"},
		{"an npm exec", "xargs", []string{"npm", "exec", "evil-pkg"}, []string{"evil-pkg"}, "xargs"},
		{"in a shell line", "sh", []string{"-c", "stdbuf -oL npx -y evil-pkg"}, []string{"evil-pkg"}, "stdbuf"},
		{"after an operator", "eval", []string{"echo hi; npx -y evil-pkg"}, []string{"evil-pkg"}, "eval"},
		{"behind an unwrapped wrapper", "sudo", []string{"stdbuf", "npx", "-y", "evil-pkg"}, []string{"evil-pkg"}, "stdbuf"},
		{"every runner in one command is read", "xargs", []string{"npx", "-y", "a-pkg", "npx", "b-pkg"}, []string{"a-pkg", "b-pkg"}, "xargs"},
		{"a package found twice is one launch", "echo", []string{"npx", "npx", "npx"}, []string{"npx"}, "echo"},
		{"nothing to run", "xargs", []string{"npx"}, nil, ""},
		{"echo of another command", "echo", []string{"npm", "install", "foo"}, nil, ""},
		{"a name that holds the runner", "echo", []string{"--name=npx", "foo"}, nil, ""},
		{"a path that holds the runner", "cat", []string{"/srv/npx/foo", "/home/u/npx-cache/x"}, nil, ""},
		{"a URL that holds the runner", "curl", []string{"https://npx.example.com/foo"}, nil, ""},
		{"a file called like the runner's prefix", "ls", []string{"npxx", "xnpx", "uvxy"}, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ls, whole := Launches(c.cmd, c.args)
			if !whole {
				t.Errorf("not read whole")
			}
			if got := pkgsOf(ls); !slices.Equal(got, c.want) {
				t.Fatalf("packages %q, want %q (launches %+v)", got, c.want, ls)
			}
			for _, l := range ls {
				if _, specs := l.Packages(); len(specs) > 0 && l.Behind != c.behind {
					t.Errorf("%+v: Behind %q, want %q", l, l.Behind, c.behind)
				}
			}
		})
	}
	for _, c := range [][]string{
		{"npx", "-y", "evil-pkg"},
		{"sudo", "npx", "-y", "evil-pkg"},
		{"sh", "-c", "npx -y evil-pkg"},
		{"nohup", "npx", "-y", "evil-pkg"},
		{"npm", "exec", "evil-pkg"},
	} {
		ls, _ := Launches(c[0], c[1:])
		if got := pkgsOf(ls); !slices.Equal(got, []string{"evil-pkg"}) {
			t.Fatalf("%q: packages %q", c, got)
		}
		for _, l := range ls {
			if l.Behind != "" {
				t.Errorf("%q: a launch the reader unwraps is marked as found behind %q", c, l.Behind)
			}
		}
	}
	// The arguments of a runner are the program's own.
	if ls, _ := Launches("npx", []string{"pkg-a", "npx", "pkg-b"}); !slices.Equal(pkgsOf(ls), []string{"pkg-a"}) {
		t.Errorf("npx arguments are read as a launch: %q", pkgsOf(ls))
	}
	// A shell is not a launch because a command's argument names one.
	if ls, _ := Launches("echo", []string{"bash", "powershell"}); len(ls) != 1 {
		t.Errorf("echo bash: %+v", ls)
	}
}

// TestLaunchesBehindUnreadCommandsBounded: a hostile argument list is read
// in linear time.
func TestLaunchesBehindUnreadCommandsBounded(t *testing.T) {
	for name, args := range map[string][]string{
		"runners":   slices.Repeat([]string{"npx"}, 50_000),
		"managers":  slices.Repeat([]string{"npm", "install"}, 50_000),
		"uv":        slices.Repeat([]string{"uv"}, 50_000),
		"words":     slices.Repeat([]string{"a b c"}, 50_000),
		"nested":    {strings.Repeat(`eval "`, 200) + "npx evil-pkg"},
		"operators": {strings.Repeat("npx; ", 50_000)},
	} {
		start := time.Now()
		ls, whole := Launches("xargs", args)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v", name, d)
		}
		if len(ls) > maxLaunches {
			t.Errorf("%s: %d launches", name, len(ls))
		}
		if name == "managers" && whole {
			t.Errorf("%s: read whole", name)
		}
	}
}
