package app

import (
	"slices"
	"testing"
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
		{"npx", []string{"-y"}, "", "", false},
		{"bunx", []string{"-p", "pkg", "bin"}, "npm", "pkg", true},
		{"npm", []string{"exec", "--yes", "--", "pkg"}, "npm", "pkg", true},
		{"pnpm", []string{"dlx", "--package", "pkg@2", "bin"}, "npm", "pkg@2", true},
		{"uvx", []string{"-p", "3.12", "pkg==1"}, "PyPI", "pkg==1", true},
		{"uvx", []string{"--python=3.12", "pkg"}, "PyPI", "pkg", true},
		{"uvx", []string{"--from", "pkg[cli]==1", "bin"}, "PyPI", "pkg[cli]==1", true},
		{"uv", []string{"tool", "run", "--with", "extra", "pkg"}, "PyPI", "pkg", true},
		{"uv", []string{"run", "server.py"}, "", "", false},
		{"pipx", []string{"run", "--spec", "pkg==1", "bin"}, "PyPI", "pkg==1", true},
		{"pipx", []string{"install", "pkg"}, "", "", false},
		{"docker", []string{"run", "img"}, "", "", false},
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
	if !IsShell(CommandName("/bin/BASH")) || IsShell("npx") {
		t.Fatal("IsShell")
	}
}

// TestCommandWrites (B244): the files a command line writes by output
// redirection or tee, through launchers and sudo; duplications and devices
// write none, and a quoted ">" is text.
func TestCommandWrites(t *testing.T) {
	for _, c := range []struct {
		line string
		want []string
	}{
		{"echo x > /tmp/a.sh", []string{"/tmp/a.sh"}},
		{"echo x>/tmp/a.sh 2>&1", []string{"/tmp/a.sh"}},
		{"echo x >> a.log 2>err.log &>both.log &>>more.log >|clobber.txt", []string{"a.log", "err.log", "both.log", "more.log", "clobber.txt"}},
		{"cmd >&out.txt; cmd 1>&2; cmd >&-", []string{"out.txt"}},
		{"echo '>' x \"a > b\"", nil},
		{"make 2>/dev/null >/dev/stdout >NUL > $null >/dev/shm/x.sh", []string{"/dev/shm/x.sh"}},
		{"curl -s u | tee -a /tmp/a /tmp/b | sudo -u root tee /etc/c", []string{"/tmp/a", "/tmp/b", "/etc/c"}},
		{"sh -c 'cd /w && echo x > out/a.sh' > /tmp/log", []string{"/tmp/log", "out/a.sh"}},
		{`cmd /c "echo x > C:\tmp\a.bat"`, []string{`C:\tmp\a.bat`}},
		{"pwsh -c \"$x | Tee-Object -Variable v | tee -FilePath C:\\t\\a.ps1 -Append; Get-Date *> all.txt\"", []string{`C:\t\a.ps1`, "all.txt"}},
		{"echo x | tee", nil},
	} {
		if got := commandWrites(c.line); !slices.Equal(got, c.want) {
			t.Errorf("commandWrites(%q) = %q, want %q", c.line, got, c.want)
		}
	}
	// A redirection target is no argument of the command it follows.
	ls := Launches("sudo", []string{"-E", "--", "sh", "-c", "docker run img > /tmp/log"})
	if len(ls) != 1 || ls[0].Cmd != "docker" || !slices.Equal(ls[0].Args, []string{"run", "img"}) || !slices.Equal(ls[0].Via, []string{"sudo", "sh -c"}) {
		t.Fatalf("launches %+v", ls)
	}
}
