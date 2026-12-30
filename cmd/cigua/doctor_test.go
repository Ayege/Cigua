package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/catalog"
)

func doctor(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := &cli.Env{Out: &out, Err: &errOut, Version: "1.2.3", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	code := newApp().Run(context.Background(), env, append([]string{"doctor"}, args...))
	return code, out.String() + errOut.String()
}

func pluginsFile(t *testing.T, dir, command string) string {
	t.Helper()
	p := filepath.Join(dir, "plugins.yaml")
	body := "plugins:\n  - name: tool\n    kind: Scanner\n    command: [" + command + "]\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func script(t *testing.T, dir, name, shebang string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(shebang+"\nexit 0\n"), 0o700); err != nil { // #nosec G306 -- test helper must be executable
		t.Fatal(err)
	}
	return p
}

func TestDoctorHealthy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	code, out := doctor(t, "--plugins", pluginsFile(t, dir, script(t, dir, "ok.sh", "#!/bin/sh")))
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{"cigua 1.2.3", "ok    tool", "profile default", "can write cigua.sarif", "not needed", "All checks passed"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// A scanner whose interpreter is missing is a problem with a fix; so are a
// scanner that does not run, a profile that does not load and a folder that
// cannot be written. Each is exit 1.
func TestDoctorNamesEachProblemAndHowToFixIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	missing := script(t, dir, "needs-python.py", "#!/usr/bin/env cigua-no-such-python3")
	code, out := doctor(t, "--plugins", pluginsFile(t, dir, missing))
	if code != 1 || !strings.Contains(out, "FAIL  tool") || !strings.Contains(out, "cigua-no-such-python3 not found") || !strings.Contains(out, "fix: ") {
		t.Errorf("missing interpreter: exit %d\n%s", code, out)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("kind: SecurityProfile\nspec: {failOn: nonsense}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = doctor(t, "--plugins", pluginsFile(t, dir, script(t, dir, "ok.sh", "#!/bin/sh")), "--profile", bad)
	if code != 1 || !strings.Contains(out, "FAIL  profile") {
		t.Errorf("bad profile: exit %d\n%s", code, out)
	}
	failing := filepath.Join(dir, "fails.sh")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\necho boom >&2\nexit 3\n"), 0o700); err != nil { // #nosec G306 -- test helper must be executable
		t.Fatal(err)
	}
	code, out = doctor(t, "--plugins", pluginsFile(t, dir, failing))
	if code != 1 || !strings.Contains(out, "does not run") || !strings.Contains(out, "boom") {
		t.Errorf("failing scanner: exit %d\n%s", code, out)
	}
	if os.Geteuid() != 0 {
		ro := t.TempDir()
		if err := os.Chmod(ro, 0o500); err != nil { // #nosec G302 -- the case under test
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(ro, 0o700) }) //nolint:errcheck,gosec // so TempDir can remove it
		t.Chdir(ro)
		code, out = doctor(t, "--plugins", pluginsFile(t, dir, script(t, dir, "ok2.sh", "#!/bin/sh")))
		if code != 1 || !strings.Contains(out, "FAIL  output") || !strings.Contains(out, "--sarif") {
			t.Errorf("read-only folder: exit %d\n%s", code, out)
		}
	}
}

// A python3 older than the pickle scanner needs is a FAIL with the install
// hint, not "does not run ... reinstall cigua".
func TestDoctorSaysPythonIsTooOld(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte("#!/bin/sh\necho 'Python 3.9.6'\n"), 0o700); err != nil { // #nosec G306 -- test helper must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/usr/bin"+string(os.PathListSeparator)+"/bin")
	pickle := script(t, dir, pluginrt.PickleScannerBin, "#!/usr/bin/env python3")
	code, out := doctor(t, "--plugins", pluginsFile(t, dir, pickle))
	if code != 1 || !strings.Contains(out, "FAIL  tool") || !strings.Contains(out, "python3 is Python 3.9.6") ||
		!strings.Contains(out, "fix: install Python 3.10 or later") || strings.Contains(out, "reinstall") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// A scanner with neither a command nor an image is a FAIL with the fix, as
// the scan refuses it, and no panic.
func TestDoctorNamesAScannerWithNothingToRun(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	p := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(p, []byte("plugins: [{name: tool, kind: Scanner}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := doctor(t, "--plugins", p)
	if code != 1 || !strings.Contains(out, "FAIL  tool") || !strings.Contains(out, "command or image required") || !strings.Contains(out, "fix: ") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// The doctor leaves nothing behind.
func TestDoctorLeavesNoFiles(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	doctor(t, "--plugins", pluginsFile(t, dir, "true"))
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".cigua-doctor") {
			t.Errorf("left %s", e.Name())
		}
	}
}
