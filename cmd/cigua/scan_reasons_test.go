package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
)

// noScanners writes a plugin config with no scanner, so the gate fails closed.
func noScanners(t *testing.T) (dir, plugins string) {
	t.Helper()
	dir = t.TempDir()
	plugins = filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, plugins
}

// A failed scanner is named once, with the path and the cause, not again by
// the gate's shorter "scanner X failed" (B133).
func TestFailedScannerIsReportedOnce(t *testing.T) {
	dir, plugins := noScanners(t)
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	if code := newApp().Run(context.Background(), env, []string{"ci", dir, "--plugins", plugins, "--sarif", ""}); code != 1 {
		t.Fatalf("ci with no scanner: exit %d, want 1\n%s", code, out.String())
	}
	if n := strings.Count(out.String(), "scanner (none) failed"); n != 1 {
		t.Errorf("the missing scanner is reported %d times, want once:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), "scanner (none) failed on "+dir+": no scanner handles target kind") {
		t.Errorf("the reason lost its path or cause:\n%s", out.String())
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// `cigua ci` exits 2 when the findings table cannot be written, as it does
// for the SARIF and OCSF files (B133).
func TestCIFailsWhenTheTableCannotBeWritten(t *testing.T) {
	dir, plugins := noScanners(t)
	var errOut bytes.Buffer
	env := &cli.Env{Out: brokenWriter{}, Err: &errOut, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	if code := newApp().Run(context.Background(), env, []string{"ci", dir, "--plugins", plugins, "--sarif", ""}); code != 2 {
		t.Fatalf("exit %d, want 2\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "disk full") {
		t.Errorf("the write error is not reported: %s", errOut.String())
	}
}
