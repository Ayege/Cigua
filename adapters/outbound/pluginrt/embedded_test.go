package pluginrt

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/ports"
)

// embed sets the embedded scanner to src for one test and points the cache
// at a fresh directory.
func embed(t *testing.T, src string) string {
	t.Helper()
	old := EmbeddedPickle
	t.Cleanup(func() { EmbeddedPickle = old })
	sum := sha256.Sum256([]byte(src))
	EmbeddedPickle.Source, EmbeddedPickle.SHA256 = []byte(src), hex.EncodeToString(sum[:])
	cache := filepath.Join(t.TempDir(), "cache")
	t.Setenv(CacheDirEnv, cache)
	return cache
}

func TestExtractEmbeddedPickleWritesAndReuses(t *testing.T) {
	embed(t, "#!/usr/bin/env python3\nprint('ok')\n")
	p, err := ExtractEmbeddedPickle()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(p) != PickleScannerBin || !strings.Contains(p, EmbeddedPickle.SHA256) {
		t.Errorf("path %s", p)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o500 {
		t.Errorf("mode %v, want 0500", fi.Mode().Perm())
	}
	again, err := ExtractEmbeddedPickle()
	if err != nil || again != p {
		t.Fatalf("second extraction: %v %v", again, err)
	}
	fi2, _ := os.Stat(p)
	if !fi2.ModTime().Equal(fi.ModTime()) {
		t.Error("an intact file was rewritten")
	}
}

// A file in the cache that is not the embedded script is replaced before a
// run, whatever it holds and however it got there: edited, replaced by a
// link, or made writable by others.
func TestExtractEmbeddedPickleReplacesWhatIsNotTheScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits")
	}
	src := "#!/usr/bin/env python3\nprint('ok')\n"
	for name, tamper := range map[string]func(p string){
		"edited": func(p string) {
			if err := os.Chmod(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("#!/bin/sh\necho owned\n"), 0o700); err != nil { // #nosec G306 -- test
				t.Fatal(err)
			}
		},
		"link": func(p string) {
			other := filepath.Join(filepath.Dir(p), "evil")
			if err := os.WriteFile(other, []byte(src), 0o700); err != nil { // #nosec G306 -- test
				t.Fatal(err)
			}
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, p); err != nil {
				t.Fatal(err)
			}
		},
		"group-writable": func(p string) {
			if err := os.Chmod(p, 0o770); err != nil { // #nosec G302 -- test
				t.Fatal(err)
			}
		},
	} {
		embed(t, src)
		p, err := ExtractEmbeddedPickle()
		if err != nil {
			t.Fatal(err)
		}
		tamper(p)
		p2, err := ExtractEmbeddedPickle()
		if err != nil || p2 != p {
			t.Fatalf("%s: %v %v", name, p2, err)
		}
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o500 {
			t.Errorf("%s: not restored: %v %v", name, fi, err)
		}
		if b, _ := os.ReadFile(p); string(b) != src {
			t.Errorf("%s: content %q", name, b)
		}
	}
}

func TestExtractEmbeddedPickleRefusesAnOpenCacheDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits")
	}
	cache := embed(t, "x")
	if err := os.MkdirAll(cache, 0o777); err != nil { // #nosec G301 -- the case under test
		t.Fatal(err)
	}
	if err := os.Chmod(cache, 0o777); err != nil { // #nosec G302 -- the case under test
		t.Fatal(err)
	}
	if _, err := ExtractEmbeddedPickle(); err == nil || !strings.Contains(err.Error(), "written by others") {
		t.Errorf("a world-writable cache directory was used: %v", err)
	}
}

func TestExtractEmbeddedPickleRefusesAWrongHash(t *testing.T) {
	embed(t, "x")
	EmbeddedPickle.SHA256 = strings.Repeat("0", 64)
	if _, err := ExtractEmbeddedPickle(); err == nil {
		t.Error("a source that does not match its hash was written")
	}
	EmbeddedPickle.Source = nil
	if _, err := ExtractEmbeddedPickle(); err == nil {
		t.Error("an empty build extracted something")
	}
}

// With no scanner beside the binary or on PATH, the built-in config runs the
// agent-config scanner from the binary itself and the embedded pickle
// scanner from the cache; one found on PATH is preferred; a cache that
// cannot be used fails the pickle scanner closed with the reason.
func TestBuiltinConfigFallsBackToTheBuiltInScanners(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	embed(t, "#!/usr/bin/env python3\n")
	oldSelf := SelfAgentConfig
	t.Cleanup(func() { SelfAgentConfig = oldSelf })
	SelfAgentConfig = func() []string { return []string{"/x/cigua", "internal", "agent-config-scanner"} }

	cfg := BuiltinConfig()
	if got := cfg.Plugins[0].Command; len(got) != 3 || got[1] != "internal" {
		t.Errorf("agent-config command %v", got)
	}
	if got := cfg.Plugins[1].Command; len(got) != 1 || !strings.Contains(got[0], EmbeddedPickle.SHA256) || cfg.Plugins[1].unavailable != "" {
		t.Errorf("pickle command %v (%s)", got, cfg.Plugins[1].unavailable)
	}
	if len(cfg.Plugins[1].reads()) == 0 {
		t.Error("the extracted scanner does not state what it reads")
	}

	// On PATH, the installed one wins and nothing is written.
	bin := t.TempDir()
	for _, n := range []string{AgentConfigScannerBin, PickleScannerBin} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"), 0o700); err != nil { // #nosec G306 -- test
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	cfg = BuiltinConfig()
	if cfg.Plugins[0].Command[0] != filepath.Join(bin, AgentConfigScannerBin) || cfg.Plugins[1].Command[0] != filepath.Join(bin, PickleScannerBin) {
		t.Errorf("PATH scanners not preferred: %v %v", cfg.Plugins[0].Command, cfg.Plugins[1].Command)
	}

	// A cache that cannot be written names why, and the scan fails.
	t.Setenv("PATH", t.TempDir())
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(CacheDirEnv, file)
	cfg = BuiltinConfig()
	if cfg.Plugins[1].unavailable == "" {
		t.Fatal("an unusable cache was not reported")
	}
	ps, err := NewProcessScanners(cfg.OfKind("Scanner"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Scan(t.Context(), "pickle", ports.ScanTarget{Ref: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "cannot be written") {
		t.Errorf("scan: %v", err)
	}
}
