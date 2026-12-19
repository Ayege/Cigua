package main

import (
	"strings"
	"testing"
)

func TestStrip(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"// Close releases the connection (B465).", "// Close releases the connection."},
		{"// one writer at a time (B12, B345): the log is a chain", "// one writer at a time: the log is a chain"},
		{"// TestX (B158, ADR-0044 decision 1): the session", "// TestX (ADR-0044 decision 1): the session"},
		{"// json.loads and Jackson tell it (wideEncoding, B144).", "// json.loads and Jackson tell it (wideEncoding)."},
		{"// B454: replicas with a shared store count once", "// Replicas with a shared store count once"},
		{"# B171: an unknown mode is strict, never off.", "# An unknown mode is strict, never off."},
		{"// B201 (S-PLG-12): libinjection parses literals", "// Libinjection parses literals"},
		{"// (B480): the newest signed_at", "// (B480): the newest signed_at"},
		{"// (B480, ADR-0045): the newest signed_at", "// (ADR-0045): the newest signed_at"},
		{"// (B12)", "//"},
		{"//     (B12).", "//"},
		{"//   B454: replicas share it", "//   Replicas share it"},
		{"// threat T129, ADR-0015 (see B3 headers)", "// threat T129, ADR-0015 (see B3 headers)"},
		{"// : a comment that starts so stays", "// : a comment that starts so stays"},
	} {
		if got := strip(c.in); got != c.want {
			t.Errorf("strip(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		path, src string
		want      int
	}{
		{"a.go", "package a\n\n// Since B12 the cap is 4.\nvar x = \"B12 // B13\"\n", 1},
		{"a.go", "package a\n\n//go:generate B12\nvar x = 1 // found on 2026-12-18\n", 1},
		{"a.go", "package a\n\n// the API version is 2023-06-01\n", 0},
		{"a.py", "#!/usr/bin/env python3\nx = 1  # B565: fails closed\n", 1},
		{"a.sh", "url=http://x/#B12\n# checked 2026-12-11\n", 0},
		{"values.yaml", "a: 1 # one chain per pod (B216)\n", 1},
		{"a.md", "B12 on 2026-12-18\n", 0},
	} {
		found, _ := check(c.path, []byte(c.src), false)
		if len(found) != c.want {
			t.Errorf("%s %q: %d finding(s), want %d: %v", c.path, c.src, len(found), c.want, found)
		}
	}
	found, out := check("a.go", []byte("package a\n\n// Close is idempotent (B465).\nfunc Close() {}\n"), true)
	if len(found) != 0 || !strings.Contains(string(out), "// Close is idempotent.\n") {
		t.Errorf("fix: %v %q", found, out)
	}
}

func TestFixDropsALineOfReferences(t *testing.T) {
	src := "package a\n\n// Close releases the connection\n// (B465).\nfunc Close() {}\n\nvar x = 1 // (B12)\n"
	want := "package a\n\n// Close releases the connection.\nfunc Close() {}\n\nvar x = 1\n"
	if _, out := check("a.go", []byte(src), true); string(out) != want {
		t.Errorf("fix = %q, want %q", out, want)
	}
}

func TestSkip(t *testing.T) {
	for path, want := range map[string]bool{
		"contracts/gen/go/x.pb.go": true, "docs/backlog.md": true, "core/app/testdata/x.py": true,
		"api/v1alpha1/zz_generated.deepcopy.go": true, "core/app/launch.go": false, "Makefile": false,
	} {
		if skip(path) != want {
			t.Errorf("skip(%q) = %v, want %v", path, !want, want)
		}
	}
}
