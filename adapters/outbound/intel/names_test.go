package intel

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func npmTarball(t *testing.T, names []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	body, _ := json.Marshal(names)
	for _, f := range []struct {
		name string
		body []byte
	}{{"package/package.json", []byte(`{"name":"all-the-package-names"}`)}, {"package/names.json", body}} {
		_ = tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(f.body)
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func registry(t *testing.T, pypi []string, npm []string, tamper bool) *httptest.Server {
	t.Helper()
	tgz := npmTarball(t, npm)
	sum := sha512.Sum512(tgz)
	if tamper {
		sum[0] ^= 0xff
	}
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/simple/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept"), "application/vnd.pypi.simple.v1+json") {
			http.Error(w, "want PEP 691 JSON", http.StatusNotAcceptable)
			return
		}
		var ps []map[string]any
		for _, n := range pypi {
			ps = append(ps, map[string]any{"name": n, "_last-serial": 1})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"api-version": "1.1"}, "projects": ps})
	})
	mux.HandleFunc("/all-the-package-names/latest", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "2.0.0", "dist": map[string]any{
			"tarball": srv.URL + "/names.tgz", "integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:])}})
	})
	mux.HandleFunc("/names.tgz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tgz) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func many(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%05d", prefix, i)
	}
	return out
}

func sources(srv *httptest.Server, min int) []NameSource {
	return []NameSource{
		{Ecosystem: "PyPI", URL: srv.URL + "/simple/", Format: "pypi-simple", MinNames: min},
		{Ecosystem: "npm", URL: srv.URL + "/all-the-package-names/latest", Format: "npm-all-names", MinNames: min},
	}
}

func TestNameSyncAndLookup(t *testing.T) {
	dir := t.TempDir()
	pypi := append(many("pkg-", 50), "Requests", "zope.interface", "Flask_Login")
	npm := append(many("mod-", 50), "react", "@types/node")
	srv := registry(t, pypi, npm, false)
	res, err := (&NameSyncer{Dir: dir}).Sync(context.Background(), sources(srv, 10))
	if err != nil || len(res) != 2 || res[0].Names != 53 || res[1].Names != 52 {
		t.Fatalf("sync: %+v %v", res, err)
	}
	x := &NameIndex{Dir: dir}
	// The first Lookup starts the load in the background and returns. Whether
	// that load has finished when Lookup reads the index depends on the
	// scheduler (on a GitHub runner under -race it often has), so its answer
	// is not asserted; the call runs beside the load for the race detector.
	x.Lookup("PyPI", "requests")
	if err := x.Load(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		eco, name       string
		exists, covered bool
	}{
		{"PyPI", "requests", true, true},
		{"PyPI", "REQUESTS", true, true},
		{"PyPI", "zope-interface", true, true}, // PEP 503: "." "_" "-" alike
		{"PyPI", "flask-login", true, true},
		{"PyPI", "fastapi-llm-autotools-pro", false, true},
		{"npm", "react", true, true},
		{"npm", "@types/node", true, true},
		{"npm", "react-ghost-hooks", false, true},
		{"crates.io", "serde", false, false},
	} {
		if e, cov := x.Lookup(c.eco, c.name); e != c.exists || cov != c.covered {
			t.Errorf("Lookup(%s, %s) = %v,%v want %v,%v", c.eco, c.name, e, cov, c.exists, c.covered)
		}
	}
}

func TestNameSyncRefusesBadSnapshots(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	full := registry(t, many("pkg-", 100), many("mod-", 100), false)
	if _, err := (&NameSyncer{Dir: dir}).Sync(ctx, sources(full, 10)); err != nil {
		t.Fatal(err)
	}
	// Truncated download: below the floor.
	if _, err := (&NameSyncer{Dir: dir}).Sync(ctx, sources(registry(t, many("pkg-", 5), many("mod-", 5), false), 10)); err == nil {
		t.Fatal("a snapshot below the floor must be refused")
	}
	// Shrunk by more than 20 %.
	if _, err := (&NameSyncer{Dir: dir}).Sync(ctx, sources(registry(t, many("pkg-", 60), many("mod-", 60), false), 10)); err == nil ||
		!strings.Contains(err.Error(), "down from 100") {
		t.Fatalf("a shrunk snapshot must be refused: %v", err)
	}
	// Tampered npm tarball.
	_, err := (&NameSyncer{Dir: dir}).Sync(ctx, sources(registry(t, many("pkg-", 100), many("mod-", 100), true), 10)[1:])
	if err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("a tarball that fails its integrity check must be refused: %v", err)
	}
	// The previous snapshots survived every refusal.
	x := &NameIndex{Dir: dir}
	_ = x.Load()
	if e, cov := x.Lookup("PyPI", "pkg-00099"); !e || !cov {
		t.Fatal("previous PyPI snapshot lost")
	}
	if e, cov := x.Lookup("npm", "mod-00099"); !e || !cov {
		t.Fatal("previous npm snapshot lost")
	}
}

func TestNameSyncLinesFileAndReload(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(t.TempDir(), "crates.txt")
	_ = os.WriteFile(list, []byte("# crates mirror\nserde\ntokio\n\nserde\nbad name\n"), 0o600)
	src := []NameSource{{Ecosystem: "crates.io", URL: list, Format: "lines", MinNames: 2}}
	if r, err := (&NameSyncer{Dir: dir}).Sync(context.Background(), src); err != nil || r[0].Names != 2 {
		t.Fatalf("lines: %+v %v", r, err)
	}
	x := &NameIndex{Dir: dir, Refresh: time.Millisecond}
	_ = x.Load()
	if e, _ := x.Lookup("crates.io", "tokio"); !e {
		t.Fatal("tokio missing")
	}
	_ = os.WriteFile(list, []byte("serde\ntokio\naxum\n"), 0o600)
	time.Sleep(10 * time.Millisecond) // a new mtime
	if _, err := (&NameSyncer{Dir: dir}).Sync(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if e, _ := x.Lookup("crates.io", "axum"); e {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("changed snapshot was not reloaded in the background")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestReadSnapshotRejectsUnsorted(t *testing.T) {
	dir := t.TempDir()
	if err := writeSnapshot(dir, "PyPI", []string{"b", "a"}, NameMeta{Ecosystem: "PyPI", Names: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := readSnapshot(snapshotPath(dir, "PyPI")); err == nil {
		t.Fatal("unsorted snapshot must be rejected")
	}
	if safeEco("../../etc") != ".._.._etc" {
		t.Fatal("ecosystem names must not escape the directory")
	}
}
