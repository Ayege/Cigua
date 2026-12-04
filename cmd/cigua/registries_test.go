package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
)

const testHFCommit = "0123456789abcdef0123456789abcdef01234567"

// fakeHub serves one repository, acme/model, with one LFS file.
func fakeHub(t *testing.T, body string) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/models/acme/model/revision/"):
			_, _ = w.Write([]byte(`{"sha":"` + testHFCommit + `","siblings":[{"rfilename":"model.bin","size":` +
				`3,"lfs":{"sha256":"` + hex.EncodeToString(sum[:]) + `","size":3}}]}`))
		case r.URL.Path == "/acme/model/resolve/"+testHFCommit+"/model.bin":
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestResolveArtifact(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("DOCKER_CONFIG", tmp)
	ctx := context.Background()

	// A local path is returned as it is; a missing one is an error.
	art, release, err := resolveArtifact(ctx, tmp)
	if err != nil || art.Path != tmp || art.Digest != "" {
		t.Fatalf("local path: %+v %v", art, err)
	}
	release()
	if _, err := os.Stat(tmp); err != nil {
		t.Fatal("release removed a local path")
	}
	if _, _, err := resolveArtifact(ctx, filepath.Join(tmp, "missing")); err == nil {
		t.Error("a missing local path was accepted")
	}

	// A registry reference is fetched, pinned and removed on release.
	t.Setenv(envHFEndpoint, fakeHub(t, "abc").URL)
	art, release, err = resolveArtifact(ctx, "hf://acme/model")
	if err != nil {
		t.Fatal(err)
	}
	if art.Ref != "hf://acme/model@"+testHFCommit || !strings.HasPrefix(art.Digest, "sha256:") {
		t.Errorf("artifact = %+v", art)
	}
	if b, err := os.ReadFile(filepath.Join(art.Path, "model.bin")); err != nil || string(b) != "abc" {
		t.Errorf("model.bin = %q, %v", b, err)
	}
	release()
	if _, err := os.Stat(art.Path); !os.IsNotExist(err) {
		t.Errorf("release left the fetched directory: %v", err)
	}

	// A registry without configuration and a bad limit are clear errors.
	if _, _, err := resolveArtifact(ctx, "mlflow://model/1"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("unconfigured MLflow: %v", err)
	}
	t.Setenv(envFetchMaxBytes, "2")
	if _, _, err := resolveArtifact(ctx, "hf://acme/model"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("over the byte limit: %v", err)
	}
	for name, bad := range map[string]string{envFetchMaxBytes: "lots", envFetchMaxFiles: "-1", envFetchTimeout: "soon", envFetchPrivate: "maybe"} {
		getenv := func(k string) string {
			if k == name {
				return bad
			}
			return ""
		}
		if _, err := registryConfig(getenv); err == nil {
			t.Errorf("%s=%q was accepted", name, bad)
		}
	}
}

// `cigua scan` accepts a registry reference where it accepts a path.
func TestScanAcceptsRegistryReference(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("DOCKER_CONFIG", tmp)
	t.Setenv(envHFEndpoint, fakeHub(t, "abc").URL)
	plugins := filepath.Join(tmp, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	// No scanner is configured, so the gate fails closed; --no-fail shows that
	// the reference was fetched and reached the scan use case.
	if code := newApp().Run(context.Background(), env, []string{"scan", "hf://acme/model", "--plugins", plugins, "--no-fail"}); code != 0 {
		t.Fatalf("scan of a registry reference: exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "failed on hf://acme/model") {
		t.Errorf("the gate reason does not name the reference: %s", out.String())
	}
	if code := newApp().Run(context.Background(), env, []string{"scan", "hf://acme/other", "--plugins", plugins}); code != 2 {
		t.Fatalf("scan of a missing repository: exit %d, want 2\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "404") {
		t.Errorf("the fetch error is not reported: %s", out.String())
	}
	entries, _ := filepath.Glob(filepath.Join(tmp, "cigua-fetch-*"))
	if len(entries) != 0 {
		t.Errorf("fetched directories were not removed: %v", entries)
	}
}
