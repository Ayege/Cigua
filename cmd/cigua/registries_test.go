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

// fakeHub serves one repository, acme/model, by author acme, not gated, with
// one LFS file (model.bin, which a pickle loader reads).
func fakeHub(t *testing.T, body string) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/models/acme/model/revision/"):
			_, _ = w.Write([]byte(`{"sha":"` + testHFCommit + `","author":"acme","gated":false,"siblings":[{"rfilename":"model.bin","size":` +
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
	for name, bad := range map[string]string{envFetchMaxBytes: "lots", envFetchMaxFiles: "-1", envFetchTimeout: "soon", envFetchPrivate: "maybe", "HTTPS_PROXY": "socks5://proxy:1080"} {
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
	// HTTPS_PROXY and NO_PROXY reach every fetcher.
	cfg, err := registryConfig(func(k string) string {
		return map[string]string{"HTTPS_PROXY": "http://proxy.corp:3128", "NO_PROXY": "internal.corp"}[k]
	})
	if err != nil || cfg.Proxy == nil || cfg.Proxy.URL.Host != "proxy.corp:3128" || cfg.Proxy.NoProxy != "internal.corp" {
		t.Errorf("proxy config = %+v, %v", cfg.Proxy, err)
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

// A finding in a fetched model names the reference, not the temporary copy
// (B133): in the findings, in the gate reasons and in a scan attestation.
func TestFetchedFindingsNameTheReference(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("DOCKER_CONFIG", tmp)
	t.Setenv(envHFEndpoint, fakeHub(t, "abc").URL)
	scanner := filepath.Join(tmp, "scanner.sh")
	script := "#!/bin/sh\necho \"{\\\"detection_id\\\":\\\"CG-SC-001\\\",\\\"message\\\":\\\"os.system\\\",\\\"location\\\":\\\"$CIGUA_TARGET/model.bin\\\",\\\"severity\\\":\\\"critical\\\"}\"\n"
	if err := os.WriteFile(scanner, []byte(script), 0o700); err != nil { // #nosec G306 -- test scanner must be executable
		t.Fatal(err)
	}
	plugins := filepath.Join(tmp, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: fake, kind: Scanner, command: [\""+scanner+"\"]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := "hf://acme/model@" + testHFCommit + "/model.bin"
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	if code := newApp().Run(context.Background(), env, []string{"scan", "hf://acme/model", "--plugins", plugins, "--format", "json"}); code != 1 {
		t.Fatalf("scan: exit %d, want 1 (a critical finding)\n%s", code, out.String())
	}
	if strings.Count(out.String(), want) < 2 || strings.Contains(out.String(), "cigua-fetch-") {
		t.Errorf("the finding and the gate reason must name %s, not the temporary copy:\n%s", want, out.String())
	}
	pred := filepath.Join(tmp, "pred.json")
	if code := newApp().Run(context.Background(), env, []string{"attest", "scan", "hf://acme/model", "--plugins", plugins, "--predicate-only", pred}); code != 0 {
		t.Fatalf("attest scan: exit %d\n%s", code, out.String())
	}
	b, err := os.ReadFile(pred) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), want) || strings.Contains(string(b), "cigua-fetch-") {
		t.Errorf("the attested reasons must name %s, not the temporary copy:\n%s", want, b)
	}
}
