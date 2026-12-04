package registries

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/ports"
)

const secretToken = "s3cr3t-token-value"

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// logBuf collects Options.Log lines.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.WriteString(strings.TrimSpace(format))
	for _, a := range args {
		l.b.WriteString(" ")
		if s, ok := a.(string); ok {
			l.b.WriteString(s)
		}
	}
	l.b.WriteString("\n")
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// testOpts returns options with small limits and a private temp parent.
func testOpts(t *testing.T) Options {
	t.Helper()
	return Options{
		TempDir: t.TempDir(),
		Limits: Limits{MaxTotalBytes: 4096, MaxFileBytes: 2048, MaxFiles: 8, MaxAPIBytes: 16 << 10,
			MaxRedirects: 3, RequestTimeout: 2 * time.Second, TotalTimeout: 10 * time.Second},
	}
}

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

// assertClean fails when a failed fetch left anything in the temp parent.
func assertClean(t *testing.T, o Options) {
	t.Helper()
	entries, err := os.ReadDir(o.TempDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("failed fetch left %d entries in the temp directory", len(entries))
	}
}

// assertNoSecret fails when err or the log mentions a token or a query.
func assertNoSecret(t *testing.T, err error, extra ...string) {
	t.Helper()
	texts := extra
	if err != nil {
		texts = append(texts, err.Error())
	}
	for _, s := range texts {
		for _, bad := range []string{secretToken, "sig=", "?", "Bearer "} {
			if strings.Contains(s, bad) {
				t.Errorf("message leaks %q: %s", bad, s)
			}
		}
	}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

// readTree returns relative path -> content and checks the modes.
func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if info.Mode().Perm() != 0o700 {
				t.Errorf("directory %s has mode %v, want 0700", p, info.Mode().Perm())
			}
			return nil
		}
		if info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
			t.Errorf("file %s has mode %v, want regular 0600", p, info.Mode())
		}
		b, rerr := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return rerr
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fakeResolver answers every lookup with the same addresses.
type fakeResolver []netip.Addr

func (f fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f, nil
}

// statusServer answers every request with one status.
func statusServer(t *testing.T, code int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", mimeJSON)
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"error":"token ` + secretToken + ` is wrong"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

var statusCases = []struct {
	code int
	want error
}{
	{http.StatusUnauthorized, ErrUnauthorized},
	{http.StatusForbidden, ErrForbidden},
	{http.StatusNotFound, ErrNotFound},
	{http.StatusTooManyRequests, ErrRateLimited},
	{http.StatusInternalServerError, ErrUpstream},
	{http.StatusBadGateway, ErrUpstream},
}

func netipMust(s string) netip.Addr { return netip.MustParseAddr(s) }

func portsArtifact(path string) ports.Artifact { return ports.Artifact{Path: path} }

func readDirCount(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	return len(entries), err
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
