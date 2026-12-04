package registries

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlockedIP(t *testing.T) {
	for addr, blocked := range map[string]bool{
		"169.254.169.254":        true, // cloud metadata
		"127.0.0.1":              true,
		"10.1.2.3":               true,
		"172.16.0.1":             true,
		"192.168.1.1":            true,
		"100.100.100.200":        true, // CGNAT range metadata
		"0.0.0.0":                true,
		"224.0.0.1":              true,
		"::1":                    true,
		"fe80::1":                true,
		"fd00:ec2::254":          true,
		"::ffff:127.0.0.1":       true, // IPv4-mapped loopback
		"::ffff:169.254.169.254": true,
		"64:ff9b::a00:1":         true, // NAT64 of 10.0.0.1
		"8.8.8.8":                false,
		"2606:4700:4700::1111":   false,
	} {
		if got := blockedIP(netip.MustParseAddr(addr)); got != blocked {
			t.Errorf("blockedIP(%s) = %v, want %v", addr, got, blocked)
		}
	}
	if !blockedIP(netip.Addr{}) {
		t.Error("the zero address must be blocked")
	}
}

func TestGuardDialer(t *testing.T) {
	ctx := context.Background()
	pub, priv := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.7")
	g := &guardDialer{trusted: map[string]bool{}, dialer: &net.Dialer{}}

	// DNS rebinding shape: one public and one private answer. Refused.
	g.resolver = fakeResolver{pub, priv}
	_, err := g.DialContext(ctx, "tcp", "rebind.example:443")
	wantErr(t, err, ErrBlockedAddress)

	// A name with no address is refused, not dialled.
	g.resolver = fakeResolver{}
	_, err = g.DialContext(ctx, "tcp", "empty.example:443")
	wantErr(t, err, ErrBlockedAddress)

	for _, addr := range []string{"169.254.169.254:80", "[::1]:443", "127.0.0.1:1", "[::ffff:10.0.0.1]:443"} {
		_, err := g.DialContext(ctx, "tcp", addr)
		wantErr(t, err, ErrBlockedAddress)
	}

	// A trusted (operator-configured) loopback host is dialled.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	g.trusted[ln.Addr().String()] = true
	c, err := g.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("trusted host refused: %v", err)
	}
	_ = c.Close()
}

func TestCheckScheme(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://example.com/x":       true,
		"http://127.0.0.1:8080/x":     true,
		"http://localhost/x":          true,
		"http://[::1]:5000/x":         true,
		"http://example.com/x":        false,
		"http://169.254.169.254/x":    false,
		"http://127.0.0.1.nip.io/x":   false,
		"ftp://example.com/x":         false,
		"file:///etc/passwd":          false,
		"https://user:pw@example.com": false,
		"https:///nohost":             false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := checkScheme(u) == nil; got != ok {
			t.Errorf("checkScheme(%s) ok = %v, want %v", raw, got, ok)
		}
	}
}

func TestSafeRelPath(t *testing.T) {
	good := []string{"model.safetensors", "a/b/c.bin", "onnx/model.onnx", ".gitattributes", "weights-00001-of-00002.bin", "naïve.txt"}
	bad := []string{"", "/etc/passwd", "../x", "a/../../x", "a/./b", "a//b", "a/", "..", ".", `a\b`, `..\x`, "a\x00b", "a\nb",
		"C:/x", "a:b", "a/\x7f", strings.Repeat("a", 2000), strings.Repeat("a/", 40) + "x", "\xff\xfe"}
	for _, p := range good {
		if _, err := safeRelPath(p); err != nil {
			t.Errorf("safeRelPath(%q) = %v, want ok", p, err)
		}
	}
	for _, p := range bad {
		_, err := safeRelPath(p)
		if err == nil {
			t.Errorf("safeRelPath(%q) accepted", p)
			continue
		}
		wantErr(t, err, ErrUnsafePath)
	}
}

// A symbolic link inside the destination must not let a write leave it.
func TestDestRefusesSymlinkEscape(t *testing.T) {
	o := testOpts(t)
	outside := t.TempDir()
	d, err := newDest(o.Limits.withDefaults(), o.TempDir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.discard()
	if err := os.Symlink(outside, filepath.Join(d.dir, "link")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if err := d.write("link/evil", strings.NewReader("x"), -1, ""); err == nil {
		t.Error("write through a symlink was accepted")
	}
	if err := os.Symlink(filepath.Join(outside, "target"), filepath.Join(d.dir, "file")); err != nil {
		t.Fatal(err)
	}
	if err := d.write("file", strings.NewReader("x"), -1, ""); err == nil {
		t.Error("write onto a symlink was accepted")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("a file was written outside the destination: %v", entries)
	}
}

func TestDestLimitsAndDuplicates(t *testing.T) {
	o := testOpts(t)
	lim := Limits{MaxTotalBytes: 10, MaxFileBytes: 6, MaxFiles: 2}.withDefaults()
	d, err := newDest(lim, o.TempDir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.discard()
	wantErr(t, d.write("big", strings.NewReader("1234567"), -1, ""), ErrLimit)       // over the file limit
	wantErr(t, d.write("lie", strings.NewReader("12345"), 3, ""), ErrDigestMismatch) // longer than announced
	wantErr(t, d.write("short", strings.NewReader("12"), 3, ""), ErrDigestMismatch)  // shorter than announced
	if err := d.write("a", strings.NewReader("123456"), 6, sha("123456")); err != nil {
		t.Fatal(err)
	}
	wantErr(t, d.write("a", strings.NewReader("x"), -1, ""), ErrUnsafePath) // duplicate
	wantErr(t, d.write("b", strings.NewReader("12345"), -1, ""), ErrLimit)  // total limit: 4 bytes left
	wantErr(t, d.write("b", strings.NewReader("1"), -1, sha("2")), ErrDigestMismatch)
	if err := d.write("b", strings.NewReader("1234"), -1, ""); err != nil {
		t.Fatal(err)
	}
	wantErr(t, d.write("c", strings.NewReader(""), -1, ""), ErrLimit) // file count
	got := readTree(t, d.dir)
	if len(got) != 2 || got["a"] != "123456" || got["b"] != "1234" {
		t.Errorf("tree = %v; rejected files must be removed", got)
	}
}

// The client drops credentials when a redirect changes host, refuses
// redirects to plain http and to private addresses, and bounds the chain.
func TestRedirectRules(t *testing.T) {
	var cdnAuth, cdnCookie string
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnAuth, cdnCookie = r.Header.Get(hdrAuth), r.Header.Get("Cookie")
		_, _ = w.Write([]byte("ok"))
	}))
	defer cdn.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cdn":
			http.Redirect(w, r, cdn.URL+"/blob?sig="+secretToken, http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = w.Write([]byte(r.Header.Get(hdrAuth)))
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/http":
			http.Redirect(w, r, "http://example.com/x", http.StatusFound)
		case "/metadata":
			http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		}
	}))
	defer origin.Close()
	base, _ := url.Parse(origin.URL)
	get := func(o Options, path string) (string, error) {
		c := newClient(o, base)
		defer c.close()
		u, _ := url.Parse(origin.URL + path)
		resp, err := c.get(context.Background(), u, bearer+secretToken, http.Header{"Cookie": {"c=1"}})
		if err != nil {
			return "", err
		}
		defer drainClose(resp.Body)
		b, _ := readBounded(resp.Body, 1024)
		return string(b), statusErr(resp)
	}
	o := testOpts(t)

	// Same host: the credential stays.
	if body, err := get(o, "/same"); err != nil || body != bearer+secretToken {
		t.Fatalf("same-host redirect: body %q err %v", body, err)
	}
	// Another host on a private address: refused by default.
	_, err := get(o, "/cdn")
	wantErr(t, err, ErrBlockedAddress)
	assertNoSecret(t, err)
	// Allowed explicitly: followed, without the credential.
	allow := o
	allow.AllowPrivateNetworks = true
	cdnAuth, cdnCookie = "unset", "unset"
	if body, err := get(allow, "/cdn"); err != nil || body != "ok" {
		t.Fatalf("cross-host redirect: body %q err %v", body, err)
	}
	if cdnAuth != "" || cdnCookie != "" {
		t.Errorf("credentials followed the redirect to another host: Authorization %q Cookie %q", cdnAuth, cdnCookie)
	}
	for path, want := range map[string]error{"/loop": ErrRedirect, "/http": ErrRedirect, "/file": ErrRedirect, "/metadata": ErrBlockedAddress} {
		_, err := get(o, path)
		wantErr(t, err, want)
		assertNoSecret(t, err)
	}
}

func TestErrorsCarryNoQueryString(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	o := testOpts(t)
	h := &HTTPS{Options: o}
	_, err := h.Fetch(context.Background(), addr+"/model.bin?sig="+secretToken)
	wantErr(t, err, ErrNotFound)
	assertNoSecret(t, err)
	srv.Close() // now the connection is refused: a transport error
	_, err = h.Fetch(context.Background(), addr+"/model.bin?sig="+secretToken)
	if err == nil {
		t.Fatal("expected a connection error")
	}
	assertNoSecret(t, err)
	assertClean(t, o)
}
