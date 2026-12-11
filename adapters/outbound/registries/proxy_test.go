package registries

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// connectProxy is an HTTP CONNECT proxy that records what it was asked for
// and tunnels every request to target, whatever host was named.
type connectProxy struct {
	mu        sync.Mutex
	connects  []string
	proxyAuth []string
	srv       *httptest.Server
}

func startConnectProxy(t *testing.T, target string) *connectProxy {
	t.Helper()
	p := &connectProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.connects = append(p.connects, r.Method+" "+r.Host)
		p.proxyAuth = append(p.proxyAuth, r.Header.Get("Proxy-Authorization"))
		p.mu.Unlock()
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		up, err := net.Dial("tcp", target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { _, _ = io.Copy(up, conn); _ = up.Close() }()
		_, _ = io.Copy(conn, up)
		_ = conn.Close()
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *connectProxy) seen() ([]string, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...), append([]string(nil), p.proxyAuth...)
}

// TestProxy: an https fetch goes through HTTPS_PROXY as a CONNECT tunnel,
// TLS is end to end with the registry, the proxy (on a private address,
// configured by the operator) is dialled, and a target the proxy would reach
// is still checked: a redirect to a private address is refused before the
// proxy is asked for it.
func TestProxy(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/model.bin":
			_, _ = w.Write([]byte("WEIGHTS"))
		case "/internal":
			http.Redirect(w, r, "https://internal.example:443/x", http.StatusFound)
		case "/ip":
			http.Redirect(w, r, "https://10.1.1.1/x", http.StatusFound)
		case "/public":
			_, port, _ := net.SplitHostPort(r.Host)
			http.Redirect(w, r, "https://cdn.example.com:"+port+"/model.bin", http.StatusFound)
		}
	}))
	defer origin.Close()
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())
	// example.com is in the test certificate; the proxy tunnels it to origin.
	typed := "https://example.com:" + port

	proxy := startConnectProxy(t, origin.Listener.Addr().String())
	pu, _ := url.Parse(proxy.srv.URL)
	pu.User = url.UserPassword("proxyuser", "proxypass")
	o := testOpts(t)
	o.Proxy = &Proxy{URL: pu}
	o.resolver = fakeResolver{netipMust("10.0.0.5")} // what the client's DNS says for any name
	o.transport = func(tr *http.Transport) {
		tr.TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tr.TLSClientConfig.ServerName = "example.com" // every name the proxy tunnels to origin
	}

	art, err := (&HTTPS{Options: o}).Fetch(context.Background(), typed+"/model.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, art.Path); got["model.bin"] != "WEIGHTS" {
		t.Errorf("tree = %v", got)
	}
	connects, auths := proxy.seen()
	if len(connects) != 1 || connects[0] != "CONNECT example.com:"+port {
		t.Errorf("proxy saw %v, want one CONNECT to the registry", connects)
	}
	if want := "Basic " + "cHJveHl1c2VyOnByb3h5cGFzcw=="; auths[0] != want {
		t.Errorf("Proxy-Authorization = %q, want %q", auths[0], want)
	}

	// A redirect to a name the client resolves to a private address, or to
	// a private address, is refused before the proxy hears of it.
	for _, path := range []string{"/internal", "/ip"} {
		_, err = (&HTTPS{Options: o}).Fetch(context.Background(), typed+path)
		wantErr(t, err, ErrBlockedAddress)
		assertNoSecret(t, err)
	}
	connects, _ = proxy.seen()
	if len(connects) != 3 { // the origin, three times
		t.Errorf("proxy saw %v", connects)
	}
	for _, c := range connects {
		if strings.Contains(c, "internal.example") || strings.Contains(c, "10.1.1.1") {
			t.Errorf("the proxy was asked for a private target: %v", c)
		}
	}
	// A redirect to a public name goes through the proxy.
	pub := o
	pub.resolver = fakeResolver{netipMust("93.184.215.14")}
	if _, err := (&HTTPS{Options: pub}).Fetch(context.Background(), typed+"/public"); err != nil {
		t.Fatalf("redirect to a public host through the proxy: %v", err)
	}
	if connects, _ := proxy.seen(); connects[len(connects)-1] != "CONNECT cdn.example.com:"+port {
		t.Errorf("proxy saw %v", connects)
	}
}

func TestProxyFromEnv(t *testing.T) {
	cases := []struct {
		env      []string
		wantURL  string
		wantNone bool
		wantErr  bool
	}{
		{env: nil, wantNone: true},
		{env: []string{"HTTP_PROXY", "http://only-http:3128"}, wantNone: true}, // http targets are loopback only, never proxied
		{env: []string{"HTTPS_PROXY", "http://proxy.corp:3128"}, wantURL: "http://proxy.corp:3128"},
		{env: []string{"https_proxy", "proxy.corp:8080"}, wantURL: "http://proxy.corp:8080"},
		{env: []string{"HTTPS_PROXY", "https://u:p@proxy.corp"}, wantURL: "https://u:p@proxy.corp"},
		{env: []string{"HTTPS_PROXY", "http://upper:1", "https_proxy", "http://lower:1"}, wantURL: "http://upper:1"},
		{env: []string{"HTTPS_PROXY", "socks5://proxy.corp:1080"}, wantErr: true},
		{env: []string{"HTTPS_PROXY", "ftp://proxy.corp"}, wantErr: true},
		{env: []string{"HTTPS_PROXY", "http://"}, wantErr: true},
		{env: []string{"HTTPS_PROXY", "http://proxy.corp:3128/path?x=1"}, wantErr: true},
	}
	for _, tc := range cases {
		p, err := ProxyFromEnv(env(tc.env...))
		switch {
		case tc.wantErr:
			if err == nil {
				t.Errorf("ProxyFromEnv(%v) accepted: %+v", tc.env, p)
			} else {
				wantErr(t, err, ErrNotConfigured)
				if strings.Contains(err.Error(), "u:p") {
					t.Errorf("error shows proxy credentials: %v", err)
				}
			}
		case tc.wantNone:
			if err != nil || p != nil {
				t.Errorf("ProxyFromEnv(%v) = %+v, %v; want no proxy", tc.env, p, err)
			}
		default:
			if err != nil || p == nil || p.URL.String() != tc.wantURL {
				t.Errorf("ProxyFromEnv(%v) = %+v, %v; want %s", tc.env, p, err, tc.wantURL)
			}
		}
	}

	// NO_PROXY and loopback targets go direct.
	p, err := ProxyFromEnv(env("HTTPS_PROXY", "http://proxy.corp:3128", "NO_PROXY", "internal.corp,.svc.cluster.local"))
	if err != nil {
		t.Fatal(err)
	}
	for target, proxied := range map[string]bool{
		"https://registry.example.com/v2/":         true,
		"https://internal.corp/v2/":                false,
		"https://harbor.ns.svc.cluster.local/v2/":  false,
		"https://localhost:5000/v2/":               false,
		"https://127.0.0.1:5000/v2/":               false,
		"http://127.0.0.1:5000/v2/":                false,
		"https://[::1]/v2/":                        false,
		"https://huggingface.co/api/models/a/b":    true,
		"https://harbor.ns.svc.cluster.local.evil": true,
	} {
		got, err := p.proxyFunc()(mustURL(target))
		if err != nil || (got != nil) != proxied {
			t.Errorf("proxy for %s = %v, %v; want proxied %v", target, got, err, proxied)
		}
	}
	if p, _ := ProxyFromEnv(env("NO_PROXY", "*", "HTTPS_PROXY", "http://proxy.corp:3128")); p != nil {
		if got, _ := p.proxyFunc()(mustURL("https://registry.example.com/")); got != nil {
			t.Errorf("NO_PROXY=* still proxies: %v", got)
		}
	}
}
