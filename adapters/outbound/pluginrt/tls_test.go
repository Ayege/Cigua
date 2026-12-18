package pluginrt

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"

	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
)

// serveTLS starts a Detector plugin serving TLS from files, accepting the
// clients named (any the bundle signs when none).
func serveTLS(t *testing.T, f mtls.Files, clients []string, srv pluginv1.DetectorServer) string {
	t.Helper()
	cfg, err := mtls.PinnedServerTLS(f, clients)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer(grpc.Creds(grpccreds.NewTLS(cfg)))
	pluginv1.RegisterDetectorServer(s, srv)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

// ADR-0046 decision 1: the guard reaches a plugin over mTLS with its own
// certificate and accepts only the identity the plugins file pins for it.
func TestPluginMutualTLSPinsTheIdentity(t *testing.T) {
	pki := credtest.New(t)
	const coraza, guard = "spiffe://test.local/ns/cigua/sa/cigua-coraza", "spiffe://test.local/ns/cigua/sa/cigua-guard"
	pc, pk := pki.SVID(t, "coraza", coraza)
	gc, gk := pki.SVID(t, "guard", guard)
	ic, ik := pki.SVID(t, "impostor", "spiffe://test.local/ns/apps/sa/impostor")
	guardFiles := mtls.Files{Cert: gc, Key: gk, Bundle: pki.Bundle}
	real := serveTLS(t, mtls.Files{Cert: pc, Key: pk, Bundle: pki.Bundle}, []string{guard}, &replier{})
	impostor := serveTLS(t, mtls.Files{Cert: ic, Key: ik, Bundle: pki.Bundle}, nil, &replier{})
	body := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}

	call := func(sp PluginSpec) error {
		sp.Name, sp.Kind = "r", "Detector"
		g, err := NewGRPCDetectors(context.Background(), []PluginSpec{sp})
		if err != nil {
			return err
		}
		defer g.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = g.Detect(ctx, "r", body)
		return err
	}
	if err := call(PluginSpec{Endpoint: real, TLS: true, Identity: []string{coraza}, ClientTLS: guardFiles}); err != nil {
		t.Fatalf("the guard could not reach the plugin it pins: %v", err)
	}
	for name, sp := range map[string]PluginSpec{
		"an endpoint that is not the plugin": {Endpoint: impostor, TLS: true, Identity: []string{coraza}, ClientTLS: guardFiles},
		"a client the plugin does not name": {Endpoint: real, TLS: true, Identity: []string{coraza},
			ClientTLS: mtls.Files{Cert: ic, Key: ik, Bundle: pki.Bundle}},
		"plaintext to a TLS plugin": {Endpoint: real},
	} {
		if err := call(sp); err == nil {
			t.Errorf("%s: the call went through", name)
		}
	}
}

// Plaintext stays for loopback and Unix sockets. Any other endpoint needs
// TLS, or plaintext: true as an explicit development opt-out.
func TestPlaintextOnlyOnLoopback(t *testing.T) {
	for _, ep := range []string{"127.0.0.1:50061", "127.9.9.9:1", "localhost:50061", "[::1]:50061", "unix:///run/plugin.sock", "unix:plugin.sock", "unix-abstract:plugin",
		"passthrough:///127.0.0.1:1", "dns:///localhost:1"} {
		if err := checkTransport(PluginSpec{Name: "p", Endpoint: ep}); err != nil {
			t.Errorf("%s: plaintext refused on a local endpoint: %v", ep, err)
		}
	}
	for _, ep := range []string{"cigua-coraza:50061", "cigua-coraza.cigua.svc:50061", "10.0.0.5:50061", "0.0.0.0:50061", "dns:///cigua-coraza:50061",
		"localhost.evil.example:1", "[::ffff:10.0.0.1]:1"} {
		err := checkTransport(PluginSpec{Name: "p", Endpoint: ep})
		if err == nil || !strings.Contains(err.Error(), "plaintext") {
			t.Errorf("%s: plaintext allowed off loopback (err %v)", ep, err)
		}
		if err := checkTransport(PluginSpec{Name: "p", Endpoint: ep, Plaintext: true}); err != nil {
			t.Errorf("%s: the explicit opt-out was refused: %v", ep, err)
		}
	}
	files := mtls.Files{Cert: "c", Key: "k", Bundle: "b"}
	for name, sp := range map[string]PluginSpec{
		"tls without an identity":    {Endpoint: "cigua-coraza:50061", TLS: true, ClientTLS: files},
		"tls without client files":   {Endpoint: "cigua-coraza:50061", TLS: true, Identity: []string{"spiffe://td/ns/cigua/sa/cigua-coraza"}},
		"tls and plaintext":          {Endpoint: "cigua-coraza:50061", TLS: true, Plaintext: true, Identity: []string{"spiffe://td/x"}, ClientTLS: files},
		"an identity that is anyone": {Endpoint: "cigua-coraza:50061", TLS: true, Identity: []string{"*"}, ClientTLS: files},
		"identity without tls":       {Endpoint: "127.0.0.1:1", Identity: []string{"spiffe://td/x"}},
	} {
		if err := checkTransport(sp); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The plugins file names the caller's certificate once (tls) and each
// plugin's identity; LoadConfig checks the transport of every plugin.
func TestLoadConfigTransport(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "plugins.yaml")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c, err := LoadConfig(write(`
tls: {cert: /svid/tls.crt, key: /svid/tls.key, bundle: /svid/ca.crt}
plugins:
  - {name: coraza-crs, kind: Detector, endpoint: "cigua-coraza:50061", tls: true, identity: ["spiffe://cluster.local/ns/cigua/sa/cigua-coraza"]}
  - {name: local, kind: Detector, endpoint: "127.0.0.1:50051"}
  - {name: dev, kind: Detector, endpoint: "ml:50051", plaintext: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := (mtls.Files{Cert: "/svid/tls.crt", Key: "/svid/tls.key", Bundle: "/svid/ca.crt"}); c.Plugins[0].ClientTLS != want {
		t.Errorf("client TLS = %+v, want %+v", c.Plugins[0].ClientTLS, want)
	}
	for _, bad := range []string{
		"plugins:\n  - {name: coraza-crs, kind: Detector, endpoint: \"cigua-coraza:50061\"}\n",
		"plugins:\n  - {name: coraza-crs, kind: Detector, endpoint: \"cigua-coraza:50061\", tls: true, identity: [\"spiffe://td/ns/cigua/sa/c\"]}\n",
		"tls: {cert: /c, key: /k}\nplugins:\n  - {name: c, kind: Detector, endpoint: \"c:1\", tls: true, identity: [\"spiffe://td/ns/cigua/sa/c\"]}\n",
	} {
		if _, err := LoadConfig(write(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

// Transports (ADR-0074): plaintext beyond loopback clears tls, any
// plaintext clears pinned, and a hostile endpoint that only looks local
// (a name that starts with localhost, a loopback-looking DNS name) is not.
func TestTransports(t *testing.T) {
	pinned := PluginSpec{Name: "a", Endpoint: "coraza:50061", TLS: true, Identity: []string{"spiffe://c/a"}}
	for _, tc := range []struct {
		name        string
		specs       []PluginSpec
		tls, pinned bool
	}{
		{"none", nil, true, true},
		{"mtls", []PluginSpec{pinned}, true, true},
		{"loopback plaintext", []PluginSpec{pinned, {Endpoint: "127.0.0.1:5000"}}, true, false},
		{"unix socket", []PluginSpec{{Endpoint: "unix:/run/p.sock"}}, true, false},
		{"remote plaintext", []PluginSpec{pinned, {Endpoint: "coraza:50061", Plaintext: true}}, false, false},
		{"localhost lookalike", []PluginSpec{{Endpoint: "localhost.evil.example:50061", Plaintext: true}}, false, false},
		{"loopback name lookalike", []PluginSpec{{Endpoint: "127.0.0.1.nip.io:50061", Plaintext: true}}, false, false},
	} {
		tls, pin := Transports(tc.specs)
		if tls != tc.tls || pin != tc.pinned {
			t.Errorf("%s: tls=%v pinned=%v, want %v %v", tc.name, tls, pin, tc.tls, tc.pinned)
		}
	}
}
