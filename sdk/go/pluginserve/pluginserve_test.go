package pluginserve

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

type describer struct {
	pluginv1.UnimplementedDetectorServer
}

func (describer) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "go-plugin"}, nil
}

// A Go plugin serves TLS from the CIGUA_TLS_* files when they are set, and
// the guard reaches it with its pinned identity; without them it serves
// plaintext (ADR-0046 decision 1).
func TestOptionsServeTLSFromFiles(t *testing.T) {
	pki := credtest.New(t)
	const plugin, guard = "spiffe://test.local/ns/cigua/sa/go-plugin", "spiffe://test.local/ns/cigua/sa/cigua-guard"
	pc, pk := pki.SVID(t, "plugin", plugin)
	gc, gk := pki.SVID(t, "guard", guard)
	env := map[string]string{"CIGUA_TLS_CERT": pc, "CIGUA_TLS_KEY": pk, "CIGUA_TLS_BUNDLE": pki.Bundle, "CIGUA_TLS_CLIENTS": guard}
	start := func(env map[string]string) (string, string) {
		opts, mode, err := Options(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s := grpc.NewServer(opts...)
		pluginv1.RegisterDetectorServer(s, describer{})
		go func() { _ = s.Serve(lis) }()
		t.Cleanup(s.Stop)
		return lis.Addr().String(), mode
	}
	name := func(sp pluginrt.PluginSpec) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return pluginrt.DescribeName(ctx, sp)
	}

	addr, mode := start(env)
	if mode != "mTLS" {
		t.Errorf("mode = %q, want mTLS", mode)
	}
	if n, err := name(pluginrt.PluginSpec{Name: "p", Endpoint: addr, TLS: true, Identity: []string{plugin},
		ClientTLS: mtls.Files{Cert: gc, Key: gk, Bundle: pki.Bundle}}); err != nil || n != "go-plugin" {
		t.Fatalf("the guard could not reach the TLS plugin: %q %v", n, err)
	}
	if _, err := name(pluginrt.PluginSpec{Name: "p", Endpoint: addr}); err == nil {
		t.Fatal("a plaintext call reached the TLS plugin")
	}

	addr, mode = start(nil)
	if mode != "plaintext" {
		t.Errorf("mode = %q, want plaintext", mode)
	}
	if n, err := name(pluginrt.PluginSpec{Name: "p", Endpoint: addr}); err != nil || n != "go-plugin" {
		t.Fatalf("plaintext on loopback: %q %v", n, err)
	}

	if _, _, err := Options(func(k string) string { return map[string]string{"CIGUA_TLS_CERT": pc}[k] }); err == nil {
		t.Fatal("a certificate without its key and bundle was accepted")
	}
}
