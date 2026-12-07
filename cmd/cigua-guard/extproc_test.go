package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/ayege/cigua/adapters/inbound/extproc"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
)

const gatewayID = "spiffe://acme.dev/ns/envoy-gateway-system/sa/envoy"

// ADR-0042 decision 2: how ext_proc is served. With a gateway id: mTLS,
// and only the gateway is trusted. Without: plaintext on loopback or a Unix
// socket (local mode), or, beyond loopback, only when the operator says so,
// and then no peer is trusted.
func TestExtprocListener(t *testing.T) {
	pki := credtest.New(t)
	cert, key := pki.SVID(t, "guard", "spiffe://acme.dev/ns/cigua-system/sa/cigua-guard")
	files := credentials.TLSFiles{Cert: cert, Key: key, Bundle: pki.Bundle}
	sock := filepath.Join(t.TempDir(), "extproc.sock")
	cases := []struct {
		name    string
		o       extprocOptions
		tls     bool
		trust   extproc.PeerTrust
		wantErr string
	}{
		{"mTLS with the gateway id", extprocOptions{Addr: "127.0.0.1:0", GatewayIDs: []string{gatewayID}, TLS: files}, true, extproc.PeerTrust{GatewayIDs: []string{gatewayID}}, ""},
		{"mTLS with a namespace glob", extprocOptions{Addr: ":0", GatewayIDs: []string{"spiffe://acme.dev/ns/envoy-gateway-system/*"}, TLS: files}, true,
			extproc.PeerTrust{GatewayIDs: []string{"spiffe://acme.dev/ns/envoy-gateway-system/*"}}, ""},
		{"gateway id without the guard's certificate", extprocOptions{Addr: ":0", GatewayIDs: []string{gatewayID}}, false, extproc.PeerTrust{}, "-svid-cert"},
		{"gateway id that is not a SPIFFE id", extprocOptions{Addr: ":0", GatewayIDs: []string{"https://gw"}, TLS: files}, false, extproc.PeerTrust{}, "gateway id"},
		{"gateway id * trusts every workload", extprocOptions{Addr: ":0", GatewayIDs: []string{"*"}, TLS: files}, false, extproc.PeerTrust{}, "gateway id"},
		{"gateway id spiffe://* trusts every workload", extprocOptions{Addr: ":0", GatewayIDs: []string{"spiffe://*"}, TLS: files}, false, extproc.PeerTrust{}, "gateway id"},
		{"gateway id for a whole trust domain", extprocOptions{Addr: ":0", GatewayIDs: []string{"spiffe://acme.dev/*"}, TLS: files}, false, extproc.PeerTrust{}, "gateway id"},
		{"missing certificate files", extprocOptions{Addr: ":0", GatewayIDs: []string{gatewayID}, TLS: credentials.TLSFiles{Cert: "/nonexistent", Key: key, Bundle: pki.Bundle}}, false, extproc.PeerTrust{}, "SVID"},
		{"gateway id and plaintext conflict", extprocOptions{Addr: ":0", GatewayIDs: []string{gatewayID}, TLS: files, InsecurePlaintext: true}, false, extproc.PeerTrust{}, "insecure"},
		{"plaintext on IPv4 loopback", extprocOptions{Addr: "127.0.0.1:0"}, false, extproc.PeerTrust{Local: true}, ""},
		{"plaintext on localhost", extprocOptions{Addr: "localhost:0"}, false, extproc.PeerTrust{Local: true}, ""},
		{"plaintext on IPv6 loopback", extprocOptions{Addr: "[::1]:0"}, false, extproc.PeerTrust{Local: true}, ""},
		{"plaintext on a Unix socket", extprocOptions{Addr: "unix:" + sock}, false, extproc.PeerTrust{Local: true}, ""},
		{"plaintext on every interface is refused", extprocOptions{Addr: ":0"}, false, extproc.PeerTrust{}, "mTLS"},
		{"plaintext on 0.0.0.0 is refused", extprocOptions{Addr: "0.0.0.0:0"}, false, extproc.PeerTrust{}, "mTLS"},
		{"insecure plaintext trusts no peer", extprocOptions{Addr: ":0", InsecurePlaintext: true}, false, extproc.PeerTrust{}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lis, opts, trust, err := extprocListener(c.o)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err %v, want one naming %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lis.Close() }()
			if (len(opts) > 0) != c.tls || trust.Local != c.trust.Local || strings.Join(trust.GatewayIDs, ",") != strings.Join(c.trust.GatewayIDs, ",") {
				t.Fatalf("tls %v trust %+v, want tls %v trust %+v", len(opts) > 0, trust, c.tls, c.trust)
			}
		})
	}
}

// peerProbe is an ext_proc server that reports whether each stream's peer
// is the gateway.
type peerProbe struct {
	extprocv3.UnimplementedExternalProcessorServer
	trust extproc.PeerTrust
	seen  chan bool
}

func (p *peerProbe) Process(s extprocv3.ExternalProcessor_ProcessServer) error {
	p.seen <- p.trust.Gateway(s.Context())
	_, err := s.Recv()
	if err == io.EOF {
		return nil
	}
	return err
}

// ADR-0042 decision 2 on a real connection: only the gateway's certificate
// completes the handshake and is trusted; another workload's certificate
// from the same trust domain, a plaintext client and a certificate from
// another CA are refused. A rotated serving certificate is used for the
// next handshake without a restart.
func TestExtprocMutualTLS(t *testing.T) {
	pki := credtest.New(t)
	gc, gk := pki.SVID(t, "guard", "spiffe://acme.dev/ns/cigua-system/sa/cigua-guard")
	lis, opts, trust, err := extprocListener(extprocOptions{Addr: "127.0.0.1:0", GatewayIDs: []string{gatewayID}, TLS: credentials.TLSFiles{Cert: gc, Key: gk, Bundle: pki.Bundle}})
	if err != nil {
		t.Fatal(err)
	}
	probe := &peerProbe{trust: trust, seen: make(chan bool, 4)}
	gs := grpc.NewServer(opts...)
	extprocv3.RegisterExternalProcessorServer(gs, probe)
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	// open dials with creds and opens one stream; it reports the server's
	// verdict on the peer, or the dial or stream error.
	open := func(creds grpc.DialOption) (bool, error) {
		conn, err := grpc.NewClient(lis.Addr().String(), creds)
		if err != nil {
			return false, err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
		if err == nil {
			err = st.Send(&extprocv3.ProcessingRequest{})
		}
		if err != nil {
			return false, err
		}
		select {
		case ok := <-probe.seen:
			_ = st.CloseSend()
			return ok, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	client := func(p *credtest.PKI, name, id string, served chan<- *x509.Certificate) grpc.DialOption {
		c, k := p.SVID(t, name, id)
		cfg, err := credentials.ClientTLS(credentials.TLSFiles{Cert: c, Key: k, Bundle: p.Bundle}, []string{"spiffe://acme.dev/ns/cigua-system/sa/cigua-guard"})
		if err != nil {
			t.Fatal(err)
		}
		if served != nil {
			verify := cfg.VerifyConnection
			cfg.VerifyConnection = func(cs tls.ConnectionState) error {
				served <- cs.PeerCertificates[0]
				return verify(cs)
			}
		}
		return grpc.WithTransportCredentials(grpccreds.NewTLS(cfg))
	}

	served := make(chan *x509.Certificate, 2)
	if ok, err := open(client(pki, "gateway", gatewayID, served)); err != nil || !ok {
		t.Fatalf("gateway: trusted %v, err %v", ok, err)
	}
	first := <-served
	if _, err := open(client(pki, "agent", "spiffe://acme.dev/ns/apps/sa/agent", nil)); err == nil {
		t.Fatal("another workload's certificate opened a stream")
	}
	if _, err := open(grpc.WithTransportCredentials(insecure.NewCredentials())); err == nil {
		t.Fatal("a plaintext client opened a stream")
	}
	if _, err := open(client(credtest.New(t), "gateway", gatewayID, nil)); err == nil {
		t.Fatal("a certificate from another CA opened a stream")
	}
	pki.SVID(t, "guard", "spiffe://acme.dev/ns/cigua-system/sa/cigua-guard") // rotation: same files, new certificate
	if ok, err := open(client(pki, "gateway", gatewayID, served)); err != nil || !ok {
		t.Fatalf("gateway after rotation: trusted %v, err %v", ok, err)
	}
	if second := <-served; second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("the rotated serving certificate was not used")
	}
}
