// Command coraza-detector serves the OWASP Coraza + CRS Detector plugin.
package main

import (
	"flag"
	"log"
	"net"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/coraza-detector/detector"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:50061", "listen address")
	paranoia := flag.Int("paranoia", 1, "CRS paranoia level 1-4")
	flag.Parse()
	srv, err := detector.New(*paranoia)
	if err != nil {
		log.Fatal(err)
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	opts, mode, err := pluginserve.Options(os.Getenv) // TLS from CIGUA_TLS_* (ADR-0046)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer(opts...)
	pluginv1.RegisterDetectorServer(s, srv)
	healthpb.RegisterHealthServer(s, health.NewServer())
	log.Printf("coraza-detector (CRS paranoia %d) listening on %s (%s)", *paranoia, lis.Addr(), mode)
	log.Fatal(s.Serve(lis))
}
