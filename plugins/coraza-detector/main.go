// Command coraza-detector serves the OWASP Coraza + CRS Detector plugin.
package main

import (
	"flag"
	"log"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/plugins/coraza-detector/detector"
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
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, srv)
	healthpb.RegisterHealthServer(s, health.NewServer())
	log.Printf("coraza-detector (CRS paranoia %d) listening on %s", *paranoia, lis.Addr())
	log.Fatal(s.Serve(lis))
}
