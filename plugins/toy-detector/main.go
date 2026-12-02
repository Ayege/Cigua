// Command toy-detector serves the toy reference Detector plugin.
// Usage: toy-detector [-listen 127.0.0.1:50051]
package main

import (
	"flag"
	"log"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/toy-detector/toy"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:50051", "listen address")
	flag.Parse()
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, toy.Server{})
	healthpb.RegisterHealthServer(s, health.NewServer())
	log.Printf("toy-detector listening on %s", lis.Addr())
	log.Fatal(s.Serve(lis))
}
