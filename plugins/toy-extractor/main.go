// Command toy-extractor serves the reference Extractor plugin (ADR-0014).
// Usage: toy-extractor [-listen 127.0.0.1:50071]
package main

import (
	"flag"
	"log"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/plugins/toy-extractor/toy"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:50071", "listen address")
	flag.Parse()
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer(grpc.MaxRecvMsgSize(16 << 20))
	pluginv1.RegisterExtractorServer(s, toy.Server{})
	healthpb.RegisterHealthServer(s, health.NewServer())
	log.Printf("toy-extractor listening on %s", lis.Addr())
	log.Fatal(s.Serve(lis))
}
