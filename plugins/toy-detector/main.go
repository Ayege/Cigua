// Command toy-detector serves the toy reference Detector plugin.
// Usage: toy-detector [-listen 127.0.0.1:50051]
package main

import (
	"flag"
	"log"
	"net"
	"os"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/toy-detector/toy"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:50051", "listen address")
	d := pluginserve.DrainFlags(flag.CommandLine)
	flag.Parse()
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	opts, mode, err := pluginserve.Options(os.Getenv) // TLS from CIGUA_TLS_* (ADR-0046)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer(opts...)
	pluginv1.RegisterDetectorServer(s, toy.Server{})
	log.Printf("toy-detector listening on %s (%s)", lis.Addr(), mode)
	if err := d.Run("toy-detector", s, lis); err != nil {
		log.Fatal(err)
	}
}
