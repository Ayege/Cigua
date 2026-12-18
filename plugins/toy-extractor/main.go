// Command toy-extractor serves the reference Extractor plugin (ADR-0014).
// Usage: toy-extractor [-listen 127.0.0.1:50071]
package main

import (
	"flag"
	"log"
	"net"
	"os"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/toy-extractor/toy"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:50071", "listen address")
	d := pluginserve.DrainFlags(flag.CommandLine)
	flag.Parse()
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	opts, mode, err := pluginserve.Options(os.Getenv, grpc.MaxRecvMsgSize(16<<20)) // TLS from CIGUA_TLS_* (ADR-0046)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer(opts...)
	pluginv1.RegisterExtractorServer(s, toy.Server{})
	log.Printf("toy-extractor listening on %s (%s)", lis.Addr(), mode)
	if err := d.Run("toy-extractor", s, lis); err != nil {
		log.Fatal(err)
	}
}
