// Command natsdev runs NATS servers with JetStream in one process, for
// local work on the shared flow store (ADR-0041): one server, or a cluster
// of three for buckets with three replicas. Development only; production
// runs the NATS server 2.14 or later.
//
//	go run ./hack/natsdev                # nats://127.0.0.1:4222
//	go run ./hack/natsdev -cluster 3     # nats://127.0.0.1:4222,4223,4224
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/nats-io/nats-server/v2/server"
)

func main() {
	n := flag.Int("cluster", 1, "number of servers (3 for buckets with three replicas)")
	port := flag.Int("port", 4222, "client port of the first server; the others take the next ones")
	dir := flag.String("store", "", "JetStream store directory (default: a new temporary directory)")
	flag.Parse()
	if *dir == "" {
		d, err := os.MkdirTemp("", "natsdev-")
		if err != nil {
			log.Fatal(err)
		}
		defer func() { _ = os.RemoveAll(d) }()
		*dir = d
	}
	routes := make([]string, *n)
	for i := range routes {
		routes[i] = fmt.Sprintf("nats://127.0.0.1:%d", *port+1000+i)
	}
	var servers []*server.Server
	for i := range *n {
		o := &server.Options{ServerName: fmt.Sprintf("n%d", i+1), Host: "127.0.0.1", Port: *port + i,
			JetStream: true, StoreDir: filepath.Join(*dir, fmt.Sprint(i+1)), NoSigs: true}
		if *n > 1 {
			o.Cluster = server.ClusterOpts{Name: "natsdev", Host: "127.0.0.1", Port: *port + 1000 + i}
			o.Routes = server.RoutesFromStr(strings.Join(routes, ","))
		}
		s, err := server.NewServer(o)
		if err != nil {
			log.Fatal(err)
		}
		s.Start()
		servers = append(servers, s)
	}
	for _, s := range servers {
		if !s.ReadyForConnections(30 * time.Second) {
			log.Fatal("a server did not start")
		}
	}
	fmt.Printf("NATS %s with JetStream: %s\n", server.VERSION, servers[0].ClientURL())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	for _, s := range servers {
		s.Shutdown()
	}
}
