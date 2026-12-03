// Command cloud-guardrails serves the cloud guardrail detector plugin
// (Tier D, ADR-0037): AWS Bedrock Guardrails, Azure AI Content Safety,
// Google Model Armor and OpenAI Moderation behind the Cigua Detector
// contract. Off unless CIGUA_CLOUD_GUARDRAILS names backends: content is
// sent to those cloud services.
// Usage: cloud-guardrails [-listen 127.0.0.1:50071]
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/cloud-guardrails/guardrails"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:50071", "listen address")
	flag.Parse()
	backends, err := guardrails.FromEnv(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	var names []string
	for _, b := range backends {
		names = append(names, b.Name())
	}
	log.Printf("WARNING: inspected content is sent to %s (outside the cluster)", strings.Join(names, ", "))
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, guardrails.Server{Backends: backends})
	healthpb.RegisterHealthServer(s, health.NewServer())
	log.Printf("cloud-guardrails %s listening on %s", guardrails.Version, lis.Addr())
	log.Fatal(s.Serve(lis))
}
