// Command cloud-guardrails serves the cloud guardrail detector plugin
// (Tier D, ADR-0037): AWS Bedrock Guardrails, Azure AI Content Safety,
// Google Model Armor and OpenAI Moderation behind the Cigua Detector
// contract. Off unless CIGUA_CLOUD_GUARDRAILS names backends: content is
// sent to those cloud services.
// Usage: cloud-guardrails [-listen 127.0.0.1:50071] [-drain-delay 5s] [-grace 10s]
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ayege/cigua/plugins/cloud-guardrails/guardrails"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:50071", "listen address")
	d := pluginserve.DrainFlags(flag.CommandLine)
	flag.Parse()
	backends, err := guardrails.FromEnv(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	languages, err := guardrails.LanguagePolicyFromEnv(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	// Opt in: read what each guardrail or template checks and compare it with
	// the configured detections (needs bedrock:GetGuardrail, modelarmor.templates.get).
	verify, cancelVerify := context.WithTimeout(context.Background(), 30*time.Second)
	mode := os.Getenv("CIGUA_CLOUD_GUARDRAILS_VERIFY")
	if err = guardrails.CheckConfigs(verify, backends, mode, log.Printf); err == nil {
		err = guardrails.CheckLanguages(verify, backends, mode, log.Printf)
	}
	cancelVerify()
	if err != nil {
		log.Fatal(err)
	}
	var names []string
	for _, b := range backends {
		names = append(names, b.Name())
	}
	log.Printf("WARNING: inspected content is sent to %s (outside the cluster)", strings.Join(names, ", "))
	for _, n := range languages.Notes(backends) {
		log.Print(n)
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-ctx.Done()
		log.Printf("cloud-guardrails shutting down: not serving; answering calls for %s, then draining for up to %s", d.Delay, d.Grace)
		stop() // a second signal ends the process at once
	}()
	opts, transport, err := pluginserve.Options(os.Getenv) // TLS from CIGUA_TLS_* (ADR-0046)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("cloud-guardrails %s listening on %s (%s)", guardrails.Version, lis.Addr(), transport)
	if err := guardrails.Serve(ctx, lis, &guardrails.Server{Backends: backends, Languages: languages}, *d, opts...); err != nil {
		log.Fatal(err)
	}
}
