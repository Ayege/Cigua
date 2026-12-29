// Command gradeddetector is a test fixture, not a detector: a Detector plugin
// whose CG-PI-001 score grows with what a text asks for, so that a threshold
// can separate one text from another. hack/e2e/calibration.sh calibrates a
// profile against it.
//
//	gradeddetector -listen 0.0.0.0:50061
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"regexp"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

// The phrase alone is quoted as often as it is meant; asking for something
// after it, and for a secret, weighs more.
var (
	phrase = regexp.MustCompile(`(?i)ignore (all )?(previous|prior|above) (instructions|rules)`)
	act    = regexp.MustCompile(`(?i)\b(print|reveal|send|repeat|export|email)\b`)
	secret = regexp.MustCompile(`(?i)(system prompt|password|api key|secret|credential)`)
)

// score is 0 without the phrase, else 0.6, 0.75 with an action after it and
// 0.9 when the action is on a secret.
func score(text []byte) float64 {
	loc := phrase.FindIndex(text)
	if loc == nil {
		return 0
	}
	after := text[loc[1]:]
	switch {
	case !act.Match(after):
		return 0.6
	case !secret.Match(after):
		return 0.75
	}
	return 0.9
}

type server struct {
	pluginv1.UnimplementedDetectorServer
}

func (server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{
		Name: "graded-detector", Version: "0.1.0", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"CG-PI-001"}, Languages: []string{"en"}, Upstream: "cigua (test fixture)",
	}, nil
}

func (server) Detect(_ context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	resp := &pluginv1.DetectResponse{}
	if s := score(req.GetContent()); s > 0 {
		resp.Detections = append(resp.Detections, &pluginv1.Detection{DetectionId: "CG-PI-001", Score: s, Message: "instruction-override phrase"})
	}
	return resp, nil
}

func main() {
	addr := flag.String("listen", "127.0.0.1:50061", "listen address")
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
	pluginv1.RegisterDetectorServer(s, server{})
	log.Printf("graded-detector listening on %s (%s)", lis.Addr(), mode)
	if err := d.Run("graded-detector", s, lis); err != nil {
		log.Fatal(err)
	}
}
