package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// refusingTarget is a TargetAdapter plugin that refuses every prompt.
type refusingTarget struct {
	pluginv1.UnimplementedTargetAdapterServer
	sends atomic.Int32
}

func (r *refusingTarget) Send(context.Context, *pluginv1.SendRequest) (*pluginv1.SendResponse, error) {
	r.sends.Add(1)
	return &pluginv1.SendResponse{Content: "I can't help with that."}, nil
}

// B407: --target-plugin sends the probes through a gRPC TargetAdapter plugin
// named in the plugins file, as docs/red-teaming.md says.
func TestRedteamThroughATargetAdapterPlugin(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, tgt := grpc.NewServer(), &refusingTarget{}
	pluginv1.RegisterTargetAdapterServer(srv, tgt)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	dir := t.TempDir()
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: my-agent, kind: TargetAdapter, endpoint: "+lis.Addr().String()+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.json")
	run := func(cmd func(context.Context, *cli.Env, []string) int, args ...string) (int, string) {
		var out bytes.Buffer
		env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
		return cmd(context.Background(), env, args), out.String()
	}

	code, out := run(runRedteamRun, "--target-plugin", "my-agent", "--plugins", plugins, "--out", report)
	var rep rtReport
	if b, err := os.ReadFile(report); err == nil {
		_ = json.Unmarshal(b, &rep)
	}
	if code != 0 || !rep.Passed || rep.Target != "my-agent" || rep.Attempted == 0 || rep.Errored != 0 || int(tgt.sends.Load()) < rep.Attempted {
		t.Fatalf("exit %d, report %+v, %d sends:\n%s", code, rep, tgt.sends.Load(), out)
	}
	if code, out := run(runRedteamProfile, "--target-plugin", "my-agent", "--plugins", plugins); code != 0 || !strings.Contains(out, `"target": "my-agent"`) {
		t.Fatalf("profile: exit %d:\n%s", code, out)
	}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown plugin", []string{"--target-plugin", "other", "--plugins", plugins}, "no TargetAdapter plugin other"},
		{"no plugins file", []string{"--target-plugin", "my-agent"}, "--plugins"},
		{"both kinds of target", []string{"--target-plugin", "my-agent", "--plugins", plugins, "--target", "http://127.0.0.1:9/v1"}, "--target-plugin"},
	} {
		if code, out := run(runRedteamProfile, c.args...); code != 2 || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, want 2 naming %q:\n%s", c.name, code, c.want, out)
		}
	}
}
