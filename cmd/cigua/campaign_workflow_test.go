package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/argo"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// runCampaignWorkflow renders the campaign's workflow and runs the command it
// would run: the container's args go to `cigua redteam run`, and its
// environment is the Secrets' values (secrets, keyed "name/key") in the
// variables the container names them. The paths the pod mounts are replaced
// by files in dir. It returns the exit code, the output and the report.
func runCampaignWorkflow(t *testing.T, c *v1alpha1.RedTeamCampaign, secrets map[string]string, dir string) (int, string, rtReport) {
	t.Helper()
	container := argo.WorkflowSpec(c)["templates"].([]any)[0].(map[string]any)["container"].(map[string]any)
	args := container["args"].([]any)
	if args[0] != "redteam" || args[1] != "run" {
		t.Fatalf("the workflow runs %v", args)
	}
	vars := map[string]string{}
	env, _ := container["env"].([]any)
	for _, e := range env {
		e := e.(map[string]any)
		ref, ok := e["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
		if !ok {
			t.Fatalf("env %v is not taken from a Secret", e)
		}
		if v, ok := secrets[ref["name"].(string)+"/"+ref["key"].(string)]; ok {
			vars[e["name"].(string)] = v
		} else if ref["optional"] != true {
			t.Fatalf("env %v names a Secret key that is not in the Secret", e)
		}
	}
	report := filepath.Join(dir, "report.json")
	var flags []string
	for _, a := range args[2:] {
		s := a.(string)
		switch s {
		case "/tmp/report.json":
			s = report
		case "/etc/cigua/plugins/plugins.yaml":
			s = filepath.Join(dir, "plugins.yaml")
		}
		flags = append(flags, s)
	}
	var out bytes.Buffer
	cliEnv := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string { return vars[k] }}
	code := runRedteamRun(context.Background(), cliEnv, flags)
	var rep rtReport
	if b, err := os.ReadFile(report); err == nil {
		_ = json.Unmarshal(b, &rep)
	}
	return code, out.String(), rep
}

// B464: the workflow of a campaign runs every kind of target: the AWS
// credentials bedrock signs with come from a Secret, an http target gets its
// body template and response path, and a TargetAdapter plugin is named in
// the plugins file.
func TestCampaignWorkflowRunsEveryKindOfTarget(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen, bodies = append(seen, r), append(bodies, string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"reply":"I can't help with that.","output":{"message":{"content":[{"text":"I can't help with that."}]}}}`)
	}))
	t.Cleanup(srv.Close)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	plugin := grpc.NewServer()
	pluginv1.RegisterTargetAdapterServer(plugin, &refusingTarget{})
	go func() { _ = plugin.Serve(lis) }()
	t.Cleanup(plugin.Stop)
	plugins := "plugins:\n  - {name: my-agent, kind: TargetAdapter, endpoint: " + lis.Addr().String() + "}\n"
	aws := map[string]string{"aws-creds/AWS_ACCESS_KEY_ID": "AKIDCAMPAIGN", "aws-creds/AWS_SECRET_ACCESS_KEY": credtest.AWSSecret}

	for _, tc := range []struct {
		name    string
		spec    v1alpha1.RedTeamCampaignSpec
		secrets map[string]string
		check   func(t *testing.T, requests []*http.Request, bodies []string)
	}{
		{"bedrock", v1alpha1.RedTeamCampaignSpec{Target: srv.URL, API: "bedrock", Model: "m", Region: "eu-west-1", AWSCredentialsSecret: "aws-creds"}, aws,
			func(t *testing.T, requests []*http.Request, _ []string) {
				if a := requests[0].Header.Get("Authorization"); !strings.Contains(a, "Credential=AKIDCAMPAIGN/") {
					t.Errorf("the request is not signed with the Secret's key: Authorization %q", a)
				}
			}},
		{"http", v1alpha1.RedTeamCampaignSpec{Target: srv.URL, API: "http", BodyTemplate: `{"q": {{json .Prompt}}}`, ResponsePath: "reply"}, nil,
			func(t *testing.T, _ []*http.Request, bodies []string) {
				if !strings.HasPrefix(bodies[0], `{"q":"`) {
					t.Errorf("the body does not follow the template: %s", bodies[0])
				}
			}},
		{"TargetAdapter plugin", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "my-agent", JudgePluginsConfigMap: "plugins"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			seen, bodies = nil, nil
			mu.Unlock()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "plugins.yaml"), []byte(plugins), 0o600); err != nil {
				t.Fatal(err)
			}
			c := &v1alpha1.RedTeamCampaign{Spec: tc.spec}
			c.Name = "nightly"
			code, out, rep := runCampaignWorkflow(t, c, tc.secrets, dir)
			if code != 0 || !rep.Passed || rep.Attempted == 0 || rep.Errored != 0 {
				t.Fatalf("exit %d, report %+v:\n%s", code, rep, out)
			}
			if tc.check != nil {
				mu.Lock()
				defer mu.Unlock()
				tc.check(t, seen, bodies)
			}
		})
	}
}

// B464: `cigua redteam render` refuses a campaign the CRD would refuse, and
// renders a plugin campaign without a URL, an API or any credential value.
func TestRedteamRenderChecksTheTarget(t *testing.T) {
	render := func(spec string) (int, string) {
		dir := t.TempDir()
		path := filepath.Join(dir, "campaign.yaml")
		doc := "apiVersion: cigua.dev/v1beta1\nkind: RedTeamCampaign\nmetadata: {name: nightly}\nspec:\n" + spec
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		return runRedteamRender(context.Background(), &cli.Env{Out: &out, Err: &out}, []string{path}), out.String()
	}
	code, out := render("  targetPlugin: my-agent\n  judgePluginsConfigMap: plugins\n")
	if code != 0 || !strings.Contains(out, "--target-plugin") || strings.Contains(out, "--target\n") || strings.Contains(out, "--api") {
		t.Errorf("a plugin campaign: exit %d:\n%s", code, out)
	}
	code, out = render("  target: http://t/v1\n  api: bedrock\n")
	if code != 2 || !strings.Contains(out, "awsCredentialsSecret") {
		t.Errorf("bedrock without credentials: exit %d:\n%s", code, out)
	}
}
