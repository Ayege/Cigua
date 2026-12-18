package argo

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/api/v1alpha1"
)

const dg = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ADR-0051: the operator's -campaign-images entries are a repository or one
// image by digest; a tag is refused so it never widens the list.
func TestParseImages(t *testing.T) {
	got, err := ParseImages(" ghcr.io/ayege/cigua , ,localhost:5000/cigua,ghcr.io/x/y@" + dg)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Images{"ghcr.io/ayege/cigua", "localhost:5000/cigua", "ghcr.io/x/y@" + dg}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got, err := ParseImages(""); err != nil || len(got) != 0 {
		t.Fatalf("empty list: %q %v", got, err)
	}
	for _, bad := range []string{"ghcr.io/ayege/cigua:latest", "ghcr.io/x@sha256:abc", "@" + dg, "ghcr.io/x@" + strings.ToUpper(dg), "a b"} {
		if _, err := ParseImages(bad); err == nil {
			t.Errorf("ParseImages(%q) accepted", bad)
		}
	}
}

func TestWorkflowPodHasNoToken(t *testing.T) {
	spec := WorkflowSpec(&v1alpha1.RedTeamCampaign{Spec: v1alpha1.RedTeamCampaignSpec{Target: "http://t/v1"}})
	if spec["automountServiceAccountToken"] != false || spec["serviceAccountName"] != ServiceAccount {
		t.Fatalf("campaign pod: %v", spec)
	}
	if ex, _ := spec["executor"].(map[string]any); ex["serviceAccountName"] != ExecutorServiceAccount {
		t.Fatalf("executor: %v", spec["executor"])
	}
}

// B41: a scheduled campaign sets the gate's error allowance and a custom
// target's refusal statuses like the CLI flags; the defaults add no flag.
func TestWorkflowRendersTheGateFlags(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec v1alpha1.RedTeamCampaignSpec
		want []string // flag, value pairs that must be in the args
		not  []string // flags that must not be
	}{
		{"defaults", v1alpha1.RedTeamCampaignSpec{}, nil, []string{"--max-probe-errors", "--refusal-status", "--baseline-risk", "--baseline-library"}},
		{"bare baseline", v1alpha1.RedTeamCampaignSpec{Baseline: ptr(20)}, []string{"--baseline-risk", "20"}, []string{"--baseline-library"}},
		{"baseline with its library (B324)", v1alpha1.RedTeamCampaignSpec{Baseline: ptr(20), BaselineLibrary: "2026.12.1"},
			[]string{"--baseline-risk", "20", "--baseline-library", "2026.12.1"}, nil},
		{"max probe errors", v1alpha1.RedTeamCampaignSpec{MaxProbeErrors: 3}, []string{"--max-probe-errors", "3"}, []string{"--refusal-status"}},
		{"one refusal status", v1alpha1.RedTeamCampaignSpec{RefusalStatuses: []int{422}}, []string{"--refusal-status", "422"}, []string{"--max-probe-errors"}},
		{"both", v1alpha1.RedTeamCampaignSpec{MaxProbeErrors: 2, RefusalStatuses: []int{422, 451}},
			[]string{"--max-probe-errors", "2", "--refusal-status", "422,451"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.spec.Target = "http://t/v1"
			spec := WorkflowSpec(&v1alpha1.RedTeamCampaign{Spec: tc.spec})
			args := spec["templates"].([]any)[0].(map[string]any)["container"].(map[string]any)["args"].([]any)
			for i := 0; i < len(tc.want); i += 2 {
				if !hasFlag(args, tc.want[i], tc.want[i+1]) {
					t.Errorf("args %v: want %s %s", args, tc.want[i], tc.want[i+1])
				}
			}
			for _, f := range tc.not {
				if slices.Contains(args, any(f)) {
					t.Errorf("args %v: %s is the default and must not be rendered", args, f)
				}
			}
		})
	}
}

func hasFlag(args []any, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func ptr[T any](v T) *T { return &v }

func container(spec v1alpha1.RedTeamCampaignSpec) map[string]any {
	w := WorkflowSpec(&v1alpha1.RedTeamCampaign{Spec: spec})
	return w["templates"].([]any)[0].(map[string]any)["container"].(map[string]any)
}

// B464: a TargetAdapter plugin replaces --target and --api, and is found in
// the plugins file the workflow mounts.
func TestWorkflowRunsATargetAdapterPlugin(t *testing.T) {
	c := container(v1alpha1.RedTeamCampaignSpec{TargetPlugin: "my-agent", JudgePluginsConfigMap: "plugins"})
	args := c["args"].([]any)
	if !hasFlag(args, "--target-plugin", "my-agent") || !hasFlag(args, "--plugins", "/etc/cigua/plugins/plugins.yaml") {
		t.Errorf("args %v", args)
	}
	for _, f := range []string{"--target", "--api"} {
		if slices.Contains(args, any(f)) {
			t.Errorf("args %v: %s names a URL target", args, f)
		}
	}
}

// B558: a campaign that reaches a plugin over mTLS gets the certificate of
// the plugins file's tls block from a Secret, mounted read-only (only the
// three keys cert-manager writes), never as an environment variable or an
// argument.
func TestWorkflowMountsThePluginClientCertificate(t *testing.T) {
	spec := WorkflowSpec(&v1alpha1.RedTeamCampaign{Spec: v1alpha1.RedTeamCampaignSpec{
		TargetPlugin: "my-agent", JudgePluginsConfigMap: "plugins", PluginTLSSecret: "campaign-client"}})
	tpl := spec["templates"].([]any)[0].(map[string]any)["container"].(map[string]any)
	var mount map[string]any
	for _, m := range tpl["volumeMounts"].([]any) {
		if m := m.(map[string]any); m["mountPath"] == PluginTLSDir {
			mount = m
		}
	}
	if mount == nil || mount["readOnly"] != true {
		t.Fatalf("mounts %v: want %s read-only", tpl["volumeMounts"], PluginTLSDir)
	}
	var vol map[string]any
	for _, v := range spec["volumes"].([]any) {
		if v := v.(map[string]any); v["name"] == mount["name"] {
			vol = v
		}
	}
	want := map[string]any{"secretName": "campaign-client", "items": []any{
		map[string]any{"key": "tls.crt", "path": "tls.crt"}, map[string]any{"key": "tls.key", "path": "tls.key"}, map[string]any{"key": "ca.crt", "path": "ca.crt"}}}
	if !reflect.DeepEqual(vol["secret"], want) {
		t.Errorf("volume %v, want a secret %v", vol, want)
	}
	if b, _ := json.Marshal(spec); strings.Contains(string(b), "BEGIN") || tpl["env"] != nil {
		t.Errorf("the certificate reached the workflow as a value: env %v", tpl["env"])
	}
	// Without the field there is no mount.
	for _, m := range container(v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a", JudgePluginsConfigMap: "p"})["volumeMounts"].([]any) {
		if m.(map[string]any)["mountPath"] == PluginTLSDir {
			t.Errorf("a client certificate is mounted without pluginTLSSecret")
		}
	}
}

// B464: AWS credentials and the API key reach the container only as
// environment variables from a Secret; no value of the spec and no argument
// carries a credential, and the body template is encoded for Argo.
func TestWorkflowTakesCredentialsFromSecretsOnly(t *testing.T) {
	const template = `{"q": {{json .Prompt}}, "history": {{.MessagesJSON}}}`
	c := container(v1alpha1.RedTeamCampaignSpec{Target: "http://t/v1", API: "bedrock", Region: "eu-west-1", AWSCredentialsSecret: "aws-creds",
		APIKeySecretRef: &v1alpha1.SecretKeyRef{Name: "llm", Key: "key"}})
	args := c["args"].([]any)
	if !hasFlag(args, "--region", "eu-west-1") || !hasFlag(args, "--api-key-env", "TARGET_API_KEY") {
		t.Errorf("args %v", args)
	}
	got := map[string]map[string]any{}
	for _, e := range c["env"].([]any) {
		e := e.(map[string]any)
		if e["value"] != nil {
			t.Errorf("env %v holds a value: credentials come from a Secret", e)
		}
		got[e["name"].(string)] = e["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
	}
	for name, want := range map[string]map[string]any{
		"AWS_ACCESS_KEY_ID":     {"name": "aws-creds", "key": "AWS_ACCESS_KEY_ID"},
		"AWS_SECRET_ACCESS_KEY": {"name": "aws-creds", "key": "AWS_SECRET_ACCESS_KEY"},
		"AWS_SESSION_TOKEN":     {"name": "aws-creds", "key": "AWS_SESSION_TOKEN", "optional": true},
		"TARGET_API_KEY":        {"name": "llm", "key": "key"},
	} {
		if !reflect.DeepEqual(got[name], want) {
			t.Errorf("%s: %v, want %v", name, got[name], want)
		}
	}

	c = container(v1alpha1.RedTeamCampaignSpec{Target: "http://t/v1", API: "http", BodyTemplate: template, ResponsePath: "choices.0.text"})
	args = c["args"].([]any)
	if !hasFlag(args, "--body-template-base64", base64.StdEncoding.EncodeToString([]byte(template))) || !hasFlag(args, "--response-path", "choices.0.text") {
		t.Errorf("args %v", args)
	}
	for _, a := range args {
		if strings.Contains(a.(string), "{{") {
			t.Errorf("argument %q holds {{...}}, which Argo reads as its own variable", a)
		}
	}
	if c["env"] != nil {
		t.Errorf("env %v: an http target without a key needs none", c["env"])
	}
}

// B464: the target rules of the CRD's CEL, checked again by the operator.
// Every refusal is in the words of one CRD rule, and every target rule of
// the CRD is met by a case here (TestCheckCampaignAgreesWithTheCRD).
func TestCheckCampaign(t *testing.T) { checkCampaignCases(t) }

// checkCampaignCases runs the CheckCampaign table and returns the messages
// of the refusals.
func checkCampaignCases(t *testing.T) map[string]bool {
	t.Helper()
	refused := map[string]bool{}
	for _, tc := range []struct {
		name string
		spec v1alpha1.RedTeamCampaignSpec
		want string // "" = accepted
	}{
		{"a URL", v1alpha1.RedTeamCampaignSpec{Target: "http://t"}, ""},
		{"a plugin", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a", JudgePluginsConfigMap: "p"}, ""},
		{"a plugin with an api that is not its own", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a", JudgePluginsConfigMap: "p", API: "bedrock"}, ""},
		{"bedrock", v1alpha1.RedTeamCampaignSpec{Target: "http://t", API: "bedrock", AWSCredentialsSecret: "aws", Region: "us-east-1"}, ""},
		{"http", v1alpha1.RedTeamCampaignSpec{Target: "http://t", API: "http", BodyTemplate: "{}", ResponsePath: "a"}, ""},
		{"neither", v1alpha1.RedTeamCampaignSpec{}, "exactly one of target and targetPlugin"},
		{"both", v1alpha1.RedTeamCampaignSpec{Target: "http://t", TargetPlugin: "a", JudgePluginsConfigMap: "p"}, "exactly one of target and targetPlugin"},
		{"a plugin without its file", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a"}, "judgePluginsConfigMap"},
		{"bedrock without a Secret", v1alpha1.RedTeamCampaignSpec{Target: "http://t", API: "bedrock"}, "awsCredentialsSecret"},
		{"http without a template", v1alpha1.RedTeamCampaignSpec{Target: "http://t", API: "http"}, "bodyTemplate"},
		{"a Secret for openai", v1alpha1.RedTeamCampaignSpec{Target: "http://t", AWSCredentialsSecret: "aws"}, "api bedrock only"},
		{"a region for http", v1alpha1.RedTeamCampaignSpec{Target: "http://t", API: "http", BodyTemplate: "{}", Region: "us-east-1"}, "api bedrock only"},
		{"a template for openai", v1alpha1.RedTeamCampaignSpec{Target: "http://t", BodyTemplate: "{}"}, "api http only"},
		{"AWS credentials for a plugin", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a", JudgePluginsConfigMap: "p", API: "bedrock", AWSCredentialsSecret: "aws"}, "api bedrock only, without targetPlugin"},
		{"a template for a plugin", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a", JudgePluginsConfigMap: "p", API: "http", BodyTemplate: "{}"}, "api http only, without targetPlugin"},
		{"a client certificate with its plugins file", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a", JudgePluginsConfigMap: "p", PluginTLSSecret: "c"}, ""},
		{"a client certificate without a plugins file", v1alpha1.RedTeamCampaignSpec{Target: "http://t", PluginTLSSecret: "c"}, "set judgePluginsConfigMap"},
		{"a response path for a plugin", v1alpha1.RedTeamCampaignSpec{TargetPlugin: "a", JudgePluginsConfigMap: "p", ResponsePath: "a"}, "api http only"},
	} {
		err := CheckCampaign(&v1alpha1.RedTeamCampaign{Spec: tc.spec})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want an error naming %q", tc.name, err, tc.want)
		case err != nil:
			refused[err.Error()] = true
		}
	}
	return refused
}

// CheckCampaign and the CRD's CEL state the same target rules (B464), in
// the same words: a rule added on one side only, or reworded, fails here.
// The CEL itself is run by hack/e2e/crd-rules.sh against an API server.
func TestCheckCampaignAgreesWithTheCRD(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/helm/cigua/crds/cigua.dev_redteamcampaigns.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Rules []struct{ Message string } `json:"x-kubernetes-validations"`
							}
						}
					} `json:"openAPIV3Schema"`
				}
			}
		}
	}
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	refused := checkCampaignCases(t)
	for _, v := range crd.Spec.Versions {
		cel := map[string]bool{}
		for _, r := range v.Schema.OpenAPIV3Schema.Properties.Spec.Rules {
			// baselineLibrary is not a target rule: WorkflowSpec passes it
			// only with baseline, and the CLI refuses it alone.
			if !strings.HasPrefix(r.Message, "baselineLibrary ") {
				cel[r.Message] = true
			}
		}
		if !maps.Equal(cel, refused) {
			t.Errorf("CRD target rules %q, CheckCampaign refusals %q", slices.Sorted(maps.Keys(cel)), slices.Sorted(maps.Keys(refused)))
		}
	}
}
