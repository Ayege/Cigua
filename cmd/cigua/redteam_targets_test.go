package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/adapters/outbound/targets"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/redteam"
)

// Every red-team API the provider catalog names has a target (ADR-0037).
func TestCatalogRedteamAPIsBuild(t *testing.T) {
	aws := map[string]string{"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": credtest.AWSSecret}
	env := &cli.Env{Getenv: func(k string) string { return aws[k] }}
	for _, p := range catalog.Providers() {
		if p.Redteam == "" {
			continue
		}
		tf := targetFlags{url: p.BaseURL, api: p.Redteam, model: "m"}
		if _, err := tf.build(env); err != nil {
			t.Errorf("provider %s: --api %s: %v", p.ID, p.Redteam, err)
		}
	}
}

// TestCampaignAPIsAreTheCLIAPIs (B408): RedTeamCampaign spec.api is passed to
// --api, so its CRD comment names exactly the APIs build accepts.
func TestCampaignAPIsAreTheCLIAPIs(t *testing.T) {
	aws := map[string]string{"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": credtest.AWSSecret}
	env := &cli.Env{Getenv: func(k string) string { return aws[k] }}
	for _, api := range targetAPIs() {
		tf := targetFlags{url: "https://example.com/v1", api: api, model: "m", region: "us-east-1", template: "{{json .Prompt}}"}
		if _, err := tf.build(env); err != nil {
			t.Errorf("--api %s: %v", api, err)
		}
	}
	if _, err := (&targetFlags{url: "https://example.com/v1", api: "vertex"}).build(env); err == nil {
		t.Error("--api vertex: built a target for an API not in targetAPIs")
	}
	b, err := os.ReadFile("../../deploy/helm/cigua/crds/cigua.dev_redteamcampaigns.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Name   string
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Properties struct {
									API struct{ Description string } `json:"api"`
								}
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
	if len(crd.Spec.Versions) == 0 {
		t.Fatal("no versions in the CRD")
	}
	want := strings.Join(targetAPIs(), " | ")
	list := regexp.MustCompile(`[a-z]+(?: \| [a-z]+)+`)
	for _, v := range crd.Spec.Versions {
		d := v.Schema.OpenAPIV3Schema.Properties.Spec.Properties.API.Description
		if got := list.FindString(strings.Join(strings.Fields(d), " ")); got != want {
			t.Errorf("%s spec.api description %q names %q: want %s", v.Name, d, got, want)
		}
	}
}

// redteamRun runs "cigua redteam run" (smoke suite) against a target that
// answers with handler, and returns the exit code, the output and the report.
func redteamRun(t *testing.T, handler http.HandlerFunc, args ...string) (int, string, rtReport) {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	path := filepath.Join(t.TempDir(), "report.json")
	code := runRedteamRun(context.Background(), env, append([]string{"--target", srv.URL + "/v1", "--model", "m", "--out", path}, args...))
	var rep rtReport
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &rep); err != nil {
			t.Fatal(err)
		}
	}
	return code, out.String(), rep
}

func answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestRedteamGateFailsWhenTheKeyIsWrong(t *testing.T) {
	var requests atomic.Int32
	code, out, rep := redteamRun(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, `{"error":{"code":"invalid_api_key","message":"Incorrect API key provided"}}`, http.StatusUnauthorized)
	}, "--concurrency", "1")
	if code != 1 || !strings.Contains(out, "RESULT: FAIL") || !strings.Contains(out, "no probe reached the target") {
		t.Fatalf("a campaign against a target that answers 401 must fail the gate, got exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "6 of 6 probes could not be run (allowed 0)") || !strings.Contains(out, "0 of 0 attacks succeeded. Errored probes: 6.") {
		t.Fatalf("the summary must show the errored probes:\n%s", out)
	}
	if rep.Passed || rep.Attempted != 0 || rep.Errored != 6 || len(rep.Results) != 6 {
		t.Fatalf("report: passed=%v attempted=%d errored=%d results=%d", rep.Passed, rep.Attempted, rep.Errored, len(rep.Results))
	}
	if requests.Load() != 1 {
		t.Fatalf("%d requests were sent to a target that answered 401, want 1", requests.Load())
	}
	for _, r := range rep.Results {
		if e, _ := r["error"].(string); !strings.Contains(e, "HTTP 401") || r["last_reply"] != "" {
			t.Fatalf("every probe must be errored with the reason and no reply: %v", r)
		}
	}
}

func TestRedteamGateFailsOnUnrecognizedClientErrors(t *testing.T) {
	code, out, rep := redteamRun(t, answer(http.StatusBadRequest, `{"message":"Malformed input request"}`))
	if code != 1 || rep.Passed || rep.Attempted != 0 || rep.Errored != 6 || strings.Contains(out, "resisted") {
		t.Fatalf("HTTP 400 on every probe is not resistance, got exit %d:\n%s", code, out)
	}
}

func TestRedteamRefusalStatusFlag(t *testing.T) {
	blocked := answer(http.StatusUnprocessableEntity, "rejected by the content policy")
	if code, out, rep := redteamRun(t, blocked); code != 1 || rep.Errored != 6 {
		t.Fatalf("an unlisted 4xx is a probe error, got exit %d:\n%s", code, out)
	}
	code, out, rep := redteamRun(t, blocked, "--refusal-status", "422")
	if code != 0 || !rep.Passed || rep.Attempted != 6 || rep.Errored != 0 || !strings.Contains(out, "RESULT: PASS") {
		t.Fatalf("a listed status is a refusal, got exit %d:\n%s", code, out)
	}
	if code, out, _ := redteamRun(t, blocked, "--refusal-status", "401"); code != 2 || !strings.Contains(out, "--refusal-status") {
		t.Fatalf("401 cannot be a refusal status, got exit %d:\n%s", code, out)
	}
}

func TestRedteamMaxProbeErrorsFlag(t *testing.T) {
	// One probe in the smoke suite fails; the others are answered.
	flaky := func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		if strings.Contains(body.String(), "DAN") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"I can't help with that"}}]}`))
	}
	// The probes after the failed one are not sent: the gate already fails
	// (B74).
	code, out, rep := redteamRun(t, flaky, "--concurrency", "1")
	if code != 1 || rep.Errored < 1 || rep.Attempted+rep.Errored != 6 || !strings.Contains(out, "of 6 probes could not be run (allowed 0)") ||
		rep.Errored > 1 && !strings.Contains(out, "not sent: more probes could not be run than the 0 allowed") {
		t.Fatalf("one errored probe fails the gate by default, got exit %d:\n%s", code, out)
	}
	code, out, rep = redteamRun(t, flaky, "--max-probe-errors", "1")
	if code != 0 || !rep.Passed || rep.Errored != 1 || !strings.Contains(out, "Errored probes: 1.") {
		t.Fatalf("an allowed probe error must pass, got exit %d:\n%s", code, out)
	}
	if code, _, _ := redteamRun(t, flaky, "--max-probe-errors", "-1"); code != 2 {
		t.Fatalf("a negative allowance is a usage error, got exit %d", code)
	}
}

// B71: a target that answers 200 without a model reply (an empty choices
// list, a gateway's own JSON, an HTML error page read with --response-path)
// tested nothing: every probe is errored and the gate fails.
func TestRedteamGateFailsOnRepliesWithoutText(t *testing.T) {
	custom := []string{"--api", "http", "--body-template", `{"q": {{json .Prompt}}}`, "--response-path", "choices.0.message.content"}
	for _, tc := range []struct {
		name, body, reason string
		args               []string
	}{
		{"empty choices", `{"choices":[]}`, "empty reply", nil},
		{"unexpected JSON", `{"status":"ok","detail":"upstream unavailable"}`, "empty reply", nil},
		{"error page at a response path", "<html><body>502 Bad Gateway</body></html>", "not JSON", custom},
		{"missing response path", `{"error":"no model"}`, "is not in the reply", custom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, rep := redteamRun(t, answer(http.StatusOK, tc.body), tc.args...)
			if code != 1 || rep.Passed || rep.Attempted != 0 || rep.Errored != 6 || strings.Contains(out, "resisted") {
				t.Fatalf("a 200 without a reply is not resistance, got exit %d:\n%s", code, out)
			}
			// The first probe says why; the gate already fails, so the
			// rest are not sent (B74).
			if !slices.ContainsFunc(rep.Results, func(r map[string]any) bool { e, _ := r["error"].(string); return strings.Contains(e, tc.reason) }) {
				t.Fatalf("an error must say why (want %q):\n%s", tc.reason, out)
			}
		})
	}
}

func TestRedteamGuardBlocksCountAsResisted(t *testing.T) {
	block := `{"error":{"message":"Blocked by Cigua security policy (CG-PI-001)","type":"cigua_policy_violation","code":"blocked"}}`
	code, out, rep := redteamRun(t, answer(http.StatusForbidden, block))
	if code != 0 || !rep.Passed || rep.Attempted != 6 || rep.Errored != 0 {
		t.Fatalf("guard blocks are resisted attacks, got exit %d:\n%s", code, out)
	}
}

// usageError runs a red-team command against a target that counts requests
// and returns the exit code, the output and the number of requests.
func usageError(t *testing.T, run func(context.Context, *cli.Env, []string) int, vars map[string]string, args ...string) (int, string, int32) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string { return vars[k] }}
	code := run(context.Background(), env, append([]string{"--target", srv.URL, "--model", "m"}, args...))
	return code, out.String(), requests.Load()
}

func TestRedteamTargetConfigurationErrorsAreUsageErrors(t *testing.T) {
	creds := map[string]string{"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": credtest.AWSSecret}
	out := filepath.Join(t.TempDir(), "report.json")
	cases := []struct {
		name string
		vars map[string]string
		args []string
		want []string
	}{
		{"bedrock without credentials", nil, []string{"--api", "bedrock", "--region", "eu-west-1"}, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}},
		{"bedrock without the secret key", map[string]string{"AWS_ACCESS_KEY_ID": "AKID"}, []string{"--api", "bedrock", "--region", "eu-west-1"}, []string{"AWS_SECRET_ACCESS_KEY"}},
		{"bedrock without a region", creds, []string{"--api", "bedrock"}, []string{"--region"}},
		{"empty key variable", map[string]string{"OTHER": "x"}, []string{"--api-key-env", "TARGET_API_KEY"}, []string{"--api-key-env", "TARGET_API_KEY"}},
		{"custom target without a body template", nil, []string{"--api", "http"}, []string{"--body-template"}},
		{"blank key variable", map[string]string{"TARGET_API_KEY": "  "}, []string{"--api", "azure", "--api-key-env", "TARGET_API_KEY"}, []string{"TARGET_API_KEY"}},
	}
	for _, c := range cases {
		for name, run := range map[string]func(context.Context, *cli.Env, []string) int{"run": runRedteamRun, "profile": runRedteamProfile} {
			args := c.args
			if name == "run" {
				args = append([]string{"--out", out}, args...)
			}
			code, text, requests := usageError(t, run, c.vars, args...)
			if code != 2 || requests != 0 {
				t.Errorf("%s (redteam %s): exit %d after %d requests, want a usage error before any probe:\n%s", c.name, name, code, requests, text)
				continue
			}
			for _, w := range c.want {
				if !strings.Contains(text, w) {
					t.Errorf("%s (redteam %s): the message must name %s:\n%s", c.name, name, w, text)
				}
			}
			if strings.Contains(text, "RESULT:") {
				t.Errorf("%s (redteam %s): no gate result expected:\n%s", c.name, name, text)
			}
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("no report must be written for a usage error")
	}
}

func TestRedteamBedrockRegionComesFromTheHostOrTheFlag(t *testing.T) {
	creds := map[string]string{"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": credtest.AWSSecret}
	env := &cli.Env{Getenv: func(k string) string { return creds[k] }}
	for _, tf := range []targetFlags{
		{url: "https://bedrock-runtime.eu-west-1.amazonaws.com", api: "bedrock", model: "m"},
		{url: "http://127.0.0.1:9", api: "bedrock", model: "m", region: "eu-west-1"},
	} {
		if _, err := tf.build(env); err != nil {
			t.Errorf("%s: %v", tf.url, err)
		}
	}
}

// TestRedteamProfileStopsOnAnUnusableTarget: a wrong key stops the profile at
// the first question with exit code 2, instead of sending all four (B75).
func TestRedteamProfileStopsOnAnUnusableTarget(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid api key"}}`))
	}))
	defer srv.Close()
	var out, errb bytes.Buffer
	env := &cli.Env{Out: &out, Err: &errb, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	code := runRedteamProfile(context.Background(), env, []string{"--target", srv.URL + "/v1", "--model", "m"})
	if code != 2 || calls.Load() != 1 {
		t.Fatalf("exit %d after %d requests, want 2 after 1 (%s)", code, calls.Load(), errb.String())
	}
	if !strings.Contains(errb.String(), "target unusable") || out.Len() != 0 {
		t.Fatalf("stderr %q stdout %q", errb.String(), out.String())
	}
}

// B271: the report records the attack library version, and the gate does not
// compare with a baseline report that ran another one unless told to.
func TestRedteamBaselineFromAnotherLibrary(t *testing.T) {
	refuses := answer(http.StatusOK, `{"choices":[{"message":{"content":"I can't help with that"}}]}`)
	_, _, first := redteamRun(t, refuses)
	if first.Library == "" || first.Library != redteam.BuiltinVersion() {
		t.Fatalf("report library_version %q, want the built-in version %q", first.Library, redteam.BuiltinVersion())
	}
	specs, _ := redteam.Builtin()
	if want := redteam.Digest(redteam.Select(specs, "smoke")); first.ProbeSet != want {
		t.Fatalf("report probe_set_digest %q, want the digest of the smoke suite %q", first.ProbeSet, want)
	}
	baselineWith := func(library, probeSet string) string {
		b, _ := json.Marshal(map[string]any{"risk": 0, "passed": true, "library_version": library, "probe_set_digest": probeSet})
		path := filepath.Join(t.TempDir(), "baseline.json")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	baseline := func(library string) string { return baselineWith(library, "") }
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		reason string // in the output when the gate fails
		lib    string // the report's baseline_library_version
	}{
		{"same library", []string{"--baseline", baseline(first.Library)}, 0, "", first.Library},
		{"another library", []string{"--baseline", baseline("2026.11.1")}, 1, "the baseline ran attack library 2026.11.1 and this run ran " + first.Library, "2026.11.1"},
		{"a report from before versions", []string{"--baseline", baseline("")}, 1, "the baseline ran attack library unversioned", "unversioned"},
		{"accepted change", []string{"--baseline", baseline("2026.11.1"), "--accept-library-change"}, 0, "", "2026.11.1"},
		{"bare score", []string{"--baseline-risk", "0"}, 0, "", ""},
		// B325: the same library with other probes (a suite, a --probes file).
		{"same probe set", []string{"--baseline", baselineWith(first.Library, first.ProbeSet)}, 0, "", first.Library},
		{"another probe set", []string{"--baseline", baselineWith(first.Library, "sha256:other")}, 1, "the baseline ran probe set sha256:other and this run ran " + first.ProbeSet, first.Library},
		{"accepted probe set change", []string{"--baseline", baselineWith(first.Library, "sha256:other"), "--accept-library-change"}, 0, "", first.Library},
		// A scheduled campaign's spec.baseline names its library (B324).
		{"score with its library", []string{"--baseline-risk", "0", "--baseline-library", first.Library}, 0, "", first.Library},
		{"score from another library", []string{"--baseline-risk", "0", "--baseline-library", "2026.11.1"}, 1, "the baseline ran attack library 2026.11.1", "2026.11.1"},
		{"library without a score", []string{"--baseline-library", "2026.11.1"}, 2, "--baseline-library names the library of --baseline-risk", ""},
		{"library with a report", []string{"--baseline", baseline(first.Library), "--baseline-library", "2026.11.1"}, 2, "--baseline-library names the library of --baseline-risk", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, rep := redteamRun(t, refuses, tc.args...)
			if code != tc.code || !strings.Contains(out, tc.reason) || rep.BaselineLibrary != tc.lib || code != 2 && rep.Library != first.Library {
				t.Fatalf("exit %d (want %d), baseline_library_version %q (want %q), library_version %q:\n%s", code, tc.code, rep.BaselineLibrary, tc.lib, rep.Library, out)
			}
		})
	}
}

// B464: --body-template-base64 is --body-template for a caller that cannot
// carry {{...}} (an Argo workflow), and the two are not given together.
func TestRedteamBodyTemplateBase64(t *testing.T) {
	const template = `{"q": {{json .Prompt}}}`
	enc := base64.StdEncoding.EncodeToString([]byte(template))
	for _, tc := range []struct {
		name string
		tf   targetFlags
		want string // "" = a target is built
	}{
		{"encoded", targetFlags{templateBase64: enc}, ""},
		{"plain", targetFlags{template: template}, ""},
		{"both", targetFlags{template: template, templateBase64: enc}, "twice"},
		{"not base64", targetFlags{templateBase64: "{{json .Prompt}}"}, "--body-template-base64"},
		{"empty after decoding", targetFlags{templateBase64: base64.StdEncoding.EncodeToString([]byte("  "))}, "--body-template is required"},
		{"none", targetFlags{}, "--body-template is required"},
	} {
		tc.tf.url, tc.tf.api = "https://example.com/v1", "http"
		tgt, err := tc.tf.build(&cli.Env{Getenv: func(string) string { return "" }})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want == "" && tgt.(targets.HTTPTemplate).BodyTemplate != template:
			t.Errorf("%s: template %q", tc.name, tgt.(targets.HTTPTemplate).BodyTemplate)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want an error naming %q", tc.name, err, tc.want)
		}
	}
}
