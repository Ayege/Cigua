package console

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// weakPolicy has a high, a medium and a low risk (app.ReviewAgentPolicy).
func weakPolicy() *v1alpha1.AgentPolicy {
	return &v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "payments", Namespace: "cigua-system"}, Spec: v1alpha1.AgentPolicySpec{
		Agents:          []string{"spiffe://acme/pay"},
		RequireApproval: []v1alpha1.ToolRule{{Server: "bank", Tool: "pay"}},
		Flow: &v1alpha1.FlowControl{Mode: "monitor", EgressDestinations: []string{"api.acme.example"},
			CallOrder: []v1alpha1.CallOrder{{Tool: "pay", After: v1alpha1.ToolRef{Server: "desk", Tool: "check_approval"}}}},
		SessionSource:       "client",
		ApprovedDefinitions: []v1alpha1.ApprovedDefinition{{ToolRef: v1alpha1.ToolRef{Tool: "pay"}, Digest: "sha256:" + strings.Repeat("a", 64)}},
		ToolClasses:         []v1alpha1.ToolClass{{Server: "files", Tool: "write", Class: "write", WritesTo: []string{"path"}}},
		Containment:         &v1alpha1.Containment{Selector: map[string]string{"app": "pay"}},
	}}
}

func TestBuildAgentDetailProtection(t *testing.T) {
	snap := Snapshot{AgentPolicies: []*v1alpha1.AgentPolicy{weakPolicy()},
		Routes: []*v1alpha1.GatewayPolicy{
			{ObjectMeta: metav1.ObjectMeta{Name: "tools"}, Spec: v1alpha1.GatewayPolicySpec{Profile: "strict", Protocols: []string{"MCP"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "a2a"}, Spec: v1alpha1.GatewayPolicySpec{Profile: "strict", Protocols: []string{"A2A"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "chat"}, Spec: v1alpha1.GatewayPolicySpec{Protocols: []string{"LLM_CHAT"}}},
		}}
	d, ok := BuildAgentDetail(catalog.Default(), snap, "payments", nil, nil)
	if !ok {
		t.Fatal("policy not found")
	}
	var got []string
	for _, r := range d.Risks {
		got = append(got, r.Severity.String()+" "+r.Setting)
	}
	want := []string{"high spec.flow.mode", "medium spec.sessionSource", "medium spec.containment.enforce", "low spec.requireApproval"}
	if !slices.Equal(got, want) || !d.Urgent() {
		t.Fatalf("risks:\n got %v\nwant %v", got, want)
	}
	pr := d.Protection()
	if pr.FlowMode != "monitor" || pr.FlowMatch != "taint" || pr.SessionSource != "client" || pr.Containment != "detect only" || len(pr.ToolClasses) != 1 || len(pr.CallOrder) != 1 || pr.Definitions != 1 {
		t.Fatalf("protection: %+v", pr)
	}
	// Coverage: the ids on tool calls and results under the built-in default
	// profile; routes that carry tool calls on another profile are named.
	if !d.BuiltinProfile || d.CoverageProfile != "default" || len(d.Coverage.Rows) == 0 {
		t.Fatalf("coverage: %+v", d)
	}
	for _, r := range d.Coverage.Rows {
		if slices.Equal(r.Directions, []string{string(domain.DirectionPrompt)}) {
			t.Fatalf("a prompt-only id is not tool-call coverage: %s", r.ID)
		}
	}
	if len(d.ToolRoutes) != 1 || d.ToolRoutes[0].Name != "tools" {
		t.Fatalf("tool routes on another profile: %+v", d.ToolRoutes)
	}
	// Unset fields show the guard's defaults.
	plain := Snapshot{AgentPolicies: []*v1alpha1.AgentPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://acme/a"}}}}}
	d, _ = BuildAgentDetail(catalog.Default(), plain, "p", nil, nil)
	if pr := d.Protection(); pr.FlowMode != "approve" || pr.SessionSource != "verified" || pr.Containment != "" || len(d.Risks) != 0 {
		t.Fatalf("defaults: %+v %+v", pr, d.Risks)
	}
}

// text is a page as the docs tests read it: tags removed, spaces squeezed.
func text(html string) string {
	return strings.Join(strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(html, " ")), " ")
}

func TestAgentPagesShowRisks(t *testing.T) {
	f := newFake()
	f.snap.AgentPolicies = append(f.snap.AgentPolicies, weakPolicy())
	_, h := newServer(t, f, Auth{LocalToken: "tok"})
	for p, wants := range map[string][]string{
		"/agents/payments": {"Settings that weaken this policy", `role="alert"`, `<span class="sev high">High</span>`,
			"flow control only reports (monitor)", "kubectl -n cigua-system edit agentpolicy payments", "cigua coverage --config DIR",
			"flow control monitor reports only", "session client", "containment detect only", "files/write", "path",
			"Coverage of their tool calls", `href="/detectors?status=not+measured"`, "rated under profile default (built in)"},
		"/agents":                           {"risks High 4 settings weaken it", "risks none found"},
		"/agents?risk=with+risks":           {"payments"},
		"/agents?q=sessionSource%3A+client": {"payments"},
	} {
		w := do(h, "GET", p, nil, cookie)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d\n%s", p, w.Code, w.Body.String())
		}
		body := w.Body.String() + "\n" + text(w.Body.String())
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", p, want)
			}
		}
	}
	// A policy with only low risks is a card, not an alert.
	low := weakPolicy()
	low.Name, low.Spec.Flow, low.Spec.SessionSource, low.Spec.Containment = "low", nil, "", nil
	f.snap.AgentPolicies = []*v1alpha1.AgentPolicy{low}
	_, h = newServer(t, f, Auth{LocalToken: "tok"})
	if b := do(h, "GET", "/agents/low", nil, cookie).Body.String(); strings.Contains(b, `role="alert"><strong>Settings`) || !strings.Contains(b, "has no toolClasses entry") {
		t.Fatalf("low risks: %s", text(b))
	}
}

func TestAgentsFilterAndExportRisks(t *testing.T) {
	snap := newFake().snap
	snap.AgentPolicies = append(snap.AgentPolicies, weakPolicy())
	v := BuildAgents(snap)
	if v.Severe() != 1 || len(v.RisksOf(snap.AgentPolicies[0])) != 0 {
		t.Fatalf("risks: %+v", v.Risks)
	}
	if got := FilterAgents(v, url.Values{"risk": {"none"}}); len(got.Policies) != 1 || got.Policies[0].Name != "support" {
		t.Fatalf("risk=none: %+v", got.Policies)
	}
	tab := v.Tables()[0]
	if tab.Header[len(tab.Header)-1] != "risks" || !strings.Contains(tab.Rows[1][len(tab.Header)-1], "monitor") {
		t.Fatalf("export: %v %v", tab.Header, tab.Rows)
	}
}

func TestAttentionNamesWeakSettings(t *testing.T) {
	now := time.Now()
	snap := newFake().snap
	snap.AgentPolicies = append(snap.AgentPolicies, weakPolicy())
	o := BuildOverview(nil, snap, nil)
	l := live{approvalsErr: ErrNotConfigured, qErr: ErrNotConfigured}
	// An unpolicied agent: the same line says it.
	items := BuildAttention(o, snap, l, now)
	var line Attention
	for _, a := range items {
		if strings.Contains(a.Text, "no policy") {
			line = a
		}
	}
	if !strings.Contains(line.Detail, "1 agent policy and 1 route have a high-severity risk") {
		t.Fatalf("merged detail: %+v", items)
	}
	// Every agent policied: a line of its own, linked to the filtered list.
	snap.Assets = nil
	items = BuildAttention(o, snap, l, now)
	found := false
	for _, a := range items {
		if a.Text == "1 agent policy and 1 route have a high-severity risk" && a.Href == "/agents?risk=with+risks" && a.Level == "bad" {
			found = true
		}
		if strings.Contains(a.Text, "no policy") {
			t.Fatalf("no unpolicied agent left: %+v", a)
		}
	}
	if !found || len(items) > 9 {
		t.Fatalf("weak settings line: %+v", items)
	}
	// Only a route: the line links to routes.
	snap.AgentPolicies = snap.AgentPolicies[:1]
	for _, a := range BuildAttention(o, snap, l, now) {
		if strings.HasPrefix(a.Text, "1 route has") && a.Href != "/routes?risk=with+risks" {
			t.Fatalf("route-only line: %+v", a)
		}
	}
}

func TestRoutePageRisks(t *testing.T) {
	f := newFake()
	f.snap.Profiles = []*v1alpha1.SecurityProfile{{ObjectMeta: metav1.ObjectMeta{Name: "strict", Namespace: "cigua-system"}}}
	_, h := newServer(t, f, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/routes/openai-route", nil, cookie).Body.String()
	for _, want := range []string{`<span class="sev high">High</span><span>fails open`, "Fix <code>spec.failureMode</code>",
		"kubectl edit gatewaypolicy openai-route", "In profile strict", "attacks across turns are not assessed",
		"kubectl -n cigua-system edit securityprofile strict"} {
		if !strings.Contains(b, want) {
			t.Errorf("route page lacks %q\n%s", want, text(b))
		}
	}
	// The built-in default profile has no object to edit.
	f.snap.Routes[0].Spec.Profile = ""
	_, h = newServer(t, f, Auth{LocalToken: "tok"})
	if b := do(h, "GET", "/routes/openai-route", nil, cookie).Body.String(); !strings.Contains(b, "default (built in)") || !strings.Contains(b, "apply a SecurityProfile named <code>default</code>") {
		t.Fatalf("built-in profile: %s", text(b))
	}
}

// TestGuideConsoleExample checks the guide 07 strings about risks against
// the example configuration it serves.
func TestGuideConsoleExample(t *testing.T) {
	b, err := v1alpha1.LoadDir("../../../examples/guard/config")
	if err != nil {
		t.Fatal(err)
	}
	snap := Snapshot{AgentPolicies: b.AgentPolicies, Routes: b.GatewayPolicies}
	for _, p := range b.Profiles {
		snap.Profiles = append(snap.Profiles, p)
	}
	f := newFake()
	f.snap = snap
	_, h := newServer(t, f, Auth{LocalToken: "tok"})
	for p, wants := range map[string][]string{
		"/agents":                {"support-agents default action: block", "risks Low 2 settings weaken it"},
		"/agents/support-agents": {"Settings that weaken this policy Low approval tool */refund has no toolClasses entry", "flow control approve"},
		"/routes":                {"9 not measured Medium MCP without OAuth (mcpAuth)"},
	} {
		got := text(do(h, "GET", p, nil, cookie).Body.String())
		for _, want := range wants {
			if p == "/routes" {
				want = want[strings.Index(want, "Medium"):] // counts depend on the scorecards and plugins
			}
			if !strings.Contains(got, want) {
				t.Errorf("%s lacks %q:\n%s", p, want, got)
			}
		}
	}
}
