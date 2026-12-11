package wiring

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/adapters/inbound/k8s"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

var _ k8s.PolicyReviewer = CoverageFiles{}

// B308, ADR-0018 item 3: the operator rates the policy objects in the policy
// namespaces with the code `cigua coverage` runs and publishes the gaps
// (CG-POS-020, CG-POS-021) and the settings that weaken protection
// (CG-POS-028) in the PolicyReports, each on the object it is about. Objects
// outside the policy namespaces are not read, and a ScanPolicy that nothing
// enforces is no deterministic control.
func TestOperatorPublishesCoverageAndProtectionFindings(t *testing.T) {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	obj := func(name, ns string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: ns} }
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(
		&v1alpha1.SecurityProfile{ObjectMeta: obj("strict", "team-a")},
		&v1alpha1.AgentPolicy{ObjectMeta: obj("payments", "team-a"), Spec: v1alpha1.AgentPolicySpec{
			Agents: []string{"spiffe://cluster.local/ns/team-a/sa/pay"}, Flow: &v1alpha1.FlowControl{Mode: "monitor"}}},
		&v1alpha1.GatewayPolicy{ObjectMeta: obj("chat", "team-a"), Spec: v1alpha1.GatewayPolicySpec{TargetRef: "chat"}},
		&v1alpha1.AgentPolicy{ObjectMeta: obj("elsewhere", "other"), Spec: v1alpha1.AgentPolicySpec{
			Agents: []string{"spiffe://cluster.local/ns/other/sa/x"}, Flow: &v1alpha1.FlowControl{Mode: "monitor"}}},
		&v1alpha1.ScanPolicy{ObjectMeta: obj("models", ""), Status: v1alpha1.ScanPolicyStatus{Conditions: []metav1.Condition{
			{Type: "Ready", Status: metav1.ConditionFalse, Reason: "KyvernoNotInstalled", LastTransitionTime: metav1.Now()}}}},
	).Build()
	l := &k8s.InventoryLoop{Client: c, Fallback: "cigua-system", PolicyNamespaces: []string{"team-a"},
		Discover: &app.DiscoverAssets{Clock: fakes.Clock{T: time.Unix(0, 0)}},
		Posture: &app.EvaluatePosture{Policy: &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
			app.RulePosture: func(map[string]any) domain.Decision { return domain.Decision{} }}}, Catalog: catalog.Default(), Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}},
		Policies: CoverageFiles{}}
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	team := results(t, c, "PolicyReport", "team-a")
	cluster := results(t, c, "ClusterPolicyReport", "")
	for _, want := range []struct {
		in                  []map[string]any
		policy, kind, name  string
		message, notMessage string
	}{
		{team, "CG-POS-028", "AgentPolicy", "payments", "AgentPolicy payments: ", ""},
		{team, "CG-POS-021", "SecurityProfile", "strict", "SecurityProfile strict: CG-SC-003 is enabled but not-covered", ""},
		{team, "CG-POS-020", "SecurityProfile", "strict", "SecurityProfile strict: ", ""},
		// The route runs the built-in profile: it has no object or namespace.
		{cluster, "CG-POS-021", "", "", "SecurityProfile default: ", ""},
		{cluster, "CG-POS-028", "", "", "SecurityProfile default: ", ""},
	} {
		if !hasResult(want.in, want.policy, want.kind, want.name, want.message) {
			t.Errorf("no %s result on %s %q with message %q in\n%v", want.policy, want.kind, want.name, want.message, want.in)
		}
	}
	for _, r := range append(team, cluster...) {
		if strings.Contains(r["message"].(string), "elsewhere") {
			t.Errorf("an object outside the policy namespaces was reviewed: %v", r)
		}
	}
}

// results returns the results of Cigua's report of kind in ns.
func results(t *testing.T, c client.Client, kind, ns string) []map[string]any {
	t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: kind})
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "cigua-ai-posture"}, u); err != nil {
		t.Fatalf("%s %s: %v", kind, ns, err)
	}
	rs, _, _ := unstructured.NestedSlice(u.Object, "results")
	out := make([]map[string]any, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.(map[string]any))
	}
	return out
}

// hasResult reports a result for policy whose message starts with prefix and
// that refers to the cigua.dev object kind/name (none when kind is "").
func hasResult(rs []map[string]any, policy, kind, name, prefix string) bool {
	for _, r := range rs {
		if r["policy"] != policy || !strings.HasPrefix(r["message"].(string), prefix) {
			continue
		}
		refs, _ := r["resources"].([]any)
		if kind == "" {
			if len(refs) == 0 {
				return true
			}
			continue
		}
		for _, ref := range refs {
			m := ref.(map[string]any)
			if m["apiVersion"] == v1alpha1.GroupVersion.String() && m["kind"] == kind && m["name"] == name && m["namespace"] == "team-a" {
				return true
			}
		}
	}
	return false
}

// B458: the CLI, the guard and the operator find Bench scorecards in one
// order, the one they find the plugin index in: an explicit path, then
// $CIGUA_SCORECARDS, then the working directory's copy, then the image's.
// The index and the scorecards then come from the same place.
func TestDefaultLookupsShareOneOrder(t *testing.T) {
	image, work, env := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{
		filepath.Join(image, "scorecards"), filepath.Join(image, "plugins"),
		filepath.Join(work, "bench", "scorecards"), filepath.Join(work, "plugins"),
	} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(image, "plugins", "index.yaml"), filepath.Join(work, "plugins", "index.yaml")} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := imageDir
	imageDir = image
	t.Cleanup(func() { imageDir = old })
	t.Chdir(work)
	t.Setenv("CIGUA_SCORECARDS", "")
	if got, want := ScorecardDir(""), filepath.Join("bench", "scorecards"); got != want {
		t.Errorf("working directory and image: scorecards from %q, want %q", got, want)
	}
	if got, want := PluginIndexPath(""), filepath.Join("plugins", "index.yaml"); got != want {
		t.Errorf("working directory and image: index from %q, want %q", got, want)
	}
	if got := ScorecardDir("missing"); got != "missing" {
		t.Errorf("an explicit directory that does not exist: %q, want it as given", got)
	}
	t.Setenv("CIGUA_SCORECARDS", env)
	if got := ScorecardDir(""); got != env {
		t.Errorf("$CIGUA_SCORECARDS: %q", got)
	}
	t.Setenv("CIGUA_SCORECARDS", "")
	t.Chdir(t.TempDir())
	if got := ScorecardDir(""); got != filepath.Join(image, "scorecards") {
		t.Errorf("image only: scorecards from %q", got)
	}
	if got := PluginIndexPath(""); got != filepath.Join(image, "plugins", "index.yaml") {
		t.Errorf("image only: index from %q", got)
	}
}
