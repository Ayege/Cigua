package console

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
)

func scanPolicy(name string, gen int64, conds ...metav1.Condition) *v1alpha1.ScanPolicy {
	return &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: name, Generation: gen},
		Spec:   v1alpha1.ScanPolicySpec{ImageReferences: []string{"ghcr.io/acme/*"}, RequireSignature: true, Mode: "Enforce"},
		Status: v1alpha1.ScanPolicyStatus{Conditions: conds}}
}

func ready(status metav1.ConditionStatus, reason string, gen int64) metav1.Condition {
	return metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: reason + " message", ObservedGeneration: gen}
}

// A ScanPolicy whose spec says Enforce is enforced only when its Ready
// condition says so for the current spec.
func TestScanPolicyEnforcement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		sp       *v1alpha1.ScanPolicy
		enforced bool
		state    string
		reason   string
	}{
		{"ready", "cluster", scanPolicy("p", 2, ready(metav1.ConditionTrue, "KyvernoReady", 2)), true, "enforced", "KyvernoReady"},
		{"no kyverno", "cluster", scanPolicy("p", 1, ready(metav1.ConditionFalse, "KyvernoNotInstalled", 1)), false, "not enforced", "KyvernoNotInstalled"},
		{"kyverno not ready", "cluster", scanPolicy("p", 1, ready(metav1.ConditionFalse, "KyvernoNotReady", 1)), false, "not enforced", "KyvernoNotReady"},
		{"no status yet", "cluster", scanPolicy("p", 1), false, "not enforced", "NoStatus"},
		{"ready for an older spec", "cluster", scanPolicy("p", 3, ready(metav1.ConditionTrue, "KyvernoReady", 2)), false, "not enforced", "StaleStatus"},
		{"unknown ready", "cluster", scanPolicy("p", 1, ready(metav1.ConditionUnknown, "Pending", 1)), false, "not enforced", "Pending"},
		{"files", "local", scanPolicy("p", 0, ready(metav1.ConditionTrue, "KyvernoReady", 0)), false, "not checked", "ConfigFile"},
		// An operator from before the Kyverno readiness check wrote Ready
		// True as soon as it had applied the policy.
		{"ready for another reason", "cluster", scanPolicy("p", 1, ready(metav1.ConditionTrue, "Rendered", 1)), false, "not enforced", "Rendered"},
		{"audit", "cluster", audit(scanPolicy("p", 1, ready(metav1.ConditionTrue, "KyvernoReady", 1))), false, "audit", "KyvernoReady"},
	} {
		e := scanPolicyEnforcement(tc.mode, tc.sp)
		if e.Enforced != tc.enforced || e.State != tc.state || e.Reason != tc.reason {
			t.Errorf("%s: %+v", tc.name, e)
		}
		if tc.mode == "cluster" && ScanPolicyReady(tc.sp) != (tc.enforced || tc.state == "audit") {
			t.Errorf("%s: ScanPolicyReady %v", tc.name, ScanPolicyReady(tc.sp))
		}
	}
}

func audit(sp *v1alpha1.ScanPolicy) *v1alpha1.ScanPolicy {
	sp.Spec.Mode = "Audit"
	return sp
}

// The page, its export and its JSON say "not enforced" for a policy whose
// spec says Enforce when Kyverno is not installed, and "enforced" only for
// a Ready one.
func TestSupplyChainShowsEnforcement(t *testing.T) {
	d := newFake()
	d.snap.Mode = "cluster"
	d.snap.ScanPolicies = []*v1alpha1.ScanPolicy{
		scanPolicy("no-kyverno", 1, ready(metav1.ConditionFalse, "KyvernoNotInstalled", 1)),
		scanPolicy("fresh", 1),
		scanPolicy("live", 1, ready(metav1.ConditionTrue, "KyvernoReady", 1)),
		audit(scanPolicy("watch", 1, ready(metav1.ConditionTrue, "KyvernoReady", 1))),
	}
	_, h := newServer(t, d, Auth{IdentityHeader: "X-User"})
	body := do(h, "GET", "/supply-chain", nil, alice).Body.String()
	row := func(name string) string {
		i := strings.Index(body, "<td>"+name+"</td>")
		if i < 0 {
			t.Fatalf("no row %s in %s", name, body)
		}
		j := strings.Index(body[i:], "</tr>")
		return body[i : i+j]
	}
	if r := row("no-kyverno"); !strings.Contains(r, "not enforced") || !strings.Contains(r, "KyvernoNotInstalled") || strings.Contains(r, ">enforced<") {
		t.Errorf("no-kyverno row: %s", r)
	}
	if r := row("fresh"); !strings.Contains(r, "not enforced") || strings.Contains(r, ">enforced<") {
		t.Errorf("a policy without status must not show as enforced: %s", r)
	}
	if r := row("live"); !strings.Contains(r, ">enforced<") || strings.Contains(r, "not enforced") {
		t.Errorf("live row: %s", r)
	}
	if r := row("watch"); !strings.Contains(r, ">audit<") || strings.Contains(r, ">enforced<") {
		t.Errorf("an Audit policy admits what fails it: %s", r)
	}
	csv := do(h, "GET", "/supply-chain?format=csv&table=admission-policies", nil, alice).Body.String()
	if !strings.Contains(csv, "mode,enforced,enforcement_reason,enforcement_message") ||
		!strings.Contains(csv, "Enforce,not enforced,KyvernoNotInstalled") || !strings.Contains(csv, "Enforce,not enforced,NoStatus") ||
		!strings.Contains(csv, "Enforce,enforced,KyvernoReady") || !strings.Contains(csv, "Audit,audit,KyvernoReady") {
		t.Errorf("export: %s", csv)
	}
	var out struct {
		Policies []struct {
			Name     string `json:"name"`
			Enforced bool   `json:"enforced"`
			State    string `json:"enforcementState"`
			Reason   string `json:"enforcementReason"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(do(h, "GET", "/api/v1/supply-chain", nil, alice).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range out.Policies {
		got[p.Name] = fmt.Sprintf("%v %s %s", p.Enforced, p.State, p.Reason)
	}
	want := map[string]string{"no-kyverno": "false not enforced KyvernoNotInstalled", "fresh": "false not enforced NoStatus",
		"live": "true enforced KyvernoReady", "watch": "false audit KyvernoReady"}
	if !maps.Equal(got, want) {
		t.Errorf("json: %v", got)
	}
}
