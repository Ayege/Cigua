package k8s

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/api/v1alpha1"
)

// podScheme adds core types (pods) to the package's test scheme.
func podScheme(t *testing.T) *runtime.Scheme {
	s := scheme(t)
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func agentPod(name, ns, sa string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{LabelAgent: "true"}},
		Spec: corev1.PodSpec{ServiceAccountName: sa}}
}

func labels(t *testing.T, c client.Client, ns, name string) map[string]string {
	var p corev1.Pod
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
		t.Fatal(err)
	}
	return p.Labels
}

// G7: a quarantine labels exactly the pods of that identity (the
// ClusterSPIFFEID then drops their SPIRE entries); lifting or expiry removes
// the label.
func TestQuarantineLabelsOnlyTheAgentsPods(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	q := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "q1", Namespace: "cigua-system"},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://acme.dev/ns/support/sa/bot", Reason: "hijack"}}
	expired := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "q2", Namespace: "cigua-system"},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://acme.dev/ns/billing/sa/bot", Until: now.Add(-time.Minute).Format(time.RFC3339)}}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(q, expired,
		agentPod("bot-1", "support", "bot"), agentPod("bot-2", "support", "bot"),
		agentPod("other", "support", "helper"), agentPod("bill", "billing", "bot")).Build()
	r := &QuarantineReconciler{Client: c, TrustDomain: "acme.dev", Now: func() time.Time { return now }}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"bot-1": true, "bot-2": true, "other": false} {
		if _, got := labels(t, c, "support", name)[LabelQuarantined]; got != want {
			t.Errorf("%s quarantined=%v, want %v", name, got, want)
		}
	}
	if _, got := labels(t, c, "billing", "bill")[LabelQuarantined]; got {
		t.Error("an expired quarantine must not label")
	}
	if err := c.Delete(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	if _, got := labels(t, c, "support", "bot-1")[LabelQuarantined]; got {
		t.Error("lifting the quarantine removes the label")
	}
}

func TestQuarantineRequeuesAtExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	q := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "q", Namespace: DefaultPolicyNamespace},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://td/ns/a/sa/b", Until: now.Add(90 * time.Second).Format(time.RFC3339)}}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(q).Build()
	res, err := (&QuarantineReconciler{Client: c, TrustDomain: "td", Now: func() time.Time { return now }}).Reconcile(context.Background(), ctrl.Request{})
	if err != nil || res.RequeueAfter != 90*time.Second {
		t.Fatalf("requeue %v err %v", res.RequeueAfter, err)
	}
}

// B193 (S-OP-1, S-OP-2): Cigua objects count only in the policy namespaces
// (by default the operator's own). A tenant who can create objects in their
// namespace cannot change guard decisions or quarantine other teams' pods.
func TestOperatorHonoursPolicyNamespacesOnly(t *testing.T) {
	in := func(ns string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: "p", Namespace: ns} }
	objs := []client.Object{agentPod("bot", "support", "bot"), agentPod("bill", "billing", "bot")}
	for ns, target := range map[string]string{"cigua-system": "support", "team-a": "billing"} {
		objs = append(objs,
			&v1alpha1.SecurityProfile{ObjectMeta: in(ns), Spec: v1alpha1.SecurityProfileSpec{DefaultAction: "allow"}},
			&v1alpha1.GatewayPolicy{ObjectMeta: in(ns)},
			&v1alpha1.AgentPolicy{ObjectMeta: in(ns), Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://acme.dev/*"}}},
			&v1alpha1.AgentQuarantine{ObjectMeta: in(ns), Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://acme.dev/ns/" + target + "/sa/bot"}})
	}
	ctx := context.Background()
	render := func(namespaces []string) map[string]string {
		t.Helper()
		c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(objs...).Build()
		r := &GuardConfigReconciler{Client: c, Namespace: "cigua-system", Name: "cfg", PolicyNamespaces: namespaces}
		if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
			t.Fatal(err)
		}
		var cm corev1.ConfigMap
		if err := c.Get(ctx, client.ObjectKey{Namespace: "cigua-system", Name: "cfg"}, &cm); err != nil {
			t.Fatal(err)
		}
		return cm.Data
	}
	for k := range render(nil) {
		if !strings.Contains(k, ".cigua-system.") {
			t.Errorf("an object outside the policy namespace reached the guard config: %s", k)
		}
	}
	if got := len(render([]string{"cigua-system", "team-a"})); got != 8 {
		t.Errorf("a namespace named in PolicyNamespaces counts too: %d documents, want 8", got)
	}

	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(objs...).Build()
	r := &QuarantineReconciler{Client: c, TrustDomain: "acme.dev"}
	if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	if _, got := labels(t, c, "support", "bot")[LabelQuarantined]; !got {
		t.Error("a quarantine in the policy namespace labels the agent's pods")
	}
	if _, got := labels(t, c, "billing", "bill")[LabelQuarantined]; got {
		t.Error("a quarantine in a tenant namespace must not label pods")
	}
}
