package k8s

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/core/domain"
)

func scheme(t *testing.T) *runtime.Scheme {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScanPolicyCreatesAndUpdatesKyvernoPolicy(t *testing.T) {
	sp := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "models", UID: "u1"}, Spec: v1alpha1.ScanPolicySpec{
		ImageReferences: []string{"reg/models/*"}, RequireSignature: true, PublicKeys: []string{"PEM"},
		RequiredAttestations: []string{domain.PredicateScan},
	}}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(sp).WithStatusSubresource(sp).Build()
	r := &ScanPolicyReconciler{Client: c}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "models"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(ClusterPolicyGVK)
	if err := c.Get(context.Background(), client.ObjectKey{Name: "thureon-models"}, got); err != nil {
		t.Fatalf("ClusterPolicy not created: %v", err)
	}
	if got.GetOwnerReferences()[0].Name != "models" {
		t.Fatal("ClusterPolicy must be owned by the ScanPolicy")
	}
	// Update the ScanPolicy; the ClusterPolicy follows.
	var cur v1alpha1.ScanPolicy
	_ = c.Get(context.Background(), req.NamespacedName, &cur)
	if cur.Status.GeneratedPolicy != "thureon-models" {
		t.Fatalf("status not updated: %+v", cur.Status)
	}
	cur.Spec.Mode = "Audit"
	if err := c.Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	_ = c.Get(context.Background(), client.ObjectKey{Name: "thureon-models"}, got)
	acts := got.Object["spec"].(map[string]any)["validationActions"].([]any)
	if acts[0] != "Audit" {
		t.Fatalf("policy not updated: %v", acts)
	}
}

func TestScanPolicyInvalidSpecSetsCondition(t *testing.T) {
	sp := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "bad"}, Spec: v1alpha1.ScanPolicySpec{ImageReferences: []string{"x"}}}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(sp).WithStatusSubresource(sp).Build()
	if _, err := (&ScanPolicyReconciler{Client: c}).Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "bad"}}); err != nil {
		t.Fatal(err)
	}
	var cur v1alpha1.ScanPolicy
	_ = c.Get(context.Background(), types.NamespacedName{Name: "bad"}, &cur)
	if len(cur.Status.Conditions) != 1 || cur.Status.Conditions[0].Reason != "InvalidSpec" {
		t.Fatalf("want InvalidSpec condition, got %+v", cur.Status.Conditions)
	}
}

func TestSkillTrustLifecycle(t *testing.T) {
	st := &v1alpha1.SkillTrust{ObjectMeta: metav1.ObjectMeta{Name: "pdf", Namespace: "agents"},
		Spec: v1alpha1.SkillTrustSpec{Name: "pdf", Digest: "sha256:aa", Desired: "trusted", Reason: "reviewed"}}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(st).WithStatusSubresource(st).Build()
	r := &SkillTrustReconciler{Client: c, Now: func() time.Time { return time.Unix(0, 0) }}
	key := types.NamespacedName{Name: "pdf", Namespace: "agents"}
	step := func(desired string) v1alpha1.SkillTrust {
		var cur v1alpha1.SkillTrust
		_ = c.Get(context.Background(), key, &cur)
		cur.Spec.Desired = desired
		_ = c.Update(context.Background(), &cur)
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		_ = c.Get(context.Background(), key, &cur)
		return cur
	}
	if s := step("trusted"); s.Status.State != "trusted" {
		t.Fatalf("state %q", s.Status.State)
	}
	if s := step("revoked"); s.Status.State != "revoked" {
		t.Fatalf("state %q", s.Status.State)
	}
	if s := step("trusted"); s.Status.State != "revoked" {
		t.Fatalf("revoked -> trusted must be refused (re-evaluate first), got %q", s.Status.State)
	}
	if s := step("reevaluate"); s.Status.State != "reevaluate" || len(s.Status.History) != 3 {
		t.Fatalf("state %q history %v", s.Status.State, s.Status.History)
	}
}
