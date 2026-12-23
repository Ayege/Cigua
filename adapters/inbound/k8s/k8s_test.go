package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/outbound/argo"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func scheme(t *testing.T) *runtime.Scheme {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScanPolicyCreatesAndUpdatesKyvernoPolicy(t *testing.T) {
	spec := signedModels()
	spec.RequiredAttestations = []string{domain.PredicateScan}
	sp := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "models", UID: "u1"}, Spec: spec}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(sp).WithStatusSubresource(sp).Build()
	r := &ScanPolicyReconciler{Client: c}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "models"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(ClusterPolicyGVK)
	if err := c.Get(context.Background(), client.ObjectKey{Name: "cigua-models"}, got); err != nil {
		t.Fatalf("ClusterPolicy not created: %v", err)
	}
	if got.GetOwnerReferences()[0].Name != "models" {
		t.Fatal("ClusterPolicy must be owned by the ScanPolicy")
	}
	// Update the ScanPolicy; the ClusterPolicy follows.
	var cur v1alpha1.ScanPolicy
	_ = c.Get(context.Background(), req.NamespacedName, &cur)
	if cur.Status.GeneratedPolicy != "cigua-models" {
		t.Fatalf("status not updated: %+v", cur.Status)
	}
	cur.Spec.Mode = "Audit"
	if err := c.Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
	// Metadata added by hand to the generated policy is put back as
	// rendered, like its spec: the policy is an admission control.
	labels, notes := got.GetLabels(), got.GetAnnotations()
	labels["team"] = "payments"
	notes["policies.kyverno.io/scored"] = "false"
	got.SetLabels(labels)
	got.SetAnnotations(notes)
	if err := c.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	_ = c.Get(context.Background(), client.ObjectKey{Name: "cigua-models"}, got)
	acts := got.Object["spec"].(map[string]any)["validationActions"].([]any)
	if acts[0] != "Audit" {
		t.Fatalf("policy not updated: %v", acts)
	}
	if _, ok := got.GetLabels()["team"]; ok {
		t.Fatalf("a label added by hand stayed on the generated policy: %v", got.GetLabels())
	}
	if _, ok := got.GetAnnotations()["policies.kyverno.io/scored"]; ok {
		t.Fatalf("an annotation added by hand stayed on the generated policy: %v", got.GetAnnotations())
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

// The status Kyverno v1.20.0 declares for an ImageValidatingPolicy (the
// fixture is cut from its CRD) is read as it is: ready from
// status.conditionStatus.ready, the reasons from .message and the conditions
// that do not hold (False and Unknown), none from a condition that holds.
func TestKyvernoReadyReadsTheKyverno120Status(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "kyverno-1.20.0-imagevalidatingpolicy-status.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]map[string]any
	if err := yaml.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	policy := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: runtime.DeepCopyJSON(fixture[name])}
	}
	if ready, why := kyvernoReady(policy("ready")); !ready || why != "" {
		t.Errorf("ready fixture: got ready=%v why=%q", ready, why)
	}
	ready, why := kyvernoReady(policy("notReady"))
	if ready {
		t.Fatal("not-ready fixture read as ready")
	}
	for _, want := range []string{"policy is not ready", "webhook not configured", "permissions not checked yet"} {
		if !strings.Contains(why, want) {
			t.Errorf("reason lacks %q: %q", want, why)
		}
	}
	if strings.Contains(why, "cached") {
		t.Errorf("a condition that holds is not a reason: %q", why)
	}
	// A ready that is not a boolean, or a status of another shape, is not ready.
	for name, status := range map[string]map[string]any{
		"ready as a string":  {"conditionStatus": map[string]any{"ready": "true"}},
		"ready under status": {"ready": true},
		"no status":          nil,
	} {
		p := &unstructured.Unstructured{Object: map[string]any{}}
		if status != nil {
			p.Object["status"] = status
		}
		if ok, _ := kyvernoReady(p); ok {
			t.Errorf("%s read as ready", name)
		}
	}
}

// Ready follows the readiness Kyverno reports for the generated
// ImageValidatingPolicy (status.conditionStatus.ready; Kyverno 1.20 has no
// Ready condition). Until Kyverno reports it ready, nothing says the policy
// is enforced, so the ScanPolicy is not Ready and is checked again.
func TestScanPolicyReadyFollowsKyverno(t *testing.T) {
	notReady := map[string]any{"conditionStatus": map[string]any{"ready": false, "message": "policy not loaded", "conditions": []any{
		map[string]any{"type": "WebhookConfigured", "status": "False", "reason": "Failed", "message": "webhook not configured"},
		map[string]any{"type": "RBACPermissionsGranted", "status": "True", "reason": "Succeeded", "message": "granted"}}}}
	for name, tc := range map[string]struct {
		status  map[string]any // the ImageValidatingPolicy's status; nil: it is created by the reconcile
		ready   metav1.ConditionStatus
		reason  string
		message string
		requeue time.Duration
	}{
		"just created": {nil, metav1.ConditionFalse, "KyvernoNotReady", "Kyverno has not reported", time.Minute},
		"not ready":    {notReady, metav1.ConditionFalse, "KyvernoNotReady", "policy not loaded; webhook not configured", time.Minute},
		"ready":        {map[string]any{"conditionStatus": map[string]any{"ready": true}}, metav1.ConditionTrue, "KyvernoReady", "ready", 0},
	} {
		t.Run(name, func(t *testing.T) {
			sp := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "models", UID: "u1"}, Spec: signedModels()}
			b := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(sp).WithStatusSubresource(sp)
			if tc.status != nil {
				ivp := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{}, "status": tc.status}}
				ivp.SetGroupVersionKind(ClusterPolicyGVK)
				ivp.SetName("cigua-models")
				ivp.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(sp, v1alpha1.GroupVersion.WithKind("ScanPolicy"))})
				b.WithObjects(ivp)
			}
			c := b.Build()
			res, err := (&ScanPolicyReconciler{Client: c}).Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "models"}})
			if err != nil {
				t.Fatal(err)
			}
			if res.RequeueAfter != tc.requeue {
				t.Errorf("requeue after %s, want %s", res.RequeueAfter, tc.requeue)
			}
			var cur v1alpha1.ScanPolicy
			if err := c.Get(context.Background(), types.NamespacedName{Name: "models"}, &cur); err != nil {
				t.Fatal(err)
			}
			cond := meta.FindStatusCondition(cur.Status.Conditions, "Ready")
			if cond == nil || cond.Status != tc.ready || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.message) {
				t.Fatalf("want Ready=%s/%s with %q, got %+v", tc.ready, tc.reason, tc.message, cond)
			}
			if strings.Contains(cond.Message, "granted") {
				t.Errorf("a condition that holds is not a reason: %q", cond.Message)
			}
			if cur.Status.GeneratedPolicy != "cigua-models" {
				t.Errorf("the policy exists either way: generatedPolicy %q", cur.Status.GeneratedPolicy)
			}
		})
	}
}

// An ImageValidatingPolicy with the generated name that the ScanPolicy
// does not control is someone else's: the reconciler never rewrites it or
// makes itself its controller (which would let a ScanPolicy author replace
// a Kyverno policy they cannot write, and delete it with the ScanPolicy).
func TestScanPolicyLeavesAForeignPolicyAlone(t *testing.T) {
	for name, owners := range map[string][]metav1.OwnerReference{
		"no owner":              nil,
		"an earlier ScanPolicy": {{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ScanPolicy", Name: "models", UID: "old", Controller: ptr(true)}},
		"not the controller":    {{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ScanPolicy", Name: "models", UID: "u1"}},
	} {
		t.Run(name, func(t *testing.T) {
			sp := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "models", UID: "u1"}, Spec: signedModels()}
			theirs := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"validationActions": []any{"Deny"}}}}
			theirs.SetGroupVersionKind(ClusterPolicyGVK)
			theirs.SetName("cigua-models")
			theirs.SetOwnerReferences(owners)
			c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(sp, theirs).WithStatusSubresource(sp).Build()
			r := &ScanPolicyReconciler{Client: c}
			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "models"}}
			res, err := r.Reconcile(context.Background(), req)
			if err != nil {
				t.Fatalf("a name conflict is a state to report, not an error to retry: %v", err)
			}
			if res.RequeueAfter != time.Minute {
				t.Errorf("requeue after %s, want a minute: the name may be freed", res.RequeueAfter)
			}
			got := &unstructured.Unstructured{}
			got.SetGroupVersionKind(ClusterPolicyGVK)
			if err := c.Get(context.Background(), client.ObjectKey{Name: "cigua-models"}, got); err != nil {
				t.Fatal(err)
			}
			if !equality.Semantic.DeepEqual(got.Object["spec"], theirs.Object["spec"]) || !equality.Semantic.DeepEqual(got.GetOwnerReferences(), owners) {
				t.Fatalf("a policy the ScanPolicy does not control was taken over: spec %v, owners %v", got.Object["spec"], got.GetOwnerReferences())
			}
			var cur v1alpha1.ScanPolicy
			if err := c.Get(context.Background(), req.NamespacedName, &cur); err != nil {
				t.Fatal(err)
			}
			if ready := meta.FindStatusCondition(cur.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "NameConflict" {
				t.Fatalf("want Ready=False/NameConflict, got %+v", ready)
			}
			if cur.Status.GeneratedPolicy != "" {
				t.Errorf("status names policy %q, which the ScanPolicy did not generate", cur.Status.GeneratedPolicy)
			}

			// The name is free again: the ScanPolicy renders its own.
			if err := c.Delete(context.Background(), got); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Reconcile(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(context.Background(), client.ObjectKey{Name: "cigua-models"}, got); err != nil || !metav1.IsControlledBy(got, sp) {
				t.Fatalf("policy not created once the name was free: %v, owners %v", err, got.GetOwnerReferences())
			}
		})
	}
}

// signedModels is a valid ScanPolicy spec: signed images under reg/models.
func signedModels() v1alpha1.ScanPolicySpec {
	return v1alpha1.ScanPolicySpec{ImageReferences: []string{"reg/models/*"}, RequireSignature: true, PublicKeys: []string{"PEM"}}
}

// Without Kyverno nothing enforces a ScanPolicy, so it never reads
// Ready, and it is retried until Kyverno is installed.
func TestScanPolicyReportsThatKyvernoIsNotInstalled(t *testing.T) {
	rendered := v1alpha1.ScanPolicyStatus{GeneratedPolicy: "cigua-models", Conditions: []metav1.Condition{
		{Type: "Ready", Status: metav1.ConditionTrue, Reason: reasonKyvernoReady, LastTransitionTime: metav1.Now()}}}
	for name, tc := range map[string]struct {
		spec    v1alpha1.ScanPolicySpec
		status  v1alpha1.ScanPolicyStatus
		answer  func(schema.GroupVersionKind) error
		reason  string
		requeue time.Duration
	}{
		"not installed":             {signedModels(), v1alpha1.ScanPolicyStatus{}, noMatch, "KyvernoNotInstalled", time.Minute},
		"removed after it rendered": {signedModels(), rendered, removed, "KyvernoNotInstalled", time.Minute},
		"invalid spec first":        {v1alpha1.ScanPolicySpec{ImageReferences: []string{"x"}}, v1alpha1.ScanPolicyStatus{}, noMatch, "InvalidSpec", 0},
	} {
		t.Run(name, func(t *testing.T) {
			sp := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "models", UID: "u1"}, Spec: tc.spec, Status: tc.status}
			b := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(sp).WithStatusSubresource(sp)
			notServed(ClusterPolicyGVK.Group, tc.answer)(b)
			c := b.Build()
			res, err := (&ScanPolicyReconciler{Client: c}).Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "models"}})
			if err != nil {
				t.Fatalf("a missing CRD is a state to report, not an error to retry: %v", err)
			}
			if res.RequeueAfter != tc.requeue {
				t.Errorf("requeue after %s, want %s", res.RequeueAfter, tc.requeue)
			}
			var cur v1alpha1.ScanPolicy
			if err := c.Get(context.Background(), types.NamespacedName{Name: "models"}, &cur); err != nil {
				t.Fatal(err)
			}
			if ready := meta.FindStatusCondition(cur.Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != tc.reason {
				t.Fatalf("want Ready=False/%s, got %+v", tc.reason, ready)
			}
			if cur.Status.GeneratedPolicy != "" {
				t.Errorf("status names policy %q, which does not exist", cur.Status.GeneratedPolicy)
			}
		})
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

func TestGuardConfigRendersConfigMap(t *testing.T) {
	s := scheme(t)
	_ = corev1.AddToScheme(s)
	prof := &v1alpha1.SecurityProfile{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "cigua-system"}, Spec: v1alpha1.SecurityProfileSpec{DefaultAction: "block"}}
	ap := &v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "support", Namespace: "agents"}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://x/*"}}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(prof, ap).Build()
	// "agents" is a second policy namespace: its AgentPolicy counts.
	r := &GuardConfigReconciler{Client: c, Namespace: "cigua-system", Name: "cigua-guard-config", PolicyNamespaces: []string{"cigua-system", "agents"}}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "cigua-system", Name: "cigua-guard-config"}, &cm); err != nil {
		t.Fatal(err)
	}
	y, ok := cm.Data["agentpolicy.agents.support.yaml"]
	if !ok || len(cm.Data) != 2 {
		t.Fatalf("unexpected ConfigMap data keys: %v", cm.Data)
	}
	// The rendered document must load back through the same loader the guard uses.
	dir := t.TempDir()
	for k, v := range cm.Data {
		_ = os.WriteFile(filepath.Join(dir, k), []byte(v), 0o600)
	}
	b, err := v1alpha1.LoadDir(dir)
	if err != nil || len(b.AgentPolicies) != 1 || b.Profiles["default"] == nil {
		t.Fatalf("guard cannot load rendered config: %v\n%s", err, y)
	}
}

func TestRedTeamCampaignSchedulesAndReports(t *testing.T) {
	s := scheme(t)
	base := 10
	c := &v1alpha1.RedTeamCampaign{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "ai", UID: "u2", Generation: 1}, Spec: v1alpha1.RedTeamCampaignSpec{
		Target: "http://chat.ai.svc/v1", Model: "m", Schedule: "0 2 * * *", Suites: []string{"full"}, Baseline: &base,
		APIKeySecretRef: &v1alpha1.SecretKeyRef{Name: "llm", Key: "key"}, JudgePluginsConfigMap: "judges",
		MaxProbeErrors: 2, RefusalStatuses: []int{422, 451}}}
	finished := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Workflow",
		"metadata": map[string]any{"name": "cigua-rt-nightly-123", "namespace": "ai", "labels": map[string]any{"cigua.dev/campaign": "nightly"},
			"annotations": map[string]any{GenerationAnnotation: "1"}},
		"status": map[string]any{"phase": "Failed", "finishedAt": "2026-12-01T02:10:00Z", "nodes": map[string]any{
			"n1": map[string]any{"outputs": map[string]any{"parameters": []any{map[string]any{"name": "report",
				"value": `{"risk":64,"passed":false,"attempted":22,"succeeded":14,"errored":2}`}}}}}},
	}}
	cl := fake.NewClientBuilder().WithScheme(s).WithObjects(c, finished).WithStatusSubresource(c).Build()
	r := &RedTeamCampaignReconciler{Client: cl, Namespaces: []string{"ai"}}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ai", Name: "nightly"}}); err != nil {
		t.Fatal(err)
	}
	cw := &unstructured.Unstructured{}
	cw.SetGroupVersionKind(argoGVK)
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: "ai", Name: "cigua-rt-nightly"}, cw); err != nil {
		t.Fatalf("CronWorkflow not created: %v", err)
	}
	b, _ := json.Marshal(cw.Object)
	for _, want := range []string{`"schedules":["0 2 * * *"]`, `"--baseline-risk","10"`, `"secretKeyRef":{"key":"key","name":"llm"}`, `/etc/cigua/plugins/plugins.yaml`,
		`"--max-probe-errors","2"`, `"--refusal-status","422,451"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("CronWorkflow missing %s", want)
		}
	}
	var cur v1alpha1.RedTeamCampaign
	_ = cl.Get(context.Background(), types.NamespacedName{Namespace: "ai", Name: "nightly"}, &cur)
	if cur.Status.RiskScore == nil || *cur.Status.RiskScore != 64 || *cur.Status.Passed || cur.Status.Conditions[0].Reason != "GateFailed" {
		t.Fatalf("status not updated from the workflow report: %+v", cur.Status)
	}
	// The errored probes are part of the result, in status and history.
	if cur.Status.Attempted != 22 || cur.Status.Errored != 2 || len(cur.Status.RecentRuns) != 1 || cur.Status.RecentRuns[0].Errored != 2 {
		t.Fatalf("status must show the errored probes: %+v", cur.Status)
	}
}

var argoGVK = argo.CronWorkflowGVK

type staticSource struct{ assets []domain.Asset }

func (s staticSource) Name() string                                     { return "static" }
func (s staticSource) Discover(context.Context) ([]domain.Asset, error) { return s.assets, nil }

func TestInventoryLoop(t *testing.T) {
	stale := &v1alpha1.AIAsset{ObjectMeta: metav1.ObjectMeta{Name: "endpoint-gone-abcdef", Namespace: "ai", Labels: map[string]string{v1alpha1.ManagedByLabelKey: "cigua"}}}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(stale).Build()
	l := publicEndpointLoop(c)
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var as v1alpha1.AIAssetList
	_ = c.List(context.Background(), &as)
	if len(as.Items) != 1 || as.Items[0].Spec.Name != "vllm" {
		t.Fatalf("want only the vllm AIAsset (stale removed), got %+v", as.Items)
	}
	res := reportResults(t, c, "ai")
	if len(res) != 1 || res[0].(map[string]any)["policy"] != "CG-POS-001" {
		t.Fatalf("unexpected results %v", res)
	}
}

// The register is written by people: an inventory run keeps it and posture
// sees it (Phase 20.4, CG-POS-017). A run in which the source fails finds
// nothing, and removes neither the AIAsset nor its register.
func TestInventoryLoopKeepsTheRegister(t *testing.T) {
	s := scheme(t)
	c := fake.NewClientBuilder().WithScheme(s).Build()
	var seen map[string]any
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RulePosture: func(in map[string]any) domain.Decision {
		if as, _ := in["assets"].([]any); len(as) > 0 {
			seen = as[0].(map[string]any)["properties"].(map[string]any)
		}
		return domain.Decision{Extra: map[string]any{"violations": []any{}}}
	}}}
	cat, _ := domain.NewCatalog(nil)
	l := &InventoryLoop{Client: c, Fallback: "ai",
		Discover: discoverer(c, domain.Asset{Kind: domain.AssetEndpoint, Name: "vllm", Location: "ai/deployment/vllm", Properties: map[string]string{"namespace": "ai"}}),
		Posture:  &app.EvaluatePosture{Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var as v1alpha1.AIAssetList
	_ = c.List(context.Background(), &as)
	a := as.Items[0]
	a.Spec.Register = &v1alpha1.AIRegister{Owner: "ml-team", RiskTier: "high", Controls: []string{"logging"}}
	if err := c.Update(context.Background(), &a); err != nil {
		t.Fatal(err)
	}
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var cur v1alpha1.AIAsset
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: a.Namespace, Name: a.Name}, &cur)
	if cur.Spec.Register == nil || cur.Spec.Register.Owner != "ml-team" {
		t.Fatalf("register lost on re-inventory: %+v", cur.Spec)
	}
	if seen["risk_tier"] != "high" || seen["owner"] != "ml-team" {
		t.Fatalf("posture did not see the register: %v", seen)
	}
	l.Discover.Sources = []ports.InventorySource{fakes.Source{N: "kubernetes", Err: errors.New("list deployments: forbidden")}}
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	cur = v1alpha1.AIAsset{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: a.Namespace, Name: a.Name}, &cur); err != nil || cur.Spec.Register == nil {
		t.Fatalf("a failed source removed the AIAsset or its register: %v, %+v", err, cur.Spec)
	}
}

func TestRedTeamCampaignModeTransitions(t *testing.T) {
	s := scheme(t)
	ctx := context.Background()
	key := types.NamespacedName{Namespace: "ai", Name: "nightly"}
	argoName := types.NamespacedName{Namespace: "ai", Name: "cigua-rt-nightly"}
	c := &v1alpha1.RedTeamCampaign{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "ai", UID: "u3", Generation: 1},
		Spec: v1alpha1.RedTeamCampaignSpec{Target: "http://chat.ai.svc/v1", Model: "m", Schedule: "0 2 * * *"}}
	cl := fake.NewClientBuilder().WithScheme(s).WithObjects(c).WithStatusSubresource(c).Build()
	r := &RedTeamCampaignReconciler{Client: cl, Namespaces: []string{"ai"}}
	reconcile := func() ctrl.Result {
		t.Helper()
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	get := func(gvk schema.GroupVersionKind) (*unstructured.Unstructured, bool) {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(gvk)
		err := cl.Get(ctx, argoName, u)
		return u, err == nil
	}
	edit := func(f func(*v1alpha1.RedTeamCampaign)) {
		t.Helper()
		var cur v1alpha1.RedTeamCampaign
		if err := cl.Get(ctx, key, &cur); err != nil {
			t.Fatal(err)
		}
		f(&cur)
		cur.Generation++ // the fake client does not bump generations
		if err := cl.Update(ctx, &cur); err != nil {
			t.Fatal(err)
		}
	}

	reconcile()
	if _, ok := get(argo.CronWorkflowGVK); !ok {
		t.Fatal("scheduled campaign: CronWorkflow not created")
	}

	// Scheduled -> one-shot: the schedule stops and a Workflow runs.
	edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Schedule = "" })
	reconcile()
	if _, ok := get(argo.CronWorkflowGVK); ok {
		t.Fatal("one-shot campaign left its CronWorkflow running")
	}
	wf, ok := get(argo.WorkflowGVK)
	if !ok || wf.GetAnnotations()[GenerationAnnotation] != "2" {
		t.Fatalf("one-shot Workflow not created for generation 2: %v", wf.GetAnnotations())
	}

	// Unchanged spec: the run is left alone.
	if res := reconcile(); res.RequeueAfter != 5*time.Minute {
		t.Fatalf("unchanged campaign requeued after %s", res.RequeueAfter)
	}
	if again, _ := get(argo.WorkflowGVK); again.GetUID() != wf.GetUID() {
		t.Fatal("unchanged one-shot campaign was re-run")
	}

	// One-shot spec change: the run is replaced.
	edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Model = "m2" })
	if res := reconcile(); res.RequeueAfter >= time.Minute {
		t.Fatalf("spec change must delete and requeue soon, got %s", res.RequeueAfter)
	}
	if _, ok := get(argo.WorkflowGVK); ok {
		t.Fatal("stale one-shot Workflow not deleted")
	}
	reconcile()
	wf, ok = get(argo.WorkflowGVK)
	if b, _ := json.Marshal(wf.Object); !ok || wf.GetAnnotations()[GenerationAnnotation] != "3" || !strings.Contains(string(b), `"m2"`) {
		t.Fatalf("one-shot Workflow not re-created from the new spec: %s", b)
	}

	// One-shot -> scheduled keeps the finished run (its report stays the latest).
	edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Schedule = "0 3 * * *" })
	reconcile()
	if _, ok := get(argo.CronWorkflowGVK); !ok {
		t.Fatal("CronWorkflow not created")
	}
	if _, ok := get(argo.WorkflowGVK); !ok {
		t.Fatal("switching to a schedule must not delete the finished run")
	}
}

func TestRedTeamCampaignAdoptsUnannotatedWorkflow(t *testing.T) {
	s := scheme(t)
	ctx := context.Background()
	c := &v1alpha1.RedTeamCampaign{ObjectMeta: metav1.ObjectMeta{Name: "once", Namespace: "ai", UID: "u4", Generation: 7},
		Spec: v1alpha1.RedTeamCampaignSpec{Target: "http://chat.ai.svc/v1", Model: "m"}}
	old := &unstructured.Unstructured{Object: argo.Workflow(c)}
	old.SetGroupVersionKind(argo.WorkflowGVK)
	old.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "RedTeamCampaign",
		Name: c.Name, UID: c.UID, Controller: ptr(true)}})
	cl := fake.NewClientBuilder().WithScheme(s).WithObjects(c, old).WithStatusSubresource(c).Build()
	r := &RedTeamCampaignReconciler{Client: cl, Namespaces: []string{"ai"}}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ai", Name: "once"}}); err != nil {
		t.Fatal(err)
	}
	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(argo.WorkflowGVK)
	if err := cl.Get(ctx, types.NamespacedName{Namespace: "ai", Name: "cigua-rt-once"}, got); err != nil {
		t.Fatalf("a Workflow from before generations were recorded must not be re-run on upgrade: %v", err)
	}
	if got.GetAnnotations()[GenerationAnnotation] != "7" {
		t.Fatalf("adopted Workflow not annotated: %v", got.GetAnnotations())
	}
}
