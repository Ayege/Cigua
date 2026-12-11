package inventory

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

func deploy(ns, name, image string, labels map[string]string, mut func(*appsv1.Deployment)) *appsv1.Deployment {
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image}}}}}}
	if mut != nil {
		mut(d)
	}
	return d
}

func TestKubernetesDiscovery(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = v1alpha1.AddToScheme(s)
	priv := true
	objs := []runtime.Object{
		deploy("ai", "vllm", "vllm/vllm-openai:v0.11.0", map[string]string{"app": "vllm"}, nil),
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "vllm", Namespace: "ai"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Selector: map[string]string{"app": "vllm"}}},
		deploy("ai", "planner", "ghcr.io/acme/planner:1", map[string]string{"app": "planner", "cigua.dev/agent": "true"}, func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.ServiceAccountName = "planner"
			d.Spec.Template.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: &priv}
		}),
		deploy("ai", "github-mcp", "ghcr.io/github/github-mcp-server:latest", map[string]string{"app": "mcp"}, func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "TOKEN", Value: "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"}}
		}),
		deploy("web", "nginx", "nginx:1.27", map[string]string{"app": "web"}, nil),
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "planner-admin"}, RoleRef: rbacv1.RoleRef{Name: "cluster-admin"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "planner", Namespace: "ai"}}},
	}
	c := fake.NewClientBuilder().WithScheme(s).WithRuntimeObjects(objs...).Build()
	as, err := (&Kubernetes{Client: c, TrustDomain: "acme.dev"}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]domain.Asset{}
	for _, a := range as {
		by[a.Name] = a
	}
	if len(as) != 3 {
		t.Fatalf("want 3 AI assets (nginx ignored), got %d: %+v", len(as), as)
	}
	if v := by["vllm"]; v.Kind != domain.AssetEndpoint || v.Properties["exposure"] != "public" || v.Properties["engine"] != "vllm" {
		t.Errorf("vllm: %+v", v)
	}
	p := by["planner"]
	if p.Kind != domain.AssetAgent || p.Properties["privileged"] != "true" || p.Properties["cluster_admin"] != "true" ||
		p.Properties["agent_policy"] != "none" || p.Properties["spiffe_id"] != "spiffe://acme.dev/ns/ai/sa/planner" {
		t.Errorf("planner: %+v", p.Properties)
	}
	if m := by["github-mcp"]; m.Kind != domain.AssetMCPServer || m.Properties["secrets_in_config"] != "true" {
		t.Errorf("mcp: %+v", m)
	}
}

// B217: an agent counts as covered only by an AgentPolicy in a policy
// namespace (default cigua-system), the only ones the guard loads.
func TestKubernetesAgentPolicyFromPolicyNamespacesOnly(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = v1alpha1.AddToScheme(s)
	agent := deploy("ai", "planner", "ghcr.io/acme/planner:1", map[string]string{"cigua.dev/agent": "true"}, func(d *appsv1.Deployment) {
		d.Spec.Template.Spec.ServiceAccountName = "planner"
	})
	ap := func(ns string) *v1alpha1.AgentPolicy {
		return &v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: ns},
			Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://acme.dev/ns/ai/*"}}}
	}
	for _, c := range []struct {
		name      string
		policyIn  string
		policyNSs []string
		want      string
	}{
		{"tenant namespace, default policy namespace", "ai", nil, "none"},
		{"release namespace, default policy namespace", "cigua-system", nil, "present"},
		{"tenant namespace named as a policy namespace", "ai", []string{"cigua-system", "ai"}, "present"},
		{"release namespace not named", "cigua-system", []string{"policies"}, "none"},
	} {
		cl := fake.NewClientBuilder().WithScheme(s).WithRuntimeObjects(agent, ap(c.policyIn)).Build()
		as, err := (&Kubernetes{Client: cl, TrustDomain: "acme.dev", PolicyNamespaces: c.policyNSs}).Discover(context.Background())
		if err != nil || len(as) != 1 {
			t.Fatalf("%s: %v %+v", c.name, err, as)
		}
		if got := as[0].Properties["agent_policy"]; got != c.want {
			t.Errorf("%s: agent_policy %s, want %s", c.name, got, c.want)
		}
	}
}

func TestOTLPDiscovery(t *testing.T) {
	as, err := (&OTLP{Files: []string{"testdata/otlp.jsonl"}, GatewayHosts: []string{"ai-gateway.cigua-system"}}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 2 {
		t.Fatalf("want 2 LLM usages (health check ignored), got %+v", as)
	}
	if as[0].Properties["service"] != "billing" || as[0].Properties["via_gateway"] != "false" || as[0].Properties["models"] != "gpt-4.1" {
		t.Errorf("direct call: %+v", as[0].Properties)
	}
	if as[1].Properties["via_gateway"] != "true" {
		t.Errorf("gateway call: %+v", as[1].Properties)
	}
}

func TestCustodianIngest(t *testing.T) {
	as, err := (&Custodian{OutputDir: "testdata/custodian"}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 2 {
		t.Fatalf("want 2 cloud assets, got %+v", as)
	}
	for _, a := range as {
		if a.Name == "acme-openai" && a.Properties["exposure"] != "public" {
			t.Errorf("Azure OpenAI with public network access must be public: %+v", a.Properties)
		}
	}
}

// B485: a list that fails is an error, so app.DiscoverAssets treats the run
// as incomplete and removes no AIAsset; the assets the other lists found are
// still returned, and a property read from the failed list is "unknown".
// KServe that is not installed (no match for its kind) is not an error.
func TestKubernetesListErrors(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = v1alpha1.AddToScheme(s)
	agent := deploy("ai", "planner", "ghcr.io/acme/planner:1", map[string]string{"app": "planner", "cigua.dev/agent": "true"}, nil)
	mcp := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "mcp", Namespace: "ai"},
		Spec: appsv1.StatefulSetSpec{Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "mcp"}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "ghcr.io/acme/mcp-server:1"}}}}}}
	forbidden := apierrors.NewForbidden(schema.GroupResource{}, "", errors.New("RBAC"))
	for _, c := range []struct {
		name     string
		fail     func(client.ObjectList) bool
		err      string // "" when Discover must succeed
		assets   []string
		prop     string // property of planner checked, when set
		propWant string
	}{
		{"every list answers", func(client.ObjectList) bool { return false }, "", []string{"mcp", "planner"}, "agent_policy", "none"},
		{"statefulsets", isList[*appsv1.StatefulSetList], "list statefulsets", []string{"planner"}, "", ""},
		{"deployments", isList[*appsv1.DeploymentList], "list deployments", []string{"mcp"}, "", ""},
		{"inferenceservices", isKServe, "list kserve inferenceservices", []string{"mcp", "planner"}, "", ""},
		{"services", isList[*corev1.ServiceList], "list services", []string{"mcp", "planner"}, "exposure", "unknown"},
		{"ingresses", isList[*networkingv1.IngressList], "list ingresses", []string{"mcp", "planner"}, "exposure", "unknown"},
		{"clusterrolebindings", isList[*rbacv1.ClusterRoleBindingList], "list clusterrolebindings", []string{"mcp", "planner"}, "cluster_admin", "unknown"},
		{"agentpolicies", isList[*v1alpha1.AgentPolicyList], "list agentpolicies", []string{"mcp", "planner"}, "agent_policy", "unknown"},
		{"scanpolicies", isList[*v1alpha1.ScanPolicyList], "list scanpolicies", []string{"mcp", "planner"}, "", ""},
	} {
		cl := fake.NewClientBuilder().WithScheme(s).WithRuntimeObjects(agent, mcp).
			WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, cl client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
				if c.fail(l) {
					return forbidden
				}
				return cl.List(ctx, l, opts...)
			}}).Build()
		as, err := (&Kubernetes{Client: cl}).Discover(context.Background())
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: error %v, want %q", c.name, err, c.err)
		}
		var names []string
		for _, a := range as {
			names = append(names, a.Name)
			if a.Name == "planner" && c.prop != "" && a.Properties[c.prop] != c.propWant {
				t.Errorf("%s: %s %q, want %q", c.name, c.prop, a.Properties[c.prop], c.propWant)
			}
		}
		sort.Strings(names)
		if !slices.Equal(names, c.assets) {
			t.Errorf("%s: assets %v, want %v (the partial list)", c.name, names, c.assets)
		}
	}
}

func isList[L client.ObjectList](l client.ObjectList) bool { _, ok := l.(L); return ok }

func isKServe(l client.ObjectList) bool {
	u, ok := l.(*unstructured.UnstructuredList)
	return ok && u.GroupVersionKind() == isvcGVK
}

// B485: KServe InferenceServices are listed when the CRD is installed.
func TestKubernetesKServe(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = v1alpha1.AddToScheme(s)
	item := isvcGVK
	item.Kind = "InferenceService"
	s.AddKnownTypeWithName(item, &unstructured.Unstructured{})
	s.AddKnownTypeWithName(isvcGVK, &unstructured.UnstructuredList{})
	is := &unstructured.Unstructured{}
	is.SetGroupVersionKind(item)
	is.SetNamespace("ai")
	is.SetName("llama")
	_ = unstructured.SetNestedField(is.Object, "oci://ghcr.io/acme/llama:1", "spec", "predictor", "model", "storageUri")
	cl := fake.NewClientBuilder().WithScheme(s).WithObjects(is).Build()
	as, err := (&Kubernetes{Client: cl}).Discover(context.Background())
	if err != nil || len(as) != 2 {
		t.Fatalf("%v %+v", err, as)
	}
	if as[0].Name != "llama" || as[0].Properties["engine"] != "kserve" || as[1].Kind != domain.AssetModel || as[1].Name != "ghcr.io/acme/llama:1" {
		t.Errorf("%+v", as)
	}
}
