package inventory

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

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
