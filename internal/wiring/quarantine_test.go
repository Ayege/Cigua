package wiring

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/adapters/outbound/kubestate"
	"github.com/ayege/cigua/api/v1alpha1"
)

// B342: with shared state the guard reads the AgentQuarantines of its own
// namespace live from the store, and takes those of the other policy
// namespaces from the rendered config. The rendered copy of its own
// namespace is not merged: it lags, and would keep a lifted quarantine.
func TestSharedStateMergesQuarantinesRenderedFromOtherNamespaces(t *testing.T) {
	dir := t.TempDir()
	for file, y := range map[string]string{
		"agentquarantine.tenant-policies.stop.yaml": quarantineYAML("tenant-policies", "stop", "spiffe://cluster.local/ns/a/sa/elsewhere"),
		"agentquarantine.cigua.lifted.yaml":         quarantineYAML("cigua", "lifted", "spiffe://cluster.local/ns/a/sa/lifted"),
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	live := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "here", Namespace: "cigua"},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://cluster.local/ns/a/sa/here", Reason: "by hand"}}
	st := &kubestate.Store{Client: fake.NewClientBuilder().WithScheme(s).WithObjects(live).Build(), Namespace: "cigua"}
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true,
		Shared: &SharedState{Approvals: st, Quarantines: st.QuarantineStore(), Grants: st.GrantStore(), Namespace: "cigua"}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	for agent, want := range map[string]bool{
		"spiffe://cluster.local/ns/a/sa/here":      true,  // in the store's namespace: read live
		"spiffe://cluster.local/ns/a/sa/elsewhere": true,  // in another policy namespace: rendered
		"spiffe://cluster.local/ns/a/sa/lifted":    false, // rendered from the store's namespace, gone from it
	} {
		if _, got := g.Engine.Quarantine.Get(agent); got != want {
			t.Errorf("%s quarantined = %v, want %v", agent, got, want)
		}
	}
}

func quarantineYAML(namespace, name, agent string) string {
	return "apiVersion: cigua.dev/v1beta1\nkind: AgentQuarantine\nmetadata:\n  name: " + name + "\n  namespace: " + namespace +
		"\nspec:\n  agent: " + agent + "\n  reason: incident\n"
}
