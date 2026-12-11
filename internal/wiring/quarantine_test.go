package wiring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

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
	live := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "here", Namespace: "cigua"},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://cluster.local/ns/a/sa/here", Reason: "by hand"}}
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true,
		Shared: kubeState(t, fake.NewClientBuilder().WithObjects(live))})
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

// B344: the cold-start hold is logged and measured: the gauge is 1 while
// the guard holds every agent because it has not read the store yet.
func TestColdStartHoldIsMeasured(t *testing.T) {
	var unsynced atomic.Bool
	unsynced.Store(true)
	b := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			if unsynced.Load() {
				return errors.New("cache not synced")
			}
			return c.List(ctx, l, opts...)
		}})
	reg := prometheus.NewRegistry()
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true, Registry: reg, Shared: kubeState(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	agent := "spiffe://cluster.local/ns/a/sa/bot"
	if _, held := g.Engine.Quarantine.Get(agent); !held || counter(t, reg, "cigua_quarantine_store_unread", "", "") != 1 {
		t.Fatalf("held %v; the hold must be measured", held)
	}
	unsynced.Store(false)
	if _, held := g.Engine.Quarantine.Get(agent); held || counter(t, reg, "cigua_quarantine_store_unread", "", "") != 0 {
		t.Fatalf("held %v; the end of the hold must be measured", held)
	}
}

// kubeState is shared state in the namespace cigua on a fake API server.
func kubeState(t *testing.T, b *fake.ClientBuilder) *SharedState {
	t.Helper()
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	st := &kubestate.Store{Client: b.WithScheme(s).Build(), Namespace: "cigua"}
	return &SharedState{Approvals: st, Quarantines: st.QuarantineStore(), Grants: st.GrantStore(), Namespace: "cigua"}
}
