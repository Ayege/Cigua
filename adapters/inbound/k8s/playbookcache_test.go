package k8s

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	"github.com/ayege/cigua/api/v1alpha1"
)

// The chart lets the operator read ResponsePlaybooks in the policy namespaces
// only. A list of every namespace is refused, and the reconcile that waits for
// it never writes the guards' config, so no guard of a new install starts.
func TestPlaybooksAreReadInThePolicyNamespacesOnly(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if !strings.Contains(r.URL.Path, "/namespaces/") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("sendInitialEvents") != "" {
			http.Error(w, "no streamed lists here", http.StatusBadRequest) // the client falls back to a list
			return
		}
		if r.URL.Query().Get("watch") != "" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"apiVersion":"` + v1alpha1.GroupVersion.String() + `","kind":"ResponsePlaybookList","metadata":{"resourceVersion":"1"},"items":[]}`))
	}))
	defer srv.Close()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	mapper := newKindMapper()
	mapper.install(v1alpha1.GroupVersion.WithKind("ResponsePlaybook"), meta.RESTScopeNamespace)
	mapper.install(v1alpha1.GroupVersion.WithKind("ResponsePlaybookList"), meta.RESTScopeNamespace) // as discovery does
	c, err := playbookCache(&rest.Config{Host: srv.URL}, cache.Options{Scheme: scheme, Mapper: mapper}, []string{"cigua-system", "team-a"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { _ = c.Start(ctx) }()
	if !c.WaitForCacheSync(ctx) { // as the manager does before it starts a controller
		t.Fatal("the cache did not start")
	}
	r := &GuardConfigReconciler{playbookReader: c}
	if _, err := inNamespaces(ctx, r.playbookReader, []string{"cigua-system", "team-a"}, func(l *v1alpha1.ResponsePlaybookList) []v1alpha1.ResponsePlaybook { return l.Items }); err != nil {
		t.Fatalf("list: %v (requests: %v)", err, paths)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, ns := range []string{"cigua-system", "team-a"} {
		if !slices.ContainsFunc(paths, func(p string) bool { return strings.Contains(p, "/namespaces/"+ns+"/responseplaybooks") }) {
			t.Errorf("namespace %s was not listed: %v", ns, paths)
		}
	}
	for _, p := range paths {
		if !strings.Contains(p, "/namespaces/") {
			t.Errorf("a request for every namespace: %s", p)
		}
	}
	if _, err := playbookCache(&rest.Config{Host: srv.URL}, cache.Options{Scheme: scheme, Mapper: mapper}, nil); err == nil {
		t.Error("a cache without namespaces reads every one: it must be refused")
	}
}
