package k8s

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/ayege/cigua/api/v1alpha1"
)

// B359: a watch on a kind the API server does not serve never syncs, and
// controller-runtime then stops the manager, with every reconciler in it,
// after the cache sync timeout. The operator runs without the optional CRDs
// (Kyverno, Argo Workflows).

func TestOperatorRunsWithoutTheOptionalCRDs(t *testing.T) {
	mapper := ciguaKinds()
	mgr, _ := testManager(t, mapper)
	if err := (&ScanPolicyReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	if err := (&RedTeamCampaignReconciler{Client: mgr.GetClient(), Namespaces: []string{"ai"}}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-runManager(t, mgr):
		t.Fatalf("without Kyverno and Argo the manager stopped, and every reconciler with it: %v", err)
	case <-time.After(10 * syncTimeout):
	}
}

// syncTimeout stands in for the cache sync timeout (2 minutes by default).
const syncTimeout = 100 * time.Millisecond

// ciguaKinds serves Cigua's own kinds only, as a cluster with the chart's
// CRDs and nothing else.
func ciguaKinds() *kindMapper {
	m := newKindMapper()
	m.install(v1alpha1.GroupVersion.WithKind("ScanPolicy"), meta.RESTScopeRoot)
	m.install(v1alpha1.GroupVersion.WithKind("RedTeamCampaign"), meta.RESTScopeNamespace)
	return m
}

// testManager is a manager whose RESTMapper is mapper and whose cache has
// fake informers for the kinds mapper serves; no API server is called.
func testManager(t *testing.T, mapper meta.RESTMapper) (ctrl.Manager, *servedInformers) {
	t.Helper()
	s := scheme(t)
	informers := &servedInformers{FakeInformers: informertest.FakeInformers{Scheme: s}, mapper: mapper}
	mgr, err := ctrl.NewManager(&rest.Config{Host: "https://127.0.0.1:1"}, ctrl.Options{
		Scheme:         s,
		MapperProvider: func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return mapper, nil },
		NewCache:       func(*rest.Config, cache.Options) (cache.Cache, error) { return informers, nil },
		Metrics:        metricsserver.Options{BindAddress: "0"},
		Controller:     config.Controller{CacheSyncTimeout: syncTimeout, SkipNameValidation: ptr(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return mgr, informers
}

// runManager starts mgr until the test ends; the channel receives what
// Start returns.
func runManager(t *testing.T, mgr ctrl.Manager) <-chan error {
	ctx, cancel := context.WithCancel(context.Background())
	stopped, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		stopped <- mgr.Start(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return stopped
}

// servedInformers is a fake cache that, like the informer cache, has no
// informer for a kind its RESTMapper does not serve.
type servedInformers struct {
	informertest.FakeInformers
	mapper meta.RESTMapper
	mu     sync.Mutex
}

func (c *servedInformers) GetInformer(ctx context.Context, obj client.Object, opts ...cache.InformerGetOption) (cache.Informer, error) {
	kind, err := apiutil.GVKForObject(obj, c.Scheme)
	if err != nil {
		return nil, err
	}
	if _, err := c.mapper.RESTMapping(kind.GroupKind(), kind.Version); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.FakeInformers.GetInformer(ctx, obj, opts...)
}

// Start runs until ctx ends, as a real cache does.
func (c *servedInformers) Start(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

// notServed answers every request of the client for a kind of group the
// way an API server that does not serve the kind does: with answer(kind).
func notServed(group string, answer func(schema.GroupVersionKind) error) func(*fake.ClientBuilder) {
	refuse := func(kind schema.GroupVersionKind) error {
		if kind.Group != group {
			return nil
		}
		return answer(kind)
	}
	return func(b *fake.ClientBuilder) {
		b.WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if err := refuse(obj.GetObjectKind().GroupVersionKind()); err != nil {
					return err
				}
				return cl.Get(ctx, key, obj, opts...)
			},
			List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if err := refuse(list.GetObjectKind().GroupVersionKind()); err != nil {
					return err
				}
				return cl.List(ctx, list, opts...)
			},
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := refuse(obj.GetObjectKind().GroupVersionKind()); err != nil {
					return err
				}
				return cl.Create(ctx, obj, opts...)
			},
		})
	}
}

// noMatch is the client's answer for a kind the RESTMapper does not know:
// its CRD is not installed.
func noMatch(kind schema.GroupVersionKind) error {
	return &meta.NoKindMatchError{GroupKind: kind.GroupKind(), SearchedVersions: []string{kind.Version}}
}

// removed is the API server's answer for a kind the RESTMapper still maps
// after its CRD was removed.
func removed(kind schema.GroupVersionKind) error {
	return apierrors.NewNotFound(schema.GroupResource{Group: kind.Group}, "")
}

// kindMapper serves the kinds installed in it, or fails every lookup with
// err when it is set. The code under test calls only RESTMapping.
type kindMapper struct {
	meta.RESTMapper
	mu    sync.Mutex
	kinds *meta.DefaultRESTMapper
	err   error
}

func newKindMapper() *kindMapper { return &kindMapper{kinds: meta.NewDefaultRESTMapper(nil)} }

// install serves kind, as installing its CRD does.
func (m *kindMapper) install(kind schema.GroupVersionKind, scope meta.RESTScope) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kinds.Add(kind, scope)
}

func (m *kindMapper) RESTMapping(gk schema.GroupKind, versions ...string) (*meta.RESTMapping, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	return m.kinds.RESTMapping(gk, versions...)
}
