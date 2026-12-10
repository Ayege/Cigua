package k8s

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/ayege/cigua/adapters/outbound/argo"
	"github.com/ayege/cigua/api/v1alpha1"
)

// B359: a watch on a kind the API server does not serve never syncs, and
// controller-runtime then stops the manager, with every reconciler in it,
// after the cache sync timeout. The operator runs without the optional CRDs
// (Kyverno, Argo Workflows).

func TestOperatorRunsWithoutTheOptionalCRDs(t *testing.T) {
	mgr, _ := testManager(t, ciguaKinds())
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

// B358: Kyverno installed after the operator started is watched without a
// restart. The next reconcile adds the watch to the running controller, and
// a change to a generated policy wakes the ScanPolicy that owns it.
func TestOperatorWatchesKyvernoInstalledAfterItStarted(t *testing.T) {
	mapper := ciguaKinds()
	mgr, informers := testManager(t, mapper)
	models := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "models", UID: "u1"}, Spec: signedModels()}
	other := &v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "u2"}, Spec: signedModels()}
	// Reads of each ScanPolicy count its reconciles. "other" is reconciled
	// only when a policy it owns changes.
	reads := map[string]*atomic.Int32{"models": {}, "other": {}}
	cl := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(models, other).WithStatusSubresource(models, other).
		WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*v1alpha1.ScanPolicy); ok {
				reads[key.Name].Add(1)
			}
			return c.Get(ctx, key, obj, opts...)
		}}).Build()
	if err := (&ScanPolicyReconciler{Client: cl}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	runManager(t, mgr)

	scanPolicies := informers.informer(t, models)
	eventually(t, "the ScanPolicy is reconciled", func() bool {
		scanPolicies.add(models)
		return reads["models"].Load() > 0
	})
	if informers.has(ClusterPolicyGVK) {
		t.Fatal("Kyverno policies are watched before Kyverno is installed")
	}

	mapper.install(ClusterPolicyGVK, meta.RESTScopeRoot)
	eventually(t, "the next reconcile watches the Kyverno policies", func() bool {
		scanPolicies.update(models)
		return informers.has(ClusterPolicyGVK)
	})
	owned := &unstructured.Unstructured{}
	owned.SetGroupVersionKind(ClusterPolicyGVK)
	owned.SetName("cigua-other")
	owned.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "ScanPolicy",
		Name: "other", UID: "u2", Controller: ptr(true)}})
	policies := informers.informer(t, owned)
	eventually(t, "a change to a generated policy wakes its ScanPolicy", func() bool {
		policies.add(owned)
		return reads["other"].Load() > 0
	})
}

func TestOptionalWatchStartsOnceItsKindIsServed(t *testing.T) {
	mapper := newKindMapper()
	added, refused := 0, error(nil)
	w := &optionalWatch{kind: argo.WorkflowGVK, mapper: mapper, watch: func() error { added++; return refused }}
	var logs bytes.Buffer
	ctx := log.IntoContext(context.Background(), zap.New(zap.WriteTo(&logs)))
	reconcile := func(step string, want int) {
		t.Helper()
		w.start(ctx)
		if added != want {
			t.Fatalf("%s: watch added %d times, want %d", step, added, want)
		}
	}
	reconcile("not installed", 0)
	reconcile("still not installed", 0)
	if n := strings.Count(logs.String(), "not served"); n != 1 {
		t.Errorf("a kind that is not served is logged once, got %d times:\n%s", n, &logs)
	}
	mapper.err = errors.New("discovery failed")
	reconcile("discovery error", 0)
	mapper.err = nil
	mapper.install(argo.WorkflowGVK, meta.RESTScopeNamespace)
	refused = errors.New("watch refused")
	reconcile("installed, watch refused", 1)
	refused = nil
	reconcile("installed, tried again", 2)
	reconcile("watching", 2)
	for _, want := range []string{"discovery failed", "watch refused", "watching the kind"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, &logs)
		}
	}
	var unset *optionalWatch // a reconciler set up without the manager
	unset.start(ctx)
}

// eventually polls done until it reports true, or fails the test after
// five seconds.
func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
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
	mapper    meta.RESTMapper
	mu        sync.Mutex
	informers map[schema.GroupVersionKind]*lockedInformer
}

func (c *servedInformers) GetInformer(_ context.Context, obj client.Object, _ ...cache.InformerGetOption) (cache.Informer, error) {
	return c.informerFor(obj)
}

func (c *servedInformers) informerFor(obj client.Object) (*lockedInformer, error) {
	kind, err := apiutil.GVKForObject(obj, c.Scheme)
	if err != nil {
		return nil, err
	}
	if _, err := c.mapper.RESTMapping(kind.GroupKind(), kind.Version); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.informers == nil {
		c.informers = map[schema.GroupVersionKind]*lockedInformer{}
	}
	if c.informers[kind] == nil {
		c.informers[kind] = &lockedInformer{FakeInformer: controllertest.NewFakeInformer(controllertest.Synced)}
	}
	return c.informers[kind], nil
}

// informer is the fake informer for obj's kind, which must be served.
func (c *servedInformers) informer(t *testing.T, obj client.Object) *lockedInformer {
	t.Helper()
	i, err := c.informerFor(obj)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// has reports whether something asked for an informer of kind.
func (c *servedInformers) has(kind schema.GroupVersionKind) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.informers[kind] != nil
}

// lockedInformer is a fake informer whose handlers are added and called
// under one lock, as a shared informer's are: a watch adds its handler from
// its own goroutine.
type lockedInformer struct {
	*controllertest.FakeInformer
	mu         sync.Mutex
	registered bool
}

func (i *lockedInformer) AddEventHandlerWithOptions(h toolscache.ResourceEventHandler, o toolscache.HandlerOptions) (toolscache.ResourceEventHandlerRegistration, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.registered = true
	return i.FakeInformer.AddEventHandlerWithOptions(h, o)
}

// add delivers obj as added, once a watch has registered its handler.
func (i *lockedInformer) add(obj client.Object) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.registered {
		i.Add(obj)
	}
}

// update delivers obj as updated, once a watch has registered its handler.
func (i *lockedInformer) update(obj client.Object) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.registered {
		i.Update(obj, obj)
	}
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
