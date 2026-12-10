package k8s

import (
	"context"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// optionalWatch is a controller's watch on a kind from an optional CRD
// (Kyverno, Argo Workflows). It is not set up with the controller: when the
// manager starts, controller-runtime waits for every watch of a controller
// to sync, a watch on a kind that is not served never does, and after the
// cache sync timeout (2 minutes by default) the manager stops, with every
// reconciler in it (B359). Reconcile calls start instead, which adds the
// watch to the running controller once the kind is served, whether its CRD
// was there when the operator started or came later (B358). A watch added
// this way is not waited for, so it never stops the manager either.
type optionalWatch struct {
	kind   schema.GroupVersionKind
	mapper meta.RESTMapper
	watch  func() error

	mu      sync.Mutex
	started bool
	missing bool // the kind was found not served, and that was logged
}

// watchWhenServed returns c's watch on the objects of kind in the cache
// from: the events that preds admit go to h.
func watchWhenServed(mgr ctrl.Manager, c controller.Controller, from cache.Cache, kind schema.GroupVersionKind, h handler.EventHandler, preds ...predicate.Predicate) *optionalWatch {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(kind)
	src := source.Kind[client.Object](from, obj, h, preds...)
	return &optionalWatch{kind: kind, mapper: mgr.GetRESTMapper(), watch: func() error { return c.Watch(src) }}
}

// start adds the watch if its kind is served; once added, start does
// nothing. A kind that is not served is logged once, a failed lookup or
// watch each time, and the next call tries again. A nil watch (a reconciler
// set up without the manager) does nothing.
func (w *optionalWatch) start(ctx context.Context) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.started {
		return
	}
	logger := log.FromContext(ctx).WithValues("kind", w.kind.String())
	ok, err := served(w.mapper, w.kind)
	if err == nil && !ok {
		if !w.missing {
			logger.Info("not watched: the kind is not served (its CRD is not installed); watched once it is")
			w.missing = true
		}
		return
	}
	if err == nil {
		err = w.watch()
	}
	if err != nil {
		logger.Error(err, "not watched yet: tried again at the next reconcile")
		return
	}
	w.started = true
	logger.Info("watching the kind")
}

// served reports whether the API server serves kind. A kind that is not
// served (its CRD is not installed) is false with no error. The dynamic
// RESTMapper looks a kind it does not know up again on each call, so a CRD
// installed later is found.
func served(mapper meta.RESTMapper, kind schema.GroupVersionKind) (bool, error) {
	_, err := mapper.RESTMapping(kind.GroupKind(), kind.Version)
	if meta.IsNoMatchError(err) {
		return false, nil
	}
	return err == nil, err
}

// notFoundAsNoMatch returns err, or a no-match error for kind when err is
// NotFound. Once the RESTMapper has cached a kind, the API server answers
// for a kind whose CRD was removed with NotFound, so call it only where
// NotFound cannot mean a missing object: a create in a namespace that exists
// or of a cluster-scoped kind, and a list.
func notFoundAsNoMatch(kind schema.GroupVersionKind, err error) error {
	if apierrors.IsNotFound(err) {
		return &meta.NoKindMatchError{GroupKind: kind.GroupKind(), SearchedVersions: []string{kind.Version}}
	}
	return err
}
