package k8s

import (
	"context"
	"maps"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ayege/cigua/api/v1alpha1"
)

// PolicyEnvelopeKey is the ConfigMap key of a policy bundle's envelope
// (attest.PolicyEnvelopeFile; `cigua policy sign` writes it).
const PolicyEnvelopeKey = "bundle.dsse"

// BundleCheck checks a policy bundle the way a guard loads it (ADR-0045):
// files are every key of the ConfigMap but bundle.dsse, envelope is
// bundle.dsse (nil when absent), previous is the bundle.dsse rendered now
// (nil when none), for the rollback check. It describes the bundle, or says
// why it is refused. internal/wiring.PolicyBundleCheck builds it.
type BundleCheck func(ctx context.Context, name string, files map[string][]byte, envelope, previous []byte) (string, error)

// PolicyBundleReconciler renders a signed policy bundle (ADR-0045) from a
// source ConfigMap into the ConfigMap every cigua-guard mounts at
// --policy-dir and reloads. A source whose envelope does not verify, whose
// files differ from it, that is older than the bundle rendered now or that
// does not compile is refused with a Warning event on the source, and the
// rendered bundle, the guards' last good one, stays. The guard verifies the
// rendered bundle again, so a direct edit of it is refused there too.
type PolicyBundleReconciler struct {
	Client    client.Client
	Namespace string // where both ConfigMaps live (the release namespace)
	Source    string // the ConfigMap users write (kubectl create configmap --from-file)
	Name      string // the rendered ConfigMap (cigua-guard-policy)
	Check     BundleCheck
	// Recorder receives the events (optional; SetupWithManager sets the
	// manager's).
	Recorder events.EventRecorder
}

// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile implements reconcile.Reconciler (single key: the source).
func (r *PolicyBundleReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	src := &corev1.ConfigMap{}
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: r.Source}, src); err != nil {
		if apierrors.IsNotFound(err) {
			// Nothing to render; a rendered bundle stays in effect.
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	out := &corev1.ConfigMap{}
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: r.Name}, out)
	found := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, err
	}
	data, binary := maps.Clone(src.Data), maps.Clone(src.BinaryData)
	if found && maps.Equal(out.Data, data) && maps.Equal(bytesMap(out.BinaryData), bytesMap(binary)) {
		return ctrl.Result{}, nil
	}
	files, envelope := bundleFiles(src)
	var previous []byte
	if found {
		_, previous = bundleFiles(out)
	}
	what, cerr := r.Check(ctx, r.Source, files, envelope, previous)
	if cerr != nil {
		msg := "policy bundle not rendered; the guards keep the bundle in effect: " + cerr.Error()
		r.event(src, corev1.EventTypeWarning, "PolicyBundleRefused", msg)
		ctrl.Log.WithName("policybundle").Info(msg, "configmap", r.Namespace+"/"+r.Source)
		return ctrl.Result{}, nil
	}
	if !found {
		out = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.Name,
			Labels: map[string]string{v1alpha1.ManagedByLabelKey: v1alpha1.ManagedByValue}}, Data: data, BinaryData: binary}
		err = r.Client.Create(ctx, out)
	} else {
		out.Data, out.BinaryData = data, binary
		err = r.Client.Update(ctx, out)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	r.event(src, corev1.EventTypeNormal, "PolicyBundleRendered", "policy bundle rendered into "+r.Name+": "+what)
	return ctrl.Result{}, nil
}

func (r *PolicyBundleReconciler) event(obj client.Object, kind, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Eventf(obj, nil, kind, reason, "RenderPolicyBundle", "%s", msg)
	}
}

// bundleFiles splits a ConfigMap into the bundle's files and its envelope.
func bundleFiles(cm *corev1.ConfigMap) (map[string][]byte, []byte) {
	files := map[string][]byte{}
	var envelope []byte
	put := func(k string, v []byte) {
		if k == PolicyEnvelopeKey {
			envelope = v
		} else {
			files[k] = v
		}
	}
	for k, v := range cm.Data {
		put(k, []byte(v))
	}
	for k, v := range cm.BinaryData {
		put(k, v)
	}
	return files, envelope
}

func bytesMap(m map[string][]byte) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = string(v)
	}
	return out
}

// SetupWithManager watches the source and the rendered ConfigMap (an edit
// of the rendered one is put back from a source that verifies).
func (r *PolicyBundleReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("cigua-operator")
	}
	ours := predicate.NewPredicateFuncs(func(o client.Object) bool {
		return o.GetNamespace() == r.Namespace && (o.GetName() == r.Source || o.GetName() == r.Name)
	})
	one := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: r.Namespace, Name: r.Source}}}
	})
	return ctrl.NewControllerManagedBy(mgr).Named("policybundle").
		Watches(&corev1.ConfigMap{}, one, builder.WithPredicates(ours)).
		Complete(r)
}
