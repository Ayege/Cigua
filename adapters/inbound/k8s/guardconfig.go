package k8s

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/api/v1alpha1"
)

// GuardConfigReconciler renders SecurityProfiles, GatewayPolicies,
// AgentPolicies, AgentQuarantines and ResponsePlaybooks into one ConfigMap
// that every cigua-guard mounts at --config and hot-reloads. One declaration
// drives the whole fleet.
type GuardConfigReconciler struct {
	Client    client.Client
	Namespace string // where the ConfigMap lives (cigua-system)
	Name      string // ConfigMap name (cigua-guard-config)
	// PolicyNamespaces are the namespaces whose objects count;
	// empty means Namespace only.
	PolicyNamespaces []string
	// Checks are the guard's own per-object checks. An object that
	// fails them is not rendered: a guard refuses a whole config that holds
	// one invalid object, so before, one object froze every guard's
	// updates. Nil renders every object.
	Checks GuardChecks
	// Recorder receives a Warning event on each object left out (optional;
	// SetupWithManager sets the manager's).
	Recorder events.EventRecorder

	// playbooks watches ResponsePlaybooks once the kind is served. Its CRD
	// is newer than the others, and CRDs are applied by hand before an
	// upgrade (docs/compatibility.md): a watch set up on a kind that is not
	// served would stop the manager.
	playbooks *optionalWatch
	// playbookReader lists them from a cache of the policy namespaces; nil
	// (a reconciler set up without the manager) reads through Client.
	playbookReader client.Reader
}

// GuardChecks are the checks a guard runs on each object when it loads its
// config (internal/wiring.ConfigChecks). profiles are the names of the
// SecurityProfiles being rendered: a GatewayPolicy must name one of them.
type GuardChecks interface {
	SecurityProfile(*v1alpha1.SecurityProfile) error
	GatewayPolicy(gp *v1alpha1.GatewayPolicy, profiles map[string]bool) error
	AgentPolicy(*v1alpha1.AgentPolicy) error
	AgentQuarantine(*v1alpha1.AgentQuarantine) error
	ResponsePlaybook(*v1alpha1.ResponsePlaybook) error
}

// +kubebuilder:rbac:groups=cigua.dev,resources=securityprofiles;gatewaypolicies;agentpolicies;agentquarantines;responseplaybooks,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile implements reconcile.Reconciler (single-key: always renders all).
func (r *GuardConfigReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	r.playbooks.start(ctx)
	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: r.Namespace, Name: r.Name}
	err := r.Client.Get(ctx, key, cm)
	found := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, err
	}
	data, err := r.render(ctx, cm.Data)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !found {
		cm = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.Name,
			Labels: map[string]string{v1alpha1.ManagedByLabelKey: v1alpha1.ManagedByValue}}, Data: data}
		return ctrl.Result{}, r.Client.Create(ctx, cm)
	}
	if equalData(cm.Data, data) {
		return ctrl.Result{}, nil
	}
	cm.Data = data
	return ctrl.Result{}, r.Client.Update(ctx, cm)
}

// render returns the ConfigMap data: each object of the five kinds in the
// policy namespaces that passes the guard's checks. prev is the data
// rendered before; an object that fails may keep its version from there.
func (r *GuardConfigReconciler) render(ctx context.Context, prev map[string]string) (map[string]string, error) {
	data := map[string]string{}
	nss := policyNamespaces(r.PolicyNamespaces, r.Namespace)
	chk := r.Checks
	if chk == nil {
		chk = noChecks{}
	}
	profiles, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.SecurityProfileList) []v1alpha1.SecurityProfile { return l.Items })
	if err != nil {
		return nil, err
	}
	names := map[string]bool{} // rendered profiles, for GatewayPolicy references
	for i := range profiles {
		p := &profiles[i]
		doc := &v1alpha1.SecurityProfile{TypeMeta: typeMeta("SecurityProfile"), ObjectMeta: clean(p.ObjectMeta), Spec: p.Spec}
		ok, err := renderOne(r, data, prev, "securityprofile", p, doc, chk.SecurityProfile)
		if err != nil {
			return nil, err
		}
		names[p.Name] = names[p.Name] || ok
	}
	gws, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.GatewayPolicyList) []v1alpha1.GatewayPolicy { return l.Items })
	if err != nil {
		return nil, err
	}
	gwCheck := func(gp *v1alpha1.GatewayPolicy) error { return chk.GatewayPolicy(gp, names) }
	for i := range gws {
		p := &gws[i]
		doc := &v1alpha1.GatewayPolicy{TypeMeta: typeMeta("GatewayPolicy"), ObjectMeta: clean(p.ObjectMeta), Spec: p.Spec}
		if _, err := renderOne(r, data, prev, "gatewaypolicy", p, doc, gwCheck); err != nil {
			return nil, err
		}
	}
	aps, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.AgentPolicyList) []v1alpha1.AgentPolicy { return l.Items })
	if err != nil {
		return nil, err
	}
	for i := range aps {
		p := &aps[i]
		doc := &v1alpha1.AgentPolicy{TypeMeta: typeMeta("AgentPolicy"), ObjectMeta: clean(p.ObjectMeta), Spec: p.Spec}
		if _, err := renderOne(r, data, prev, "agentpolicy", p, doc, chk.AgentPolicy); err != nil {
			return nil, err
		}
		r.warn(p, p.Warnings())
	}
	qs, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.AgentQuarantineList) []v1alpha1.AgentQuarantine { return l.Items })
	if err != nil {
		return nil, err
	}
	for i := range qs {
		p := &qs[i]
		doc := &v1alpha1.AgentQuarantine{TypeMeta: typeMeta("AgentQuarantine"), ObjectMeta: clean(p.ObjectMeta), Spec: p.Spec}
		if _, err := renderOne(r, data, prev, "agentquarantine", p, doc, chk.AgentQuarantine); err != nil {
			return nil, err
		}
	}
	pbr := r.playbookReader
	if pbr == nil {
		pbr = r.Client
	}
	pbs, err := inNamespaces(ctx, pbr, nss, func(l *v1alpha1.ResponsePlaybookList) []v1alpha1.ResponsePlaybook { return l.Items })
	if meta.IsNoMatchError(err) {
		pbs, err = nil, nil // the CRD is not applied yet: there can be no playbooks
	}
	if err != nil {
		return nil, err
	}
	for i := range pbs {
		p := &pbs[i]
		doc := &v1alpha1.ResponsePlaybook{TypeMeta: typeMeta("ResponsePlaybook"), ObjectMeta: clean(p.ObjectMeta), Spec: p.Spec}
		if _, err := renderOne(r, data, prev, "responseplaybook", p, doc, chk.ResponsePlaybook); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// renderOne puts one object into data under kind.namespace.name.yaml: doc,
// its rendered form, when check passes. Otherwise its last rendered version
// (from prev) when that still passes, so a typo never lifts a quarantine,
// drops a policy or weakens a profile; otherwise nothing. Either way a
// Warning event on live, the object as read, and a log line say why. It
// reports whether a version of the object was rendered.
func renderOne[T any, P interface {
	*T
	client.Object
}](r *GuardConfigReconciler, data, prev map[string]string, kind string, live client.Object, doc P, check func(P) error) (bool, error) {
	key := fmt.Sprintf("%s.%s.%s.yaml", kind, doc.GetNamespace(), doc.GetName())
	cerr := check(doc)
	if cerr == nil {
		b, err := yaml.Marshal(doc)
		if err != nil {
			return false, err
		}
		data[key] = string(b)
		return true, nil
	}
	kept := false
	if old, ok := prev[key]; ok {
		o := P(new(T))
		if yaml.UnmarshalStrict([]byte(old), o) == nil && check(o) == nil {
			data[key], kept = old, true
		}
	}
	outcome := "it has no valid version and is not in effect"
	if kept {
		outcome = "the last valid version stays in effect"
	}
	msg := fmt.Sprintf("not rendered into the guard config: %v; %s", cerr, outcome)
	if r.Recorder != nil {
		r.Recorder.Eventf(live, nil, corev1.EventTypeWarning, "InvalidConfig", "RenderGuardConfig", "%s", msg)
	}
	ctrl.Log.WithName("guardconfig").Info(msg, "kind", kind, "object", doc.GetNamespace()+"/"+doc.GetName())
	return kept, nil
}

// warn emits a Warning event on obj for each deprecated field it sets
// (ADR-0066: a CRD cannot warn per field). The object is still rendered.
func (r *GuardConfigReconciler) warn(obj client.Object, warnings []string) {
	if r.Recorder == nil {
		return
	}
	for _, w := range warnings {
		r.Recorder.Eventf(obj, nil, corev1.EventTypeWarning, "DeprecatedField", "RenderGuardConfig", "%s", w)
	}
}

// noChecks passes every object (GuardConfigReconciler.Checks unset).
type noChecks struct{}

func (noChecks) SecurityProfile(*v1alpha1.SecurityProfile) error              { return nil }
func (noChecks) GatewayPolicy(*v1alpha1.GatewayPolicy, map[string]bool) error { return nil }
func (noChecks) AgentPolicy(*v1alpha1.AgentPolicy) error                      { return nil }
func (noChecks) AgentQuarantine(*v1alpha1.AgentQuarantine) error              { return nil }
func (noChecks) ResponsePlaybook(*v1alpha1.ResponsePlaybook) error            { return nil }

func typeMeta(kind string) metav1.TypeMeta {
	return metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: kind}
}

func clean(m metav1.ObjectMeta) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: m.Name, Namespace: m.Namespace, Labels: m.Labels}
}

func equalData(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// SetupWithManager watches the five kinds and funnels events to one key;
// ResponsePlaybooks from the first reconcile at which the kind is served.
func (r *GuardConfigReconciler) SetupWithManager(mgr ctrl.Manager) error {
	one := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: r.Namespace, Name: r.Name}}}
	})
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("cigua-operator")
	}
	c, err := ctrl.NewControllerManagedBy(mgr).Named("guardconfig").
		Watches(&v1alpha1.SecurityProfile{}, one).
		Watches(&v1alpha1.GatewayPolicy{}, one).
		Watches(&v1alpha1.AgentPolicy{}, one).
		Watches(&v1alpha1.AgentQuarantine{}, one).
		Build(r)
	if err != nil {
		return err
	}
	// Its own cache: the manager's cannot be limited to the policy namespaces
	// for a kind whose CRD may be missing (the manager would not start), and
	// unlimited it lists every namespace. The chart grants the kind by a Role
	// in the policy namespaces only, so that list is refused, and the reconcile
	// that waits for it never renders the guards' config.
	pbs, err := playbookCache(mgr.GetConfig(), cache.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper(), HTTPClient: mgr.GetHTTPClient()},
		policyNamespaces(r.PolicyNamespaces, r.Namespace))
	if err != nil {
		return err
	}
	if err := mgr.Add(pbs); err != nil {
		return err
	}
	r.playbookReader = pbs
	r.playbooks = watchWhenServed(mgr, c, pbs, v1alpha1.GroupVersion.WithKind("ResponsePlaybook"), one)
	return nil
}

// playbookCache reads the given namespaces only. It reads nothing until it is
// asked for a kind, so a kind that is not served does not stop it.
func playbookCache(cfg *rest.Config, opts cache.Options, namespaces []string) (cache.Cache, error) {
	if len(namespaces) == 0 {
		return nil, errors.New("no policy namespaces: a cache without namespaces reads every one")
	}
	opts.DefaultNamespaces = make(map[string]cache.Config, len(namespaces))
	for _, n := range namespaces {
		opts.DefaultNamespaces[n] = cache.Config{}
	}
	return cache.New(cfg, opts)
}
